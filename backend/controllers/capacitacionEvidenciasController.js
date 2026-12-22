// ============================================================
// backend/controllers/capacitacionEvidenciasController.js
// ============================================================

import pool from "../config/database.js";
import fs from "fs/promises";
import path from "path";

import {
  evidenciasCapacitacionPath
} from "../config/multerCapacitacion.js";

// ============================================================
// CONFIGURACIÓN
// ============================================================

const tiposPermitidos = new Set([
  "constancia",
  "certificado",
  "lista_asistencia",
  "evaluacion",
  "fotografia",
  "documento",
  "otro"
]);

function errorHTTP(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function responderError(res, error) {

  console.error(
    "Error en evidencias de capacitación:",
    error.message
  );

  return res.status(error.status || 500).json({
    success: false,
    message: error.status
      ? error.message
      : "No fue posible procesar la evidencia."
  });

}

function validarId(valor) {

  const id = Number(valor);

  if (!Number.isSafeInteger(id) || id <= 0) {
    throw errorHTTP(400, "Identificador no válido.");
  }

  return id;

}

function texto(valor) {
  return String(valor ?? "").trim();
}

// ============================================================
// VALIDAR USUARIO
// ============================================================

async function obtenerContexto(req, db = pool) {

  const idUsuario = Number(req.user?.id_usuario);

  if (!Number.isSafeInteger(idUsuario) || idUsuario <= 0) {
    throw errorHTTP(401, "Sesión no válida.");
  }

  const [rows] = await db.query(`
    SELECT
      u.id_usuario,
      u.tipo_admin,
      u.id_admin_padre,
      u.rol,
      u.area,
      COALESCE(
        u.id_organizacion,
        padre.id_organizacion
      ) AS id_organizacion
    FROM usuarios u
    LEFT JOIN usuarios padre
      ON padre.id_usuario = u.id_admin_padre
    WHERE u.id_usuario = ?
    LIMIT 1
  `, [idUsuario]);

  if (!rows.length) {
    throw errorHTTP(401, "Usuario no encontrado.");
  }

  const usuario = rows[0];

  return {
    ...usuario,

    esMaster:
      texto(usuario.tipo_admin).toLowerCase() === "master",

    idAdminPadre:
      Number(usuario.id_admin_padre || usuario.id_usuario)
  };

}

// ============================================================
// VALIDAR ASIGNACIÓN Y PERMISOS
// ============================================================

async function obtenerAsignacion(
  db,
  idAsignacion,
  contexto,
  bloquear = false
) {

  const parametros = [validarId(idAsignacion)];

  let filtro = "";

  if (!contexto.esMaster) {

    filtro = " AND p.id_admin_padre = ? ";

    parametros.push(contexto.idAdminPadre);

  }

  const [rows] = await db.query(`
    SELECT
      a.id_asignacion,
      a.id_empleado,
      a.id_programacion,
      a.estado AS estado_asignacion,
      p.estado AS estado_programacion,
      p.id_admin_padre,
      COALESCE(
        admin.id_organizacion,
        padre.id_organizacion
      ) AS id_organizacion

    FROM capacitacion_asignaciones a

    INNER JOIN capacitacion_programaciones p
      ON p.id_programacion = a.id_programacion

    INNER JOIN empleados e
      ON e.id_empleado = a.id_empleado
      AND e.id_admin_padre = p.id_admin_padre

    INNER JOIN usuarios admin
      ON admin.id_usuario = p.id_admin_padre

    LEFT JOIN usuarios padre
      ON padre.id_usuario = admin.id_admin_padre

    WHERE a.id_asignacion = ?

    ${filtro}

    LIMIT 1

    ${bloquear ? "FOR UPDATE" : ""}
  `, parametros);

  if (!rows.length) {
    throw errorHTTP(404, "Asignación no encontrada.");
  }

  const asignacion = rows[0];

  if (!asignacion.id_organizacion) {
    throw errorHTTP(
      403,
      "La asignación no tiene una organización válida."
    );
  }

  if (
    !contexto.esMaster &&
    Number(contexto.id_organizacion) !==
    Number(asignacion.id_organizacion)
  ) {
    throw errorHTTP(403, "Acceso no autorizado.");
  }

  return asignacion;

}

// ============================================================
// VALIDAR ESTADO
// ============================================================

function validarEstado(asignacion) {

  if (
    asignacion.estado_programacion !== "en_curso" ||
    asignacion.estado_asignacion !== "en_curso"
  ) {

    throw errorHTTP(
      409,
      "La capacitación y la asignación deben estar en curso."
    );

  }

}

// ============================================================
// VALIDAR ALMACENAMIENTO CONTRATADO
// ============================================================

async function validarEspacio(
  db,
  idOrganizacion,
  tamanoBytes
) {

  const [organizaciones] = await db.query(`
    SELECT id_organizacion
    FROM organizaciones
    WHERE id_organizacion = ?
    FOR UPDATE
  `, [idOrganizacion]);

  if (!organizaciones.length) {
    throw errorHTTP(404, "Organización no encontrada.");
  }

  const [planes] = await db.query(`
    SELECT
      s.id_suscripcion,
      p.nombre AS plan_nombre,
      p.almacenamiento_mb

    FROM suscripciones s

    INNER JOIN planes p
      ON p.id_plan = s.id_plan

    WHERE s.id_organizacion = ?

      AND s.estado IN ('activa', 'prueba')

      AND p.activo = 1

    ORDER BY
      CASE
        WHEN s.estado = 'activa' THEN 1
        ELSE 2
      END,
      s.id_suscripcion DESC

    LIMIT 1
    FOR UPDATE
  `, [idOrganizacion]);

  if (!planes.length) {

    throw errorHTTP(
      403,
      "No existe una suscripción activa."
    );

  }

  const limiteBytes =
    Number(planes[0].almacenamiento_mb || 0)
    * 1024 * 1024;

  const [consumo] = await db.query(`
    SELECT
      COALESCE(SUM(tamano_bytes), 0) AS bytes_usados

    FROM almacenamiento_archivos

    WHERE id_organizacion = ?

      AND activo = 1
  `, [idOrganizacion]);

  const usadosBytes =
    Number(consumo[0].bytes_usados || 0);

  if (
    !Number.isFinite(limiteBytes) ||
    limiteBytes <= 0 ||
    usadosBytes + tamanoBytes > limiteBytes
  ) {

    throw errorHTTP(
      413,
      "No tienes suficiente almacenamiento disponible."
    );

  }

  return {
    limite_bytes: limiteBytes,
    bytes_usados: usadosBytes,
    bytes_disponibles: limiteBytes - usadosBytes
  };

}

// ============================================================
// VALIDAR RUTA PRIVADA
// ============================================================

function obtenerRutaFisica(nombreArchivo) {

  const nombre = texto(nombreArchivo);

  if (
    !/^cap-\d+-[a-f0-9]{32}\.(pdf|jpg|jpeg|png|doc|docx|xls|xlsx)$/.test(nombre)
  ) {

    throw errorHTTP(400, "Nombre de archivo no válido.");

  }

  return path.join(
    evidenciasCapacitacionPath,
    nombre
  );

}

// ============================================================
// COMPROBAR FIRMA DEL ARCHIVO
// ============================================================

async function validarContenido(archivo) {

  const extension = path
    .extname(archivo.filename)
    .toLowerCase();

  const ruta = obtenerRutaFisica(archivo.filename);

  const info = await fs.stat(ruta);

  if (
    !info.isFile() ||
    info.size <= 0 ||
    info.size > 10 * 1024 * 1024
  ) {
    throw errorHTTP(400, "Tamaño de archivo no válido.");
  }

  const descriptor = await fs.open(ruta, "r");

  const buffer = Buffer.alloc(16);

  let bytesRead;

  try {

    const lectura = await descriptor.read(
      buffer,
      0,
      buffer.length,
      0
    );

    bytesRead = lectura.bytesRead;

  } finally {

    await descriptor.close();

  }

  const cabecera = buffer.subarray(0, bytesRead);

  const hexadecimal = cabecera.toString("hex");

  let valido = false;

  switch (extension) {

    case ".pdf":

      valido =
        cabecera.toString("ascii").startsWith("%PDF-");

      break;

    case ".jpg":
    case ".jpeg":

      valido = hexadecimal.startsWith("ffd8ff");

      break;

    case ".png":

      valido = hexadecimal.startsWith(
        "89504e470d0a1a0a"
      );

      break;

    case ".doc":
    case ".xls":

      valido = hexadecimal.startsWith(
        "d0cf11e0a1b11ae1"
      );

      break;

    case ".docx":
    case ".xlsx":

      valido = hexadecimal.startsWith("504b0304");

      break;

  }

  if (!valido) {

    throw errorHTTP(
      415,
      "El contenido no coincide con el formato del archivo."
    );

  }

  return info.size;

}

// ============================================================
// ELIMINAR ARCHIVO FÍSICO
// ============================================================

async function borrarArchivoFisico(nombreArchivo) {

  if (!nombreArchivo) return true;

  try {

    await fs.unlink(
      obtenerRutaFisica(nombreArchivo)
    );

    return true;

  } catch (error) {

    if (error.code === "ENOENT") {
      return true;
    }

    console.error(
      "No se pudo eliminar el archivo físico:",
      error.message
    );

    return false;

  }

}

// ============================================================
// SUBIR EVIDENCIA
// ============================================================

export async function subirEvidenciaCapacitacion(req, res) {

  let connection;
  let confirmado = false;

  const archivo = req.file;

  try {

    const contexto = await obtenerContexto(req);

    if (!archivo) {

      throw errorHTTP(
        400,
        "Selecciona un archivo."
      );

    }

    const idAsignacion = validarId(req.params.id);

    const tipo = texto(req.body?.tipo || "otro");

    const titulo = texto(req.body?.titulo);

    const descripcion = texto(req.body?.descripcion);

    const fechaEvidencia =
      texto(req.body?.fecha_evidencia) || null;

    if (!tiposPermitidos.has(tipo)) {

      throw errorHTTP(
        400,
        "Tipo de evidencia no válido."
      );

    }

    if (!titulo || titulo.length > 200) {

      throw errorHTTP(
        400,
        "El título es obligatorio y admite hasta 200 caracteres."
      );

    }

    if (descripcion.length > 5000) {

      throw errorHTTP(
        400,
        "La descripción es demasiado extensa."
      );

    }

    if (fechaEvidencia) {

      const fecha = new Date(
        `${fechaEvidencia}T00:00:00Z`
      );

      if (
        !/^\d{4}-\d{2}-\d{2}$/.test(fechaEvidencia) ||
        Number.isNaN(fecha.getTime()) ||
        fecha.toISOString().slice(0, 10) !== fechaEvidencia
      ) {

        throw errorHTTP(
          400,
          "Fecha de evidencia no válida."
        );

      }

    }

    const inicial = await obtenerAsignacion(
      pool,
      idAsignacion,
      contexto
    );

    validarEstado(inicial);

    const tamanoBytes = await validarContenido(archivo);

    const nombreOriginal = path.posix.basename(
      String(archivo.originalname || "archivo")
        .replace(/\\/g, "/")
    ).slice(0, 255);

    const rutaArchivo =
      `storage/evidencias-capacitacion/${archivo.filename}`;

    connection = await pool.getConnection();

    await connection.beginTransaction();

    const asignacion = await obtenerAsignacion(
      connection,
      idAsignacion,
      contexto,
      true
    );

    validarEstado(asignacion);

    const espacio = await validarEspacio(
      connection,
      asignacion.id_organizacion,
      tamanoBytes
    );

    // ========================================================
    // REGISTRAR ALMACENAMIENTO
    // ========================================================

    const [almacenamiento] = await connection.query(`
      INSERT INTO almacenamiento_archivos
      (
        id_organizacion,
        id_usuario,
        modulo,
        tipo_archivo,
        nombre_original,
        nombre_guardado,
        ruta_archivo,
        mime_type,
        tamano_bytes,
        activo,
        creado_en
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, NOW())
    `, [
      asignacion.id_organizacion,
      contexto.id_usuario,
      "rh",
      "evidencia_capacitacion",
      nombreOriginal,
      archivo.filename,
      rutaArchivo,
      archivo.mimetype,
      tamanoBytes
    ]);

    // ========================================================
    // REGISTRAR EVIDENCIA
    // ========================================================

    const [evidencia] = await connection.query(`
      INSERT INTO capacitacion_evidencias
      (
        id_asignacion,
        id_empleado,
        id_usuario_registro,
        id_registro_almacenamiento,
        tipo,
        titulo,
        descripcion,
        nombre_original,
        nombre_archivo,
        ruta_archivo,
        mime_type,
        fecha_evidencia,
        creado_en
      )
      VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
        COALESCE(?, CURRENT_DATE),
        NOW()
      )
    `, [
      asignacion.id_asignacion,
      asignacion.id_empleado,
      contexto.id_usuario,
      almacenamiento.insertId,
      tipo,
      titulo,
      descripcion || null,
      nombreOriginal,
      archivo.filename,
      rutaArchivo,
      archivo.mimetype,
      fechaEvidencia
    ]);

    await connection.commit();

    confirmado = true;

    return res.status(201).json({

      success: true,

      message: "Evidencia registrada correctamente.",

      evidencia: {

        id_evidencia: evidencia.insertId,

        id_asignacion: asignacion.id_asignacion,

        id_registro_almacenamiento:
          almacenamiento.insertId,

        tipo,

        titulo,

        descripcion,

        nombre_original: nombreOriginal,

        mime_type: archivo.mimetype,

        tamano_bytes: tamanoBytes

      },

      almacenamiento: {

        limite_bytes: espacio.limite_bytes,

        bytes_usados:
          espacio.bytes_usados + tamanoBytes,

        bytes_disponibles:
          espacio.bytes_disponibles - tamanoBytes

      }

    });

  } catch (error) {

    if (connection && !confirmado) {

      try {
        await connection.rollback();
      } catch (rollbackError) {
        console.error(rollbackError.message);
      }

    }

    if (!confirmado && archivo?.filename) {

      await borrarArchivoFisico(archivo.filename);

    }

    return responderError(res, error);

  } finally {

    if (connection) {
      connection.release();
    }

  }

}

// ============================================================
// LISTAR EVIDENCIAS
// ============================================================

export async function listarEvidenciasCapacitacion(req, res) {

  try {

    const contexto = await obtenerContexto(req);

    const asignacion = await obtenerAsignacion(
      pool,
      req.params.id,
      contexto
    );

    const [evidencias] = await pool.query(`
      SELECT

        ev.id_evidencia,
        ev.id_asignacion,
        ev.id_empleado,
        ev.id_registro_almacenamiento,
        ev.tipo,
        ev.titulo,
        ev.descripcion,
        ev.nombre_original,
        ev.mime_type,
        ev.fecha_evidencia,
        ev.creado_en,

        al.tamano_bytes,

        ROUND(al.tamano_bytes / 1024, 2)
          AS tamano_kb

      FROM capacitacion_evidencias ev

      LEFT JOIN almacenamiento_archivos al

        ON al.id_registro =
           ev.id_registro_almacenamiento

        AND al.id_organizacion = ?

      WHERE ev.id_asignacion = ?

        AND ev.id_empleado = ?

        AND (
          ev.id_registro_almacenamiento IS NULL
          OR al.activo = 1
        )

      ORDER BY ev.id_evidencia DESC
    `, [
      asignacion.id_organizacion,
      asignacion.id_asignacion,
      asignacion.id_empleado
    ]);

    return res.json({

      success: true,

      total: evidencias.length,

      evidencias

    });

  } catch (error) {

    return responderError(res, error);

  }

}

// ============================================================
// OBTENER EVIDENCIA AUTORIZADA
// ============================================================

async function obtenerEvidencia(
  db,
  idEvidencia,
  contexto,
  bloquear = false
) {

  const id = validarId(idEvidencia);

  const [referencias] = await db.query(`
    SELECT id_asignacion
    FROM capacitacion_evidencias
    WHERE id_evidencia = ?
    LIMIT 1
  `, [id]);

  if (!referencias.length) {

    throw errorHTTP(
      404,
      "Evidencia no encontrada."
    );

  }

  const asignacion = await obtenerAsignacion(
    db,
    referencias[0].id_asignacion,
    contexto,
    bloquear
  );

  const [rows] = await db.query(`
    SELECT ev.*

    FROM capacitacion_evidencias ev

    INNER JOIN almacenamiento_archivos al

      ON al.id_registro =
         ev.id_registro_almacenamiento

      AND al.id_organizacion = ?

      AND al.modulo = 'rh'

      AND al.tipo_archivo = 'evidencia_capacitacion'

      AND al.nombre_guardado COLLATE utf8mb4_unicode_ci = ev.nombre_archivo

      AND al.activo = 1

    WHERE ev.id_evidencia = ?

      AND ev.id_asignacion = ?

      AND ev.id_empleado = ?

    LIMIT 1

    ${bloquear ? "FOR UPDATE" : ""}
  `, [
    asignacion.id_organizacion,
    id,
    asignacion.id_asignacion,
    asignacion.id_empleado
  ]);

  if (!rows.length) {

    throw errorHTTP(
      404,
      "Evidencia no disponible."
    );

  }

  return {

    evidencia: rows[0],

    asignacion

  };

}

// ============================================================
// DESCARGAR EVIDENCIA
// ============================================================

export async function descargarEvidenciaCapacitacion(req, res) {

  try {

    const contexto = await obtenerContexto(req);

    const { evidencia } = await obtenerEvidencia(
      pool,
      req.params.id,
      contexto
    );

    const rutaFisica = obtenerRutaFisica(
      evidencia.nombre_archivo
    );

    try {

      await fs.access(rutaFisica);

    } catch {

      throw errorHTTP(
        404,
        "El archivo físico no está disponible."
      );

    }

    res.setHeader(
      "X-Content-Type-Options",
      "nosniff"
    );

    res.setHeader(
      "Cache-Control",
      "private, no-store"
    );

    res.setHeader(
      "Content-Type",
      "application/octet-stream"
    );

    return res.download(

      rutaFisica,

      evidencia.nombre_original,

      (error) => {

        if (error && !res.headersSent) {

          return res.status(500).json({

            success: false,

            message: "No fue posible descargar el archivo."

          });

        }

        if (error && res.headersSent) {
          res.destroy(error);
        }

      }

    );

  } catch (error) {

    return responderError(res, error);

  }

}

// ============================================================
// ELIMINAR EVIDENCIA
// ============================================================

export async function eliminarEvidenciaCapacitacion(req, res) {

  let connection;
  let confirmado = false;

  try {

    const contexto = await obtenerContexto(req);

    connection = await pool.getConnection();

    await connection.beginTransaction();

    const {
      evidencia,
      asignacion
    } = await obtenerEvidencia(
      connection,
      req.params.id,
      contexto,
      true
    );

    // No eliminar evidencias de participantes finalizados.

    validarEstado(asignacion);

    const [registro] = await connection.query(`
      UPDATE almacenamiento_archivos

      SET
        activo = 0,
        eliminado_en = NOW()

      WHERE id_registro = ?

        AND id_organizacion = ?

        AND activo = 1
    `, [
      evidencia.id_registro_almacenamiento,
      asignacion.id_organizacion
    ]);

    if (registro.affectedRows !== 1) {

      throw errorHTTP(
        409,
        "No fue posible liberar el almacenamiento."
      );

    }

    const [eliminada] = await connection.query(`
      DELETE FROM capacitacion_evidencias

      WHERE id_evidencia = ?

        AND id_asignacion = ?
    `, [
      evidencia.id_evidencia,
      asignacion.id_asignacion
    ]);

    if (eliminada.affectedRows !== 1) {

      throw errorHTTP(
        409,
        "No fue posible eliminar la evidencia."
      );

    }

    await connection.commit();

    confirmado = true;

    const archivoEliminado = await borrarArchivoFisico(
      evidencia.nombre_archivo
    );

    return res.json({

      success: true,

      message: archivoEliminado

        ? "Evidencia eliminada correctamente."

        : "Registro eliminado. El archivo físico requiere limpieza.",

      archivo_eliminado: archivoEliminado,

      id_evidencia: evidencia.id_evidencia

    });

  } catch (error) {

    if (connection && !confirmado) {

      try {
        await connection.rollback();
      } catch (rollbackError) {
        console.error(rollbackError.message);
      }

    }

    return responderError(res, error);

  } finally {

    if (connection) {
      connection.release();
    }

  }

}
