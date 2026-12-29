// ==================================================
// backend/controllers/archivosEntrevistaRHController.js
// ==================================================

import pool from "../config/database.js";

import {
  transcribirAudio,
  transcribirMultimedia
} from "../svc/aiService.js";

import {
  registrarArchivoAlmacenamiento,
  eliminarRegistroAlmacenamiento
} from "../svc/consumoService.js";

import {
  validarCapacidadAlmacenamiento,
  obtenerResumenAlmacenamiento
} from "../svc/almacenamientoService.js";

import path from "path";
import fs from "fs/promises";
import { fileURLToPath } from "url";

// ==================================================
// CONFIGURACIÓN
// ==================================================

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const BYTES_POR_MB = 1024 * 1024;

const DIRECTORIO_MULTIMEDIA = path.resolve(
  __dirname,
  "../uploads/multimedia"
);

// ==================================================
// AUXILIAR: CONVERTIR BYTES A MB
// ==================================================

const convertirMb = bytes =>
  Number(
    (Number(bytes || 0) / BYTES_POR_MB).toFixed(2)
  );

// ==================================================
// AUXILIAR: OBTENER RUTA FÍSICA
// ==================================================

const obtenerRutaFisica = ruta => {
  const relativa = String(ruta || "")
    .replace(/^[/\\]+/, "");

  if (!relativa) {
    throw new Error("Ruta de grabación inválida");
  }

  const absoluta = path.resolve(
    __dirname,
    "..",
    relativa
  );

  const diferencia = path.relative(
    DIRECTORIO_MULTIMEDIA,
    absoluta
  );

  if (
    !diferencia ||
    diferencia === ".." ||
    diferencia.startsWith(".." + path.sep) ||
    path.isAbsolute(diferencia)
  ) {
    throw new Error("Ruta de grabación no permitida");
  }

  return absoluta;
};

// ==================================================
// AUXILIAR: BORRAR ARCHIVO FÍSICO
// ==================================================

const borrarArchivoFisico = async rutaFisica => {
  if (!rutaFisica) {
    return false;
  }

  try {
    await fs.unlink(rutaFisica);

    console.log(
      "🗑️ Archivo físico RH eliminado:",
      rutaFisica
    );

    return true;

  } catch (error) {
    if (error?.code === "ENOENT") {
      return true;
    }

    console.error(
      "⚠️ No se pudo eliminar archivo físico RH:",
      error.message
    );

    return false;
  }
};

// ==================================================
// AUXILIAR: NORMALIZAR MIME
// ==================================================

const normalizarMimeGrabacion = ({
  mime = "",
  nombreArchivo = "",
  tipo = "video"
}) => {

  const tipoNormalizado =
    String(tipo || "").trim().toLowerCase() === "audio"
      ? "audio"
      : "video";

  const mimeRecibido =
    String(mime || "").trim().toLowerCase();

  const nombre =
    String(nombreArchivo || "").trim().toLowerCase();

  if (nombre.endsWith(".webm")) {
    return tipoNormalizado === "audio"
      ? "audio/webm"
      : "video/webm";
  }

  if (nombre.endsWith(".ogg")) {
    return "audio/ogg";
  }

  if (nombre.endsWith(".mp4")) {
    return tipoNormalizado === "audio"
      ? "audio/mp4"
      : "video/mp4";
  }

  if (
    !mimeRecibido ||
    mimeRecibido === "text/plain" ||
    mimeRecibido === "application/octet-stream"
  ) {
    return tipoNormalizado === "audio"
      ? "audio/webm"
      : "video/webm";
  }

  return mimeRecibido;
};

// ==================================================
// AUXILIAR: RESPUESTA DE ALMACENAMIENTO
// ==================================================

const respuestaAlmacenamiento = resumen => {
  if (!resumen) {
    return null;
  }

  return {
    plan: resumen.plan?.nombre || null,

    suscripcion_activa:
      Boolean(resumen.suscripcion_activa),

    base_mb:
      Number(resumen.base_mb || 0),

    adicional_mb:
      Number(resumen.adicional_mb || 0),

    limite_mb:
      Number(resumen.limite_mb || 0),

    usado_mb:
      Number(resumen.usado_mb || 0),

    disponible_mb:
      Number(resumen.disponible_mb || 0),

    excedido_mb:
      Number(resumen.excedido_mb || 0),

    limite_bytes:
      Number(resumen.limite_bytes || 0),

    usado_bytes:
      Number(resumen.usado_bytes || 0),

    disponible_bytes:
      Number(resumen.disponible_bytes || 0),

    puede_subir_archivos:
      Boolean(resumen.puede_subir_archivos),

    ampliaciones_activas:
      Number(resumen.ampliaciones_activas || 0)
  };
};

// ==================================================
// AUXILIAR: ERROR CONTROLADO
// ==================================================

const crearError = (message, status = 500) => {
  const error = new Error(message);
  error.status = status;
  return error;
};

// ==================================================
// AUXILIAR: BLOQUEAR ORGANIZACIÓN
// ==================================================

const bloquearOrganizacion = async (
  connection,
  idOrganizacion
) => {

  const [rows] = await connection.query(
    `
      SELECT id_organizacion
      FROM organizaciones
      WHERE id_organizacion = ?
      FOR UPDATE
    `,
    [idOrganizacion]
  );

  if (!rows.length) {
    throw crearError(
      "No fue posible identificar la organización.",
      403
    );
  }
};

// ==================================================
// AUXILIAR: VALIDAR ACCESO RH
//
// - Master
// - Administrador RH
// - Usuario RH
// - Independiente con perfil RH
// ==================================================

const validarAccesoEntrevistaRH = async (
  idProspecto,
  idEntrevista,
  user,
  connection = pool
) => {

  const idUsuario =
    Number(user?.id_usuario) || null;

  if (!idUsuario) {
    return {
      ok: false,
      status: 401,
      message: "No se pudo identificar al usuario"
    };
  }

  // ==================================================
  // OBTENER CONTEXTO REAL DEL USUARIO
  // ==================================================

  const [usuarios] = await connection.query(
    `
      SELECT
        u.id_usuario,
        u.tipo_admin,
        u.area,
        u.rol,
        u.id_admin_padre,

        COALESCE(
          u.id_organizacion,
          padre.id_organizacion
        ) AS id_organizacion,

        o.tipo AS tipo_organizacion,
        o.perfil_independiente,
        o.estado AS estado_organizacion

      FROM usuarios u

      LEFT JOIN usuarios padre
        ON padre.id_usuario = u.id_admin_padre

      LEFT JOIN organizaciones o
        ON o.id_organizacion = COALESCE(
          u.id_organizacion,
          padre.id_organizacion
        )

      WHERE u.id_usuario = ?

      LIMIT 1
    `,
    [idUsuario]
  );

  if (!usuarios.length) {
    return {
      ok: false,
      status: 401,
      message: "No se pudo identificar al usuario"
    };
  }

  const usuario = usuarios[0];

  const tipoAdmin =
    String(usuario.tipo_admin || "")
      .trim()
      .toLowerCase();

  const area =
    String(usuario.area || "")
      .trim()
      .toLowerCase();

  const rol =
    String(usuario.rol || "")
      .trim()
      .toLowerCase();

  const perfilIndependiente =
    String(usuario.perfil_independiente || "")
      .trim()
      .toLowerCase();

  const estadoOrganizacion =
    String(usuario.estado_organizacion || "")
      .trim()
      .toLowerCase();

  // ==================================================
  // PERMISOS
  // ==================================================

  const esMaster =
    tipoAdmin === "master";

  const esAdminRH =
    tipoAdmin === "normal" &&
    area === "rh";

  const esUsuarioRH =
    rol === "rh" &&
    area === "rh";

  const esIndependienteRH =
    rol === "independiente" &&
    area === "independiente" &&
    perfilIndependiente === "rh" &&
    estadoOrganizacion === "activa";

  const tienePermiso =
    esMaster ||
    esAdminRH ||
    esUsuarioRH ||
    esIndependienteRH;

  if (!tienePermiso) {
    return {
      ok: false,
      status: 403,
      message:
        "No tienes permiso para acceder a archivos de entrevistas RH"
    };
  }

  // ==================================================
  // VALIDAR ENTREVISTA
  // ==================================================

  let query = `
    SELECT
      ep.id_entrevista,
      ep.id_prospecto,
      ep.modalidad,
      ep.enlace_videollamada,
      ep.grabacion_url,
      ep.transcripcion,
      ep.estatus,

      p.id_mirror,
      p.nombre,
      p.id_admin_padre,

      COALESCE(
        propietario.id_organizacion,
        superior.id_organizacion
      ) AS id_organizacion_prospecto

    FROM entrevistas_prospectos ep

    INNER JOIN prospectos p
      ON p.id_prospecto = ep.id_prospecto

    LEFT JOIN usuarios propietario
      ON propietario.id_usuario = p.id_admin_padre

    LEFT JOIN usuarios superior
      ON superior.id_usuario =
        propietario.id_admin_padre

    WHERE ep.id_prospecto = ?

      AND ep.id_entrevista = ?
  `;

  const params = [
    idProspecto,
    idEntrevista
  ];

  // ==================================================
  // MASTER VE TODO
  // LOS DEMÁS SOLO SUS PROSPECTOS
  // ==================================================

  if (!esMaster) {
    query += `
      AND p.id_admin_padre = ?
    `;

    params.push(idUsuario);
  }

  query += `
    LIMIT 1
  `;

  const [rows] = await connection.query(
    query,
    params
  );

  if (!rows.length) {
    return {
      ok: false,
      status: 404,
      message:
        "Entrevista no encontrada o no tienes permiso para acceder a ella"
    };
  }

  const entrevista = rows[0];

  const idOrganizacionUsuario =
    Number(usuario.id_organizacion) || null;

  const idOrganizacionProspecto =
    Number(
      entrevista.id_organizacion_prospecto
    ) || null;

  // ==================================================
  // VALIDAR ORGANIZACIÓN DEL PROSPECTO
  // ==================================================

  if (
    !esMaster &&
    idOrganizacionProspecto &&
    idOrganizacionUsuario !==
      idOrganizacionProspecto
  ) {
    return {
      ok: false,
      status: 403,
      message:
        "El prospecto pertenece a otra organización."
    };
  }

  return {
    ok: true,

    entrevista,

    contexto: {
      idUsuario,

      idOrganizacion: esMaster
        ? idOrganizacionProspecto
        : idOrganizacionUsuario,

      tipoAdmin,
      area,
      rol,
      perfilIndependiente,
      esMaster,
      esAdminRH,
      esUsuarioRH,
      esIndependienteRH
    }
  };
};

// ==================================================
// SUBIR GRABACIÓN RH
//
// POST
// /api/archivos-rh/prospecto/:idProspecto/entrevista/:idEntrevista
// ==================================================

export async function subirArchivoEntrevistaRH(
  req,
  res
) {

  let connection = null;

  let transaccionIniciada = false;

  let commitIntentado = false;

  let confirmado = false;

  const rutaFisicaSubida =
    req.file?.path || null;

  try {

    // ==================================================
    // VALIDAR ARCHIVO
    // ==================================================

    if (!req.file || !rutaFisicaSubida) {
      return res.status(400).json({
        success: false,
        message: "No se recibió archivo"
      });
    }

    // ==================================================
    // VALIDAR IDENTIFICADORES
    // ==================================================

    const idProspecto =
      Number(req.params.idProspecto);

    const idEntrevista =
      Number(req.params.idEntrevista);

    if (
      !Number.isInteger(idProspecto) ||
      idProspecto <= 0 ||
      !Number.isInteger(idEntrevista) ||
      idEntrevista <= 0
    ) {
      throw crearError(
        "Identificador de prospecto o entrevista inválido",
        400
      );
    }

    // ==================================================
    // VALIDAR ACCESO
    // ==================================================

    const acceso =
      await validarAccesoEntrevistaRH(
        idProspecto,
        idEntrevista,
        req.user
      );

    if (!acceso.ok) {
      throw crearError(
        acceso.message,
        acceso.status
      );
    }

    const idUsuario =
      Number(acceso.contexto?.idUsuario) || null;

    const idOrganizacion =
      Number(acceso.contexto?.idOrganizacion) || null;

    if (!idUsuario) {
      throw crearError(
        "No fue posible identificar al usuario.",
        401
      );
    }

    if (!idOrganizacion) {
      throw crearError(
        "No fue posible identificar la organización.",
        403
      );
    }

    // ==================================================
    // OBTENER TAMAÑO REAL DEL ARCHIVO
    // ==================================================

    const informacionArchivo =
      await fs.stat(rutaFisicaSubida);

    const tamanoArchivo =
      Number(informacionArchivo.size);

    if (
      !informacionArchivo.isFile() ||
      !Number.isSafeInteger(tamanoArchivo) ||
      tamanoArchivo <= 0
    ) {
      throw crearError(
        "El tamaño de la grabación no es válido.",
        400
      );
    }

    // ==================================================
    // DATOS DE LA GRABACIÓN
    // ==================================================

    const {
      tipo,
      descripcion,
      duracion
    } = req.body;

    const tipoFinal =
      String(tipo || "")
        .trim()
        .toLowerCase() === "audio"
          ? "audio"
          : "video";

    const nombreGuardado =
      String(req.file.filename || "");

    if (
      !nombreGuardado ||
      nombreGuardado !== path.basename(nombreGuardado) ||
      nombreGuardado.includes("\\") ||
      nombreGuardado === "." ||
      nombreGuardado === ".."
    ) {
      throw crearError(
        "Nombre de archivo inválido.",
        400
      );
    }

    const ruta =
      "/uploads/multimedia/" + nombreGuardado;

    const formato =
      normalizarMimeGrabacion({
        mime: req.file.mimetype,
        nombreArchivo: nombreGuardado,
        tipo: tipoFinal
      });

    const duracionNumero =
      Number(duracion);

    const duracionFinal =
      Number.isFinite(duracionNumero) &&
      duracionNumero > 0
        ? Math.round(duracionNumero)
        : null;

    // ==================================================
    // INICIAR TRANSACCIÓN
    // ==================================================

    connection =
      await pool.getConnection();

    await connection.beginTransaction();

    transaccionIniciada = true;

    // ==================================================
    // BLOQUEAR ORGANIZACIÓN
    // EVITA CARGAS SIMULTÁNEAS QUE EXCEDAN EL LÍMITE
    // ==================================================

    await bloquearOrganizacion(
      connection,
      idOrganizacion
    );

    // ==================================================
    // VOLVER A VALIDAR ACCESO
    // ==================================================

    const accesoActual =
      await validarAccesoEntrevistaRH(
        idProspecto,
        idEntrevista,
        req.user,
        connection
      );

    if (!accesoActual.ok) {
      throw crearError(
        accesoActual.message,
        accesoActual.status
      );
    }

    if (
      Number(accesoActual.contexto?.idOrganizacion) !==
      idOrganizacion
    ) {
      throw crearError(
        "La organización de la entrevista cambió.",
        409
      );
    }

    // ==================================================
    // VALIDAR ALMACENAMIENTO BASE + ADICIONAL
    // ==================================================

    const validacion =
      await validarCapacidadAlmacenamiento(
        idOrganizacion,
        tamanoArchivo,
        connection
      );

    if (!validacion.ok) {

      const resumen =
        validacion.almacenamiento ||
        await obtenerResumenAlmacenamiento(
          idOrganizacion,
          connection
        );

      const status =
        !resumen.suscripcion_activa
          ? 403
          : 413;

      await connection.rollback();

      transaccionIniciada = false;

      await borrarArchivoFisico(
        rutaFisicaSubida
      );

      return res.status(status).json({
        success: false,

        codigo:
          validacion.codigo ||
          "ALMACENAMIENTO_INSUFICIENTE",

        message:
          validacion.message ||
          "No tienes suficiente almacenamiento disponible.",

        almacenamiento: {
          ...respuestaAlmacenamiento(resumen),

          archivo_mb:
            convertirMb(tamanoArchivo)
        }
      });
    }

    // ==================================================
    // INSERTAR GRABACIÓN RH
    // ==================================================

    const [result] = await connection.query(
      `
        INSERT INTO videos_entrevista_rh
        (
          id_prospecto,
          id_entrevista,
          id_usuario_registro,
          ruta_video,
          tipo,
          descripcion,
          duracion_segundos,
          formato,
          transcripcion_estado,
          fecha_subida
        )
        VALUES
        (
          ?,
          ?,
          ?,
          ?,
          ?,
          ?,
          ?,
          ?,
          'pendiente',
          NOW()
        )
      `,
      [
        idProspecto,
        idEntrevista,
        idUsuario,
        ruta,
        tipoFinal,
        descripcion || "Grabación de entrevista RH",
        duracionFinal,
        formato
      ]
    );

    const idVideoCreado =
      result.insertId;

    // ==================================================
    // REGISTRAR ALMACENAMIENTO
    // UTILIZANDO LA MISMA TRANSACCIÓN
    // ==================================================

    const registroAlmacenamiento =
      await registrarArchivoAlmacenamiento(
        {
          idOrganizacion,
          idUsuario,

          modulo: "rh",

          tipoArchivo: tipoFinal,

          nombreOriginal:
            req.file.originalname || null,

          nombreGuardado,

          rutaArchivo: ruta,

          mimeType: formato,

          tamanoBytes: tamanoArchivo
        },
        connection
      );

    if (!registroAlmacenamiento?.ok) {
      throw crearError(
        "No fue posible registrar el espacio utilizado por la grabación RH.",
        500
      );
    }

    // ==================================================
    // ACTUALIZAR ENTREVISTA
    // ==================================================

    await connection.query(
      `
        UPDATE entrevistas_prospectos

        SET
          grabacion_url = ?,
          actualizado_en = NOW()

        WHERE id_entrevista = ?

          AND id_prospecto = ?
      `,
      [
        ruta,
        idEntrevista,
        idProspecto
      ]
    );

    // ==================================================
    // OBTENER ALMACENAMIENTO ACTUALIZADO
    // ==================================================

    const almacenamientoActual =
      await obtenerResumenAlmacenamiento(
        idOrganizacion,
        connection
      );

    // ==================================================
    // CONFIRMAR TRANSACCIÓN
    // ==================================================

    commitIntentado = true;

    await connection.commit();

    confirmado = true;

    transaccionIniciada = false;

    console.log(
      "✅ Grabación RH guardada:",
      {
        id_video_rh: idVideoCreado,
        id_organizacion: idOrganizacion,
        id_usuario: idUsuario,
        tipo: tipoFinal,
        formato,
        duracion: duracionFinal,
        tamano_bytes: tamanoArchivo,
        almacenamiento_base_mb:
          almacenamientoActual.base_mb,
        almacenamiento_adicional_mb:
          almacenamientoActual.adicional_mb,
        almacenamiento_limite_mb:
          almacenamientoActual.limite_mb
      }
    );

    // ==================================================
    // RESPUESTA
    // ==================================================

    return res.status(201).json({
      success: true,

      message:
        "✅ Grabación RH guardada correctamente",

      id_video: idVideoCreado,

      id_video_rh: idVideoCreado,

      id_prospecto: idProspecto,

      id_entrevista: idEntrevista,

      id_usuario: idUsuario,

      id_organizacion: idOrganizacion,

      ruta,

      grabacion_url: ruta,

      tipo: tipoFinal,

      formato,

      duracion: duracionFinal,

      duracion_segundos: duracionFinal,

      tamano_bytes: tamanoArchivo,

      tamano_mb: convertirMb(tamanoArchivo),

      almacenamiento:
        respuestaAlmacenamiento(
          almacenamientoActual
        ),

      transcripcion_estado: "pendiente"
    });

  } catch (err) {

    console.error(
      "❌ Error al subir grabación RH:",
      err
    );

    // ==================================================
    // REVERTIR TRANSACCIÓN
    // ==================================================

    if (
      connection &&
      transaccionIniciada &&
      !confirmado
    ) {
      try {
        await connection.rollback();

      } catch (errorRollback) {
        console.error(
          "❌ Error al revertir grabación RH:",
          errorRollback
        );
      }
    }

    // ==================================================
    // LIMPIAR ARCHIVO FÍSICO
    //
    // Si el resultado del COMMIT es incierto,
    // conservar el archivo para evitar perder datos.
    // ==================================================

    if (
      !confirmado &&
      !commitIntentado &&
      rutaFisicaSubida
    ) {
      await borrarArchivoFisico(
        rutaFisicaSubida
      );
    }

    const status =
      Number(err.status) >= 400 &&
      Number(err.status) <= 599
        ? Number(err.status)
        : 500;

    return res.status(status).json({
      success: false,

      message:
        status === 500
          ? "Error al subir la grabación de la entrevista RH"
          : err.message,

      error:
        process.env.NODE_ENV === "development"
          ? err.message
          : undefined
    });

  } finally {

    if (connection) {
      connection.release();
    }
  }
}

// ==================================================
// OBTENER GRABACIONES DE ENTREVISTA RH
//
// GET
// /api/archivos-rh/prospecto/:idProspecto/entrevista/:idEntrevista
// ==================================================

export async function obtenerArchivosEntrevistaRH(
  req,
  res
) {

  try {

    const idProspecto =
      Number(req.params.idProspecto);

    const idEntrevista =
      Number(req.params.idEntrevista);

    // ==================================================
    // VALIDAR IDENTIFICADORES
    // ==================================================

    if (
      !Number.isInteger(idProspecto) ||
      idProspecto <= 0 ||
      !Number.isInteger(idEntrevista) ||
      idEntrevista <= 0
    ) {
      return res.status(400).json({
        success: false,
        message: "Identificador inválido"
      });
    }

    // ==================================================
    // VALIDAR ACCESO
    // ==================================================

    const acceso =
      await validarAccesoEntrevistaRH(
        idProspecto,
        idEntrevista,
        req.user
      );

    if (!acceso.ok) {
      return res.status(acceso.status).json({
        success: false,
        message: acceso.message
      });
    }

    // ==================================================
    // CONSULTAR GRABACIONES
    // ==================================================

    const [rows] = await pool.query(
      `
        SELECT
          id_video_rh,
          id_prospecto,
          id_entrevista,
          id_usuario_registro,
          ruta_video,
          tipo,
          descripcion,
          duracion_segundos,
          formato,
          transcripcion,
          transcripcion_estado,
          transcripcion_fecha,
          transcripcion_modelo,
          fecha_subida

        FROM videos_entrevista_rh

        WHERE id_prospecto = ?

          AND id_entrevista = ?

        ORDER BY
          fecha_subida DESC,
          id_video_rh DESC
      `,
      [
        idProspecto,
        idEntrevista
      ]
    );

    // ==================================================
    // RESPUESTA
    // ==================================================

    return res.json({
      success: true,

      prospecto: {
        id_prospecto: idProspecto,

        nombre:
          acceso.entrevista.nombre,

        id_mirror:
          acceso.entrevista.id_mirror
      },

      entrevista:
        acceso.entrevista,

      archivos:
        rows || []
    });

  } catch (err) {

    console.error(
      "❌ Error al obtener grabaciones RH:",
      err
    );

    return res.status(500).json({
      success: false,

      message:
        "Error al obtener las grabaciones de la entrevista RH",

      error:
        process.env.NODE_ENV === "development"
          ? err.message
          : undefined
    });
  }
}

// ==================================================
// TRANSCRIBIR GRABACIÓN RH
//
// POST
// /api/archivos-rh/:id/transcribir
// ==================================================

export async function transcribirArchivoEntrevistaRH(
  req,
  res
) {

  const idVideo =
    Number(req.params.id);

  let transcripcionIniciada = false;

  // ==================================================
  // VALIDAR ID
  // ==================================================

  if (
    !Number.isInteger(idVideo) ||
    idVideo <= 0
  ) {
    return res.status(400).json({
      success: false,
      message: "ID de archivo inválido"
    });
  }

  try {

    // ==================================================
    // OBTENER ARCHIVO
    // ==================================================

    const [rows] = await pool.query(
      `
        SELECT
          id_video_rh,
          id_prospecto,
          id_entrevista,
          ruta_video,
          tipo,
          formato,
          transcripcion,
          transcripcion_estado

        FROM videos_entrevista_rh

        WHERE id_video_rh = ?

        LIMIT 1
      `,
      [idVideo]
    );

    if (!rows.length) {
      return res.status(404).json({
        success: false,
        message: "Grabación RH no encontrada"
      });
    }

    const archivo = rows[0];

    // ==================================================
    // VALIDAR ACCESO
    // ==================================================

    const acceso =
      await validarAccesoEntrevistaRH(
        archivo.id_prospecto,
        archivo.id_entrevista,
        req.user
      );

    if (!acceso.ok) {
      return res.status(acceso.status).json({
        success: false,
        message: acceso.message
      });
    }

    const idUsuario =
      Number(acceso.contexto?.idUsuario) || null;

    const idOrganizacion =
      Number(acceso.contexto?.idOrganizacion) || null;

    if (!idUsuario || !idOrganizacion) {
      return res.status(403).json({
        success: false,
        message:
          "No fue posible identificar el contexto de consumo de IA."
      });
    }

    console.log(
      "🤖 Contexto IA RH:",
      {
        id_usuario: idUsuario,
        id_organizacion: idOrganizacion
      }
    );

    // ==================================================
    // IDENTIFICAR TIPO DE ARCHIVO
    // ==================================================

    const tipoArchivo =
      String(archivo.tipo || "")
        .trim()
        .toLowerCase();

    const formatoOriginal =
      String(archivo.formato || "")
        .trim()
        .toLowerCase();

    const esAudio =
      tipoArchivo === "audio" ||
      (
        tipoArchivo !== "video" &&
        formatoOriginal.startsWith("audio/")
      );

    const esVideo =
      tipoArchivo === "video" ||
      (
        tipoArchivo !== "audio" &&
        formatoOriginal.startsWith("video/")
      );

    if (!esAudio && !esVideo) {
      return res.status(400).json({
        success: false,

        message:
          "Este archivo no es una grabación de audio o video"
      });
    }

    // ==================================================
    // SI YA EXISTE TRANSCRIPCIÓN
    // NO VOLVER A CONSUMIR IA
    // ==================================================

    if (
      archivo.transcripcion &&
      String(archivo.transcripcion).trim()
    ) {
      return res.json({
        success: true,

        ya_existia: true,

        id_video:
          archivo.id_video_rh,

        id_video_rh:
          archivo.id_video_rh,

        id_prospecto:
          archivo.id_prospecto,

        id_entrevista:
          archivo.id_entrevista,

        transcripcion:
          archivo.transcripcion
      });
    }

    // ==================================================
    // OBTENER RUTA FÍSICA
    // ==================================================

    const rutaFisica =
      obtenerRutaFisica(
        archivo.ruta_video
      );

    const informacionArchivo =
      await fs.stat(rutaFisica);

    if (!informacionArchivo.isFile()) {
      throw new Error(
        "La grabación RH no es un archivo válido"
      );
    }

    // ==================================================
    // NORMALIZAR MIME PARA IA
    // ==================================================

    const mimeType =
      normalizarMimeGrabacion({
        mime: archivo.formato,

        nombreArchivo:
          archivo.ruta_video,

        tipo:
          esAudio
            ? "audio"
            : "video"
      });

    console.log(
      "📦 MIME RH preparado para IA:",
      {
        original: archivo.formato,
        normalizado: mimeType,
        tipo: archivo.tipo
      }
    );

    // ==================================================
    // MARCAR PROCESANDO
    //
    // EVITA DOS TRANSCRIPCIONES SIMULTÁNEAS
    // ==================================================

    const [actualizacion] =
      await pool.query(
        `
          UPDATE videos_entrevista_rh

          SET
            formato = ?,
            transcripcion_estado = 'procesando'

          WHERE id_video_rh = ?

            AND (
              transcripcion_estado IS NULL
              OR transcripcion_estado <> 'procesando'
            )

            AND (
              transcripcion IS NULL
              OR TRIM(transcripcion) = ''
            )
        `,
        [
          mimeType,
          idVideo
        ]
      );

    if (!actualizacion.affectedRows) {

      return res.status(409).json({
        success: false,

        message:
          "La grabación está siendo transcrita, ya fue procesada o no está disponible.",

        id_video_rh: idVideo
      });
    }

    transcripcionIniciada = true;

    // ==================================================
    // TRANSCRIBIR AUDIO O VIDEO
    // ==================================================

    let resultado;

    if (esAudio) {

      console.log(
        "🎙️ Enviando audio RH a transcripción..."
      );

      resultado =
        await transcribirAudio(
          rutaFisica,
          {
            idOrganizacion,
            idUsuario
          }
        );

    } else {

      console.log(
        "🎥 Enviando videollamada RH a transcripción..."
      );

      resultado =
        await transcribirMultimedia(
          rutaFisica,
          mimeType,
          {
            idOrganizacion,
            idUsuario
          }
        );
    }

    // ==================================================
    // VALIDAR RESULTADO
    // ==================================================

    if (!resultado?.texto) {
      throw new Error(
        "El servicio de transcripción no devolvió texto"
      );
    }

    const transcripcion =
      String(resultado.texto).trim();

    if (!transcripcion) {
      throw new Error(
        "La transcripción recibida está vacía"
      );
    }

    // ==================================================
    // GUARDAR TRANSCRIPCIÓN
    // ==================================================

    const connection =
      await pool.getConnection();

    try {

      await connection.beginTransaction();

      await bloquearOrganizacion(
        connection,
        idOrganizacion
      );

      const [actualizado] =
        await connection.query(
          `
            UPDATE videos_entrevista_rh

            SET
              transcripcion = ?,
              transcripcion_estado = 'completada',
              transcripcion_fecha = NOW(),
              transcripcion_modelo = ?,
              formato = ?

            WHERE id_video_rh = ?

              AND transcripcion_estado = 'procesando'
          `,
          [
            transcripcion,
            resultado.modelo || null,
            mimeType,
            idVideo
          ]
        );

      if (!actualizado.affectedRows) {
        throw crearError(
          "La grabación ya no está disponible.",
          409
        );
      }

      // ==================================================
      // GUARDAR TAMBIÉN EN ENTREVISTA
      // ==================================================

      await connection.query(
        `
          UPDATE entrevistas_prospectos

          SET
            transcripcion = ?,
            actualizado_en = NOW()

          WHERE id_entrevista = ?

            AND id_prospecto = ?
        `,
        [
          transcripcion,
          archivo.id_entrevista,
          archivo.id_prospecto
        ]
      );

      await connection.commit();

      transcripcionIniciada = false;

    } catch (error) {

      try {
        await connection.rollback();
      } catch (errorRollback) {
        console.error(
          "❌ Error al revertir transcripción RH:",
          errorRollback
        );
      }

      throw error;

    } finally {
      connection.release();
    }

    console.log(
      "✅ Transcripción RH completada:",
      {
        id_video_rh: idVideo,
        id_usuario: idUsuario,
        id_organizacion: idOrganizacion,
        caracteres: transcripcion.length,
        modelo: resultado.modelo || null,
        formato: mimeType
      }
    );

    // ==================================================
    // RESPUESTA
    // ==================================================

    return res.json({
      success: true,

      message: esAudio
        ? "✅ Audio RH transcrito correctamente"
        : "✅ Videollamada RH transcrita correctamente",

      id_video:
        archivo.id_video_rh,

      id_video_rh:
        archivo.id_video_rh,

      id_prospecto:
        archivo.id_prospecto,

      id_entrevista:
        archivo.id_entrevista,

      id_usuario:
        idUsuario,

      id_organizacion:
        idOrganizacion,

      tipo:
        archivo.tipo,

      formato:
        mimeType,

      transcripcion,

      modelo:
        resultado.modelo || null
    });

  } catch (err) {

    console.error(
      "❌ Error al transcribir grabación RH:",
      err
    );

    // ==================================================
    // MARCAR ERROR SOLO SI INICIAMOS EL PROCESO
    // ==================================================

    if (transcripcionIniciada) {

      try {

        await pool.query(
          `
            UPDATE videos_entrevista_rh

            SET transcripcion_estado = 'error'

            WHERE id_video_rh = ?

              AND transcripcion_estado = 'procesando'
          `,
          [idVideo]
        );

      } catch (errorActualizandoEstado) {

        console.error(
          "❌ No se pudo marcar transcripción RH como error:",
          errorActualizandoEstado
        );
      }
    }

    // ==================================================
    // VALIDAR LÍMITE IA
    // ==================================================

    const esLimiteIA =
      Number(err?.status) === 429 ||

      String(err?.message || "")
        .includes("429") ||

      String(err?.message || "")
        .toLowerCase()
        .includes("quota");

    if (esLimiteIA) {

      return res.status(429).json({
        success: false,

        code: "AI_QUOTA_LIMIT",

        message:
          "El servicio de IA alcanzó temporalmente su límite de uso. La grabación quedó guardada correctamente y podrás intentar transcribirla nuevamente.",

        id_video_rh: idVideo,

        error:
          process.env.NODE_ENV === "development"
            ? err.message
            : undefined
      });
    }

    const status =
      Number(err.status) === 409
        ? 409
        : 500;

    return res.status(status).json({
      success: false,

      message:
        status === 409
          ? err.message
          : "Error al transcribir la grabación RH",

      id_video_rh: idVideo,

      error:
        process.env.NODE_ENV === "development"
          ? err.message
          : undefined
    });
  }
}

// ==================================================
// ELIMINAR GRABACIÓN RH
//
// DELETE
// /api/archivos-rh/:id
// ==================================================

export async function eliminarArchivoEntrevistaRH(
  req,
  res
) {

  const idVideo =
    Number(req.params.id);

  let connection = null;

  let transaccionIniciada = false;

  let confirmado = false;

  // ==================================================
  // VALIDAR ID
  // ==================================================

  if (
    !Number.isInteger(idVideo) ||
    idVideo <= 0
  ) {
    return res.status(400).json({
      success: false,
      message: "ID de archivo inválido"
    });
  }

  try {

    // ==================================================
    // OBTENER ARCHIVO
    // ==================================================

    const [rows] = await pool.query(
      `
        SELECT
          id_video_rh,
          id_prospecto,
          id_entrevista,
          ruta_video,
          transcripcion_estado

        FROM videos_entrevista_rh

        WHERE id_video_rh = ?

        LIMIT 1
      `,
      [idVideo]
    );

    if (!rows.length) {
      return res.status(404).json({
        success: false,
        message: "Grabación RH no encontrada"
      });
    }

    const archivo = rows[0];

    // ==================================================
    // VALIDAR ACCESO
    // ==================================================

    const acceso =
      await validarAccesoEntrevistaRH(
        archivo.id_prospecto,
        archivo.id_entrevista,
        req.user
      );

    if (!acceso.ok) {
      return res.status(acceso.status).json({
        success: false,
        message: acceso.message
      });
    }

    const idOrganizacion =
      Number(acceso.contexto?.idOrganizacion) || null;

    if (!idOrganizacion) {
      throw crearError(
        "No fue posible identificar la organización.",
        403
      );
    }

    const rutaFisica =
      obtenerRutaFisica(
        archivo.ruta_video
      );

    // ==================================================
    // INICIAR TRANSACCIÓN
    // ==================================================

    connection =
      await pool.getConnection();

    await connection.beginTransaction();

    transaccionIniciada = true;

    // ==================================================
    // BLOQUEAR ORGANIZACIÓN
    // ==================================================

    await bloquearOrganizacion(
      connection,
      idOrganizacion
    );

    // ==================================================
    // VOLVER A VALIDAR ACCESO
    // ==================================================

    const accesoActual =
      await validarAccesoEntrevistaRH(
        archivo.id_prospecto,
        archivo.id_entrevista,
        req.user,
        connection
      );

    if (!accesoActual.ok) {
      throw crearError(
        accesoActual.message,
        accesoActual.status
      );
    }

    if (
      Number(accesoActual.contexto?.idOrganizacion) !==
      idOrganizacion
    ) {
      throw crearError(
        "La organización de la entrevista cambió.",
        409
      );
    }

    // ==================================================
    // BLOQUEAR GRABACIÓN
    // ==================================================

    const [archivosActuales] =
      await connection.query(
        `
          SELECT
            id_video_rh,
            id_prospecto,
            id_entrevista,
            ruta_video,
            transcripcion_estado

          FROM videos_entrevista_rh

          WHERE id_video_rh = ?

          FOR UPDATE
        `,
        [idVideo]
      );

    if (!archivosActuales.length) {
      throw crearError(
        "La grabación RH ya no está disponible.",
        404
      );
    }

    const archivoActual =
      archivosActuales[0];

    if (
      archivoActual.ruta_video !== archivo.ruta_video ||
      Number(archivoActual.id_prospecto) !==
        Number(archivo.id_prospecto) ||
      Number(archivoActual.id_entrevista) !==
        Number(archivo.id_entrevista)
    ) {
      throw crearError(
        "La grabación fue modificada durante la operación.",
        409
      );
    }

    // ==================================================
    // NO ELIMINAR MIENTRAS SE TRANSCRIBE
    // ==================================================

    if (
      archivoActual.transcripcion_estado ===
      "procesando"
    ) {
      throw crearError(
        "La grabación se está transcribiendo. Espera a que termine el proceso.",
        409
      );
    }

    // ==================================================
    // BUSCAR REGISTRO DE ALMACENAMIENTO
    // ==================================================

    const [registrosAlmacenamiento] =
      await connection.query(
        `
          SELECT
            id_registro,
            id_organizacion,
            id_usuario,
            tamano_bytes

          FROM almacenamiento_archivos

          WHERE ruta_archivo = ?

            AND modulo = 'rh'

            AND activo = 1

          ORDER BY id_registro DESC

          FOR UPDATE
        `,
        [
          archivoActual.ruta_video
        ]
      );

    // ==================================================
    // VALIDAR PROPIEDAD DEL ALMACENAMIENTO
    // ==================================================

    if (
      registrosAlmacenamiento.some(
        registro =>
          Number(registro.id_organizacion) !==
          idOrganizacion
      )
    ) {
      throw crearError(
        "El registro de almacenamiento pertenece a otra organización.",
        403
      );
    }

    if (registrosAlmacenamiento.length > 1) {
      throw crearError(
        "Se encontraron registros de almacenamiento duplicados. Es necesario revisarlos.",
        409
      );
    }

    const registroAlmacenamiento =
      registrosAlmacenamiento[0] || null;

    // ==================================================
    // ELIMINAR REGISTRO DE GRABACIÓN
    // ==================================================

    await connection.query(
      `
        DELETE FROM videos_entrevista_rh

        WHERE id_video_rh = ?
      `,
      [idVideo]
    );

    // ==================================================
    // BUSCAR GRABACIÓN ANTERIOR
    // ==================================================

    const [restantes] =
      await connection.query(
        `
          SELECT
            ruta_video,
            transcripcion

          FROM videos_entrevista_rh

          WHERE id_entrevista = ?

            AND id_prospecto = ?

          ORDER BY
            fecha_subida DESC,
            id_video_rh DESC

          LIMIT 1
        `,
        [
          archivo.id_entrevista,
          archivo.id_prospecto
        ]
      );

    const siguiente =
      restantes[0] || null;

    // ==================================================
    // ACTUALIZAR ENTREVISTA
    // ==================================================

    await connection.query(
      `
        UPDATE entrevistas_prospectos

        SET
          grabacion_url = ?,
          transcripcion = ?,
          actualizado_en = NOW()

        WHERE id_entrevista = ?

          AND id_prospecto = ?
      `,
      [
        siguiente?.ruta_video || null,
        siguiente?.transcripcion || null,
        archivo.id_entrevista,
        archivo.id_prospecto
      ]
    );

    // ==================================================
    // LIBERAR ALMACENAMIENTO
    // ==================================================

    if (registroAlmacenamiento?.id_registro) {

      const afectados =
        await eliminarRegistroAlmacenamiento(
          registroAlmacenamiento.id_registro,
          connection
        );

      if (!afectados) {
        throw crearError(
          "No fue posible liberar el almacenamiento de la grabación.",
          500
        );
      }
    }

    // ==================================================
    // OBTENER ALMACENAMIENTO ACTUALIZADO
    // ==================================================

    const almacenamientoActual =
      await obtenerResumenAlmacenamiento(
        idOrganizacion,
        connection
      );

    // ==================================================
    // CONFIRMAR TRANSACCIÓN
    // ==================================================

    await connection.commit();

    confirmado = true;

    transaccionIniciada = false;

    // ==================================================
    // BORRAR ARCHIVO FÍSICO
    // SOLO DESPUÉS DE CONFIRMAR LA BASE DE DATOS
    // ==================================================

    const archivoFisicoEliminado =
      await borrarArchivoFisico(
        rutaFisica
      );

    if (!archivoFisicoEliminado) {
      console.error(
        "⚠️ Grabación eliminada de BD, pendiente de limpieza física:",
        rutaFisica
      );
    }

    // ==================================================
    // RESPUESTA
    // ==================================================

    return res.json({
      success: true,

      message: archivoFisicoEliminado
        ? "✅ Grabación RH eliminada correctamente"
        : "La grabación fue eliminada del sistema, pero su archivo físico requiere limpieza.",

      archivo_fisico_eliminado:
        archivoFisicoEliminado,

      espacio_liberado_mb:
        convertirMb(
          registroAlmacenamiento?.tamano_bytes || 0
        ),

      almacenamiento:
        respuestaAlmacenamiento(
          almacenamientoActual
        )
    });

  } catch (err) {

    if (
      connection &&
      transaccionIniciada &&
      !confirmado
    ) {
      try {

        await connection.rollback();

      } catch (errorRollback) {

        console.error(
          "❌ Error al revertir eliminación RH:",
          errorRollback
        );
      }
    }

    console.error(
      "❌ Error al eliminar grabación RH:",
      err
    );

    const status =
      Number(err.status) >= 400 &&
      Number(err.status) <= 599
        ? Number(err.status)
        : 500;

    return res.status(status).json({
      success: false,

      message:
        status === 500
          ? "Error al eliminar la grabación RH"
          : err.message,

      error:
        process.env.NODE_ENV === "development"
          ? err.message
          : undefined
    });

  } finally {

    if (connection) {
      connection.release();
    }
  }
}