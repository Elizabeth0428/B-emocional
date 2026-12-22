
// ==================================================
// backend/controllers/
// capacitacionConstanciasLogoController.js
// ==================================================

import pool from "../config/database.js";

import sharp from "sharp";
import fs from "fs/promises";
import path from "path";

import {
  logosConstanciasPath,
  MAX_LOGO_BYTES,
  generarNombreLogo,
  validarContenidoLogo
} from "../config/multerLogoConstancia.js";


// ==================================================
// CONSTANTES
// ==================================================

const MODULO = "rh";

const TIPO_ARCHIVO =
  "logo_constancia_capacitacion";

const DIRECTORIO_RELATIVO =
  "storage/logos-constancias";

const MAX_PIXELES = 8000000;

const MAX_DIMENSION = 4096;

const DIMENSION_FINAL = 1200;


// ==================================================
// ERRORES PERSONALIZADOS
// ==================================================

function crearError(status, message) {

  const error = new Error(message);

  error.status = status;

  return error;

}


function responderError(res, error) {

  console.error(
    "Error en logotipo de constancias:",
    error
  );

  return res.status(error.status || 500).json({

    success: false,

    message: error.status
      ? error.message
      : "No fue posible procesar el logotipo."

  });

}


// ==================================================
// OBTENER CONTEXTO DEL USUARIO
// ==================================================

async function obtenerContexto(
  req,
  db = pool
) {

  const idUsuario = Number(
    req.user?.id_usuario
  );

  if (
    !Number.isSafeInteger(idUsuario) ||
    idUsuario <= 0
  ) {

    throw crearError(
      401,
      "Tu sesión no es válida."
    );

  }

  const [registros] = await db.query(
    `
    SELECT

      u.id_usuario,
      u.rol,
      u.area,
      u.tipo_admin,
      u.id_admin_padre,

      o.id_organizacion,
      o.nombre,
      o.nombre_comercial,
      o.responsable,
      o.tipo,
      o.perfil_independiente,
      o.estado

    FROM usuarios u

    LEFT JOIN usuarios padre

      ON padre.id_usuario =
         u.id_admin_padre

    INNER JOIN organizaciones o

      ON o.id_organizacion = COALESCE(
        u.id_organizacion,
        padre.id_organizacion
      )

    WHERE u.id_usuario = ?

    LIMIT 1
    `,
    [idUsuario]
  );

  if (!registros.length) {

    throw crearError(
      403,
      "No tienes una organización asignada."
    );

  }

  const usuario = registros[0];

  // ================================================
  // VALIDAR PERFIL RH
  // ================================================

  const esOrganizacionRH =
    usuario.tipo === "rh";

  const esIndependienteRH =
    usuario.tipo === "independiente" &&
    usuario.perfil_independiente === "rh";

  if (
    !esOrganizacionRH &&
    !esIndependienteRH
  ) {

    throw crearError(
      403,
      "Esta función pertenece al módulo de RH."
    );

  }

  // ================================================
  // VALIDAR PERMISOS
  // ================================================

  const esAdministrador =

    usuario.tipo_admin === "master" ||

    usuario.tipo_admin === "normal";

  const esIndependiente =

    esIndependienteRH &&

    usuario.rol === "independiente" &&

    (
      !usuario.id_admin_padre ||
      Number(usuario.id_admin_padre) === idUsuario
    );

  if (!esAdministrador && !esIndependiente) {

    throw crearError(
      403,
      "No tienes permisos para administrar el logotipo."
    );

  }

  if (usuario.estado !== "activa") {

    throw crearError(
      403,
      "La organización no se encuentra activa."
    );

  }

  return usuario;

}


// ==================================================
// BLOQUEAR ORGANIZACIÓN
// ==================================================

async function bloquearOrganizacion(
  db,
  idOrganizacion
) {

  const [registros] = await db.query(
    `
    SELECT

      id_organizacion,
      estado

    FROM organizaciones

    WHERE id_organizacion = ?

    FOR UPDATE
    `,
    [idOrganizacion]
  );

  if (!registros.length) {

    throw crearError(
      404,
      "Organización no encontrada."
    );

  }

  if (registros[0].estado !== "activa") {

    throw crearError(
      403,
      "La organización no se encuentra activa."
    );

  }

}


// ==================================================
// OBTENER CONFIGURACIÓN
// ==================================================

async function buscarConfiguracion(
  db,
  idOrganizacion,
  bloquear = false
) {

  const [registros] = await db.query(
    `
    SELECT *

    FROM capacitacion_constancias_config

    WHERE id_organizacion = ?

    LIMIT 1

    ${bloquear ? "FOR UPDATE" : ""}
    `,
    [idOrganizacion]
  );

  return registros[0] || null;

}


// ==================================================
// CREAR CONFIGURACIÓN SI NO EXISTE
// ==================================================

async function asegurarConfiguracion(
  db,
  usuario
) {

  let configuracion =
    await buscarConfiguracion(
      db,
      usuario.id_organizacion,
      true
    );

  if (configuracion) {

    return configuracion;

  }

  const nombreEmisor =

    usuario.nombre_comercial ||

    usuario.nombre ||

    "Capacitación y desarrollo";

  await db.query(
    `
    INSERT INTO capacitacion_constancias_config (

      id_organizacion,

      id_usuario_actualizacion,

      nombre_emisor,

      subtitulo,

      nombre_responsable,

      cargo_responsable

    )

    VALUES (?, ?, ?, ?, ?, ?)
    `,
    [
      usuario.id_organizacion,

      usuario.id_usuario,

      nombreEmisor,

      "DESARROLLO DEL TALENTO HUMANO",

      usuario.responsable || "",

      "Responsable de capacitación"
    ]
  );

  configuracion =
    await buscarConfiguracion(
      db,
      usuario.id_organizacion,
      true
    );

  return configuracion;

}


// ==================================================
// VALIDAR Y OPTIMIZAR IMAGEN
// ==================================================

async function optimizarLogo(file) {

  if (!file || !file.buffer) {

    throw crearError(
      400,
      "Debes seleccionar un logotipo."
    );

  }

  if (file.buffer.length > MAX_LOGO_BYTES) {

    throw crearError(
      413,
      "El logotipo supera el máximo permitido de 2 MB."
    );

  }

  if (
    !validarContenidoLogo(
      file.buffer,
      file.mimetype
    )
  ) {

    throw crearError(
      415,
      "El archivo no contiene una imagen PNG o JPG válida."
    );

  }

  try {

    const opciones = {

      failOn: "warning",

      limitInputPixels:
        MAX_PIXELES

    };

    const metadata =
      await sharp(
        file.buffer,
        opciones
      ).metadata();

    // ==============================================
    // VALIDAR FORMATO REAL
    // ==============================================

    if (
      !["png", "jpeg"].includes(
        metadata.format
      )
    ) {

      throw crearError(
        415,
        "El formato real de la imagen no está permitido."
      );

    }

    const formatoEsperado =
      file.mimetype === "image/png"
        ? "png"
        : "jpeg";

    if (
      metadata.format !== formatoEsperado
    ) {

      throw crearError(
        415,
        "El contenido no coincide con el formato declarado."
      );

    }

    // ==============================================
    // VALIDAR DIMENSIONES
    // ==============================================

    const ancho =
      Number(metadata.width || 0);

    const alto =
      Number(metadata.height || 0);

    if (

      ancho <= 0 ||

      alto <= 0 ||

      ancho > MAX_DIMENSION ||

      alto > MAX_DIMENSION ||

      ancho * alto > MAX_PIXELES

    ) {

      throw crearError(
        400,
        "Las dimensiones del logotipo son demasiado grandes."
      );

    }

    // ==============================================
    // NO PERMITIR IMÁGENES ANIMADAS
    // ==============================================

    if (
      Number(metadata.pages || 1) > 1
    ) {

      throw crearError(
        415,
        "No se permiten logotipos animados."
      );

    }

    // ==============================================
    // OPTIMIZAR IMAGEN
    //
    // Conserva proporciones y transparencia.
    // No amplía imágenes pequeñas.
    // Elimina metadatos originales.
    // ==============================================

    const resultado = await sharp(

      file.buffer,

      opciones

    )

      .rotate()

      .resize({

        width: DIMENSION_FINAL,

        height: DIMENSION_FINAL,

        fit: "inside",

        withoutEnlargement: true

      })

      .toColourspace("srgb")

      .png({

        compressionLevel: 9

      })

      .toBuffer({

        resolveWithObject: true

      });

    if (
      resultado.data.length > MAX_LOGO_BYTES
    ) {

      throw crearError(
        413,
        "El logotipo optimizado supera los 2 MB. Selecciona una imagen más sencilla."
      );

    }

    return {

      buffer: resultado.data,

      ancho: resultado.info.width,

      alto: resultado.info.height,

      tamano_bytes:
        resultado.data.length,

      mime_type: "image/png"

    };

  } catch (error) {

    if (error.status) {

      throw error;

    }

    throw crearError(
      415,
      "No fue posible decodificar la imagen. Verifica que el archivo no esté dañado."
    );

  }

}


// ==================================================
// VALIDAR NOMBRE Y RUTA PRIVADA
// ==================================================

function obtenerRutaFisica(nombreArchivo) {

  const nombre =
    String(nombreArchivo || "");

  if (
    !/^logo-constancia-[a-f0-9]{32}\.png$/.test(
      nombre
    )
  ) {

    throw crearError(
      409,
      "El nombre del archivo almacenado no es válido."
    );

  }

  return path.join(

    logosConstanciasPath,

    nombre

  );

}


// ==================================================
// OBTENER REGISTRO DE ALMACENAMIENTO
// ==================================================

async function obtenerRegistroLogo(
  db,
  configuracion,
  idOrganizacion,
  bloquear = false
) {

  if (
    !configuracion?.id_registro_almacenamiento
  ) {

    if (configuracion?.logo_url) {

      throw crearError(
        409,
        "El logotipo no tiene un registro de almacenamiento válido."
      );

    }

    return null;

  }

  const [registros] = await db.query(
    `
    SELECT

      id_registro,
      id_organizacion,
      id_usuario,
      modulo,
      tipo_archivo,
      nombre_original,
      nombre_guardado,
      ruta_archivo,
      mime_type,
      tamano_bytes,
      activo

    FROM almacenamiento_archivos

    WHERE id_registro = ?

      AND id_organizacion = ?

      AND modulo = ?

      AND tipo_archivo = ?

      AND activo = 1

    LIMIT 1

    ${bloquear ? "FOR UPDATE" : ""}
    `,
    [

      configuracion.id_registro_almacenamiento,

      idOrganizacion,

      MODULO,

      TIPO_ARCHIVO

    ]
  );

  if (!registros.length) {

    throw crearError(
      409,
      "El registro de almacenamiento del logotipo no es válido."
    );

  }

  const registro =
    registros[0];

  // ================================================
  // VALIDAR RUTA ALMACENADA
  // ================================================

  obtenerRutaFisica(
    registro.nombre_guardado
  );

  const rutaEsperada =

    `${DIRECTORIO_RELATIVO}/` +

    registro.nombre_guardado;

  if (

    registro.ruta_archivo !== rutaEsperada ||

    configuracion.logo_url !== rutaEsperada ||

    registro.mime_type !== "image/png"

  ) {

    throw crearError(
      409,
      "La información del logotipo almacenado no coincide."
    );

  }

  return registro;

}


// ==================================================
// VALIDAR ALMACENAMIENTO CONTRATADO
//
// En caso de reemplazo, se descuenta el tamaño
// del logotipo anterior.
// ==================================================

async function validarAlmacenamiento(

  db,

  idOrganizacion,

  bytesNuevoLogo,

  bytesLogoAnterior = 0

) {

  const [planes] = await db.query(
    `
    SELECT

      s.id_suscripcion,

      p.nombre AS plan_nombre,

      p.almacenamiento_mb

    FROM suscripciones s

    INNER JOIN planes p

      ON p.id_plan = s.id_plan

    WHERE s.id_organizacion = ?

      AND s.estado IN (
        'activa',
        'prueba'
      )

      AND p.activo = 1

    ORDER BY

      CASE

        WHEN s.estado = 'activa'
          THEN 1

        ELSE 2

      END,

      s.id_suscripcion DESC

    LIMIT 1

    FOR UPDATE
    `,
    [idOrganizacion]
  );

  if (!planes.length) {

    throw crearError(
      403,
      "No tienes una suscripción activa."
    );

  }

  const limiteBytes =

    Number(
      planes[0].almacenamiento_mb || 0
    ) *

    1024 *

    1024;

  const [archivos] = await db.query(
    `
    SELECT tamano_bytes

    FROM almacenamiento_archivos

    WHERE id_organizacion = ?

      AND activo = 1

    FOR UPDATE
    `,
    [idOrganizacion]
  );

  const usadosBytes = archivos.reduce(

    (total, archivo) =>
      total + Number(archivo.tamano_bytes || 0),

    0

  );

  const nuevoConsumo =

    Math.max(
      usadosBytes - bytesLogoAnterior,
      0
    ) +

    bytesNuevoLogo;

  if (

    !Number.isFinite(limiteBytes) ||

    limiteBytes <= 0 ||

    !Number.isSafeInteger(nuevoConsumo) ||

    nuevoConsumo > limiteBytes

  ) {

    throw crearError(
      413,
      "No tienes suficiente almacenamiento disponible."
    );

  }

  return {

    limite_bytes: limiteBytes,

    bytes_usados: nuevoConsumo,

    bytes_disponibles:
      limiteBytes - nuevoConsumo

  };

}


// ==================================================
// DESACTIVAR REGISTRO DE ALMACENAMIENTO
// ==================================================

async function desactivarRegistroLogo(
  db,
  registro,
  idOrganizacion
) {

  if (!registro) {

    return;

  }

  const [resultado] = await db.query(
    `
    UPDATE almacenamiento_archivos

    SET

      activo = 0,

      eliminado_en = NOW()

    WHERE id_registro = ?

      AND id_organizacion = ?

      AND modulo = ?

      AND tipo_archivo = ?

      AND activo = 1
    `,
    [

      registro.id_registro,

      idOrganizacion,

      MODULO,

      TIPO_ARCHIVO

    ]
  );

  if (resultado.affectedRows !== 1) {

    throw crearError(
      409,
      "No fue posible actualizar el almacenamiento del logotipo."
    );

  }

}


// ==================================================
// ELIMINAR ARCHIVO FÍSICO
// ==================================================

async function eliminarArchivoFisico(
  rutaFisica
) {

  if (!rutaFisica) {

    return true;

  }

  try {

    await fs.unlink(rutaFisica);

    return true;

  } catch (error) {

    if (error.code === "ENOENT") {

      return true;

    }

    console.error(

      "No fue posible eliminar el archivo físico:",

      rutaFisica,

      error

    );

    return false;

  }

}


// ==================================================
// METADATOS PÚBLICOS DEL LOGOTIPO
//
// No devuelve la ruta física del servidor.
// ==================================================

function construirDatosLogo(
  registro
) {

  if (!registro) {

    return null;

  }

  return {

    id_registro_almacenamiento:
      registro.id_registro,

    nombre_original:
      registro.nombre_original,

    mime_type:
      registro.mime_type,

    tamano_bytes:
      Number(registro.tamano_bytes || 0),

    tamano_mb:
      Number(
        (
          Number(registro.tamano_bytes || 0) /
          1024 /
          1024
        ).toFixed(3)
      ),

    url:
      "/api/capacitacion/constancias/configuracion/logo/imagen"

  };

}


// ==================================================
// SUBIR O REEMPLAZAR LOGOTIPO
// ==================================================

export async function subirLogoConstancia(
  req,
  res
) {

  let conn = null;

  let rutaNueva = null;

  let rutaAnterior = null;

  let archivoNuevoCreado = false;

  let commitIntentado = false;

  let confirmado = false;

  try {

    // ==============================================
    // VALIDAR PERMISOS ANTES DE PROCESAR IMAGEN
    // ==============================================

    await obtenerContexto(req);

    const imagen =
      await optimizarLogo(req.file);

    conn =
      await pool.getConnection();

    await conn.beginTransaction();

    const usuario =
      await obtenerContexto(
        req,
        conn
      );

    const idOrganizacion =
      usuario.id_organizacion;

    await bloquearOrganizacion(

      conn,

      idOrganizacion

    );

    // ==============================================
    // OBTENER CONFIGURACIÓN ACTUAL
    // ==============================================

    const configuracion =
      await asegurarConfiguracion(

        conn,

        usuario

      );

    const logoAnterior =
      await obtenerRegistroLogo(

        conn,

        configuracion,

        idOrganizacion,

        true

      );

    if (logoAnterior) {

      rutaAnterior =
        obtenerRutaFisica(
          logoAnterior.nombre_guardado
        );

    }

    // ==============================================
    // VALIDAR CUOTA DE ALMACENAMIENTO
    // ==============================================

    const almacenamiento =
      await validarAlmacenamiento(

        conn,

        idOrganizacion,

        imagen.tamano_bytes,

        Number(
          logoAnterior?.tamano_bytes || 0
        )

      );

    // ==============================================
    // GENERAR NOMBRE DEL NUEVO ARCHIVO
    // ==============================================

    const nombreGuardado =
      generarNombreLogo("logo.png");

    const rutaRelativa =

      `${DIRECTORIO_RELATIVO}/` +

      nombreGuardado;

    rutaNueva =
      obtenerRutaFisica(
        nombreGuardado
      );

    const nombreOriginal =

      path.basename(

        String(
          req.file.originalname || "logo.png"
        ).replace(/\\/g, "/")

      )

      .replace(/[\x00-\x1F\x7F]/g, "")

      .slice(0, 255)

      || "logo.png";

    // ==============================================
    // GUARDAR ARCHIVO SIN SOBRESCRIBIR OTROS
    // ==============================================

    const archivo =
      await fs.open(
        rutaNueva,
        "wx"
      );

    archivoNuevoCreado = true;

    try {

      await archivo.writeFile(
        imagen.buffer
      );

    } finally {

      await archivo.close();

    }

    // ==============================================
    // REGISTRAR ALMACENAMIENTO
    // ==============================================

    const [registroNuevo] = await conn.query(
      `
      INSERT INTO almacenamiento_archivos (

        id_organizacion,

        id_usuario,

        modulo,

        tipo_archivo,

        nombre_original,

        nombre_guardado,

        ruta_archivo,

        mime_type,

        tamano_bytes,

        activo

      )

      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
      `,
      [

        idOrganizacion,

        usuario.id_usuario,

        MODULO,

        TIPO_ARCHIVO,

        nombreOriginal,

        nombreGuardado,

        rutaRelativa,

        imagen.mime_type,

        imagen.tamano_bytes

      ]
    );

    const idRegistro =
      registroNuevo.insertId;

    // ==============================================
    // ACTUALIZAR CONFIGURACIÓN
    // ==============================================

    await conn.query(
      `
      UPDATE capacitacion_constancias_config

      SET

        logo_url = ?,

        id_registro_almacenamiento = ?,

        id_usuario_actualizacion = ?,

        actualizado_en = NOW()

      WHERE id_organizacion = ?
      `,
      [

        rutaRelativa,

        idRegistro,

        usuario.id_usuario,

        idOrganizacion

      ]
    );

    // ==============================================
    // DESACTIVAR LOGOTIPO ANTERIOR
    // ==============================================

    if (logoAnterior) {

      await desactivarRegistroLogo(

        conn,

        logoAnterior,

        idOrganizacion

      );

    }

    // ==============================================
    // CONFIRMAR TRANSACCIÓN
    // ==============================================

    commitIntentado = true;

    await conn.commit();

    confirmado = true;

    // ==============================================
    // ELIMINAR ARCHIVO ANTERIOR
    //
    // Solo después de confirmar la transacción.
    // ==============================================

    const limpiezaCorrecta =
      await eliminarArchivoFisico(
        rutaAnterior
      );

    return res.status(
      logoAnterior ? 200 : 201
    ).json({

      success: true,

      reemplazado:
        Boolean(logoAnterior),

      message: logoAnterior

        ? "Logotipo actualizado correctamente."

        : "Logotipo guardado correctamente.",

      logo: {

        ...construirDatosLogo({

          id_registro: idRegistro,

          nombre_original:
            nombreOriginal,

          mime_type:
            imagen.mime_type,

          tamano_bytes:
            imagen.tamano_bytes

        }),

        ancho: imagen.ancho,

        alto: imagen.alto

      },

      almacenamiento,

      limpieza_pendiente:
        !limpiezaCorrecta

    });

  } catch (error) {

    if (conn && !confirmado) {

      try {

        await conn.rollback();

      } catch (rollbackError) {

        console.error(
          rollbackError
        );

      }

    }

    // Si el commit fue intentado, se conserva
    // el archivo para evitar perder información
    // ante un resultado de transacción incierto.

    if (

      archivoNuevoCreado &&

      !confirmado &&

      !commitIntentado

    ) {

      await eliminarArchivoFisico(
        rutaNueva
      );

    }

    if (
      commitIntentado &&
      !confirmado
    ) {

      console.error(
        "Transacción de logotipo pendiente de conciliación:",
        rutaNueva
      );

    }

    return responderError(
      res,
      error
    );

  } finally {

    if (conn) {

      conn.release();

    }

  }

}


// ==================================================
// CONSULTAR INFORMACIÓN DEL LOGOTIPO
// ==================================================

export async function obtenerLogoConstancia(
  req,
  res
) {

  try {

    const usuario =
      await obtenerContexto(req);

    const configuracion =
      await buscarConfiguracion(

        pool,

        usuario.id_organizacion

      );

    const registro =
      await obtenerRegistroLogo(

        pool,

        configuracion,

        usuario.id_organizacion

      );

    return res.json({

      success: true,

      existe:
        Boolean(registro),

      logo:
        construirDatosLogo(registro)

    });

  } catch (error) {

    return responderError(
      res,
      error
    );

  }

}


// ==================================================
// MOSTRAR IMAGEN DEL LOGOTIPO
//
// Requiere autenticación.
// No expone archivos mediante una carpeta pública.
// ==================================================

export async function visualizarLogoConstancia(
  req,
  res
) {

  try {

    const usuario =
      await obtenerContexto(req);

    const configuracion =
      await buscarConfiguracion(

        pool,

        usuario.id_organizacion

      );

    const registro =
      await obtenerRegistroLogo(

        pool,

        configuracion,

        usuario.id_organizacion

      );

    if (!registro) {

      throw crearError(
        404,
        "No existe un logotipo personalizado."
      );

    }

    const rutaFisica =
      obtenerRutaFisica(
        registro.nombre_guardado
      );

    let buffer;

    try {

      buffer =
        await fs.readFile(
          rutaFisica
        );

    } catch (error) {

      if (error.code === "ENOENT") {

        throw crearError(
          404,
          "El archivo del logotipo no está disponible."
        );

      }

      throw error;

    }

    if (

      buffer.length !==
        Number(registro.tamano_bytes) ||

      !validarContenidoLogo(
        buffer,
        "image/png"
      )

    ) {

      throw crearError(
        409,
        "El archivo del logotipo no es válido."
      );

    }

    res.setHeader(
      "Content-Type",
      "image/png"
    );

    res.setHeader(
      "Content-Length",
      buffer.length
    );

    res.setHeader(
      "Content-Disposition",
      'inline; filename="logo.png"'
    );

    res.setHeader(
      "Cache-Control",
      "private, no-store"
    );

    res.setHeader(
      "X-Content-Type-Options",
      "nosniff"
    );

    return res.send(buffer);

  } catch (error) {

    return responderError(
      res,
      error
    );

  }

}


// ==================================================
// ELIMINAR LOGOTIPO PERSONALIZADO
//
// No elimina la configuración.
// No elimina las constancias emitidas.
// No modifica el logotipo general de la organización.
// ==================================================

export async function eliminarLogoConstancia(
  req,
  res
) {

  let conn = null;

  let rutaFisica = null;

  let confirmado = false;

  try {

    conn =
      await pool.getConnection();

    await conn.beginTransaction();

    const usuario =
      await obtenerContexto(
        req,
        conn
      );

    const idOrganizacion =
      usuario.id_organizacion;

    await bloquearOrganizacion(

      conn,

      idOrganizacion

    );

    const configuracion =
      await buscarConfiguracion(

        conn,

        idOrganizacion,

        true

      );

    const registro =
      await obtenerRegistroLogo(

        conn,

        configuracion,

        idOrganizacion,

        true

      );

    if (!registro) {

      await conn.rollback();

      return res.json({

        success: true,

        eliminado: false,

        message:
          "No existe un logotipo personalizado."

      });

    }

    rutaFisica =
      obtenerRutaFisica(
        registro.nombre_guardado
      );

    // ==============================================
    // DESVINCULAR LOGOTIPO
    // ==============================================

    await conn.query(
      `
      UPDATE capacitacion_constancias_config

      SET

        logo_url = NULL,

        id_registro_almacenamiento = NULL,

        id_usuario_actualizacion = ?,

        actualizado_en = NOW()

      WHERE id_organizacion = ?
      `,
      [

        usuario.id_usuario,

        idOrganizacion

      ]
    );

    // ==============================================
    // LIBERAR ALMACENAMIENTO CONTABILIZADO
    // ==============================================

    await desactivarRegistroLogo(

      conn,

      registro,

      idOrganizacion

    );

    await conn.commit();

    confirmado = true;

    // ==============================================
    // ELIMINAR ARCHIVO FÍSICO
    // ==============================================

    const limpiezaCorrecta =
      await eliminarArchivoFisico(
        rutaFisica
      );

    return res.json({

      success: true,

      eliminado: true,

      message:
        "Logotipo eliminado correctamente.",

      bytes_liberados:
        Number(registro.tamano_bytes || 0),

      limpieza_pendiente:
        !limpiezaCorrecta

    });

  } catch (error) {

    if (conn && !confirmado) {

      try {

        await conn.rollback();

      } catch (rollbackError) {

        console.error(
          rollbackError
        );

      }

    }

    return responderError(
      res,
      error
    );

  } finally {

    if (conn) {

      conn.release();

    }

  }

}
