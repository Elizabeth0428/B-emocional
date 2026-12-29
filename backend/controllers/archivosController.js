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

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const BYTES_POR_MB = 1024 * 1024;

// ==================================================
// AUXILIAR: CONVERTIR RUTA WEB A RUTA FÍSICA
// ==================================================

const obtenerRutaFisica = ruta => {

  if (!ruta) {
    return null;
  }

  const rutaRelativa = String(ruta)
    .replace(/^[/\\]+/, "");

  return path.resolve(
    __dirname,
    "..",
    rutaRelativa
  );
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
      "🗑️ Archivo físico eliminado:",
      rutaFisica
    );

    return true;

  } catch (error) {

    if (error?.code === "ENOENT") {
      return true;
    }

    console.error(
      "⚠️ No se pudo eliminar archivo físico:",
      error.message
    );

    return false;
  }
};

// ==================================================
// AUXILIAR: CONTEXTO DE ALMACENAMIENTO
// ==================================================

const obtenerContextoAlmacenamiento = async user => {

  const idUsuario =
    Number(user?.id_usuario) || null;

  if (!idUsuario) {

    return {
      idUsuario: null,
      idOrganizacion: null
    };
  }

  const [rows] = await pool.query(
    `
      SELECT
        u.id_usuario,

        COALESCE(
          u.id_organizacion,
          padre.id_organizacion
        ) AS id_organizacion

      FROM usuarios u

      LEFT JOIN usuarios padre
        ON padre.id_usuario = u.id_admin_padre

      WHERE u.id_usuario = ?

      LIMIT 1
    `,
    [idUsuario]
  );

  if (!rows.length) {

    return {
      idUsuario: null,
      idOrganizacion: null
    };
  }

  return {

    idUsuario:
      Number(rows[0].id_usuario) || idUsuario,

    idOrganizacion:
      Number(rows[0].id_organizacion) || null

  };
};

// ==================================================
// AUXILIAR: FORMATEAR ALMACENAMIENTO
//
// Incluye almacenamiento base y adicional.
// ==================================================

function respuestaAlmacenamiento(resumen) {

  if (!resumen) {
    return null;
  }

  return {

    plan:
      resumen.plan?.nombre ?? null,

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

    puede_subir_archivos:
      Boolean(resumen.puede_subir_archivos)

  };
}

// ==================================================
// SUBIR ARCHIVO MULTIMEDIA DE UNA SESIÓN
//
// ALMACENAMIENTO:
// - Capacidad incluida en el plan.
// - Ampliaciones adicionales vigentes.
// - Validación en bytes.
// - Transacción de base de datos.
// - Bloqueo de organización.
// ==================================================

export async function subirArchivo(req, res) {

  let connection;

  let confirmado = false;

  let commitIntentado = false;

  const rutaFisicaSubida = req.file?.path;

  const fallo = (
    status,
    message,
    almacenamiento
  ) => {

    const error = new Error(message);

    error.status = status;

    error.almacenamiento = almacenamiento;

    throw error;
  };

  try {

    const {
      id_sesion,
      tipo,
      descripcion,
      duracion
    } = req.body;

    // ==============================================
    // VALIDAR ARCHIVO
    // ==============================================

    if (!req.file) {

      fallo(
        400,
        "No se recibió archivo"
      );
    }

    // ==============================================
    // VALIDAR SESIÓN
    // ==============================================

    if (!id_sesion) {

      fallo(
        400,
        "Falta id_sesion"
      );
    }

    // ==============================================
    // OBTENER USUARIO Y ORGANIZACIÓN
    // ==============================================

    const contexto =
      await obtenerContextoAlmacenamiento(
        req.user
      );

    if (!contexto.idUsuario) {

      fallo(
        401,
        "No fue posible identificar al usuario."
      );
    }

    if (!contexto.idOrganizacion) {

      fallo(
        403,
        "No fue posible identificar la organización del usuario."
      );
    }

    // ==============================================
    // OBTENER TAMAÑO REAL DEL ARCHIVO
    // ==============================================

    const informacionArchivo =
      await fs.stat(rutaFisicaSubida);

    const tamanoArchivo =
      informacionArchivo.size;

    if (
      !informacionArchivo.isFile() ||
      !Number.isSafeInteger(tamanoArchivo) ||
      tamanoArchivo <= 0
    ) {

      fallo(
        400,
        "El tamaño del archivo no es válido."
      );
    }

    // ==============================================
    // INICIAR TRANSACCIÓN
    // ==============================================

    connection =
      await pool.getConnection();

    await connection.beginTransaction();

    // ==============================================
    // BLOQUEAR ORGANIZACIÓN
    //
    // Evita que dos operaciones que utilizan
    // este mismo bloqueo registren archivos
    // simultáneamente sin comprobar el saldo.
    // ==============================================

    const [organizaciones] =
      await connection.query(
        `
          SELECT id_organizacion

          FROM organizaciones

          WHERE id_organizacion = ?

          FOR UPDATE
        `,
        [contexto.idOrganizacion]
      );

    if (!organizaciones.length) {

      fallo(
        403,
        "Organización no encontrada."
      );
    }

    // ==============================================
    // COMPROBAR EXISTENCIA DE LA SESIÓN
    // ==============================================

    const [sesion] =
      await connection.query(
        `
          SELECT id_sesion

          FROM sesiones

          WHERE id_sesion = ?

          LIMIT 1
        `,
        [id_sesion]
      );

    if (!sesion.length) {

      fallo(
        400,
        "Sesión no encontrada."
      );
    }

    // ==============================================
    // VALIDAR CAPACIDAD TOTAL DE ALMACENAMIENTO
    // ==============================================

    const validacionEspacio =
      await validarCapacidadAlmacenamiento(
        contexto.idOrganizacion,
        tamanoArchivo,
        connection
      );

    if (!validacionEspacio.ok) {

      const resumen =
        await obtenerResumenAlmacenamiento(
          contexto.idOrganizacion,
          connection
        );

      const status =
        !resumen.suscripcion_activa
          ? 403
          : 413;

      fallo(

        status,

        validacionEspacio.message ||
        validacionEspacio.mensaje ||
        "No tienes suficiente almacenamiento disponible.",

        {
          ...respuestaAlmacenamiento(resumen),

          archivo_mb: Number(
            (
              tamanoArchivo /
              BYTES_POR_MB
            ).toFixed(2)
          )
        }

      );
    }

    // ==============================================
    // RUTA DEL ARCHIVO
    // ==============================================

    const ruta =
      "/uploads/multimedia/" +
      req.file.filename;

    const formato =
      req.file.mimetype;

    const tipoArchivo =
      tipo ||
      (
        String(formato || "")
          .startsWith("audio/")
          ? "audio"
          : "video"
      );

    // ==============================================
    // GUARDAR EN videos_sesion
    // ==============================================

    const [result] =
      await connection.query(
        `
          INSERT INTO videos_sesion
          (
            id_sesion,
            ruta_video,
            tipo,
            descripcion,
            duracion_segundos,
            formato,
            fecha_subida
          )

          VALUES
          (
            ?, ?, ?, ?, ?, ?, NOW()
          )
        `,
        [

          id_sesion,

          ruta,

          tipoArchivo,

          descripcion ||
            "Grabación de sesión",

          duracion || null,

          formato

        ]
      );

    // ==============================================
    // REGISTRAR ESPACIO UTILIZADO
    //
    // Utilizamos la misma conexión.
    // ==============================================

    const registroAlmacenamiento =
      await registrarArchivoAlmacenamiento(

        {

          idOrganizacion:
            contexto.idOrganizacion,

          idUsuario:
            contexto.idUsuario,

          modulo:
            "clinica",

          tipoArchivo,

          nombreOriginal:
            req.file.originalname || null,

          nombreGuardado:
            req.file.filename || null,

          rutaArchivo:
            ruta,

          mimeType:
            formato,

          tamanoBytes:
            tamanoArchivo

        },

        connection

      );

    if (!registroAlmacenamiento?.ok) {

      fallo(
        500,
        "No fue posible registrar el espacio utilizado por el archivo."
      );
    }

    // ==============================================
    // OBTENER ALMACENAMIENTO ACTUALIZADO
    // ==============================================

    const almacenamientoActual =
      await obtenerResumenAlmacenamiento(
        contexto.idOrganizacion,
        connection
      );

    // ==============================================
    // CONFIRMAR TRANSACCIÓN
    // ==============================================

    commitIntentado = true;

    await connection.commit();

    confirmado = true;

    console.log(
      "💾 Archivo multimedia registrado:",
      {
        id_video: result.insertId,

        id_organizacion:
          contexto.idOrganizacion,

        tamano_bytes:
          tamanoArchivo,

        limite_mb:
          almacenamientoActual.limite_mb,

        adicional_mb:
          almacenamientoActual.adicional_mb,

        usado_mb:
          almacenamientoActual.usado_mb,

        disponible_mb:
          almacenamientoActual.disponible_mb
      }
    );

    // ==============================================
    // RESPUESTA
    // ==============================================

    return res.status(201).json({

      success:
        true,

      message:
        "✅ Archivo multimedia guardado",

      id_video:
        result.insertId,

      ruta,

      tipo:
        tipoArchivo,

      formato,

      tamano_bytes:
        tamanoArchivo,

      tamano_mb:
        Number(
          (
            tamanoArchivo /
            BYTES_POR_MB
          ).toFixed(2)
        ),

      almacenamiento:
        respuestaAlmacenamiento(
          almacenamientoActual
        )

    });

  } catch (err) {

    // ==============================================
    // REVERTIR TRANSACCIÓN
    // ==============================================

    if (connection && !confirmado) {

      try {

        await connection.rollback();

      } catch (rollbackError) {

        console.error(
          "❌ Error al revertir transacción:",
          rollbackError.message
        );
      }
    }

    // ==============================================
    // ELIMINAR ARCHIVO SI LA CARGA FALLÓ
    //
    // Si el resultado del commit es incierto,
    // conservamos el archivo para evitar borrar
    // una grabación que pudiera estar registrada.
    // ==============================================

    if (
      !commitIntentado &&
      rutaFisicaSubida
    ) {

      await borrarArchivoFisico(
        rutaFisicaSubida
      );
    }

    console.error(
      "❌ Error al subir archivo:",
      err.message
    );

    return res
      .status(err.status || 500)
      .json({

        success:
          false,

        message:
          err.status
            ? err.message
            : "Error al subir archivo multimedia",

        almacenamiento:
          err.almacenamiento,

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
// TRANSCRIBIR ARCHIVO
//
// POST /api/archivos/:id/transcribir
//
// SOPORTA:
// - audio/webm: sesión presencial.
// - video/webm: videollamada.
// ==================================================

export async function transcribirArchivo(req, res) {

  const { id } = req.params;

  try {

    if (!id) {

      return res.status(400).json({

        success: false,

        message:
          "Falta el ID del archivo"

      });
    }

    // ==============================================
    // OBTENER ARCHIVO
    // ==============================================

    const [rows] =
      await pool.query(
        `
          SELECT

            id_video,
            id_sesion,
            ruta_video,
            tipo,
            formato,
            transcripcion,
            transcripcion_estado

          FROM videos_sesion

          WHERE id_video = ?

          LIMIT 1
        `,
        [id]
      );

    if (!rows.length) {

      return res.status(404).json({

        success: false,

        message:
          "Archivo multimedia no encontrado"

      });
    }

    const archivo = rows[0];

    // ==============================================
    // VALIDAR TIPO
    // ==============================================

    const esAudio =

      archivo.tipo === "audio" ||

      String(archivo.formato || "")
        .startsWith("audio/");

    const esVideo =

      archivo.tipo === "video" ||

      String(archivo.formato || "")
        .startsWith("video/");

    if (!esAudio && !esVideo) {

      return res.status(400).json({

        success: false,

        message:
          "Este archivo no es una grabación de audio o video."

      });
    }

    // ==============================================
    // SI YA EXISTE TRANSCRIPCIÓN
    // ==============================================

    if (
      archivo.transcripcion &&
      archivo.transcripcion.trim()
    ) {

      return res.json({

        success:
          true,

        ya_existia:
          true,

        id_video:
          archivo.id_video,

        id_sesion:
          archivo.id_sesion,

        tipo:
          archivo.tipo,

        formato:
          archivo.formato,

        transcripcion:
          archivo.transcripcion

      });
    }

    // ==============================================
    // MARCAR PROCESANDO
    // ==============================================

    await pool.query(
      `
        UPDATE videos_sesion

        SET
          transcripcion_estado = 'procesando'

        WHERE id_video = ?
      `,
      [id]
    );

    // ==============================================
    // CONSTRUIR RUTA FÍSICA
    // ==============================================

    const rutaFisica =
      obtenerRutaFisica(
        archivo.ruta_video
      );

    console.log(
      "🎙️ Archivo a transcribir:",
      rutaFisica
    );

    console.log(
      "📦 Tipo:",
      archivo.tipo,
      "| MIME:",
      archivo.formato
    );

    // ==============================================
    // TRANSCRIBIR
    // ==============================================

    let resultado;

    if (esAudio) {

      console.log(
        "🎙️ Transcripción presencial"
      );

      resultado =
        await transcribirAudio(
          rutaFisica
        );

    } else {

      console.log(
        "🎥 Transcripción de videollamada"
      );

      const mimeType =
        archivo.formato ||
        "video/webm";

      resultado =
        await transcribirMultimedia(
          rutaFisica,
          mimeType
        );
    }

    if (!resultado?.texto) {

      throw new Error(
        "El servicio de transcripción no devolvió texto."
      );
    }

    // ==============================================
    // GUARDAR TRANSCRIPCIÓN
    // ==============================================

    await pool.query(
      `
        UPDATE videos_sesion

        SET

          transcripcion = ?,

          transcripcion_estado = 'completada',

          transcripcion_fecha = NOW(),

          transcripcion_modelo = ?

        WHERE id_video = ?
      `,
      [

        resultado.texto,

        resultado.modelo || null,

        id

      ]
    );

    // ==============================================
    // RESPUESTA
    // ==============================================

    return res.json({

      success:
        true,

      message:
        esAudio
          ? "✅ Audio transcrito correctamente"
          : "✅ Videollamada transcrita correctamente",

      id_video:
        archivo.id_video,

      id_sesion:
        archivo.id_sesion,

      tipo:
        archivo.tipo,

      formato:
        archivo.formato,

      transcripcion:
        resultado.texto,

      modelo:
        resultado.modelo || null

    });

  } catch (err) {

    console.error(
      "❌ Error al transcribir archivo:",
      err.message
    );

    try {

      await pool.query(
        `
          UPDATE videos_sesion

          SET
            transcripcion_estado = 'error'

          WHERE id_video = ?
        `,
        [id]
      );

    } catch {}

    return res.status(500).json({

      success:
        false,

      message:
        "Error al transcribir la grabación",

      error:
        process.env.NODE_ENV === "development"
          ? err.message
          : undefined

    });
  }
}

// ==================================================
// OBTENER ARCHIVOS DE UNA SESIÓN
// ==================================================

export async function obtenerArchivosSesion(req, res) {

  const { id_sesion } = req.params;

  try {

    if (!id_sesion) {

      return res.status(400).json({

        success:
          false,

        message:
          "Falta id_sesion"

      });
    }

    const [rows] =
      await pool.query(
        `
          SELECT

            id_video,

            id_sesion,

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

          FROM videos_sesion

          WHERE id_sesion = ?

          ORDER BY fecha_subida DESC
        `,
        [id_sesion]
      );

    return res.json(
      rows || []
    );

  } catch (err) {

    console.error(
      "❌ Error al obtener archivos:",
      err.message
    );

    return res.status(500).json({

      success:
        false,

      message:
        "Error al obtener archivos de la sesión"

    });
  }
}

// ==================================================
// ELIMINAR ARCHIVO
//
// Al eliminar se actualiza la capacidad total,
// incluyendo las ampliaciones vigentes.
// ==================================================

export async function eliminarArchivo(req, res) {

  const { id } = req.params;

  try {

    if (!id) {

      return res.status(400).json({

        success:
          false,

        message:
          "Falta el ID del archivo"

      });
    }

    // ==============================================
    // OBTENER ARCHIVO
    // ==============================================

    const [rows] =
      await pool.query(
        `
          SELECT

            id_video,

            ruta_video

          FROM videos_sesion

          WHERE id_video = ?

          LIMIT 1
        `,
        [id]
      );

    if (!rows.length) {

      return res.status(404).json({

        success:
          false,

        message:
          "Archivo no encontrado"

      });
    }

    const archivo =
      rows[0];

    // ==============================================
    // BUSCAR REGISTRO DE ALMACENAMIENTO
    // ==============================================

    const [registrosAlmacenamiento] =
      await pool.query(
        `
          SELECT

            id_registro,

            id_organizacion,

            id_usuario,

            tamano_bytes

          FROM almacenamiento_archivos

          WHERE ruta_archivo = ?

            AND activo = 1

          ORDER BY id_registro DESC

          LIMIT 1
        `,
        [archivo.ruta_video]
      );

    const registroAlmacenamiento =
      registrosAlmacenamiento.length
        ? registrosAlmacenamiento[0]
        : null;

    // ==============================================
    // BORRAR REGISTRO DE videos_sesion
    // ==============================================

    await pool.query(
      `
        DELETE FROM videos_sesion

        WHERE id_video = ?
      `,
      [id]
    );

    // ==============================================
    // LIBERAR ESPACIO
    // ==============================================

    if (registroAlmacenamiento?.id_registro) {

      await eliminarRegistroAlmacenamiento(
        registroAlmacenamiento.id_registro
      );
    }

    // ==============================================
    // BORRAR ARCHIVO FÍSICO
    // ==============================================

    const rutaFisica =
      obtenerRutaFisica(
        archivo.ruta_video
      );

    const archivoFisicoEliminado =
      await borrarArchivoFisico(
        rutaFisica
      );

    // ==============================================
    // CONSULTAR ALMACENAMIENTO TOTAL ACTUALIZADO
    // ==============================================

    let almacenamiento = null;

    if (
      registroAlmacenamiento?.id_organizacion
    ) {

      const resumen =
        await obtenerResumenAlmacenamiento(
          registroAlmacenamiento.id_organizacion
        );

      almacenamiento =
        respuestaAlmacenamiento(
          resumen
        );
    }

    // ==============================================
    // CALCULAR ESPACIO LIBERADO
    // ==============================================

    const espacioLiberadoMb =
      registroAlmacenamiento

        ? Number(
            (
              Number(
                registroAlmacenamiento.tamano_bytes ||
                0
              ) /
              BYTES_POR_MB
            ).toFixed(2)
          )

        : 0;

    // ==============================================
    // RESPUESTA
    // ==============================================

    return res.json({

      success:
        true,

      message:
        "✅ Archivo eliminado correctamente",

      archivo_fisico_eliminado:
        archivoFisicoEliminado,

      espacio_liberado_mb:
        espacioLiberadoMb,

      almacenamiento

    });

  } catch (err) {

    console.error(
      "❌ Error al eliminar archivo:",
      err.message
    );

    return res.status(500).json({

      success:
        false,

      message:
        "Error al eliminar archivo",

      error:
        process.env.NODE_ENV === "development"
          ? err.message
          : undefined

    });
  }
}