import pool from "../config/database.js";

import {
  transcribirAudio,
  transcribirMultimedia
} from "../svc/aiService.js";

import {
  registrarArchivoAlmacenamiento,
  eliminarRegistroAlmacenamiento,
  obtenerAlmacenamientoUsado
} from "../svc/consumoService.js";

import path from "path";
import fs from "fs/promises";
import { fileURLToPath } from "url";


const __filename =
  fileURLToPath(
    import.meta.url
  );

const __dirname =
  path.dirname(
    __filename
  );


// ==================================================
// AUXILIAR: CONVERTIR RUTA WEB A RUTA FÍSICA
// ==================================================

const obtenerRutaFisica = ruta => {

  if (!ruta) {
    return null;
  }


  const rutaRelativa =
    String(
      ruta
    )
      .replace(
        /^[/\\]+/,
        ""
      );


  return path.resolve(
    __dirname,
    "..",
    rutaRelativa
  );

};


// ==================================================
// AUXILIAR: BORRAR ARCHIVO FÍSICO
// ==================================================

const borrarArchivoFisico =
  async rutaFisica => {

    if (!rutaFisica) {
      return false;
    }


    try {

      await fs.unlink(
        rutaFisica
      );


      console.log(
        "🗑️ Archivo físico eliminado:",
        rutaFisica
      );


      return true;

    } catch (error) {

      if (
        error?.code ===
        "ENOENT"
      ) {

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
//
// Obtiene:
// - usuario
// - organización
//
// Si el usuario no tiene id_organizacion directo,
// intenta obtenerlo desde su administrador padre.
// ==================================================

const obtenerContextoAlmacenamiento =
  async user => {

    const idUsuario =
      Number(
        user?.id_usuario
      ) || null;


    if (!idUsuario) {

      return {
        idUsuario: null,
        idOrganizacion: null
      };

    }


    const [rows] =
      await pool.query(
        `
          SELECT

            u.id_usuario,

            COALESCE(
              u.id_organizacion,
              padre.id_organizacion
            ) AS id_organizacion

          FROM usuarios u

          LEFT JOIN usuarios padre
            ON padre.id_usuario =
               u.id_admin_padre

          WHERE
            u.id_usuario = ?

          LIMIT 1
        `,
        [
          idUsuario
        ]
      );


    if (!rows.length) {

      return {

        idUsuario,

        idOrganizacion:
          Number(
            user?.id_organizacion
          ) || null

      };

    }


    return {

      idUsuario:
        Number(
          rows[0]
            .id_usuario
        ) || idUsuario,

      idOrganizacion:
        Number(
          rows[0]
            .id_organizacion
        ) || null

    };

  };


// ==================================================
// AUXILIAR: OBTENER PLAN Y LÍMITE DE ESPACIO
// ==================================================

const obtenerPlanAlmacenamiento =
  async idOrganizacion => {

    if (!idOrganizacion) {
      return null;
    }


    const [rows] =
      await pool.query(
        `
          SELECT

            s.id_suscripcion,
            s.estado,

            p.id_plan,
            p.nombre
              AS plan_nombre,

            p.codigo
              AS plan_codigo,

            p.almacenamiento_mb

          FROM suscripciones s

          INNER JOIN planes p
            ON p.id_plan =
               s.id_plan

          WHERE
            s.id_organizacion = ?

            AND s.estado IN
            (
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
        `,
        [
          idOrganizacion
        ]
      );


    return rows.length
      ? rows[0]
      : null;

  };


// ==================================================
// AUXILIAR: VALIDAR ESPACIO DISPONIBLE
// ==================================================

const validarEspacioDisponible =
  async ({
    idOrganizacion,
    tamanoArchivo
  }) => {

    const plan =
      await obtenerPlanAlmacenamiento(
        idOrganizacion
      );


    if (!plan) {

      return {

        ok:
          false,

        status:
          403,

        message:
          "No fue posible identificar un plan activo para esta organización."

      };

    }


    const limiteMb =
      Number(
        plan.almacenamiento_mb ||
        0
      );


    const limiteBytes =
      limiteMb *
      1024 *
      1024;


    const almacenamiento =
      await obtenerAlmacenamientoUsado(
        idOrganizacion
      );


    const usadosBytes =
      Number(
        almacenamiento
          ?.bytes_usados ||
        0
      );


    const archivoBytes =
      Number(
        tamanoArchivo ||
        0
      );


    const totalDespues =
      usadosBytes +
      archivoBytes;


    if (
      limiteBytes <= 0
    ) {

      return {

        ok:
          false,

        status:
          403,

        message:
          "Tu plan no tiene almacenamiento disponible.",

        plan,

        usadosBytes,

        limiteBytes

      };

    }


    if (
      totalDespues >
      limiteBytes
    ) {

      const disponiblesBytes =
        Math.max(
          limiteBytes -
          usadosBytes,
          0
        );


      return {

        ok:
          false,

        status:
          413,

        message:
          "No tienes suficiente espacio disponible para guardar este archivo.",

        plan,

        usadosBytes,

        limiteBytes,

        disponiblesBytes,

        archivoBytes

      };

    }


    return {

      ok:
        true,

      plan,

      usadosBytes,

      limiteBytes,

      archivoBytes,

      totalDespues

    };

  };


// ==================================================
// SUBIR ARCHIVO MULTIMEDIA DE UNA SESIÓN
// ==================================================

export async function subirArchivo(
  req,
  res
) {

  let idVideoCreado =
    null;


  try {

    const {
      id_sesion,
      tipo,
      descripcion,
      duracion
    } = req.body;


    // ==========================================
    // VALIDAR ARCHIVO
    // ==========================================

    if (!req.file) {

      return res.status(
        400
      ).json({

        success:
          false,

        message:
          "No se recibió archivo"

      });

    }


    // Multer ya guardó el archivo.
    // Conservamos su ruta para poder eliminarlo
    // si alguna validación falla.

    const rutaFisicaSubida =
      req.file.path;


    // ==========================================
    // VALIDAR SESIÓN
    // ==========================================

    if (!id_sesion) {

      await borrarArchivoFisico(
        rutaFisicaSubida
      );


      return res.status(
        400
      ).json({

        success:
          false,

        message:
          "Falta id_sesion"

      });

    }


    const [sesion] =
      await pool.query(
        `
          SELECT
            id_sesion

          FROM sesiones

          WHERE
            id_sesion = ?

          LIMIT 1
        `,
        [
          id_sesion
        ]
      );


    if (!sesion.length) {

      await borrarArchivoFisico(
        rutaFisicaSubida
      );


      return res.status(
        400
      ).json({

        success:
          false,

        message:
          `Sesión ${id_sesion} no existe`

      });

    }


    // ==========================================
    // OBTENER USUARIO / ORGANIZACIÓN
    // ==========================================

    const contexto =
      await obtenerContextoAlmacenamiento(
        req.user
      );


    if (
      !contexto
        .idUsuario
    ) {

      await borrarArchivoFisico(
        rutaFisicaSubida
      );


      return res.status(
        401
      ).json({

        success:
          false,

        message:
          "No fue posible identificar al usuario."

      });

    }


    if (
      !contexto
        .idOrganizacion
    ) {

      await borrarArchivoFisico(
        rutaFisicaSubida
      );


      return res.status(
        403
      ).json({

        success:
          false,

        message:
          "No fue posible identificar la organización del usuario."

      });

    }


    // ==========================================
    // VALIDAR ESPACIO DEL PLAN
    // ==========================================

    const tamanoArchivo =
      Number(
        req.file.size ||
        0
      );


    const validacionEspacio =
      await validarEspacioDisponible({

        idOrganizacion:
          contexto
            .idOrganizacion,

        tamanoArchivo

      });


    if (
      !validacionEspacio.ok
    ) {

      await borrarArchivoFisico(
        rutaFisicaSubida
      );


      const usadosMb =
        Number(
          (
            (
              validacionEspacio
                .usadosBytes ||
              0
            ) /
            1024 /
            1024
          ).toFixed(
            2
          )
        );


      const limiteMb =
        Number(
          validacionEspacio
            .plan
            ?.almacenamiento_mb ||
          0
        );


      const archivoMb =
        Number(
          (
            tamanoArchivo /
            1024 /
            1024
          ).toFixed(
            2
          )
        );


      return res
        .status(
          validacionEspacio
            .status ||
          413
        )
        .json({

          success:
            false,

          message:
            validacionEspacio
              .message,

          almacenamiento: {

            plan:
              validacionEspacio
                .plan
                ?.plan_nombre ||
              null,

            limite_mb:
              limiteMb,

            usado_mb:
              usadosMb,

            archivo_mb:
              archivoMb,

            disponible_mb:
              Number(
                Math.max(
                  limiteMb -
                  usadosMb,
                  0
                ).toFixed(
                  2
                )
              )

          }

        });

    }


    // ==========================================
    // RUTA DEL ARCHIVO
    // ==========================================

    const ruta =
      "/uploads/multimedia/" +
      req.file.filename;


    const formato =
      req.file.mimetype;


    const tipoArchivo =
      tipo ||
      (
        String(
          formato ||
          ""
        ).startsWith(
          "audio/"
        )
          ? "audio"
          : "video"
      );


    // ==========================================
    // GUARDAR EN videos_sesion
    // ==========================================

    const [result] =
      await pool.query(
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

          duracion ||
            null,

          formato
        ]
      );


    idVideoCreado =
      result.insertId;


    // ==========================================
    // REGISTRAR ESPACIO UTILIZADO
    // ==========================================

    const registroAlmacenamiento =
      await registrarArchivoAlmacenamiento({

        idOrganizacion:
          contexto
            .idOrganizacion,

        idUsuario:
          contexto
            .idUsuario,

        modulo:
          "clinica",

        tipoArchivo,

        nombreOriginal:
          req.file.originalname ||
          null,

        nombreGuardado:
          req.file.filename ||
          null,

        rutaArchivo:
          ruta,

        mimeType:
          formato,

        tamanoBytes:
          tamanoArchivo

      });


    // Si falló el control de almacenamiento,
    // no dejamos el video guardado a medias.

    if (
      !registroAlmacenamiento
        ?.ok
    ) {

      await pool.query(
        `
          DELETE FROM videos_sesion
          WHERE id_video = ?
        `,
        [
          idVideoCreado
        ]
      );


      idVideoCreado =
        null;


      await borrarArchivoFisico(
        rutaFisicaSubida
      );


      return res.status(
        500
      ).json({

        success:
          false,

        message:
          "No fue posible registrar el espacio utilizado por el archivo."

      });

    }


    // ==========================================
    // ESPACIO ACTUALIZADO
    // ==========================================

    const almacenamientoActual =
      await obtenerAlmacenamientoUsado(
        contexto
          .idOrganizacion
      );


    const limiteMb =
      Number(
        validacionEspacio
          .plan
          ?.almacenamiento_mb ||
        0
      );


    return res
      .status(
        201
      )
      .json({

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
              1024 /
              1024
            ).toFixed(
              2
            )
          ),

        almacenamiento: {

          plan:
            validacionEspacio
              .plan
              ?.plan_nombre ||
            null,

          limite_mb:
            limiteMb,

          usado_mb:
            Number(
              almacenamientoActual
                ?.mb_usados ||
              0
            ),

          disponible_mb:
            Number(
              Math.max(
                limiteMb -
                Number(
                  almacenamientoActual
                    ?.mb_usados ||
                  0
                ),
                0
              ).toFixed(
                2
              )
            )

        }

      });


  } catch (err) {

    console.error(
      "❌ Error al subir archivo:",
      err.message
    );


    // Si el INSERT ocurrió antes del error,
    // intentamos limpiar el registro.

    if (
      idVideoCreado
    ) {

      try {

        await pool.query(
          `
            DELETE FROM videos_sesion
            WHERE id_video = ?
          `,
          [
            idVideoCreado
          ]
        );

      } catch {}

    }


    // Si Multer alcanzó a guardar el archivo,
    // también lo eliminamos.

    if (
      req.file?.path
    ) {

      await borrarArchivoFisico(
        req.file.path
      );

    }


    return res.status(
      500
    ).json({

      success:
        false,

      message:
        "Error al subir archivo multimedia",

      error:
        process.env.NODE_ENV ===
        "development"
          ? err.message
          : undefined

    });

  }

}


// ==================================================
// TRANSCRIBIR ARCHIVO
//
// POST /api/archivos/:id/transcribir
//
// SOPORTA:
// - audio/webm → presencial
// - video/webm → videollamada
// ==================================================

export async function transcribirArchivo(
  req,
  res
) {

  const {
    id
  } = req.params;


  try {

    if (!id) {

      return res.status(
        400
      ).json({

        success:
          false,

        message:
          "Falta el ID del archivo"

      });

    }


    // ==========================================
    // OBTENER ARCHIVO
    // ==========================================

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

          WHERE
            id_video = ?

          LIMIT 1
        `,
        [
          id
        ]
      );


    if (!rows.length) {

      return res.status(
        404
      ).json({

        success:
          false,

        message:
          "Archivo multimedia no encontrado"

      });

    }


    const archivo =
      rows[0];


    // ==========================================
    // VALIDAR TIPO
    // ==========================================

    const esAudio =
      archivo.tipo ===
        "audio" ||

      String(
        archivo.formato ||
        ""
      ).startsWith(
        "audio/"
      );


    const esVideo =
      archivo.tipo ===
        "video" ||

      String(
        archivo.formato ||
        ""
      ).startsWith(
        "video/"
      );


    if (
      !esAudio &&
      !esVideo
    ) {

      return res.status(
        400
      ).json({

        success:
          false,

        message:
          "Este archivo no es una grabación de audio o video."

      });

    }


    // ==========================================
    // SI YA EXISTE TRANSCRIPCIÓN
    // ==========================================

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


    // ==========================================
    // MARCAR PROCESANDO
    // ==========================================

    await pool.query(
      `
        UPDATE videos_sesion

        SET
          transcripcion_estado =
            'procesando'

        WHERE
          id_video = ?
      `,
      [
        id
      ]
    );


    // ==========================================
    // CONSTRUIR RUTA FÍSICA
    // ==========================================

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


    // ==========================================
    // TRANSCRIBIR
    // ==========================================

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


    if (
      !resultado?.texto
    ) {

      throw new Error(
        "El servicio de transcripción no devolvió texto."
      );

    }


    // ==========================================
    // GUARDAR TRANSCRIPCIÓN
    // ==========================================

    await pool.query(
      `
        UPDATE videos_sesion

        SET
          transcripcion = ?,
          transcripcion_estado = 'completada',
          transcripcion_fecha = NOW(),
          transcripcion_modelo = ?

        WHERE
          id_video = ?
      `,
      [
        resultado.texto,

        resultado.modelo ||
          null,

        id
      ]
    );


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
        resultado.modelo ||
        null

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
            transcripcion_estado =
              'error'

          WHERE
            id_video = ?
        `,
        [
          id
        ]
      );

    } catch {}


    return res.status(
      500
    ).json({

      success:
        false,

      message:
        "Error al transcribir la grabación",

      error:
        err.message

    });

  }

}


// ==================================================
// OBTENER ARCHIVOS DE UNA SESIÓN
// ==================================================

export async function obtenerArchivosSesion(
  req,
  res
) {

  const {
    id_sesion
  } = req.params;


  try {

    if (!id_sesion) {

      return res.status(
        400
      ).json({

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

          WHERE
            id_sesion = ?

          ORDER BY
            fecha_subida DESC
        `,
        [
          id_sesion
        ]
      );


    return res.json(
      rows ||
      []
    );


  } catch (err) {

    console.error(
      "❌ Error al obtener archivos:",
      err.message
    );


    return res.status(
      500
    ).json({

      success:
        false,

      message:
        "Error al obtener archivos de la sesión"

    });

  }

}


// ==================================================
// ELIMINAR ARCHIVO
// ==================================================

export async function eliminarArchivo(
  req,
  res
) {

  const {
    id
  } = req.params;


  try {

    if (!id) {

      return res.status(
        400
      ).json({

        success:
          false,

        message:
          "Falta el ID del archivo"

      });

    }


    // ==========================================
    // OBTENER ARCHIVO
    // ==========================================

    const [rows] =
      await pool.query(
        `
          SELECT

            id_video,
            ruta_video

          FROM videos_sesion

          WHERE
            id_video = ?

          LIMIT 1
        `,
        [
          id
        ]
      );


    if (!rows.length) {

      return res.status(
        404
      ).json({

        success:
          false,

        message:
          "Archivo no encontrado"

      });

    }


    const archivo =
      rows[0];


    // ==========================================
    // BUSCAR REGISTRO DE ALMACENAMIENTO
    // ==========================================

    const [registrosAlmacenamiento] =
      await pool.query(
        `
          SELECT

            id_registro,
            id_organizacion,
            id_usuario,
            tamano_bytes

          FROM almacenamiento_archivos

          WHERE
            ruta_archivo = ?
            AND activo = 1

          ORDER BY
            id_registro DESC

          LIMIT 1
        `,
        [
          archivo.ruta_video
        ]
      );


    const registroAlmacenamiento =
      registrosAlmacenamiento.length
        ? registrosAlmacenamiento[0]
        : null;


    // ==========================================
    // BORRAR REGISTRO DE videos_sesion
    // ==========================================

    await pool.query(
      `
        DELETE FROM videos_sesion

        WHERE
          id_video = ?
      `,
      [
        id
      ]
    );


    // ==========================================
    // LIBERAR ESPACIO
    // ==========================================

    if (
      registroAlmacenamiento
        ?.id_registro
    ) {

      await eliminarRegistroAlmacenamiento(
        registroAlmacenamiento
          .id_registro
      );

    }


    // ==========================================
    // BORRAR ARCHIVO FÍSICO
    // ==========================================

    const rutaFisica =
      obtenerRutaFisica(
        archivo.ruta_video
      );


    const archivoFisicoEliminado =
      await borrarArchivoFisico(
        rutaFisica
      );


    // ==========================================
    // CONSULTAR ESPACIO RESTANTE
    // ==========================================

    let almacenamiento =
      null;


    if (
      registroAlmacenamiento
        ?.id_organizacion
    ) {

      const usado =
        await obtenerAlmacenamientoUsado(
          registroAlmacenamiento
            .id_organizacion
        );


      const plan =
        await obtenerPlanAlmacenamiento(
          registroAlmacenamiento
            .id_organizacion
        );


      const limiteMb =
        Number(
          plan
            ?.almacenamiento_mb ||
          0
        );


      const usadoMb =
        Number(
          usado
            ?.mb_usados ||
          0
        );


      almacenamiento = {

        limite_mb:
          limiteMb,

        usado_mb:
          usadoMb,

        disponible_mb:
          Number(
            Math.max(
              limiteMb -
              usadoMb,
              0
            ).toFixed(
              2
            )
          )

      };

    }


    return res.json({

      success:
        true,

      message:
        "✅ Archivo eliminado correctamente",

      archivo_fisico_eliminado:
        archivoFisicoEliminado,

      espacio_liberado_mb:
        registroAlmacenamiento
          ? Number(
              (
                Number(
                  registroAlmacenamiento
                    .tamano_bytes ||
                  0
                ) /
                1024 /
                1024
              ).toFixed(
                2
              )
            )
          : 0,

      almacenamiento

    });


  } catch (err) {

    console.error(
      "❌ Error al eliminar archivo:",
      err.message
    );


    return res.status(
      500
    ).json({

      success:
        false,

      message:
        "Error al eliminar archivo",

      error:
        process.env.NODE_ENV ===
        "development"
          ? err.message
          : undefined

    });

  }

}