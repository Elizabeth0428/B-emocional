// ============================================================
// backend/controllers/capacitacionConstanciasVerificacionController.js
// MIRRORSOUL - VERIFICACIÓN PÚBLICA DE CONSTANCIAS
// ============================================================

import pool from "../config/database.js";

// ============================================================
// CONFIGURAR RESPUESTA SEGURA
// ============================================================

function configurarRespuesta(res) {

  res.setHeader(
    "Cache-Control",
    "no-store, no-cache, must-revalidate, private"
  );

  res.setHeader(
    "Pragma",
    "no-cache"
  );

  res.setHeader(
    "X-Content-Type-Options",
    "nosniff"
  );

  res.setHeader(
    "X-Robots-Tag",
    "noindex, nofollow, noarchive"
  );

  res.setHeader(
    "Referrer-Policy",
    "no-referrer"
  );

}

// ============================================================
// VALIDAR TOKEN DE VERIFICACIÓN
// ============================================================

function validarToken(valor) {

  if (typeof valor !== "string") {

    return null;

  }

  const token = valor.trim();

  if (!/^[a-f0-9]{64}$/.test(token)) {

    return null;

  }

  return token;

}

// ============================================================
// NORMALIZAR TEXTO
// ============================================================

function texto(valor, defecto = "") {

  const resultado =
    String(valor ?? "").trim();

  return resultado || defecto;

}

// ============================================================
// FORMATEAR MODALIDAD
// ============================================================

function formatearModalidad(modalidad) {

  const modalidades = {

    presencial: "Presencial",

    virtual: "Virtual",

    hibrida: "Híbrida",

    autogestiva: "Autogestiva"

  };

  return modalidades[modalidad] ||
    "No especificada";

}

// ============================================================
// FORMATEAR DURACIÓN
// ============================================================

function formatearDuracion(minutos) {

  const total = Number(minutos);

  if (
    !Number.isFinite(total) ||
    total <= 0
  ) {

    return null;

  }

  const horas =
    Math.floor(total / 60);

  const restantes =
    total % 60;

  const partes = [];

  if (horas > 0) {

    partes.push(

      `${horas} ${
        horas === 1
          ? "hora"
          : "horas"
      }`

    );

  }

  if (restantes > 0) {

    partes.push(

      `${restantes} ${
        restantes === 1
          ? "minuto"
          : "minutos"
      }`

    );

  }

  return partes.join(" y ");

}

// ============================================================
// RESPUESTA DE CONSTANCIA NO ENCONTRADA
// ============================================================

function responderNoEncontrada(res) {

  return res.status(404).json({

    success: false,

    valida: false,

    estado: "no_encontrada",

    message:
      "No se encontró una constancia asociada a este código de verificación.",

    constancia: null

  });

}

// ============================================================
// CONSULTAR CONSTANCIA MEDIANTE TOKEN
// ============================================================

async function buscarConstanciaPorToken(token) {

  const [registros] = await pool.query(

    `
    SELECT

      cc.id_constancia,

      cc.folio,

      cc.estado_verificacion,

      DATE_FORMAT(
        cc.fecha_emision,
        '%Y-%m-%d'
      ) AS fecha_emision,

      DATE_FORMAT(
        cc.fecha_revocacion,
        '%Y-%m-%d'
      ) AS fecha_revocacion,

      e.nombre AS nombre_participante,

      c.nombre AS nombre_capacitacion,

      c.tipo AS tipo_capacitacion,

      c.duracion_minutos,

      c.instructor AS instructor_catalogo,

      p.instructor,

      p.modalidad,

      DATE_FORMAT(
        p.fecha_programada,
        '%Y-%m-%d'
      ) AS fecha_inicio,

      DATE_FORMAT(
        p.fecha_fin_programada,
        '%Y-%m-%d'
      ) AS fecha_fin

    FROM capacitacion_constancias cc

    INNER JOIN capacitacion_asignaciones a

      ON a.id_asignacion = cc.id_asignacion

    INNER JOIN empleados e

      ON e.id_empleado = a.id_empleado

    INNER JOIN capacitacion_catalogo c

      ON c.id_capacitacion = a.id_capacitacion

    INNER JOIN capacitacion_programaciones p

      ON p.id_programacion = a.id_programacion

      AND p.id_capacitacion = a.id_capacitacion

      AND p.id_admin_padre = e.id_admin_padre

    WHERE cc.token_verificacion = ?

    LIMIT 1
    `,

    [token]

  );

  return registros[0] || null;

}

// ============================================================
// CONSTRUIR INFORMACIÓN PÚBLICA
// ============================================================
//
// No se incluyen:
//
// - Correo electrónico.
// - Teléfono.
// - Dirección.
// - Identificador MirrorSoul del empleado.
// - Calificaciones.
// - Resultados de evaluaciones.
// - Expediente laboral.
// - Rutas privadas de archivos.
// - Motivos de revocación.
// - Token de verificación.
// ============================================================

function construirDatosPublicos(datos) {

  const instructor = texto(

    datos.instructor,

    texto(

      datos.instructor_catalogo,

      "No especificado"

    )

  );

  return {

    folio:
      datos.folio,

    participante:
      datos.nombre_participante,

    capacitacion:
      datos.nombre_capacitacion,

    tipo_capacitacion:
      datos.tipo_capacitacion,

    instructor,

    duracion:
      formatearDuracion(
        datos.duracion_minutos
      ),

    modalidad:
      formatearModalidad(
        datos.modalidad
      ),

    fecha_inicio:
      datos.fecha_inicio,

    fecha_fin:
      datos.fecha_fin ||
      datos.fecha_inicio,

    fecha_emision:
      datos.fecha_emision,

    estado_verificacion:
      datos.estado_verificacion

  };

}

// ============================================================
// VERIFICAR CONSTANCIA PÚBLICA
// ============================================================
//
// Método: GET
//
// Ruta prevista:
//
// /api/capacitacion/constancias/verificar/:token
//
// No requiere iniciar sesión.
//
// ============================================================

export async function verificarConstanciaPublica(
  req,
  res
) {

  configurarRespuesta(res);

  try {

    // ========================================================
    // VALIDAR TOKEN
    // ========================================================

    const token = validarToken(

      req.params.token

    );

    if (!token) {

      return responderNoEncontrada(res);

    }

    // ========================================================
    // BUSCAR CONSTANCIA
    // ========================================================

    const datos =

      await buscarConstanciaPorToken(

        token

      );

    if (!datos) {

      return responderNoEncontrada(res);

    }

    // ========================================================
    // VALIDAR SI FUE REVOCADA
    // ========================================================

    if (

      datos.estado_verificacion === "revocada"

    ) {

      return res.status(200).json({

        success: true,

        valida: false,

        estado: "revocada",

        message:
          "Esta constancia fue revocada y ya no se encuentra vigente.",

        constancia: {

          folio:
            datos.folio,

          fecha_emision:
            datos.fecha_emision,

          fecha_revocacion:
            datos.fecha_revocacion,

          estado_verificacion:
            "revocada"

        }

      });

    }

    // ========================================================
    // VALIDAR ESTADO DE VERIFICACIÓN
    // ========================================================

    if (

      datos.estado_verificacion !== "vigente"

    ) {

      return res.status(200).json({

        success: true,

        valida: false,

        estado: "no_vigente",

        message:
          "La constancia no se encuentra vigente.",

        constancia: null

      });

    }

    // ========================================================
    // CONSTRUIR DATOS PÚBLICOS
    // ========================================================

    const constancia =

      construirDatosPublicos(datos);

    // ========================================================
    // CONSTANCIA ENCONTRADA Y VIGENTE
    // ========================================================

    return res.status(200).json({

      success: true,

      valida: true,

      estado: "vigente",

      message:
        "La constancia se encuentra registrada y vigente en MirrorSoul.",

      constancia,

      verificacion: {

        plataforma:
          "MirrorSoul",

        tipo_documento:
          "Constancia interna de capacitación",

        fecha_consulta:
          new Date().toISOString()

      }

    });

  } catch (error) {

    // ========================================================
    // CONTROL DE ERRORES
    // ========================================================

    console.error(

      "Error en verificación pública de constancia:",

      error.code || error.name

    );

    return res.status(500).json({

      success: false,

      valida: false,

      estado: "error",

      message:
        "No fue posible verificar la constancia en este momento. Intenta nuevamente.",

      constancia: null

    });

  }

}