// ============================================================
// backend/controllers/almacenamientoController.js
// ============================================================

import crypto from "node:crypto";

import pool from "../config/database.js";

import {
  obtenerResumenAlmacenamiento,
  obtenerPaquetesAlmacenamiento,
  listarAmpliacionesAlmacenamiento
} from "../svc/almacenamientoService.js";

import {
  crearSuscripcionAlmacenamiento,
  obtenerSuscripcionAlmacenamiento,
  cancelarSuscripcionAlmacenamiento
} from "../svc/almacenamientoMercadoPagoService.js";

// ============================================================
// GENERAR ERROR
// ============================================================

function generarError(mensaje, status = 400) {

  const error = new Error(mensaje);

  error.status = status;

  return error;
}

// ============================================================
// MANEJAR ERRORES
// ============================================================

function responderError(res, error, contexto) {

  console.error(
    `Error almacenamiento - ${contexto}:`,
    error.message
  );

  const status = Number(error.status) || 500;

  return res.status(
    status >= 400 && status <= 599
      ? status
      : 500
  ).json({

    ok: false,

    mensaje:
      status >= 500
        ? "No fue posible completar la operación de almacenamiento."
        : error.message

  });
}

// ============================================================
// OBTENER CONTEXTO DEL USUARIO
// ============================================================

async function obtenerContextoUsuario(req) {

  const idUsuario = Number(
    req.user?.id_usuario
  );

  if (
    !Number.isSafeInteger(idUsuario) ||
    idUsuario <= 0
  ) {

    throw generarError(
      "Tu sesión no es válida.",
      401
    );

  }

  const [rows] = await pool.query(

    `
      SELECT
        u.id_usuario,
        u.nombre,
        u.correo,
        u.rol,
        u.tipo_admin,
        u.area,
        u.estado,

        COALESCE(
          u.id_organizacion,
          padre.id_organizacion
        ) AS id_organizacion,

        o.nombre AS nombre_organizacion,
        o.tipo AS tipo_organizacion,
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

  const usuario = rows[0];

  if (!usuario) {

    throw generarError(
      "Usuario no encontrado.",
      404
    );

  }

  if (usuario.estado !== "activo") {

    throw generarError(
      "Tu cuenta no se encuentra activa.",
      403
    );

  }

  if (!usuario.id_organizacion) {

    throw generarError(
      "No tienes una organización asignada.",
      403
    );

  }

  if (
    usuario.estado_organizacion !== "activa"
  ) {

    throw generarError(
      "La organización no se encuentra activa.",
      403
    );

  }

  return {

    ...usuario,

    id_usuario: Number(
      usuario.id_usuario
    ),

    id_organizacion: Number(
      usuario.id_organizacion
    )

  };

}

// ============================================================
// VALIDAR PERMISOS DE CONTRATACIÓN
// ============================================================

function puedeAdministrarAlmacenamiento(usuario) {

  return (

    usuario.rol === "independiente" ||

    (
      usuario.rol === "admin" &&
      usuario.tipo_admin === "normal"
    )

  );

}

function validarPermisoAdministracion(usuario) {

  if (
    !puedeAdministrarAlmacenamiento(usuario)
  ) {

    throw generarError(
      "No tienes permisos para administrar el almacenamiento.",
      403
    );

  }

}

// ============================================================
// VALIDAR SUSCRIPCIÓN PRINCIPAL
// ============================================================

async function validarSuscripcionActiva(
  idOrganizacion
) {

  const resumen =
    await obtenerResumenAlmacenamiento(
      idOrganizacion
    );

  if (!resumen.suscripcion_activa) {

    throw generarError(
      "Necesitas una membresía activa para contratar almacenamiento.",
      403
    );

  }

  return resumen;

}

// ============================================================
// OBTENER URL DE RETORNO
// ============================================================

function obtenerBackUrlAlmacenamiento() {

  const base = String(

    process.env.ALMACENAMIENTO_BACK_URL ||

    process.env.FRONTEND_URL ||

    ""

  ).trim();

  if (!base) {

    throw generarError(
      "Falta configurar la URL de retorno.",
      500
    );

  }

  let url;

  try {

    url = new URL(base);

  } catch {

    throw generarError(
      "La URL de retorno no es válida.",
      500
    );

  }

  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password
  ) {

    throw generarError(
      "La URL de retorno debe utilizar HTTPS.",
      500
    );

  }

  url.searchParams.set(
    "almacenamiento",
    "retorno"
  );

  return url.toString();

}

// ============================================================
// OBTENER RESUMEN DE ALMACENAMIENTO
//
// GET /api/almacenamiento/resumen
// ============================================================

export async function obtenerResumenAlmacenamientoUsuario(
  req,
  res
) {

  try {

    const usuario =
      await obtenerContextoUsuario(req);

    const almacenamiento =
      await obtenerResumenAlmacenamiento(
        usuario.id_organizacion
      );

    return res.json({

      ok: true,

      almacenamiento,

      permisos: {

        puede_consultar: true,

        puede_contratar:
          puedeAdministrarAlmacenamiento(usuario) &&
          almacenamiento.suscripcion_activa,

        puede_administrar:
          puedeAdministrarAlmacenamiento(usuario)

      }

    });

  } catch (error) {

    return responderError(
      res,
      error,
      "obtener resumen"
    );

  }

}

// ============================================================
// OBTENER PAQUETES DISPONIBLES
//
// GET /api/almacenamiento/paquetes
// ============================================================

export async function obtenerPaquetesAlmacenamientoUsuario(
  req,
  res
) {

  try {

    const usuario =
      await obtenerContextoUsuario(req);

    const paquetes =
      await obtenerPaquetesAlmacenamiento();

    return res.json({

      ok: true,

      paquetes,

      puede_contratar:
        puedeAdministrarAlmacenamiento(usuario)

    });

  } catch (error) {

    return responderError(
      res,
      error,
      "obtener paquetes"
    );

  }

}

// ============================================================
// LISTAR AMPLIACIONES
//
// GET /api/almacenamiento/ampliaciones
// ============================================================

export async function listarAmpliacionesUsuario(
  req,
  res
) {

  try {

    const usuario =
      await obtenerContextoUsuario(req);

    validarPermisoAdministracion(usuario);

    const ampliaciones =
      await listarAmpliacionesAlmacenamiento(
        usuario.id_organizacion
      );

    return res.json({

      ok: true,

      ampliaciones

    });

  } catch (error) {

    return responderError(
      res,
      error,
      "listar ampliaciones"
    );

  }

}

// ============================================================
// CONTRATAR ALMACENAMIENTO
//
// POST /api/almacenamiento/comprar
//
// BODY:
// {
//   "paquete": "ALM_5GB"
// }
//
// NO activa almacenamiento.
// NO registra pagos aprobados.
// ============================================================

export async function contratarAlmacenamientoUsuario(
  req,
  res
) {

  let conexion = null;

  let transaccionActiva = false;

  let idAmpliacion = null;

  let referenciaExterna = null;

  try {

    // ========================================================
    // VALIDAR USUARIO Y PERMISOS
    // ========================================================

    const usuario =
      await obtenerContextoUsuario(req);

    validarPermisoAdministracion(usuario);

    await validarSuscripcionActiva(
      usuario.id_organizacion
    );

    // ========================================================
    // VALIDAR PAQUETE
    // ========================================================

    const codigo = String(
      req.body?.paquete || ""
    ).trim().toUpperCase();

    if (
      !codigo ||
      codigo.length > 50
    ) {

      throw generarError(
        "Selecciona un paquete de almacenamiento válido."
      );

    }

    // ========================================================
    // VALIDAR CORREO Y URL
    // ========================================================

    const correo = String(
      usuario.correo || ""
    ).trim().toLowerCase();

    if (
      !correo ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correo)
    ) {

      throw generarError(
        "Tu cuenta no tiene un correo válido."
      );

    }

    const backUrl =
      obtenerBackUrlAlmacenamiento();

    // ========================================================
    // INICIAR TRANSACCIÓN
    // ========================================================

    conexion =
      await pool.getConnection();

    await conexion.beginTransaction();

    transaccionActiva = true;

    // ========================================================
    // BLOQUEAR ORGANIZACIÓN
    //
    // Evita solicitudes simultáneas duplicadas.
    // ========================================================

    const [organizaciones] =
      await conexion.query(

        `
          SELECT id_organizacion
          FROM organizaciones
          WHERE id_organizacion = ?
            AND estado = 'activa'
          FOR UPDATE
        `,

        [usuario.id_organizacion]

      );

    if (!organizaciones.length) {

      throw generarError(
        "La organización no se encuentra activa.",
        403
      );

    }

    // ========================================================
    // CONSULTAR PAQUETE REAL
    //
    // El precio viene exclusivamente de la BD.
    // ========================================================

    const [paquetes] =
      await conexion.query(

        `
          SELECT
            id_paquete,
            nombre,
            codigo,
            almacenamiento_mb,
            precio_mensual

          FROM paquetes_almacenamiento

          WHERE codigo = ?
            AND activo = 1

          LIMIT 1
        `,

        [codigo]

      );

    const paquete = paquetes[0];

    if (!paquete) {

      throw generarError(
        "El paquete seleccionado no está disponible.",
        404
      );

    }

    const capacidad = Number(
      paquete.almacenamiento_mb
    );

    const precio = Number(
      paquete.precio_mensual
    );

    if (
      !Number.isSafeInteger(capacidad) ||
      capacidad <= 0 ||
      !Number.isFinite(precio) ||
      precio <= 0
    ) {

      throw generarError(
        "El paquete tiene una configuración inválida.",
        409
      );

    }

    // ========================================================
    // VERIFICAR CONTRATACIONES PENDIENTES
    // ========================================================

    const [pendientes] =
      await conexion.query(

        `
          SELECT
            id_ampliacion,
            referencia_suscripcion

          FROM ampliaciones_almacenamiento

          WHERE id_organizacion = ?
            AND id_paquete = ?
            AND estado = 'pendiente'
            AND origen = 'compra'

          ORDER BY id_ampliacion DESC

          LIMIT 1
        `,

        [
          usuario.id_organizacion,
          paquete.id_paquete
        ]

      );

    if (pendientes.length) {

      throw generarError(
        "Ya tienes una contratación pendiente para este paquete. Debe revisarse antes de generar otra.",
        409
      );

    }

    // ========================================================
    // GENERAR REFERENCIA ÚNICA
    // ========================================================

    referenciaExterna =

      `MSALM-${usuario.id_organizacion}-` +

      crypto.randomUUID();

    // ========================================================
    // REGISTRAR AMPLIACIÓN PENDIENTE
    // ========================================================

    const [resultado] =
      await conexion.query(

        `
          INSERT INTO ampliaciones_almacenamiento (

            id_organizacion,
            id_paquete,
            id_usuario_compra,
            almacenamiento_mb,
            precio_mensual,
            estado,
            origen,
            proveedor_pago,
            referencia_externa,
            renovacion_automatica,
            motivo

          )

          VALUES (
            ?, ?, ?, ?, ?,
            'pendiente',
            'compra',
            'mercadopago',
            ?,
            0,
            'Contratación mensual de almacenamiento'
          )
        `,

        [

          usuario.id_organizacion,

          paquete.id_paquete,

          usuario.id_usuario,

          capacidad,

          precio,

          referenciaExterna

        ]

      );

    idAmpliacion = resultado.insertId;

    await conexion.commit();

    transaccionActiva = false;

    conexion.release();

    conexion = null;

    // ========================================================
    // CREAR SUSCRIPCIÓN EN MERCADO PAGO
    //
    // Se realiza fuera de la transacción SQL.
    // ========================================================

    const suscripcion =
      await crearSuscripcionAlmacenamiento({

        codigoPaquete:
          paquete.codigo,

        nombrePaquete:
          paquete.nombre,

        almacenamientoMb:
          capacidad,

        precioMxn:
          precio,

        externalReference:
          referenciaExterna,

        payerEmail:
          correo,

        backUrl

      });

    // ========================================================
    // VERIFICAR REFERENCIA
    // ========================================================

    if (
      suscripcion.external_reference !==
      referenciaExterna
    ) {

      throw generarError(
        "La referencia de Mercado Pago no coincide.",
        502
      );

    }

    // ========================================================
    // GUARDAR PREAPPROVAL
    //
    // La ampliación continúa pendiente.
    // ========================================================

    const [actualizacion] =
      await pool.query(

        `
          UPDATE ampliaciones_almacenamiento

          SET
            referencia_suscripcion = ?

          WHERE id_ampliacion = ?
            AND id_organizacion = ?
            AND estado = 'pendiente'
            AND referencia_externa = ?
        `,

        [

          suscripcion.preapproval_id,

          idAmpliacion,

          usuario.id_organizacion,

          referenciaExterna

        ]

      );

    if (actualizacion.affectedRows !== 1) {

      throw generarError(
        "No fue posible asociar la suscripción.",
        502
      );

    }

    // ========================================================
    // RESPUESTA AL FRONTEND
    // ========================================================

    return res.status(201).json({

      ok: true,

      mensaje:
        "Contratación de almacenamiento generada.",

      id_ampliacion:
        idAmpliacion,

      estado:
        "pendiente",

      referencia_externa:
        referenciaExterna,

      preapproval_id:
        suscripcion.preapproval_id,

      init_point:
        suscripcion.init_point,

      paquete: {

        id_paquete:
          paquete.id_paquete,

        codigo:
          paquete.codigo,

        nombre:
          paquete.nombre,

        almacenamiento_mb:
          capacidad,

        almacenamiento_gb:
          capacidad / 1024,

        precio_mensual:
          precio,

        moneda:
          "MXN",

        periodicidad:
          "mensual"

      }

    });

  } catch (error) {

    if (
      conexion &&
      transaccionActiva
    ) {

      await conexion.rollback();

    }

    if (idAmpliacion) {

      console.error(
        "Contratación de almacenamiento pendiente de revisión:",
        {

          id_ampliacion:
            idAmpliacion,

          referencia_externa:
            referenciaExterna

        }
      );

    }

    // No cancelar automáticamente el registro.
    //
    // Si hubo un timeout, Mercado Pago podría
    // haber creado la suscripción.
    //
    // Debemos reconciliarla antes de permitir
    // una nueva contratación.

    return responderError(
      res,
      error,
      "contratar almacenamiento"
    );

  } finally {

    if (conexion) {

      conexion.release();

    }

  }

}

// ============================================================
// CANCELAR RENOVACIÓN AUTOMÁTICA
//
// POST /api/almacenamiento/ampliaciones/:id/cancelar
//
// Conserva la capacidad durante el periodo pagado.
// ============================================================

export async function cancelarRenovacionAlmacenamientoUsuario(
  req,
  res
) {

  try {

    const usuario =
      await obtenerContextoUsuario(req);

    validarPermisoAdministracion(usuario);

    const idAmpliacion = String(
      req.params.id || ""
    ).trim();

    if (
      !/^[1-9]\d{0,19}$/.test(idAmpliacion)
    ) {

      throw generarError(
        "La ampliación no es válida."
      );

    }

    // ========================================================
    // CONSULTAR AMPLIACIÓN PROPIA
    // ========================================================

    const [rows] = await pool.query(

      `
        SELECT
          id_ampliacion,
          id_organizacion,
          estado,
          origen,
          proveedor_pago,
          referencia_suscripcion,
          referencia_externa,
          renovacion_automatica,
          fecha_vencimiento

        FROM ampliaciones_almacenamiento

        WHERE id_ampliacion = ?
          AND id_organizacion = ?

        LIMIT 1
      `,

      [

        idAmpliacion,

        usuario.id_organizacion

      ]

    );

    const ampliacion = rows[0];

    if (!ampliacion) {

      throw generarError(
        "Ampliación no encontrada.",
        404
      );

    }

    if (
      ampliacion.origen !== "compra" ||
      ampliacion.proveedor_pago !== "mercadopago"
    ) {

      throw generarError(
        "Esta ampliación no corresponde a una suscripción de pago.",
        409
      );

    }

    if (
      !ampliacion.referencia_suscripcion
    ) {

      throw generarError(
        "La suscripción requiere revisión antes de cancelarse.",
        409
      );

    }

    // ========================================================
    // VERIFICAR SUSCRIPCIÓN EN MERCADO PAGO
    // ========================================================

    let suscripcion =
      await obtenerSuscripcionAlmacenamiento(
        ampliacion.referencia_suscripcion
      );

    if (
      String(suscripcion.id) !==
        String(ampliacion.referencia_suscripcion) ||

      suscripcion.external_reference !==
        ampliacion.referencia_externa
    ) {

      throw generarError(
        "La suscripción no coincide con la ampliación.",
        409
      );

    }

    // ========================================================
    // CANCELAR COBROS FUTUROS
    // ========================================================

    if (suscripcion.status !== "cancelled") {

      await cancelarSuscripcionAlmacenamiento(
        ampliacion.referencia_suscripcion
      );

      suscripcion =
        await obtenerSuscripcionAlmacenamiento(
          ampliacion.referencia_suscripcion
        );

    }

    if (
      suscripcion.status !== "cancelled"
    ) {

      throw generarError(
        "Mercado Pago todavía no confirma la cancelación.",
        502
      );

    }

    // ========================================================
    // DESACTIVAR RENOVACIÓN AUTOMÁTICA
    //
    // NO cambiar fecha_vencimiento.
    // NO eliminar archivos.
    // NO cancelar el periodo pagado.
    //
    // El webhook y la reconciliación deberán
    // resolver los pagos pendientes.
    // ========================================================

    await pool.query(

      `
        UPDATE ampliaciones_almacenamiento

        SET
          renovacion_automatica = 0,

          proxima_renovacion = NULL,

          fecha_cancelacion = COALESCE(
            fecha_cancelacion,
            NOW()
          )

        WHERE id_ampliacion = ?
          AND id_organizacion = ?
          AND referencia_suscripcion = ?
      `,

      [

        idAmpliacion,

        usuario.id_organizacion,

        ampliacion.referencia_suscripcion

      ]

    );

    return res.json({

      ok: true,

      mensaje:
        "Renovación automática cancelada. El periodo pagado conservará su vigencia.",

      id_ampliacion:
        idAmpliacion,

      renovacion_automatica:
        false,

      fecha_vencimiento:
        ampliacion.fecha_vencimiento

    });

  } catch (error) {

    return responderError(
      res,
      error,
      "cancelar renovación"
    );

  }

}

// ============================================================
// FIN DEL CONTROLADOR
// ============================================================