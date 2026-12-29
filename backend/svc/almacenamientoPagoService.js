// ============================================================
// backend/svc/almacenamientoPagoService.js
// ============================================================

import pool from "../config/database.js";

import {
  obtenerSuscripcionAlmacenamiento,
  obtenerCobroAlmacenamiento,
  obtenerPagoAlmacenamiento,
  buscarCobroPorPagoAlmacenamiento
} from "./almacenamientoMercadoPagoService.js";

// ============================================================
// CONSTANTES
// ============================================================

const PROVEEDOR = "mercadopago";
const MONEDA = "MXN";

const ZONA_HORARIA_ALMACENAMIENTO =
  process.env.ALMACENAMIENTO_TIMEZONE ||
  "America/Mexico_City";

// ============================================================
// HELPERS
// ============================================================

function texto(valor) {
  return String(valor ?? "").trim();
}

function estadoNormalizado(valor) {
  return texto(valor).toLowerCase();
}

function generarError(mensaje, status = 500) {

  const error = new Error(mensaje);

  error.status = status;

  return error;

}

function esReferenciaAlmacenamiento(valor) {

  return /^MSALM-[A-Za-z0-9_-]+$/.test(
    texto(valor)
  );

}

function validarIdentificador(valor) {

  const id = texto(valor);

  if (
    !id ||
    id.length > 150 ||
    !/^[A-Za-z0-9_-]+$/.test(id)
  ) {

    throw generarError(
      "Identificador de Mercado Pago inválido.",
      400
    );

  }

  return id;

}

function centavos(valor) {

  if (
    valor === null ||
    valor === undefined ||
    texto(valor) === ""
  ) {

    throw generarError(
      "Monto no informado."
    );

  }

  const numero = Number(valor);

  if (
    !Number.isFinite(numero) ||
    numero < 0
  ) {

    throw generarError(
      "Monto inválido."
    );

  }

  return Math.round(numero * 100);

}

// ============================================================
// CONVERTIR FECHAS A DATETIME LOCAL
// ============================================================
//
// Las fechas de Mercado Pago se convierten a la zona horaria
// utilizada por MariaDB.
//
// Zona predeterminada: America/Mexico_City
//
// ============================================================

function fechaSQL(valor) {

  if (!valor) {
    return null;
  }

  const fecha = new Date(valor);

  if (!Number.isFinite(fecha.getTime())) {

    throw generarError(
      "Fecha de Mercado Pago inválida."
    );

  }

  const formato = new Intl.DateTimeFormat(
    "en-CA",
    {
      timeZone: ZONA_HORARIA_ALMACENAMIENTO,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23"
    }
  );

  const partes = Object.fromEntries(

    formato
      .formatToParts(fecha)
      .map(parte => [
        parte.type,
        parte.value
      ])

  );

  return (
    `${partes.year}-${partes.month}-${partes.day} ` +
    `${partes.hour}:${partes.minute}:${partes.second}`
  );

}

// ============================================================
// CONVERTIR ESTADO DE PAGO
// ============================================================

function convertirEstadoPago(status) {

  const estados = {

    approved: "aprobado",

    pending: "pendiente",

    authorized: "pendiente",

    in_process: "pendiente",

    in_mediation: "pendiente",

    rejected: "rechazado",

    cancelled: "cancelado",

    refunded: "reembolsado",

    charged_back: "contracargo"

  };

  return estados[
    estadoNormalizado(status)
  ] || null;

}

// ============================================================
// BUSCAR AMPLIACIÓN
// ============================================================

async function buscarAmpliacion(
  externalReference,
  conexion = pool
) {

  const referencia = texto(
    externalReference
  );

  if (!esReferenciaAlmacenamiento(referencia)) {
    return null;
  }

  const [rows] = await conexion.query(

    `
      SELECT *
      FROM ampliaciones_almacenamiento
      WHERE referencia_externa = ?
        AND origen = 'compra'
        AND proveedor_pago = ?
      LIMIT 1
    `,

    [
      referencia,
      PROVEEDOR
    ]

  );

  return rows[0] || null;

}

// ============================================================
// VALIDAR SUSCRIPCIÓN
// ============================================================

function validarSuscripcion(
  suscripcion,
  ampliacion
) {

  const id = validarIdentificador(
    suscripcion?.id
  );

  if (
    texto(suscripcion?.external_reference) !==
    texto(ampliacion.referencia_externa)
  ) {

    throw generarError(
      "La referencia de suscripción no coincide."
    );

  }

  if (
    ampliacion.referencia_suscripcion &&
    texto(ampliacion.referencia_suscripcion) !== id
  ) {

    throw generarError(
      "La suscripción no corresponde a la ampliación."
    );

  }

  const recurrente =
    suscripcion.auto_recurring;

  if (
    !recurrente ||
    Number(recurrente.frequency) !== 1 ||
    recurrente.frequency_type !== "months"
  ) {

    throw generarError(
      "La periodicidad de la suscripción no es válida."
    );

  }

  if (
    texto(recurrente.currency_id) !== MONEDA
  ) {

    throw generarError(
      "Moneda de suscripción incorrecta."
    );

  }

  if (
    centavos(recurrente.transaction_amount) !==
    centavos(ampliacion.precio_mensual)
  ) {

    throw generarError(
      "El precio de la suscripción no coincide."
    );

  }

  return id;

}

// ============================================================
// BLOQUEAR ORGANIZACIÓN Y AMPLIACIÓN
// ============================================================

async function bloquearAmpliacion(
  conexion,
  ampliacion
) {

  const [organizaciones] =
    await conexion.query(

      `
        SELECT id_organizacion
        FROM organizaciones
        WHERE id_organizacion = ?
        FOR UPDATE
      `,

      [
        ampliacion.id_organizacion
      ]

    );

  if (!organizaciones.length) {

    throw generarError(
      "Organización no encontrada."
    );

  }

  const [rows] = await conexion.query(

    `
      SELECT *
      FROM ampliaciones_almacenamiento
      WHERE id_ampliacion = ?
        AND id_organizacion = ?
        AND origen = 'compra'
        AND proveedor_pago = ?
      FOR UPDATE
    `,

    [
      ampliacion.id_ampliacion,
      ampliacion.id_organizacion,
      PROVEEDOR
    ]

  );

  if (!rows.length) {

    throw generarError(
      "Ampliación no encontrada."
    );

  }

  return rows[0];

}

// ============================================================
// SINCRONIZAR ESTADO DE SUSCRIPCIÓN
// ============================================================
//
// Una suscripción autorizada NO significa que ya fue pagada.
//
// ============================================================

export async function procesarSuscripcionAlmacenamiento(
  preapprovalId
) {

  const id = validarIdentificador(
    preapprovalId
  );

  const suscripcion =
    await obtenerSuscripcionAlmacenamiento(id);

  if (texto(suscripcion.id) !== id) {

    throw generarError(
      "Identificador de suscripción incorrecto."
    );

  }

  const referencia = texto(
    suscripcion.external_reference
  );

  if (!esReferenciaAlmacenamiento(referencia)) {

    return {
      procesado: false,
      motivo: "NO_ES_ALMACENAMIENTO"
    };

  }

  const ampliacion =
    await buscarAmpliacion(referencia);

  if (!ampliacion) {

    throw generarError(
      "No se encontró la ampliación correspondiente."
    );

  }

  validarSuscripcion(
    suscripcion,
    ampliacion
  );

  const status = estadoNormalizado(
    suscripcion.status
  );

  if (
    ![
      "pending",
      "authorized",
      "paused",
      "cancelled"
    ].includes(status)
  ) {

    throw generarError(
      "Estado de suscripción desconocido."
    );

  }

  const conexion =
    await pool.getConnection();

  try {

    await conexion.beginTransaction();

    const actual =
      await bloquearAmpliacion(
        conexion,
        ampliacion
      );

    validarSuscripcion(
      suscripcion,
      actual
    );

    const cancelada =
      status === "cancelled";

    const renovacion =
      status === "authorized" &&
      !actual.fecha_cancelacion
        ? 1
        : 0;

    const proximaRenovacion =
      renovacion
        ? fechaSQL(
            suscripcion.next_payment_date
          )
        : null;

    await conexion.query(

      `
        UPDATE ampliaciones_almacenamiento

        SET referencia_suscripcion = ?,

            renovacion_automatica = ?,

            proxima_renovacion = ?,

            fecha_cancelacion = CASE

              WHEN ? = 1

              THEN COALESCE(
                fecha_cancelacion,
                NOW()
              )

              ELSE fecha_cancelacion

            END,

            estado = CASE

              WHEN ? = 1

                AND (
                  fecha_vencimiento IS NULL
                  OR fecha_vencimiento <= NOW()
                )

              THEN 'cancelada'

              ELSE estado

            END

        WHERE id_ampliacion = ?
      `,

      [
        id,
        renovacion,
        proximaRenovacion,
        cancelada ? 1 : 0,
        cancelada ? 1 : 0,
        actual.id_ampliacion
      ]

    );

    await conexion.commit();

    return {

      procesado: true,

      id_ampliacion:
        actual.id_ampliacion,

      estado_mercado_pago:
        status,

      renovacion_automatica:
        Boolean(renovacion)

    };

  } catch (error) {

    await conexion.rollback();

    throw error;

  } finally {

    conexion.release();

  }

}

// ============================================================
// VALIDAR PAGO Y COBRO RECURRENTE
// ============================================================

function validarPago(
  pago,
  cobro,
  suscripcion,
  ampliacion
) {

  const idPago = validarIdentificador(
    pago?.id
  );

  const idSuscripcion =
    validarSuscripcion(
      suscripcion,
      ampliacion
    );

  if (
    texto(cobro?.preapproval_id) !==
    idSuscripcion
  ) {

    throw generarError(
      "El cobro pertenece a otra suscripción."
    );

  }

  if (
    texto(cobro?.payment?.id) !== idPago
  ) {

    throw generarError(
      "El pago no corresponde al cobro recurrente."
    );

  }

  if (
    pago.external_reference &&
    texto(pago.external_reference) !==
      texto(ampliacion.referencia_externa)
  ) {

    throw generarError(
      "La referencia del pago no coincide."
    );

  }

  if (
    cobro.external_reference &&
    texto(cobro.external_reference) !==
      texto(ampliacion.referencia_externa)
  ) {

    throw generarError(
      "La referencia del cobro no coincide."
    );

  }

  if (
    texto(pago.currency_id) !== MONEDA
  ) {

    throw generarError(
      "La moneda del pago no es válida."
    );

  }

  if (
    centavos(pago.transaction_amount) !==
    centavos(ampliacion.precio_mensual)
  ) {

    throw generarError(
      "El monto del pago no coincide."
    );

  }

  const vendedorSuscripcion = texto(
    suscripcion.collector_id
  );

  const vendedorPago = texto(
    pago.collector_id
  );

  if (
    !vendedorSuscripcion ||
    !vendedorPago ||
    vendedorSuscripcion !== vendedorPago
  ) {

    throw generarError(
      "No se pudo verificar el vendedor del pago."
    );

  }

  return idPago;

}

// ============================================================
// RECALCULAR VIGENCIA
// ============================================================
//
// Solamente se consideran periodos aprobados y vigentes.
//
// No se eliminan archivos.
//
// ============================================================

async function recalcularVigencia(
  conexion,
  idAmpliacion
) {

  const [rows] = await conexion.query(

    `
      SELECT

        MIN(periodo_inicio) AS fecha_inicio,

        MAX(periodo_fin) AS fecha_vencimiento

      FROM pagos_almacenamiento

      WHERE id_ampliacion = ?

        AND estado = 'aprobado'

        AND fecha_aplicacion IS NOT NULL

        AND periodo_inicio <= NOW()

        AND periodo_fin > NOW()
    `,

    [
      idAmpliacion
    ]

  );

  const periodo = rows[0];

  await conexion.query(

    `
      UPDATE ampliaciones_almacenamiento

      SET

        fecha_inicio = COALESCE(
          ?,
          fecha_inicio
        ),

        fecha_vencimiento = COALESCE(
          ?,
          fecha_vencimiento
        ),

        estado = CASE

          WHEN ? IS NOT NULL
          THEN 'activa'

          WHEN fecha_cancelacion IS NOT NULL
          THEN 'cancelada'

          WHEN fecha_inicio IS NOT NULL
          THEN 'vencida'

          ELSE 'pendiente'

        END

      WHERE id_ampliacion = ?
    `,

    [

      periodo.fecha_inicio,

      periodo.fecha_vencimiento,

      periodo.fecha_vencimiento,

      idAmpliacion

    ]

  );

}

// ============================================================
// REGISTRAR Y APLICAR PAGO
// ============================================================

async function aplicarPagoAlmacenamiento({

  pago,

  cobro,

  suscripcion,

  ampliacion

}) {

  const idPago = validarPago(

    pago,

    cobro,

    suscripcion,

    ampliacion

  );

  const estado = convertirEstadoPago(
    pago.status
  );

  if (!estado) {

    throw generarError(
      "Estado de pago desconocido."
    );

  }

  const referenciaPago =
    `MSALM-PAGO-${idPago}`;

  const conexion =
    await pool.getConnection();

  try {

    await conexion.beginTransaction();

    const actual =
      await bloquearAmpliacion(

        conexion,

        ampliacion

      );

    validarPago(

      pago,

      cobro,

      suscripcion,

      actual

    );

    // ========================================================
    // BUSCAR PAGO EXISTENTE
    // ========================================================

    const [pagos] =
      await conexion.query(

        `
          SELECT *

          FROM pagos_almacenamiento

          WHERE proveedor_pago = ?

            AND referencia_pago = ?

          FOR UPDATE
        `,

        [

          PROVEEDOR,

          idPago

        ]

      );

    const existente =
      pagos[0] || null;

    if (
      existente &&
      texto(existente.id_ampliacion) !==
        texto(actual.id_ampliacion)
    ) {

      throw generarError(
        "El pago ya pertenece a otra ampliación."
      );

    }

    // ========================================================
    // EVITAR REAPLICAR UN PAGO APROBADO
    // ========================================================

    if (

      existente?.fecha_aplicacion &&

      existente.estado === "aprobado" &&

      estado === "aprobado"

    ) {

      await conexion.commit();

      return {

        procesado: true,

        ya_aplicado: true,

        id_ampliacion:
          actual.id_ampliacion,

        id_pago:
          existente.id_pago

      };

    }

    // ========================================================
    // PROTEGER ESTADOS TERMINALES
    // ========================================================

    if (

      existente &&

      [
        "reembolsado",
        "contracargo"
      ].includes(existente.estado) &&

      estado === "aprobado"

    ) {

      throw generarError(
        "El pago requiere conciliación antes de reactivarse."
      );

    }

    // ========================================================
    // NO DEGRADAR PAGOS APROBADOS A PENDIENTES
    // ========================================================

    if (

      existente?.fecha_aplicacion &&

      [
        "pendiente",
        "rechazado"
      ].includes(estado)

    ) {

      throw generarError(
        "Cambio de estado requiere conciliación."
      );

    }

    // ========================================================
    // DETERMINAR TIPO DE PAGO
    // ========================================================

    const [anteriores] =
      await conexion.query(

        `
          SELECT COUNT(*) AS total

          FROM pagos_almacenamiento

          WHERE id_ampliacion = ?

            AND fecha_aplicacion IS NOT NULL
        `,

        [
          actual.id_ampliacion
        ]

      );

    const tipoPago =

      existente?.tipo_pago ||

      (

        Number(anteriores[0].total) > 0

          ? "renovacion"

          : "contratacion"

      );

    // ========================================================
    // DETERMINAR FECHA DE PAGO
    // ========================================================

    const fechaPago = fechaSQL(

      pago.date_approved || null

    );

    const detalleEstado = texto(

      pago.status_detail

    ).slice(0, 150);

    // ========================================================
    // REGISTRAR PAGO
    // ========================================================

    let idRegistro;

    if (existente) {

      idRegistro =
        existente.id_pago;

      await conexion.query(

        `
          UPDATE pagos_almacenamiento

          SET estado = ?,

              fecha_pago = COALESCE(
                ?,
                fecha_pago
              ),

              detalle_estado = ?

          WHERE id_pago = ?
        `,

        [

          estado,

          fechaPago,

          detalleEstado,

          idRegistro

        ]

      );

    } else {

      const [resultado] =
        await conexion.query(

          `
            INSERT INTO pagos_almacenamiento (

              id_ampliacion,

              monto_mxn,

              moneda,

              proveedor_pago,

              referencia_pago,

              referencia_externa,

              tipo_pago,

              estado,

              fecha_pago,

              detalle_estado

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `,

          [

            actual.id_ampliacion,

            Number(pago.transaction_amount),

            MONEDA,

            PROVEEDOR,

            idPago,

            referenciaPago,

            tipoPago,

            estado,

            fechaPago,

            detalleEstado

          ]

        );

      idRegistro =
        resultado.insertId;

    }

    // ========================================================
    // VINCULAR SUSCRIPCIÓN
    // ========================================================

    await conexion.query(

      `
        UPDATE ampliaciones_almacenamiento

        SET referencia_suscripcion = ?

        WHERE id_ampliacion = ?
      `,

      [

        texto(suscripcion.id),

        actual.id_ampliacion

      ]

    );

    // ========================================================
    // APLICAR PAGO APROBADO
    // ========================================================

    if (

      estado === "aprobado" &&

      !existente?.fecha_aplicacion

    ) {

      if (!fechaPago) {

        throw generarError(
          "El pago aprobado no tiene fecha de aprobación."
        );

      }

      // El periodo se calcula desde la fecha programada
      // del cobro recurrente, no desde la llegada del webhook.

      const periodoInicio = fechaSQL(

        cobro.debit_date

      );

      if (!periodoInicio) {

        throw generarError(
          "No se pudo determinar el periodo del cobro."
        );

      }

      // ======================================================
      // EVITAR DOS COBROS APLICADOS AL MISMO PERIODO
      // ======================================================

      const [duplicados] =
        await conexion.query(

          `
            SELECT id_pago

            FROM pagos_almacenamiento

            WHERE id_ampliacion = ?

              AND id_pago <> ?

              AND estado = 'aprobado'

              AND fecha_aplicacion IS NOT NULL

              AND periodo_inicio = ?

            LIMIT 1

            FOR UPDATE
          `,

          [

            actual.id_ampliacion,

            idRegistro,

            periodoInicio

          ]

        );

      if (duplicados.length) {

        throw generarError(
          "Ya existe otro pago aplicado a este periodo."
        );

      }

      await conexion.query(

        `
          UPDATE pagos_almacenamiento

          SET

            periodo_inicio = ?,

            periodo_fin = DATE_ADD(
              ?,
              INTERVAL 1 MONTH
            ),

            fecha_aplicacion = NOW()

          WHERE id_pago = ?

            AND fecha_aplicacion IS NULL
        `,

        [

          periodoInicio,

          periodoInicio,

          idRegistro

        ]

      );

    }

    // ========================================================
    // RECALCULAR CAPACIDAD VIGENTE
    // ========================================================

    await recalcularVigencia(

      conexion,

      actual.id_ampliacion

    );

    await conexion.commit();

    console.log(

      "Pago de almacenamiento procesado:",

      {

        id_ampliacion:
          actual.id_ampliacion,

        id_pago:
          idRegistro,

        estado,

        tipo_pago:
          tipoPago

      }

    );

    return {

      procesado: true,

      id_ampliacion:
        actual.id_ampliacion,

      id_pago:
        idRegistro,

      estado,

      tipo_pago:
        tipoPago

    };

  } catch (error) {

    await conexion.rollback();

    throw error;

  } finally {

    conexion.release();

  }

}

// ============================================================
// PROCESAR COBRO RECURRENTE
// ============================================================
//
// Evento: subscription_authorized_payment
//
// ============================================================

export async function procesarCobroAlmacenamiento(
  authorizedPaymentId
) {

  const idCobro = validarIdentificador(
    authorizedPaymentId
  );

  const cobro =
    await obtenerCobroAlmacenamiento(
      idCobro
    );

  if (texto(cobro.id) !== idCobro) {

    throw generarError(
      "Identificador de cobro incorrecto."
    );

  }

  const preapprovalId =
    validarIdentificador(
      cobro.preapproval_id
    );

  const suscripcion =
    await obtenerSuscripcionAlmacenamiento(
      preapprovalId
    );

  if (texto(suscripcion.id) !== preapprovalId) {

    throw generarError(
      "Identificador de suscripción incorrecto."
    );

  }

  const referencia = texto(
    suscripcion.external_reference
  );

  if (!esReferenciaAlmacenamiento(referencia)) {

    return {

      procesado: false,

      motivo: "NO_ES_ALMACENAMIENTO"

    };

  }

  const ampliacion =
    await buscarAmpliacion(
      referencia
    );

  if (!ampliacion) {

    throw generarError(
      "Ampliación de almacenamiento no encontrada."
    );

  }

  validarSuscripcion(

    suscripcion,

    ampliacion

  );

  // ==========================================================
  // COBRO SIN PAGO ASOCIADO
  // ==========================================================

  if (!cobro?.payment?.id) {

    return {

      procesado: true,

      pendiente: true,

      motivo: "COBRO_SIN_PAGO_ASOCIADO",

      id_ampliacion:
        ampliacion.id_ampliacion

    };

  }

  const idPago = validarIdentificador(
    cobro.payment.id
  );

  const pago =
    await obtenerPagoAlmacenamiento(
      idPago
    );

  if (texto(pago.id) !== idPago) {

    throw generarError(
      "Identificador de pago incorrecto."
    );

  }

  return aplicarPagoAlmacenamiento({

    pago,

    cobro,

    suscripcion,

    ampliacion

  });

}

// ============================================================
// PROCESAR NOTIFICACIÓN DIRECTA DE PAGO
// ============================================================
//
// Evento: payment
//
// ============================================================

export async function procesarPagoDirectoAlmacenamiento(
  paymentId
) {

  const idPago =
    validarIdentificador(
      paymentId
    );

  const pago =
    await obtenerPagoAlmacenamiento(
      idPago
    );

  if (texto(pago.id) !== idPago) {

    throw generarError(
      "Identificador de pago incorrecto."
    );

  }

  let referencia = texto(
    pago.external_reference
  );

  // ==========================================================
  // BUSCAR PAGO PREVIAMENTE REGISTRADO
  // ==========================================================

  if (!esReferenciaAlmacenamiento(referencia)) {

    const [rows] =
      await pool.query(

        `
          SELECT

            a.referencia_externa

          FROM pagos_almacenamiento p

          INNER JOIN ampliaciones_almacenamiento a

            ON a.id_ampliacion = p.id_ampliacion

          WHERE p.proveedor_pago = ?

            AND p.referencia_pago = ?

          LIMIT 1
        `,

        [

          PROVEEDOR,

          idPago

        ]

      );

    referencia = texto(

      rows[0]?.referencia_externa

    );

  }

  if (!esReferenciaAlmacenamiento(referencia)) {

    return {

      procesado: false,

      motivo: "NO_ES_ALMACENAMIENTO"

    };

  }

  const ampliacion =
    await buscarAmpliacion(
      referencia
    );

  if (!ampliacion) {

    throw generarError(
      "Ampliación de almacenamiento no encontrada."
    );

  }

  if (!ampliacion.referencia_suscripcion) {

    throw generarError(
      "La ampliación aún no tiene suscripción vinculada.",
      503
    );

  }

  const suscripcion =
    await obtenerSuscripcionAlmacenamiento(

      ampliacion.referencia_suscripcion

    );

  const cobro =
    await buscarCobroPorPagoAlmacenamiento(

      ampliacion.referencia_suscripcion,

      idPago

    );

  if (!cobro) {

    throw generarError(
      "El cobro recurrente aún no está disponible.",
      503
    );

  }

  return aplicarPagoAlmacenamiento({

    pago,

    cobro,

    suscripcion,

    ampliacion

  });

}

// ============================================================
// ACTUALIZAR AMPLIACIONES VENCIDAS
// ============================================================
//
// No elimina archivos.
// No elimina pagos.
// No elimina ampliaciones.
//
// ============================================================

export async function actualizarVencimientosAlmacenamiento() {

  const [resultado] =
    await pool.query(

      `
        UPDATE ampliaciones_almacenamiento

        SET estado = CASE

          WHEN fecha_cancelacion IS NOT NULL

          THEN 'cancelada'

          ELSE 'vencida'

        END

        WHERE estado = 'activa'

          AND fecha_vencimiento IS NOT NULL

          AND fecha_vencimiento <= NOW()
      `

    );

  return {

    ok: true,

    ampliaciones_actualizadas:

      resultado.affectedRows

  };

}

// ============================================================
// FIN DEL SERVICIO
// ============================================================