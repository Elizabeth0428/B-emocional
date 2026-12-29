// ============================================================
// backend/jobs/almacenamientoJob.js
// ============================================================

import pool from "../config/database.js";

import {
  actualizarVencimientosAlmacenamiento,
  procesarSuscripcionAlmacenamiento,
  procesarCobroAlmacenamiento
} from "../svc/almacenamientoPagoService.js";

import {
  listarCobrosAlmacenamiento
} from "../svc/almacenamientoMercadoPagoService.js";

// ============================================================
// CONFIGURACIÓN
// ============================================================

// Revisar cada 15 minutos.

const INTERVALO_REVISION =
  15 * 60 * 1000;

const LIMITE_COBROS = 15;

const MAX_PAGINAS_COBROS = 10;

let revisionEnProceso = false;

let intervaloRevision = null;

// ============================================================
// BUSCAR SUSCRIPCIONES PARA CONCILIAR
// ============================================================

async function obtenerSuscripcionesPendientes() {

  const [rows] = await pool.query(

    `
      SELECT

        id_ampliacion,

        id_organizacion,

        referencia_externa,

        referencia_suscripcion,

        estado,

        renovacion_automatica,

        fecha_vencimiento,

        fecha_cancelacion

      FROM ampliaciones_almacenamiento

      WHERE origen = 'compra'

        AND proveedor_pago = 'mercadopago'

        AND referencia_suscripcion IS NOT NULL

        AND referencia_suscripcion <> ''

        AND (

          estado IN (
            'pendiente',
            'activa',
            'vencida'
          )

          OR renovacion_automatica = 1

          OR fecha_vencimiento > NOW()

        )

      ORDER BY id_ampliacion ASC
    `

  );

  return rows;

}

// ============================================================
// BUSCAR CONTRATACIONES SIN SUSCRIPCIÓN VINCULADA
// ============================================================

async function obtenerContratacionesSinReferencia() {

  const [rows] = await pool.query(

    `
      SELECT

        id_ampliacion,

        id_organizacion,

        referencia_externa,

        creado_en

      FROM ampliaciones_almacenamiento

      WHERE origen = 'compra'

        AND proveedor_pago = 'mercadopago'

        AND estado = 'pendiente'

        AND (

          referencia_suscripcion IS NULL

          OR referencia_suscripcion = ''

        )

      ORDER BY id_ampliacion ASC
    `

  );

  return rows;

}

// ============================================================
// CONCILIAR COBROS DE UNA SUSCRIPCIÓN
// ============================================================

async function conciliarCobrosSuscripcion(
  preapprovalId
) {

  const resumen = {

    cobros_encontrados: 0,

    cobros_procesados: 0,

    cobros_pendientes: 0,

    cobros_ya_aplicados: 0,

    errores: 0,

    paginacion_incompleta: false

  };

  let offset = 0;

  const cobrosRevisados = new Set();

  for (

    let pagina = 0;

    pagina < MAX_PAGINAS_COBROS;

    pagina++

  ) {

    const respuesta =
      await listarCobrosAlmacenamiento(

        preapprovalId,

        {

          limit: LIMITE_COBROS,

          offset

        }

      );

    if (!Array.isArray(respuesta?.results)) {

      throw new Error(

        "Mercado Pago devolvió una lista de cobros inválida."

      );

    }

    const cobros = respuesta.results;

    if (!cobros.length) {

      return resumen;

    }

    // ========================================================
    // PROCESAR CADA COBRO
    // ========================================================

    for (const cobro of cobros) {

      const idCobro = String(

        cobro?.id || ""

      ).trim();

      if (!idCobro) {

        resumen.errores++;

        continue;

      }

      if (cobrosRevisados.has(idCobro)) {

        continue;

      }

      cobrosRevisados.add(idCobro);

      resumen.cobros_encontrados++;

      try {

        // ====================================================
        // VALIDAR SUSCRIPCIÓN DEL COBRO
        // ====================================================

        if (

          String(cobro.preapproval_id || "") !==
          String(preapprovalId)

        ) {

          throw new Error(

            "El cobro pertenece a otra suscripción."

          );

        }

        // ====================================================
        // CONSULTAR Y PROCESAR PAGO
        // ====================================================

        const resultado =
          await procesarCobroAlmacenamiento(

            idCobro

          );

        if (

          resultado?.motivo ===
          "COBRO_SIN_PAGO_ASOCIADO"

          || resultado?.pendiente

        ) {

          resumen.cobros_pendientes++;

          continue;

        }

        if (!resultado?.procesado) {

          resumen.errores++;

          continue;

        }

        if (resultado?.ya_aplicado) {

          resumen.cobros_ya_aplicados++;

          continue;

        }

        resumen.cobros_procesados++;

      } catch (error) {

        resumen.errores++;

        console.error(

          "❌ Error conciliando cobro de almacenamiento:",

          {

            id_cobro: idCobro,

            mensaje: error.message

          }

        );

      }

    }

    // ========================================================
    // PAGINACIÓN
    // ========================================================

    offset += cobros.length;

    const total = Number(

      respuesta?.paging?.total

    );

    if (

      Number.isFinite(total) &&

      offset >= total

    ) {

      return resumen;

    }

    if (cobros.length < LIMITE_COBROS) {

      return resumen;

    }

  }

  resumen.paginacion_incompleta = true;

  console.warn(

    "⚠️ Se alcanzó el límite de páginas de cobros:",

    preapprovalId

  );

  return resumen;

}

// ============================================================
// CONCILIAR SUSCRIPCIONES DE ALMACENAMIENTO
// ============================================================

export async function conciliarPagosAlmacenamiento() {

  const suscripciones =
    await obtenerSuscripcionesPendientes();

  const sinReferencia =
    await obtenerContratacionesSinReferencia();

  const resumen = {

    suscripciones_encontradas:
      suscripciones.length,

    suscripciones_sincronizadas: 0,

    suscripciones_sin_referencia:
      sinReferencia.length,

    cobros_encontrados: 0,

    cobros_procesados: 0,

    cobros_pendientes: 0,

    cobros_ya_aplicados: 0,

    paginaciones_incompletas: 0,

    errores: 0

  };

  // ==========================================================
  // ALERTAR CONTRATACIONES SIN REFERENCIA
  // ==========================================================

  if (sinReferencia.length > 0) {

    console.warn(

      "⚠️ Contrataciones de almacenamiento sin suscripción vinculada:",

      sinReferencia.map(registro => ({

        id_ampliacion:
          registro.id_ampliacion,

        id_organizacion:
          registro.id_organizacion

      }))

    );

  }

  // ==========================================================
  // REVISAR CADA SUSCRIPCIÓN
  // ==========================================================

  for (const registro of suscripciones) {

    const preapprovalId = String(

      registro.referencia_suscripcion || ""

    ).trim();

    if (!preapprovalId) {

      continue;

    }

    // ========================================================
    // SINCRONIZAR ESTADO DE SUSCRIPCIÓN
    // ========================================================

    try {

      const resultado =
        await procesarSuscripcionAlmacenamiento(

          preapprovalId

        );

      if (!resultado?.procesado) {

        throw new Error(

          "No se pudo verificar la suscripción de almacenamiento."

        );

      }

      resumen.suscripciones_sincronizadas++;

    } catch (error) {

      resumen.errores++;

      console.error(

        "❌ Error sincronizando suscripción de almacenamiento:",

        {

          id_ampliacion:
            registro.id_ampliacion,

          mensaje:
            error.message

        }

      );

      continue;

    }

    // ========================================================
    // RECUPERAR Y VERIFICAR COBROS
    // ========================================================

    try {

      const resultado =
        await conciliarCobrosSuscripcion(

          preapprovalId

        );

      resumen.cobros_encontrados +=

        resultado.cobros_encontrados;

      resumen.cobros_procesados +=

        resultado.cobros_procesados;

      resumen.cobros_pendientes +=

        resultado.cobros_pendientes;

      resumen.cobros_ya_aplicados +=

        resultado.cobros_ya_aplicados;

      resumen.errores +=

        resultado.errores;

      if (resultado.paginacion_incompleta) {

        resumen.paginaciones_incompletas++;

      }

    } catch (error) {

      resumen.errores++;

      console.error(

        "❌ Error recuperando cobros de almacenamiento:",

        {

          id_ampliacion:
            registro.id_ampliacion,

          mensaje:
            error.message

        }

      );

    }

  }

  return {

    success:

      resumen.errores === 0 &&

      resumen.suscripciones_sin_referencia === 0 &&

      resumen.paginaciones_incompletas === 0,

    ...resumen

  };

}

// ============================================================
// SINCRONIZAR PERIODOS PAGADOS
// ============================================================
//
// Solo activa periodos con pagos aprobados y vigentes.
//
// Se utiliza el mismo orden de bloqueo que el servicio
// de procesamiento de pagos:
// primero organización y después ampliación.
//
// ============================================================

async function sincronizarPeriodosPagados() {

  const [ampliaciones] = await pool.query(

    `
      SELECT

        id_ampliacion,

        id_organizacion

      FROM ampliaciones_almacenamiento

      WHERE origen = 'compra'

        AND proveedor_pago = 'mercadopago'

        AND (

          estado = 'activa'

          OR EXISTS (

            SELECT 1

            FROM pagos_almacenamiento p

            WHERE p.id_ampliacion =
                  ampliaciones_almacenamiento.id_ampliacion

              AND p.estado = 'aprobado'

              AND p.fecha_aplicacion IS NOT NULL

              AND p.periodo_inicio <= NOW()

              AND p.periodo_fin > NOW()

          )

        )

      ORDER BY id_ampliacion ASC
    `

  );

  let total = 0;

  for (const ampliacion of ampliaciones) {

    const conexion =
      await pool.getConnection();

    try {

      await conexion.beginTransaction();

      // ======================================================
      // BLOQUEAR ORGANIZACIÓN
      // ======================================================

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

        throw new Error(

          "Organización no encontrada."

        );

      }

      // ======================================================
      // BLOQUEAR AMPLIACIÓN
      // ======================================================

      const [rows] =
        await conexion.query(

          `
            SELECT id_ampliacion

            FROM ampliaciones_almacenamiento

            WHERE id_ampliacion = ?

              AND id_organizacion = ?

              AND origen = 'compra'

              AND proveedor_pago = 'mercadopago'

            FOR UPDATE
          `,

          [

            ampliacion.id_ampliacion,

            ampliacion.id_organizacion

          ]

        );

      if (!rows.length) {

        await conexion.rollback();

        continue;

      }

      // ======================================================
      // BUSCAR PERIODOS PAGADOS VIGENTES
      // ======================================================
      //
      // DATE_FORMAT evita convertir los DATETIME a objetos
      // Date de JavaScript al recuperar estas fechas.
      //
      // ======================================================

      const [periodos] =
        await conexion.query(

          `
            SELECT

              DATE_FORMAT(

                MIN(periodo_inicio),

                '%Y-%m-%d %H:%i:%s'

              ) AS inicio_vigente,

              DATE_FORMAT(

                MAX(periodo_fin),

                '%Y-%m-%d %H:%i:%s'

              ) AS fin_vigente

            FROM pagos_almacenamiento

            WHERE id_ampliacion = ?

              AND estado = 'aprobado'

              AND fecha_aplicacion IS NOT NULL

              AND periodo_inicio <= NOW()

              AND periodo_fin > NOW()
          `,

          [

            ampliacion.id_ampliacion

          ]

        );

      const periodo = periodos[0];

      // ======================================================
      // ACTUALIZAR VIGENCIA
      // ======================================================

      if (periodo?.fin_vigente) {

        const [resultado] =
          await conexion.query(

            `
              UPDATE ampliaciones_almacenamiento

              SET

                estado = 'activa',

                fecha_inicio = ?,

                fecha_vencimiento = ?

              WHERE id_ampliacion = ?

                AND (

                  estado <> 'activa'

                  OR NOT (
                    fecha_inicio <=> ?
                  )

                  OR NOT (
                    fecha_vencimiento <=> ?
                  )

                )
            `,

            [

              periodo.inicio_vigente,

              periodo.fin_vigente,

              ampliacion.id_ampliacion,

              periodo.inicio_vigente,

              periodo.fin_vigente

            ]

          );

        total += Number(

          resultado.affectedRows || 0

        );

      } else {

        // ====================================================
        // NO EXISTE UN PERIODO PAGADO VIGENTE
        // ====================================================

        const [resultado] =
          await conexion.query(

            `
              UPDATE ampliaciones_almacenamiento

              SET estado = CASE

                WHEN fecha_cancelacion IS NOT NULL

                THEN 'cancelada'

                ELSE 'vencida'

              END

              WHERE id_ampliacion = ?

                AND estado = 'activa'
            `,

            [

              ampliacion.id_ampliacion

            ]

          );

        total += Number(

          resultado.affectedRows || 0

        );

      }

      await conexion.commit();

    } catch (error) {

      await conexion.rollback();

      throw error;

    } finally {

      conexion.release();

    }

  }

  return total;

}

// ============================================================
// REVISIÓN GENERAL DE ALMACENAMIENTO
// ============================================================

export async function revisarAlmacenamiento() {

  if (revisionEnProceso) {

    return {

      success: true,

      omitida: true,

      motivo: "REVISION_EN_PROCESO"

    };

  }

  revisionEnProceso = true;

  try {

    // ========================================================
    // CONCILIAR MERCADO PAGO
    // ========================================================

    let conciliacion;

    try {

      conciliacion =
        await conciliarPagosAlmacenamiento();

    } catch (error) {

      conciliacion = {

        success: false,

        error: error.message

      };

      console.error(

        "❌ Error general de conciliación:",

        error.message

      );

    }

    // ========================================================
    // SINCRONIZAR PERIODOS REGISTRADOS EN MARIADB
    // ========================================================

    const periodosSincronizados =
      await sincronizarPeriodosPagados();

    // ========================================================
    // ACTUALIZAR VENCIMIENTOS
    // ========================================================

    const vencimientos =
      await actualizarVencimientosAlmacenamiento();

    const totalVencidas = Number(

      vencimientos?.ampliaciones_actualizadas || 0

    );

    const resultado = {

      success:
        conciliacion.success === true,

      conciliacion,

      periodos_sincronizados:
        periodosSincronizados,

      ampliaciones_vencidas:
        totalVencidas

    };

    console.log(

      "📦 Revisión automática de almacenamiento:",

      resultado

    );

    return resultado;

  } catch (error) {

    console.error(

      "❌ Error revisando almacenamiento:",

      error.message

    );

    return {

      success: false,

      error: error.message

    };

  } finally {

    revisionEnProceso = false;

  }

}

// ============================================================
// INICIAR REVISIÓN AUTOMÁTICA
// ============================================================

export function iniciarRevisionAlmacenamiento() {

  if (intervaloRevision) {

    return intervaloRevision;

  }

  console.log(

    "✅ Revisión automática de almacenamiento iniciada (cada 15 minutos)"

  );

  // ==========================================================
  // PRIMERA REVISIÓN AL INICIAR EL SERVIDOR
  // ==========================================================

  revisarAlmacenamiento()

    .catch(error => {

      console.error(

        "❌ Error en revisión inicial de almacenamiento:",

        error.message

      );

    });

  // ==========================================================
  // REVISIÓN PERIÓDICA
  // ==========================================================

  intervaloRevision = setInterval(

    () => {

      revisarAlmacenamiento()

        .catch(error => {

          console.error(

            "❌ Error en revisión periódica de almacenamiento:",

            error.message

          );

        });

    },

    INTERVALO_REVISION

  );

  // ==========================================================
  // NO MANTENER NODE ABIERTO SOLO POR EL INTERVALO
  // ==========================================================

  if (

    typeof intervaloRevision.unref === "function"

  ) {

    intervaloRevision.unref();

  }

  return intervaloRevision;

}

// ============================================================
// DETENER REVISIÓN AUTOMÁTICA
// ============================================================

export function detenerRevisionAlmacenamiento() {

  if (intervaloRevision) {

    clearInterval(intervaloRevision);

    intervaloRevision = null;

    console.log(

      "📦 Revisión automática de almacenamiento detenida"

    );

  }

}

// ============================================================
// FIN DEL JOB
// ============================================================