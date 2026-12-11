// ==================================================
// backend/controllers/consumoController.js
// ==================================================

import pool from "../config/database.js";

import {

  obtenerResumenConsumo,

  registrarRecargaIA,

  listarRecargasIA,

  obtenerSaldoIA

} from "../svc/consumoService.js";


import {

  obtenerPaquetesRecargaIA,

  buscarPaqueteRecargaIA

} from "../config/recargasIA.js";


import {

  crearPreferenciaRecarga

} from "../svc/recargaMercadoPagoService.js";


// ==================================================
// AUXILIAR
// OBTENER CONTEXTO COMPLETO DEL USUARIO
// ==================================================

async function obtenerContextoUsuario(
  idUsuario
) {

  const [usuarios] =
    await pool.query(
      `
        SELECT

          u.id_usuario,

          u.nombre,

          u.correo,

          u.rol,

          u.area,

          u.tipo_admin,

          u.id_admin_padre,

          COALESCE(
            u.id_organizacion,
            padre.id_organizacion
          )
            AS id_organizacion,

          o.nombre
            AS organizacion_nombre,

          o.tipo
            AS organizacion_tipo,

          o.perfil_independiente,

          o.estado
            AS organizacion_estado

        FROM usuarios u

        LEFT JOIN usuarios padre
          ON padre.id_usuario =
             u.id_admin_padre

        LEFT JOIN organizaciones o
          ON o.id_organizacion =
             COALESCE(
               u.id_organizacion,
               padre.id_organizacion
             )

        WHERE
          u.id_usuario = ?

        LIMIT 1
      `,
      [
        Number(
          idUsuario
        )
      ]
    );


  if (
    !usuarios.length
  ) {

    return null;

  }


  return usuarios[0];

}


// ==================================================
// AUXILIAR
// OBTENER SOLO ORGANIZACIÓN DEL USUARIO
// ==================================================

async function obtenerOrganizacionUsuario(
  idUsuario
) {

  const usuario =
    await obtenerContextoUsuario(
      idUsuario
    );


  if (
    !usuario
  ) {

    return null;

  }


  return Number(
    usuario.id_organizacion
  ) || null;

}


// ==================================================
// OBTENER RESUMEN DE CONSUMO
//
// GET /api/consumo/resumen
// ==================================================

export async function obtenerResumenConsumoUsuario(
  req,
  res
) {

  try {

    // ==================================================
    // USUARIO AUTENTICADO
    // ==================================================

    const idUsuario =
      Number(
        req.user?.id_usuario
      ) || null;


    if (
      !idUsuario
    ) {

      return res
        .status(
          401
        )
        .json({

          success:
            false,

          message:
            "No se pudo identificar al usuario."

        });

    }


    // ==================================================
    // CONTEXTO DEL USUARIO
    // ==================================================

    const usuario =
      await obtenerContextoUsuario(
        idUsuario
      );


    if (
      !usuario
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "Usuario no encontrado."

        });

    }


    const idOrganizacion =
      Number(
        usuario.id_organizacion
      ) || null;


    if (
      !idOrganizacion
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "El usuario no tiene una organización asociada."

        });

    }


    // ==================================================
    // SUSCRIPCIÓN ACTIVA
    // ==================================================

    const [suscripciones] =
      await pool.query(
        `
          SELECT

            s.id_suscripcion,

            s.id_organizacion,

            s.id_plan,

            s.estado,

            s.fecha_inicio,

            s.fecha_fin,

            s.proxima_renovacion,

            s.licencias_totales,

            p.nombre
              AS plan_nombre,

            p.codigo
              AS plan_codigo,

            p.tipo
              AS plan_tipo,

            p.tokens_ia_mensuales,

            p.almacenamiento_mb

          FROM suscripciones s

          INNER JOIN planes p
            ON p.id_plan =
               s.id_plan

          WHERE
            s.id_organizacion = ?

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
        `,
        [
          idOrganizacion
        ]
      );


    if (
      !suscripciones.length
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "No se encontró una suscripción activa."

        });

    }


    const suscripcion =
      suscripciones[0];


    // ==================================================
    // CONSUMO REAL DEL USUARIO
    // ==================================================

    const consumo =
      await obtenerResumenConsumo(

        idOrganizacion,

        idUsuario

      );


    // ==================================================
    // ALMACENAMIENTO
    // ==================================================

    const limiteAlmacenamientoMb =
      Number(
        suscripcion
          .almacenamiento_mb ||
        0
      );


    const almacenamientoUsadoMb =
      Number(
        consumo
          ?.almacenamiento
          ?.mb_usados ||
        0
      );


    const almacenamientoDisponibleMb =
      Number(
        Math.max(

          limiteAlmacenamientoMb -
          almacenamientoUsadoMb,

          0

        ).toFixed(
          2
        )
      );


    const almacenamientoPorcentaje =
      limiteAlmacenamientoMb > 0

        ? Number(
            Math.min(
              (
                almacenamientoUsadoMb /
                limiteAlmacenamientoMb
              ) *
              100,

              100
            ).toFixed(
              1
            )
          )

        : 0;


    // ==================================================
    // SALDO IA
    // ==================================================

    const saldoIA =
      consumo?.saldo_ia ||
      {};


    const tokensPlanOrganizacion =
      Number(
        saldoIA
          ?.tokens_plan_organizacion ??
        suscripcion
          ?.tokens_ia_mensuales ??
        0
      );


    const licenciasTotales =
      Math.max(
        Number(
          suscripcion
            ?.licencias_totales ||
          1
        ),
        1
      );


    const tokensPlanMensuales =
      Number(
        saldoIA
          ?.tokens_plan_mensuales ||
        0
      );


    const tokensPlanConsumidos =
      Number(
        saldoIA
          ?.tokens_plan_consumidos ||
        0
      );


    const tokensPlanDisponibles =
      Number(
        saldoIA
          ?.tokens_plan_disponibles ||
        0
      );


    // ==================================================
    // RECARGAS
    // ==================================================

    const recargasActivas =
      Number(
        saldoIA
          ?.recargas_activas ||
        0
      );


    const tokensRecargaAsignados =
      Number(
        saldoIA
          ?.tokens_recarga_asignados ||
        0
      );


    const tokensRecargaConsumidos =
      Number(
        saldoIA
          ?.tokens_recarga_consumidos ||
        0
      );


    const tokensRecargaDisponibles =
      Number(
        saldoIA
          ?.tokens_recarga_disponibles ||
        0
      );


    // ==================================================
    // TOTAL
    // ==================================================

    const tokensTotalDisponibles =
      Number(
        saldoIA
          ?.tokens_total_disponibles ||
        (
          tokensPlanDisponibles +
          tokensRecargaDisponibles
        )
      );


    const iaPorcentaje =
      Number(
        saldoIA
          ?.porcentaje_plan_usado ||
        0
      );


    // ==================================================
    // CONSUMO DEL MES
    // ==================================================

    const tokensConsumidosMes =
      Number(
        consumo
          ?.ia
          ?.tokens_total ||
        0
      );


    const tokensRecargaConsumidosMes =
      Number(
        consumo
          ?.ia
          ?.tokens_recarga_consumidos ||
        0
      );


    const tokensSinSaldoMes =
      Number(
        consumo
          ?.ia
          ?.tokens_sin_saldo ||
        0
      );


    // ==================================================
    // RESPUESTA
    // ==================================================

    return res.json({

      success:
        true,


      usuario: {

        id_usuario:
          idUsuario,

        nombre:
          usuario.nombre,

        id_organizacion:
          idOrganizacion,

        organizacion:
          usuario.organizacion_nombre,

        tipo_organizacion:
          usuario.organizacion_tipo,

        perfil_independiente:
          usuario.perfil_independiente

      },


      plan: {

        id_plan:
          suscripcion.id_plan,

        id_suscripcion:
          suscripcion.id_suscripcion,

        nombre:
          suscripcion.plan_nombre,

        codigo:
          suscripcion.plan_codigo,

        tipo:
          suscripcion.plan_tipo,

        estado:
          suscripcion.estado,

        fecha_inicio:
          suscripcion.fecha_inicio,

        fecha_fin:
          suscripcion.fecha_fin,

        proxima_renovacion:
          suscripcion.proxima_renovacion,

        licencias_totales:
          licenciasTotales,

        tokens_organizacion:
          tokensPlanOrganizacion,

        tokens_por_licencia:
          tokensPlanMensuales

      },


      almacenamiento: {

        archivos:
          Number(
            consumo
              ?.almacenamiento
              ?.archivos ||
            0
          ),

        limite_mb:
          limiteAlmacenamientoMb,

        usado_mb:
          almacenamientoUsadoMb,

        disponible_mb:
          almacenamientoDisponibleMb,

        porcentaje:
          almacenamientoPorcentaje

      },


      ia: {

        solicitudes_mes:
          Number(
            consumo
              ?.ia
              ?.solicitudes ||
            0
          ),

        tokens_consumidos_mes:
          tokensConsumidosMes,


        // ==============================================
        // PLAN
        // ==============================================

        limite_tokens:
          tokensPlanMensuales,

        tokens_plan_mensuales:
          tokensPlanMensuales,

        tokens_plan_consumidos:
          tokensPlanConsumidos,

        tokens_plan_disponibles:
          tokensPlanDisponibles,


        // ==============================================
        // RECARGAS
        // ==============================================

        recargas_activas:
          recargasActivas,

        tokens_recarga_asignados:
          tokensRecargaAsignados,

        tokens_recarga_consumidos:
          tokensRecargaConsumidos,

        tokens_recarga_consumidos_mes:
          tokensRecargaConsumidosMes,

        tokens_recarga_disponibles:
          tokensRecargaDisponibles,


        // ==============================================
        // TOTAL
        // ==============================================

        tokens_total_disponibles:
          tokensTotalDisponibles,

        porcentaje:
          iaPorcentaje,


        // ==============================================
        // COMPATIBILIDAD
        // ==============================================

        tokens_usados:
          tokensPlanConsumidos,

        tokens_disponibles:
          tokensPlanDisponibles,

        tokens_sin_saldo:
          tokensSinSaldoMes,

        costo_estimado_usd:
          Number(
            consumo
              ?.ia
              ?.costo_estimado_usd ||
            0
          )

      }

    });


  } catch (error) {

    console.error(
      "❌ Error obteniendo resumen de consumo:",
      error
    );


    return res
      .status(
        500
      )
      .json({

        success:
          false,

        message:
          "Error al obtener el consumo del plan.",

        error:
          process.env.NODE_ENV ===
          "development"

            ? error.message

            : undefined

      });

  }

}


// ==================================================
// OBTENER PAQUETES DE RECARGA DISPONIBLES
//
// GET /api/consumo/paquetes
// ==================================================

export async function obtenerPaquetesRecargaUsuario(
  req,
  res
) {

  try {

    const idUsuario =
      Number(
        req.user?.id_usuario
      ) || null;


    if (
      !idUsuario
    ) {

      return res
        .status(
          401
        )
        .json({

          success:
            false,

          message:
            "No se pudo identificar al usuario."

        });

    }


    const usuario =
      await obtenerContextoUsuario(
        idUsuario
      );


    if (
      !usuario
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "Usuario no encontrado."

        });

    }


    if (
      !usuario.id_organizacion
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "No se encontró la organización del usuario."

        });

    }


    const paquetes =
      obtenerPaquetesRecargaIA({

        tipoOrganizacion:
          usuario.organizacion_tipo,

        perfilIndependiente:
          usuario.perfil_independiente

      });


    return res.json({

      success:
        true,

      tipo_organizacion:
        usuario.organizacion_tipo,

      perfil_independiente:
        usuario.perfil_independiente,

      paquetes

    });


  } catch (error) {

    console.error(
      "❌ Error consultando paquetes IA:",
      error
    );


    return res
      .status(
        500
      )
      .json({

        success:
          false,

        message:
          "Error al consultar los paquetes de recarga.",

        error:
          process.env.NODE_ENV ===
          "development"

            ? error.message

            : undefined

      });

  }

}


// ==================================================
// LISTAR RECARGAS
//
// GET /api/consumo/recargas
// ==================================================

export async function listarRecargasUsuario(
  req,
  res
) {

  try {

    const idUsuario =
      Number(
        req.user?.id_usuario
      ) || null;


    if (
      !idUsuario
    ) {

      return res
        .status(
          401
        )
        .json({

          success:
            false,

          message:
            "No se pudo identificar al usuario."

        });

    }


    const idOrganizacion =
      await obtenerOrganizacionUsuario(
        idUsuario
      );


    if (
      !idOrganizacion
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "No se pudo identificar la organización."

        });

    }


    const recargas =
      await listarRecargasIA(
        idOrganizacion
      );


    const saldo =
      await obtenerSaldoIA(

        idOrganizacion,

        idUsuario

      );


    return res.json({

      success:
        true,

      id_organizacion:
        idOrganizacion,

      saldo,

      recargas

    });


  } catch (error) {

    console.error(
      "❌ Error listando recargas IA:",
      error
    );


    return res
      .status(
        500
      )
      .json({

        success:
          false,

        message:
          "Error al consultar las recargas.",

        error:
          process.env.NODE_ENV ===
          "development"

            ? error.message

            : undefined

      });

  }

}


// ==================================================
// CREAR PAGO REAL DE RECARGA IA
//
// POST /api/consumo/recargas/comprar
//
// BODY:
//
// {
//   "paquete": "IND_RH_400K"
// }
//
// FLUJO:
//
// 1. Valida usuario y organización.
// 2. Valida el paquete en backend.
// 3. Crea recarga PENDIENTE.
// 4. Crea preferencia en Mercado Pago.
// 5. Devuelve init_point.
// 6. Usuario paga.
// 7. Webhook confirma.
// 8. Solo entonces se activan los tokens.
// ==================================================

export async function crearPagoRecargaUsuario(
  req,
  res
) {

  let idRecargaPendiente =
    null;


  try {

    // ==================================================
    // USUARIO
    // ==================================================

    const idUsuario =
      Number(
        req.user?.id_usuario
      ) || null;


    if (
      !idUsuario
    ) {

      return res
        .status(
          401
        )
        .json({

          success:
            false,

          message:
            "No se pudo identificar al usuario."

        });

    }


    // ==================================================
    // CONTEXTO
    // ==================================================

    const usuario =
      await obtenerContextoUsuario(
        idUsuario
      );


    if (
      !usuario
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "Usuario no encontrado."

        });

    }


    const idOrganizacion =
      Number(
        usuario.id_organizacion
      ) || null;


    if (
      !idOrganizacion
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "No se pudo identificar la organización."

        });

    }


    // ==================================================
    // PAQUETE
    // ==================================================

    const codigoPaquete =
      String(
        req.body?.paquete ||
        ""
      )
        .trim()
        .toUpperCase();


    if (
      !codigoPaquete
    ) {

      return res
        .status(
          400
        )
        .json({

          success:
            false,

          message:
            "Debes seleccionar un paquete de recarga."

        });

    }


    // ==================================================
    // VALIDAR PAQUETE
    //
    // PRECIO Y TOKENS SE DEFINEN EN BACKEND.
    // ==================================================

    const paquete =
      buscarPaqueteRecargaIA({

        codigo:
          codigoPaquete,

        tipoOrganizacion:
          usuario.organizacion_tipo,

        perfilIndependiente:
          usuario.perfil_independiente

      });


    if (
      !paquete
    ) {

      return res
        .status(
          400
        )
        .json({

          success:
            false,

          message:
            "El paquete seleccionado no está disponible para este tipo de cuenta."

        });

    }


    // ==================================================
    // REFERENCIA ÚNICA PARA MERCADO PAGO
    // ==================================================

    const externalReference =
      [

        "MSIA",

        idOrganizacion,

        idUsuario,

        Date.now()

      ].join(
        "-"
      );


    // ==================================================
    // CREAR RECARGA PENDIENTE
    //
    // TODAVÍA NO SUMA TOKENS.
    // ==================================================

    const recarga =
      await registrarRecargaIA({

        idOrganizacion,

        idUsuarioCompra:
          idUsuario,

        tokensComprados:
          paquete.tokens,

        montoMxn:
          paquete.precio_mxn,

        estado:
          "pendiente",

        proveedorPago:
          "mercadopago",

        referenciaPago:
          externalReference,

        origen:
          "compra"

      });


    if (
      !recarga?.ok
    ) {

      return res
        .status(
          400
        )
        .json({

          success:
            false,

          message:
            recarga?.message ||
            "No fue posible preparar la recarga."

        });

    }


    idRecargaPendiente =
      Number(
        recarga.id_recarga
      ) || null;


    // ==================================================
    // FRONTEND
    // ==================================================

    const frontendUrl =
      String(
        process.env.FRONTEND_URL ||
        "http://localhost:5175"
      )
        .trim()
        .replace(
          /\/+$/,
          ""
        );


    // ==================================================
    // WEBHOOK PÚBLICO
    //
    // OPCIÓN 1:
    //
    // BACKEND_PUBLIC_URL=https://api.reflejoyalma.com
    //
    // OPCIÓN 2:
    //
    // MERCADOPAGO_WEBHOOK_URL=
    // https://api.reflejoyalma.com/api/pagos/webhook
    // ==================================================

    const backendPublicUrl =
      String(
        process.env.BACKEND_PUBLIC_URL ||
        ""
      )
        .trim()
        .replace(
          /\/+$/,
          ""
        );


    const notificationUrl =
      String(

        process.env
          .MERCADOPAGO_WEBHOOK_URL ||

        (
          backendPublicUrl

            ? `${backendPublicUrl}/api/pagos/webhook`

            : ""
        )

      )
        .trim();


    // ==================================================
    // SIN WEBHOOK NO ACTIVAMOS PAGOS REALES
    // ==================================================

    if (
      !notificationUrl
    ) {

      await pool.query(
        `
          UPDATE recargas_ia

          SET
            estado = 'cancelada'

          WHERE
            id_recarga = ?

            AND estado = 'pendiente'
        `,
        [
          idRecargaPendiente
        ]
      );


      return res
        .status(
          500
        )
        .json({

          success:
            false,

          message:
            "Falta configurar BACKEND_PUBLIC_URL o MERCADOPAGO_WEBHOOK_URL para recibir la confirmación de Mercado Pago."

        });

    }


    // ==================================================
    // MODO PRUEBA / PRODUCCIÓN
    // ==================================================

    const modoPrueba =
      String(
        process.env
          .MERCADOPAGO_MODO_PRUEBA ||
        ""
      )
        .trim()
        .toLowerCase() ===
      "true";


    // ==================================================
    // PAGADOR
    //
    // PRUEBA:
    // comprador sandbox.
    //
    // PRODUCCIÓN:
    // correo real del usuario.
    // ==================================================

    const payerEmail =
      modoPrueba

        ? String(
            process.env
              .MERCADOPAGO_PAYER_TEST_EMAIL ||
            ""
          )
            .trim()
            .toLowerCase()

        : String(
            usuario.correo ||
            ""
          )
            .trim()
            .toLowerCase();


    // ==================================================
    // VALIDAR COMPRADOR DE PRUEBA
    // ==================================================

    if (
      modoPrueba &&
      !payerEmail
    ) {

      await pool.query(
        `
          UPDATE recargas_ia

          SET
            estado = 'cancelada'

          WHERE
            id_recarga = ?

            AND estado = 'pendiente'
        `,
        [
          idRecargaPendiente
        ]
      );


      return res
        .status(
          500
        )
        .json({

          success:
            false,

          message:
            "Falta configurar MERCADOPAGO_PAYER_TEST_EMAIL para las pruebas."

        });

    }


    // ==================================================
    // CREAR CHECKOUT PRO
    // ==================================================

    const preferencia =
      await crearPreferenciaRecarga({

        codigoPaquete:
          paquete.codigo,

        nombrePaquete:
          `Recarga IA ${paquete.nombre}`,

        tokens:
          paquete.tokens,

        precioMxn:
          paquete.precio_mxn,

        externalReference,

        payerEmail:
          payerEmail ||
          null,

        idUsuario,

        idOrganizacion,

        tipoOrganizacion:
          usuario.organizacion_tipo,

        perfilIndependiente:
          usuario.perfil_independiente,


        // ==============================================
        // RETORNO AL FRONTEND
        // ==============================================

        successUrl:
          `${frontendUrl}/recarga-ia-resultado?estado=aprobado`,

        pendingUrl:
          `${frontendUrl}/recarga-ia-resultado?estado=pendiente`,

        failureUrl:
          `${frontendUrl}/recarga-ia-resultado?estado=fallido`,


        // ==============================================
        // CONFIRMACIÓN SERVIDOR A SERVIDOR
        // ==============================================

        notificationUrl

      });


    // ==================================================
    // LOG
    // ==================================================

    console.log(
      "💳 PAGO DE RECARGA IA PREPARADO:",
      {

        id_recarga:
          idRecargaPendiente,

        id_usuario:
          idUsuario,

        id_organizacion:
          idOrganizacion,

        paquete:
          paquete.codigo,

        tokens:
          paquete.tokens,

        precio_mxn:
          paquete.precio_mxn,

        external_reference:
          externalReference,

        preference_id:
          preferencia.id

      }
    );


    // ==================================================
    // RESPUESTA
    //
    // EL FRONTEND DEBE REDIRIGIR A:
    //
    // mercado_pago.init_point
    // ==================================================

    return res
      .status(
        201
      )
      .json({

        success:
          true,

        message:
          "Pago de recarga preparado correctamente.",


        paquete: {

          codigo:
            paquete.codigo,

          nombre:
            paquete.nombre,

          tokens:
            paquete.tokens,

          precio_mxn:
            paquete.precio_mxn

        },


        recarga: {

          id_recarga:
            idRecargaPendiente,

          estado:
            "pendiente",

          external_reference:
            externalReference,

          tokens_comprados:
            recarga.tokens_comprados,

          licencias_distribuidas:
            recarga
              .licencias_distribuidas,

          tokens_por_usuario:
            recarga
              .tokens_por_usuario

        },


        mercado_pago: {

          preference_id:
            preferencia.id,

          init_point:
            preferencia.init_point,

          sandbox_init_point:
            preferencia
              .sandbox_init_point ||
            null

        }

      });


  } catch (error) {

    // ==================================================
    // SI FALLÓ MERCADO PAGO
    //
    // LA RECARGA PENDIENTE SE CANCELA.
    // ==================================================

    if (
      idRecargaPendiente
    ) {

      try {

        await pool.query(
          `
            UPDATE recargas_ia

            SET
              estado = 'cancelada'

            WHERE
              id_recarga = ?

              AND estado = 'pendiente'
          `,
          [
            idRecargaPendiente
          ]
        );


      } catch (
        cancelError
      ) {

        console.error(
          "⚠️ No se pudo cancelar la recarga pendiente:",
          cancelError
        );

      }

    }


    console.error(
      "❌ Error creando pago de recarga IA:",
      error
    );


    return res
      .status(
        error.status ||
        500
      )
      .json({

        success:
          false,

        message:
          error.message ||
          "Error al preparar el pago de la recarga.",

        details:
          process.env.NODE_ENV ===
          "development"

            ? error.details ||
              undefined

            : undefined

      });

  }

}