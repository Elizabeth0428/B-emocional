// ============================================================
// backend/svc/recargaMercadoPagoService.js
// ============================================================
//
// MERCADO PAGO - RECARGAS IA
//
// Este servicio es únicamente para pagos únicos.
//
// NO modifica:
// - suscripciones
// - preapproval
// - renovaciones
//
// FLUJO:
//
// MirrorSoul
//    ↓
// crea preferencia Mercado Pago
//    ↓
// Mercado Pago devuelve init_point
//    ↓
// usuario paga
//    ↓
// webhook /api/pagos/webhook
//    ↓
// pago approved
//    ↓
// activar recarga IA
//
// ============================================================


// ============================================================
// URL BASE MERCADO PAGO
// ============================================================

const MP_API_URL =
  "https://api.mercadopago.com";


// ============================================================
// OBTENER ACCESS TOKEN
// ============================================================

function obtenerAccessToken() {

  const token =
    String(
      process.env
        .MERCADOPAGO_ACCESS_TOKEN ||
      ""
    )
      .trim();


  if (!token) {

    const error =
      new Error(
        "Falta MERCADOPAGO_ACCESS_TOKEN en el backend."
      );

    error.status =
      500;

    throw error;

  }


  return token;

}


// ============================================================
// PETICIÓN A MERCADO PAGO
// ============================================================

async function requestMercadoPago(
  url,
  opciones = {}
) {

  const token =
    obtenerAccessToken();


  const response =
    await fetch(
      url,
      {

        ...opciones,

        headers: {

          Authorization:
            `Bearer ${token}`,

          "Content-Type":
            "application/json",

          Accept:
            "application/json",

          ...(opciones.headers ||
          {})

        }

      }
    );


  let data =
    null;


  try {

    data =
      await response.json();

  } catch {

    data =
      null;

  }


  if (!response.ok) {

    console.error(
      "❌ Mercado Pago respondió con error:",
      {
        status:
          response.status,

        data
      }
    );


    const error =
      new Error(
        data?.message ||
        data?.error ||
        "Mercado Pago rechazó la operación."
      );


    error.status =
      response.status;


    error.details =
      data;


    throw error;

  }


  return data;

}


// ============================================================
// CREAR PREFERENCIA DE RECARGA
//
// Pago único mediante Checkout Pro.
//
// IMPORTANTE:
//
// El precio y los tokens vienen del backend.
// NUNCA se aceptan desde el navegador.
//
// ============================================================

export async function crearPreferenciaRecarga({

  codigoPaquete,

  nombrePaquete,

  tokens,

  precioMxn,

  externalReference,

  payerEmail = null,

  idUsuario,

  idOrganizacion,

  tipoOrganizacion = null,

  perfilIndependiente = null,

  successUrl,

  pendingUrl,

  failureUrl,

  notificationUrl

}) {

  // ==========================================================
  // VALIDAR DATOS
  // ==========================================================

  const codigo =
    String(
      codigoPaquete ||
      ""
    )
      .trim()
      .toUpperCase();


  const nombre =
    String(
      nombrePaquete ||
      "Recarga IA"
    )
      .trim();


  const cantidadTokens =
    Number(
      tokens
    );


  const precio =
    Number(
      precioMxn
    );


  const referencia =
    String(
      externalReference ||
      ""
    )
      .trim();


  if (!codigo) {

    const error =
      new Error(
        "El paquete de recarga no es válido."
      );

    error.status =
      400;

    throw error;

  }


  if (
    !Number.isFinite(
      cantidadTokens
    ) ||
    cantidadTokens <= 0
  ) {

    const error =
      new Error(
        "La cantidad de tokens no es válida."
      );

    error.status =
      400;

    throw error;

  }


  if (
    !Number.isFinite(
      precio
    ) ||
    precio <= 0
  ) {

    const error =
      new Error(
        "El precio de la recarga no es válido."
      );

    error.status =
      400;

    throw error;

  }


  if (!referencia) {

    const error =
      new Error(
        "La referencia de la recarga es obligatoria."
      );

    error.status =
      400;

    throw error;

  }


  // ==========================================================
  // BODY CHECKOUT PRO
  // ==========================================================

  const body = {

    items: [

      {

        id:
          codigo,

        title:
          `MirrorSoul - ${nombre}`,

        description:
          `${cantidadTokens.toLocaleString(
            "es-MX"
          )} tokens de Inteligencia Artificial`,

        quantity:
          1,

        currency_id:
          "MXN",

        unit_price:
          precio

      }

    ],


    external_reference:
      referencia,


    metadata: {

      tipo:
        "recarga_ia",

      codigo_paquete:
        codigo,

      tokens:
        cantidadTokens,

      id_usuario:
        Number(
          idUsuario
        ),

      id_organizacion:
        Number(
          idOrganizacion
        ),

      tipo_organizacion:
        tipoOrganizacion
          ? String(
              tipoOrganizacion
            )
          : null,

      perfil_independiente:
        perfilIndependiente
          ? String(
              perfilIndependiente
            )
          : null

    },


    back_urls: {

      success:
        successUrl,

      pending:
        pendingUrl,

      failure:
        failureUrl

    },


    auto_return:
      "approved",


    notification_url:
      notificationUrl

  };


  // ==========================================================
  // PAGADOR
  // ==========================================================

  if (
    payerEmail &&
    String(
      payerEmail
    ).trim()
  ) {

    body.payer = {

      email:
        String(
          payerEmail
        )
          .trim()
          .toLowerCase()

    };

  }


  // ==========================================================
  // DIAGNÓSTICO DE URLS DE MERCADO PAGO
  //
  // Permite identificar errores relacionados con:
  // - FRONTEND_URL
  // - back_urls
  // - auto_return
  // - notification_url
  //
  // No muestra el Access Token.
  // No modifica los datos de la preferencia.
  // ==========================================================

  console.log(
    "🔎 URLS ENVIADAS A MERCADO PAGO:",
    {

      frontend_url:
        process.env.FRONTEND_URL,

      back_urls:
        body.back_urls,

      auto_return:
        body.auto_return,

      notification_url:
        body.notification_url

    }
  );


  // ==========================================================
  // CREAR PREFERENCIA
  // ==========================================================

  const data =
    await requestMercadoPago(

      `${MP_API_URL}/checkout/preferences`,

      {

        method:
          "POST",

        body:
          JSON.stringify(
            body
          )

      }

    );


  // ==========================================================
  // VALIDAR RESPUESTA
  // ==========================================================

  if (
    !data?.id ||
    !data?.init_point
  ) {

    console.error(
      "❌ Preferencia incompleta de Mercado Pago:",
      data
    );


    const error =
      new Error(
        "Mercado Pago no devolvió el enlace de pago."
      );

    error.status =
      502;

    throw error;

  }


  console.log(
    "💳 PREFERENCIA RECARGA IA CREADA:",
    {

      preference_id:
        data.id,

      external_reference:
        referencia,

      paquete:
        codigo,

      tokens:
        cantidadTokens,

      precio_mxn:
        precio,

      id_usuario:
        idUsuario,

      id_organizacion:
        idOrganizacion

    }
  );


  // ==========================================================
  // RESPUESTA LIMPIA
  // ==========================================================

  return {

    id:
      data.id,

    init_point:
      data.init_point,

    sandbox_init_point:
      data.sandbox_init_point ||
      null,

    external_reference:
      data.external_reference ||
      referencia

  };

}


// ============================================================
// CONSULTAR PREFERENCIA
//
// Nos puede servir después para diagnóstico.
// ============================================================

export async function obtenerPreferenciaRecarga(
  preferenceId
) {

  const id =
    String(
      preferenceId ||
      ""
    )
      .trim();


  if (!id) {

    const error =
      new Error(
        "El ID de la preferencia es obligatorio."
      );

    error.status =
      400;

    throw error;

  }


  return requestMercadoPago(
    `${MP_API_URL}/checkout/preferences/${encodeURIComponent(
      id
    )}`,
    {
      method:
        "GET"
    }
  );

}


// ============================================================
// CONSULTAR PAGO
//
// Aunque tu mercadoPagoService.js ya posee obtenerPago(),
// dejamos esta función disponible para diagnóstico del
// flujo de recargas.
//
// ============================================================

export async function obtenerPagoRecarga(
  paymentId
) {

  const id =
    String(
      paymentId ||
      ""
    )
      .trim();


  if (!id) {

    const error =
      new Error(
        "El ID del pago es obligatorio."
      );

    error.status =
      400;

    throw error;

  }


  return requestMercadoPago(
    `${MP_API_URL}/v1/payments/${encodeURIComponent(
      id
    )}`,
    {
      method:
        "GET"
    }
  );

}