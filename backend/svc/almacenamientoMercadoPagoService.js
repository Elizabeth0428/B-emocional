// ============================================================
// backend/svc/almacenamientoMercadoPagoService.js
// ============================================================
//
// MERCADO PAGO - ALMACENAMIENTO ADICIONAL
//
// Suscripciones mensuales independientes.
//
// NO modifica:
// - Membresías principales.
// - Recargas de Inteligencia Artificial.
// - Licencias de usuarios.
//
// ============================================================

const MP_API_URL = "https://api.mercadopago.com";

const LIMITE_COBROS = 15;

// ============================================================
// GENERAR ERROR
// ============================================================

function generarError(mensaje, status = 400) {

  const error = new Error(mensaje);

  error.status = status;

  return error;

}

// ============================================================
// OBTENER ACCESS TOKEN
// ============================================================

function obtenerAccessToken() {

  const token = String(
    process.env.MERCADOPAGO_ACCESS_TOKEN || ""
  ).trim();

  if (!token) {

    throw generarError(
      "Falta MERCADOPAGO_ACCESS_TOKEN en el backend.",
      500
    );

  }

  return token;

}

// ============================================================
// DETECTAR MODO DE PRUEBA
// ============================================================

function esModoPrueba() {

  return String(
    process.env.MERCADOPAGO_MODO_PRUEBA || ""
  )
    .trim()
    .toLowerCase() === "true";

}

// ============================================================
// OBTENER CORREO DEL COMPRADOR
// ============================================================

function obtenerCorreoComprador(payerEmail) {

  const correo = String(

    esModoPrueba()

      ? process.env.MERCADOPAGO_PAYER_TEST_EMAIL || ""

      : payerEmail || ""

  )
    .trim()
    .toLowerCase();

  if (!correo && esModoPrueba()) {

    throw generarError(
      "Falta MERCADOPAGO_PAYER_TEST_EMAIL en el backend.",
      500
    );

  }

  if (
    !correo ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correo)
  ) {

    throw generarError(
      "El correo del pagador no es válido."
    );

  }

  return correo;

}

// ============================================================
// PETICIONES A MERCADO PAGO
// ============================================================

async function requestMercadoPago(
  endpoint,
  opciones = {}
) {

  const token = obtenerAccessToken();

  let response;

  try {

    response = await fetch(

      `${MP_API_URL}${endpoint}`,

      {

        ...opciones,

        headers: {

          Authorization: `Bearer ${token}`,

          "Content-Type": "application/json",

          Accept: "application/json"

        },

        signal: AbortSignal.timeout(30000)

      }

    );

  } catch (error) {

    console.error(

      "Error de conexión con Mercado Pago:",

      error.name

    );

    throw generarError(

      "No fue posible confirmar la operación con Mercado Pago.",

      502

    );

  }

  let data = null;

  try {

    data = await response.json();

  } catch {

    data = null;

  }

  if (!response.ok) {

    console.error(

      "Error Mercado Pago - Almacenamiento:",

      {

        endpoint: endpoint.split("?")[0],

        status: response.status

      }

    );

    const error = generarError(

      "Mercado Pago rechazó la operación de almacenamiento.",

      502

    );

    error.mercadoPagoStatus = response.status;

    throw error;

  }

  if (
    !data ||
    typeof data !== "object"
  ) {

    throw generarError(

      "Mercado Pago devolvió una respuesta inválida.",

      502

    );

  }

  return data;

}

// ============================================================
// NORMALIZAR IDENTIFICADOR
// ============================================================

function normalizarIdentificador(
  valor,
  nombre = "identificador"
) {

  const id = String(
    valor ?? ""
  ).trim();

  if (
    !id ||
    id.length > 150 ||
    !/^[A-Za-z0-9_-]+$/.test(id)
  ) {

    throw generarError(
      `El ${nombre} no es válido.`
    );

  }

  return id;

}

// ============================================================
// VALIDAR IDENTIFICADOR PARA URL
// ============================================================

function validarIdentificador(
  valor,
  nombre = "identificador"
) {

  return encodeURIComponent(

    normalizarIdentificador(
      valor,
      nombre
    )

  );

}

// ============================================================
// VALIDAR REFERENCIA EXTERNA
// ============================================================

function validarReferenciaAlmacenamiento(
  valor
) {

  const referencia = String(
    valor || ""
  ).trim();

  if (

    !referencia ||

    referencia.length > 150 ||

    !/^MSALM-[A-Za-z0-9_-]+$/.test(referencia)

  ) {

    throw generarError(

      "La referencia de almacenamiento no es válida."

    );

  }

  return referencia;

}

// ============================================================
// VALIDAR URL DE RETORNO
// ============================================================

function validarBackUrl(valor) {

  let url;

  try {

    url = new URL(

      String(valor || "").trim()

    );

  } catch {

    throw generarError(

      "La URL de retorno no es válida."

    );

  }

  if (

    url.protocol !== "https:" ||

    url.username ||

    url.password

  ) {

    throw generarError(

      "La URL de retorno debe utilizar HTTPS."

    );

  }

  return url.toString();

}

// ============================================================
// CREAR SUSCRIPCIÓN DE ALMACENAMIENTO
// ============================================================
//
// IMPORTANTE:
//
// El paquete, capacidad y precio deben obtenerse
// desde la base de datos.
//
// Nunca confiar en precios enviados por el navegador.
//
// La suscripción comienza como pendiente.
//
// NO activar almacenamiento desde esta función.
//
// ============================================================

export async function crearSuscripcionAlmacenamiento({

  codigoPaquete,

  nombrePaquete,

  almacenamientoMb,

  precioMxn,

  externalReference,

  payerEmail,

  backUrl

}) {

  // ==========================================================
  // NORMALIZAR DATOS
  // ==========================================================

  const codigo = String(

    codigoPaquete || ""

  ).trim().toUpperCase();

  const nombre = String(

    nombrePaquete || "Almacenamiento adicional"

  ).trim();

  const capacidad = Number(

    almacenamientoMb

  );

  const precio = Number(

    precioMxn

  );

  const referencia = validarReferenciaAlmacenamiento(

    externalReference

  );

  const correo = obtenerCorreoComprador(

    payerEmail

  );

  // ==========================================================
  // VALIDACIONES
  // ==========================================================

  if (!codigo) {

    throw generarError(

      "El paquete de almacenamiento no es válido."

    );

  }

  if (

    !Number.isSafeInteger(capacidad) ||

    capacidad <= 0

  ) {

    throw generarError(

      "La capacidad de almacenamiento no es válida."

    );

  }

  if (

    !Number.isFinite(precio) ||

    precio <= 0 ||

    Number(precio.toFixed(2)) <= 0

  ) {

    throw generarError(

      "El precio mensual no es válido."

    );

  }

  const precioFinal = Number(

    precio.toFixed(2)

  );

  const urlRetorno = validarBackUrl(

    backUrl

  );

  const capacidadGb = Number(

    (capacidad / 1024).toFixed(2)

  );

  // ==========================================================
  // BODY DE SUSCRIPCIÓN
  // ==========================================================

  const body = {

    reason: (

      `MirrorSoul - Almacenamiento ${capacidadGb} GB`

    ).slice(0, 60),

    external_reference: referencia,

    payer_email: correo,

    auto_recurring: {

      frequency: 1,

      frequency_type: "months",

      transaction_amount: precioFinal,

      currency_id: "MXN"

    },

    back_url: urlRetorno,

    status: "pending"

  };

  // ==========================================================
  // CREAR PREAPPROVAL
  // ==========================================================

  const data = await requestMercadoPago(

    "/preapproval",

    {

      method: "POST",

      body: JSON.stringify(body)

    }

  );

  // ==========================================================
  // VALIDAR RESPUESTA
  // ==========================================================

  if (

    !data?.id ||

    !data?.init_point

  ) {

    throw generarError(

      "Mercado Pago no devolvió el enlace de contratación.",

      502

    );

  }

  // ==========================================================
  // VALIDAR REFERENCIA DEVUELTA
  // ==========================================================

  const referenciaDevuelta = String(

    data.external_reference || ""

  ).trim();

  if (referenciaDevuelta !== referencia) {

    throw generarError(

      "La referencia devuelta por Mercado Pago no coincide.",

      502

    );

  }

  // ==========================================================
  // REGISTRO DE DIAGNÓSTICO
  // ==========================================================

  console.log(

    "Suscripción de almacenamiento creada:",

    {

      preapproval_id: data.id,

      referencia,

      paquete: codigo,

      capacidad_mb: capacidad,

      precio_mensual: precioFinal,

      estado: data.status,

      modo_prueba: esModoPrueba()

    }

  );

  // ==========================================================
  // RESPUESTA
  // ==========================================================

  return {

    id: String(data.id),

    preapproval_id: String(data.id),

    init_point: data.init_point,

    external_reference: referenciaDevuelta,

    status: data.status || "pending",

    codigo_paquete: codigo,

    nombre_paquete: nombre,

    almacenamiento_mb: capacidad,

    almacenamiento_gb: capacidadGb,

    precio_mensual: precioFinal,

    moneda: "MXN",

    periodicidad: "mensual",

    proxima_renovacion:

      data.next_payment_date || null

  };

}

// ============================================================
// CONSULTAR SUSCRIPCIÓN
// ============================================================

export async function obtenerSuscripcionAlmacenamiento(

  preapprovalId

) {

  const id = validarIdentificador(

    preapprovalId,

    "ID de suscripción"

  );

  return requestMercadoPago(

    `/preapproval/${id}`,

    {

      method: "GET"

    }

  );

}

// ============================================================
// CONSULTAR COBRO RECURRENTE
// ============================================================
//
// Se utiliza cuando Mercado Pago notifica:
//
// subscription_authorized_payment
//
// ============================================================

export async function obtenerCobroAlmacenamiento(

  authorizedPaymentId

) {

  const id = validarIdentificador(

    authorizedPaymentId,

    "ID de cobro recurrente"

  );

  return requestMercadoPago(

    `/authorized_payments/${id}`,

    {

      method: "GET"

    }

  );

}

// ============================================================
// CONSULTAR PAGO REAL
// ============================================================
//
// El estado de este pago será utilizado para comprobar
// si corresponde activar o renovar el almacenamiento.
//
// ============================================================

export async function obtenerPagoAlmacenamiento(

  paymentId

) {

  const id = validarIdentificador(

    paymentId,

    "ID de pago"

  );

  return requestMercadoPago(

    `/v1/payments/${id}`,

    {

      method: "GET"

    }

  );

}

// ============================================================
// LISTAR COBROS DE UNA SUSCRIPCIÓN
// ============================================================

export async function listarCobrosAlmacenamiento(

  preapprovalId,

  {

    limit = LIMITE_COBROS,

    offset = 0

  } = {}

) {

  const id = normalizarIdentificador(

    preapprovalId,

    "ID de suscripción"

  );

  const limite = Number(limit);

  const desplazamiento = Number(offset);

  if (

    !Number.isInteger(limite) ||

    limite < 1 ||

    limite > LIMITE_COBROS ||

    !Number.isSafeInteger(desplazamiento) ||

    desplazamiento < 0

  ) {

    throw generarError(

      "Los parámetros de paginación no son válidos."

    );

  }

  const parametros = new URLSearchParams({

    preapproval_id: id,

    limit: String(limite),

    offset: String(desplazamiento)

  });

  return requestMercadoPago(

    `/authorized_payments/search?${parametros.toString()}`,

    {

      method: "GET"

    }

  );

}

// ============================================================
// BUSCAR COBRO RECURRENTE POR ID DE PAGO
// ============================================================
//
// Busca dentro de una suscripción conocida.
//
// No confundir:
//
// authorized_payment.id = ID del cobro recurrente.
//
// authorized_payment.payment.id = ID del pago.
//
// ============================================================

export async function buscarCobroPorPagoAlmacenamiento(

  preapprovalId,

  paymentId,

  {

    maxPaginas = 10

  } = {}

) {

  const idSuscripcion = normalizarIdentificador(

    preapprovalId,

    "ID de suscripción"

  );

  const idPago = normalizarIdentificador(

    paymentId,

    "ID de pago"

  );

  const paginas = Number(maxPaginas);

  if (

    !Number.isInteger(paginas) ||

    paginas < 1 ||

    paginas > 100

  ) {

    throw generarError(

      "El límite de páginas no es válido."

    );

  }

  let offset = 0;

  // ==========================================================
  // RECORRER COBROS
  // ==========================================================

  for (

    let pagina = 0;

    pagina < paginas;

    pagina++

  ) {

    const respuesta = await listarCobrosAlmacenamiento(

      idSuscripcion,

      {

        limit: LIMITE_COBROS,

        offset

      }

    );

    if (!Array.isArray(respuesta?.results)) {

      throw generarError(

        "Mercado Pago devolvió una lista de cobros inválida.",

        502

      );

    }

    const resultados = respuesta.results;

    // ========================================================
    // BUSCAR PAGO ASOCIADO
    // ========================================================

    const encontrado = resultados.find(

      cobro =>

        String(

          cobro?.payment?.id ?? ""

        ).trim() === idPago

    );

    if (encontrado) {

      // ======================================================
      // VALIDAR SUSCRIPCIÓN DEL COBRO
      // ======================================================

      if (

        String(

          encontrado.preapproval_id || ""

        ).trim() !== idSuscripcion

      ) {

        throw generarError(

          "El cobro no corresponde a la suscripción indicada.",

          502

        );

      }

      return encontrado;

    }

    // ========================================================
    // COMPROBAR FIN DE RESULTADOS
    // ========================================================

    if (!resultados.length) {

      return null;

    }

    offset += resultados.length;

    const total = Number(

      respuesta?.paging?.total ?? NaN

    );

    if (

      Number.isFinite(total) &&

      offset >= total

    ) {

      return null;

    }

    if (

      !Number.isFinite(total) &&

      resultados.length < LIMITE_COBROS

    ) {

      return null;

    }

  }

  // ==========================================================
  // BÚSQUEDA INCOMPLETA
  // ==========================================================
  //
  // No devolver null si todavía quedan páginas pendientes.
  //
  // ==========================================================

  throw generarError(

    "No fue posible completar la búsqueda del cobro recurrente.",

    503

  );

}

// ============================================================
// ACTUALIZAR ESTADO DE SUSCRIPCIÓN
// ============================================================

async function actualizarEstadoSuscripcion(

  preapprovalId,

  estado

) {

  const id = validarIdentificador(

    preapprovalId,

    "ID de suscripción"

  );

  if (

    ![

      "paused",

      "authorized",

      "cancelled"

    ].includes(estado)

  ) {

    throw generarError(

      "El estado de suscripción no es válido."

    );

  }

  return requestMercadoPago(

    `/preapproval/${id}`,

    {

      method: "PUT",

      body: JSON.stringify({

        status: estado

      })

    }

  );

}

// ============================================================
// PAUSAR SUSCRIPCIÓN
// ============================================================

export async function pausarSuscripcionAlmacenamiento(

  preapprovalId

) {

  return actualizarEstadoSuscripcion(

    preapprovalId,

    "paused"

  );

}

// ============================================================
// REACTIVAR SUSCRIPCIÓN
// ============================================================

export async function reactivarSuscripcionAlmacenamiento(

  preapprovalId

) {

  return actualizarEstadoSuscripcion(

    preapprovalId,

    "authorized"

  );

}

// ============================================================
// CANCELAR SUSCRIPCIÓN
// ============================================================
//
// Detiene los cobros futuros.
//
// La vigencia del almacenamiento ya pagado se
// administrará desde nuestro controlador.
//
// ============================================================

export async function cancelarSuscripcionAlmacenamiento(

  preapprovalId

) {

  return actualizarEstadoSuscripcion(

    preapprovalId,

    "cancelled"

  );

}

// ============================================================
// FIN DEL SERVICIO
// ============================================================