// ============================================================
// backend/svc/consumoService.js
// ============================================================

import pool from "../config/database.js";


// ============================================================
// UTILIDADES
// ============================================================

function numeroSeguro(
  valor,
  valorDefault = 0
) {

  const numero =
    Number(
      valor
    );


  if (
    !Number.isFinite(
      numero
    ) ||
    numero < 0
  ) {

    return valorDefault;

  }


  return numero;
}


function enteroSeguro(
  valor
) {

  return Math.round(
    numeroSeguro(
      valor,
      0
    )
  );
}


function decimalSeguro(
  valor
) {

  return numeroSeguro(
    valor,
    0
  );
}


// ============================================================
// PRECIOS IA
// USD POR 1 MILLÓN DE TOKENS
// ============================================================

function obtenerPreciosIA(
  proveedor,
  modelo
) {

  const proveedorNormalizado =
    String(
      proveedor ||
      ""
    )
      .trim()
      .toLowerCase();


  const modeloNormalizado =
    String(
      modelo ||
      ""
    )
      .trim()
      .toLowerCase();


  // ==========================================================
  // GEMINI 2.5 FLASH
  // ==========================================================

  if (
    proveedorNormalizado.includes(
      "gemini"
    ) &&
    modeloNormalizado.includes(
      "gemini-2.5-flash"
    )
  ) {

    return {

      entrada:
        decimalSeguro(
          process.env
            .GEMINI_25_FLASH_INPUT_USD_MILLON ||
          0.30
        ),

      salida:
        decimalSeguro(
          process.env
            .GEMINI_25_FLASH_OUTPUT_USD_MILLON ||
          2.50
        )

    };

  }


  // ==========================================================
  // OPENAI GPT-4O-MINI
  // ==========================================================

  if (
    proveedorNormalizado.includes(
      "openai"
    ) &&
    modeloNormalizado.includes(
      "gpt-4o-mini"
    )
  ) {

    return {

      entrada:
        decimalSeguro(
          process.env
            .OPENAI_GPT4O_MINI_INPUT_USD_MILLON ||
          0.15
        ),

      salida:
        decimalSeguro(
          process.env
            .OPENAI_GPT4O_MINI_OUTPUT_USD_MILLON ||
          0.60
        )

    };

  }


  // ==========================================================
  // MODELO DESCONOCIDO
  // ==========================================================

  return {

    entrada:
      0,

    salida:
      0

  };

}


// ============================================================
// CALCULAR COSTO IA
// ============================================================

export function calcularCostoIA({

  proveedor,
  modelo,

  tokensEntrada = 0,
  tokensSalida = 0,
  tokensRazonamiento = 0

}) {

  const entrada =
    enteroSeguro(
      tokensEntrada
    );


  const salida =
    enteroSeguro(
      tokensSalida
    );


  const razonamiento =
    enteroSeguro(
      tokensRazonamiento
    );


  const precios =
    obtenerPreciosIA(
      proveedor,
      modelo
    );


  const tokensSalidaFacturables =
    salida +
    razonamiento;


  const costoEntrada =
    (
      entrada /
      1_000_000
    ) *
    precios.entrada;


  const costoSalida =
    (
      tokensSalidaFacturables /
      1_000_000
    ) *
    precios.salida;


  const costoTotal =
    costoEntrada +
    costoSalida;


  return {

    precio_entrada_usd_millon:
      precios.entrada,

    precio_salida_usd_millon:
      precios.salida,

    tokens_entrada:
      entrada,

    tokens_salida:
      salida,

    tokens_razonamiento:
      razonamiento,

    tokens_salida_facturables:
      tokensSalidaFacturables,

    costo_entrada_usd:
      Number(
        costoEntrada.toFixed(
          10
        )
      ),

    costo_salida_usd:
      Number(
        costoSalida.toFixed(
          10
        )
      ),

    costo_total_usd:
      Number(
        costoTotal.toFixed(
          10
        )
      )

  };

}


// ============================================================
// OBTENER PLAN ACTIVO IA DE LA ORGANIZACIÓN
//
// IMPORTANTE:
//
// También devuelve:
// - licencias_totales
// - tipo de organización
// - perfil independiente
//
// Esto permite saber cuánto corresponde a cada usuario.
// ============================================================

export async function obtenerPlanIAOrganizacion(
  idOrganizacion,
  connection = pool
) {

  if (!idOrganizacion) {

    return null;

  }


  const [rows] =
    await connection.query(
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

          o.tipo
            AS organizacion_tipo,

          o.perfil_independiente

        FROM suscripciones s

        INNER JOIN planes p
          ON p.id_plan =
             s.id_plan

        INNER JOIN organizaciones o
          ON o.id_organizacion =
             s.id_organizacion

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
        Number(
          idOrganizacion
        )
      ]
    );


  return rows.length
    ? rows[0]
    : null;
}


// ============================================================
// OBTENER TOKENS DEL PLAN CONSUMIDOS POR ORGANIZACIÓN
//
// Se conserva para reportes Master.
// ============================================================

export async function obtenerTokensPlanConsumidosMes(
  idOrganizacion,
  connection = pool
) {

  if (!idOrganizacion) {

    return 0;

  }


  const [rows] =
    await connection.query(
      `
        SELECT

          COALESCE(
            SUM(
              tokens_plan_consumidos
            ),
            0
          )
            AS tokens_plan_consumidos

        FROM consumo_ia

        WHERE
          id_organizacion = ?

          AND creado_en >=
            DATE_FORMAT(
              CURRENT_DATE,
              '%Y-%m-01'
            )

          AND creado_en <
            DATE_ADD(
              DATE_FORMAT(
                CURRENT_DATE,
                '%Y-%m-01'
              ),
              INTERVAL 1 MONTH
            )
      `,
      [
        Number(
          idOrganizacion
        )
      ]
    );


  return Number(
    rows?.[0]
      ?.tokens_plan_consumidos ||
    0
  );
}


// ============================================================
// TOKENS DEL PLAN CONSUMIDOS POR USUARIO
//
// ESTA ES LA FUNCIÓN IMPORTANTE PARA PLANES ORGANIZACIONALES.
//
// Ejemplo:
//
// RH organización:
// 2,000,000 tokens
// 5 licencias
//
// Cada usuario:
// 400,000 tokens.
//
// Aquí solamente contamos lo que gastó ese usuario.
// ============================================================

export async function obtenerTokensPlanConsumidosUsuarioMes(
  idOrganizacion,
  idUsuario,
  connection = pool
) {

  if (
    !idOrganizacion ||
    !idUsuario
  ) {

    return 0;

  }


  const [rows] =
    await connection.query(
      `
        SELECT

          COALESCE(
            SUM(
              tokens_plan_consumidos
            ),
            0
          )
            AS tokens_plan_consumidos

        FROM consumo_ia

        WHERE
          id_organizacion = ?

          AND id_usuario = ?

          AND creado_en >=
            DATE_FORMAT(
              CURRENT_DATE,
              '%Y-%m-01'
            )

          AND creado_en <
            DATE_ADD(
              DATE_FORMAT(
                CURRENT_DATE,
                '%Y-%m-01'
              ),
              INTERVAL 1 MONTH
            )
      `,
      [

        Number(
          idOrganizacion
        ),

        Number(
          idUsuario
        )

      ]
    );


  return Number(
    rows?.[0]
      ?.tokens_plan_consumidos ||
    0
  );
}


// ============================================================
// OBTENER SALDO DE RECARGAS POR USUARIO
//
// IMPORTANTE:
//
// Las recargas organizacionales se compran para toda la
// organización, pero se reparte una cantidad por licencia.
//
// Ejemplo:
//
// RH:
// compra 2,000,000
// 5 licencias
//
// tokens_por_usuario = 400,000.
//
// Cada usuario tiene su propio consumo acumulado.
// ============================================================

export async function obtenerSaldoRecargasIA(
  idOrganizacion,
  idUsuario,
  connection = pool
) {

  if (
    !idOrganizacion ||
    !idUsuario
  ) {

    return {

      recargas_activas:
        0,

      tokens_recarga_asignados:
        0,

      tokens_recarga_consumidos:
        0,

      tokens_recarga_disponibles:
        0

    };

  }


  // ==========================================================
  // TOTAL QUE LE CORRESPONDE A ESTA LICENCIA
  // ==========================================================

  const [recargas] =
    await connection.query(
      `
        SELECT

          COUNT(*)
            AS recargas_activas,

          COALESCE(
            SUM(
              tokens_por_usuario
            ),
            0
          )
            AS tokens_recarga_asignados

        FROM recargas_ia

        WHERE
          id_organizacion = ?

          AND estado IN (
            'activa',
            'agotada'
          )
      `,
      [
        Number(
          idOrganizacion
        )
      ]
    );


  // ==========================================================
  // TODO LO QUE ESTE USUARIO HA CONSUMIDO DE RECARGAS
  //
  // No filtramos por mes porque las recargas se acumulan.
  // ==========================================================

  const [consumo] =
    await connection.query(
      `
        SELECT

          COALESCE(
            SUM(
              tokens_recarga_consumidos
            ),
            0
          )
            AS tokens_recarga_consumidos

        FROM consumo_ia

        WHERE
          id_organizacion = ?

          AND id_usuario = ?
      `,
      [

        Number(
          idOrganizacion
        ),

        Number(
          idUsuario
        )

      ]
    );


  const asignados =
    Number(
      recargas?.[0]
        ?.tokens_recarga_asignados ||
      0
    );


  const consumidos =
    Number(
      consumo?.[0]
        ?.tokens_recarga_consumidos ||
      0
    );


  const disponibles =
    Math.max(
      asignados -
      consumidos,
      0
    );


  return {

    recargas_activas:
      Number(
        recargas?.[0]
          ?.recargas_activas ||
        0
      ),

    tokens_recarga_asignados:
      asignados,

    tokens_recarga_consumidos:
      consumidos,

    tokens_recarga_disponibles:
      disponibles

  };

}


// ============================================================
// OBTENER SALDO COMPLETO IA DE UN USUARIO
//
// AQUÍ SE DIVIDE EL PLAN ENTRE LAS LICENCIAS.
//
// INDEPENDIENTE:
// usa todos los tokens del plan.
//
// ORGANIZACIÓN:
// tokens plan / licencias_totales.
//
// Ejemplo RH:
// 2,000,000 / 5 = 400,000 por usuario.
// ============================================================

export async function obtenerSaldoIA(
  idOrganizacion,
  idUsuario
) {

  const plan =
    await obtenerPlanIAOrganizacion(
      idOrganizacion
    );


  if (!plan) {

    return {

      plan:
        null,

      tokens_plan_organizacion:
        0,

      licencias_plan:
        0,

      tokens_plan_mensuales:
        0,

      tokens_plan_por_usuario:
        0,

      tokens_plan_consumidos:
        0,

      tokens_plan_disponibles:
        0,

      porcentaje_plan_usado:
        0,

      recargas_activas:
        0,

      tokens_recarga_asignados:
        0,

      tokens_recarga_consumidos:
        0,

      tokens_recarga_disponibles:
        0,

      tokens_total_disponibles:
        0

    };

  }


  const tipoOrganizacion =
    String(
      plan.organizacion_tipo ||
      ""
    )
      .trim()
      .toLowerCase();


  const esIndependiente =
    tipoOrganizacion ===
    "independiente";


  // ==========================================================
  // LICENCIAS
  // ==========================================================

  const licenciasPlan =
    esIndependiente

      ? 1

      : Math.max(
          Number(
            plan.licencias_totales ||
            1
          ),
          1
        );


  // ==========================================================
  // TOTAL QUE CONTRATÓ LA ORGANIZACIÓN
  // ==========================================================

  const tokensPlanOrganizacion =
    Number(
      plan.tokens_ia_mensuales ||
      0
    );


  // ==========================================================
  // CUÁNTO LE CORRESPONDE A CADA USUARIO
  // ==========================================================

  const limitePlanUsuario =
    esIndependiente

      ? tokensPlanOrganizacion

      : Math.floor(
          tokensPlanOrganizacion /
          licenciasPlan
        );


  // ==========================================================
  // CONSUMO DEL USUARIO
  // ==========================================================

  const usadosPlan =
    idUsuario

      ? await obtenerTokensPlanConsumidosUsuarioMes(

          idOrganizacion,
          idUsuario

        )

      : 0;


  const disponiblesPlan =
    Math.max(
      limitePlanUsuario -
      usadosPlan,
      0
    );


  // ==========================================================
  // RECARGAS DEL USUARIO
  // ==========================================================

  const recargas =
    idUsuario

      ? await obtenerSaldoRecargasIA(

          idOrganizacion,
          idUsuario

        )

      : {

          recargas_activas:
            0,

          tokens_recarga_asignados:
            0,

          tokens_recarga_consumidos:
            0,

          tokens_recarga_disponibles:
            0

        };


  const disponiblesRecarga =
    Number(
      recargas
        .tokens_recarga_disponibles ||
      0
    );


  const porcentajePlanUsado =
    limitePlanUsuario > 0

      ? Number(
          Math.min(
            (
              usadosPlan /
              limitePlanUsuario
            ) *
            100,
            100
          ).toFixed(
            1
          )
        )

      : 0;


  return {

    plan: {

      id_plan:
        plan.id_plan,

      id_suscripcion:
        plan.id_suscripcion,

      nombre:
        plan.plan_nombre,

      codigo:
        plan.plan_codigo,

      tipo:
        plan.plan_tipo,

      estado:
        plan.estado,

      fecha_inicio:
        plan.fecha_inicio,

      fecha_fin:
        plan.fecha_fin,

      proxima_renovacion:
        plan.proxima_renovacion,

      tipo_organizacion:
        plan.organizacion_tipo,

      perfil_independiente:
        plan.perfil_independiente

    },


    // ========================================================
    // ORGANIZACIÓN
    // ========================================================

    tokens_plan_organizacion:
      tokensPlanOrganizacion,

    licencias_plan:
      licenciasPlan,


    // ========================================================
    // USUARIO / LICENCIA
    // ========================================================

    tokens_plan_mensuales:
      limitePlanUsuario,

    tokens_plan_por_usuario:
      limitePlanUsuario,

    tokens_plan_consumidos:
      usadosPlan,

    tokens_plan_disponibles:
      disponiblesPlan,

    porcentaje_plan_usado:
      porcentajePlanUsado,


    // ========================================================
    // RECARGAS
    // ========================================================

    recargas_activas:
      Number(
        recargas
          .recargas_activas ||
        0
      ),

    tokens_recarga_asignados:
      Number(
        recargas
          .tokens_recarga_asignados ||
        0
      ),

    tokens_recarga_consumidos:
      Number(
        recargas
          .tokens_recarga_consumidos ||
        0
      ),

    tokens_recarga_disponibles:
      disponiblesRecarga,


    // ========================================================
    // TOTAL
    // ========================================================

    tokens_total_disponibles:
      disponiblesPlan +
      disponiblesRecarga

  };

}


// ============================================================
// VALIDAR SALDO IA
//
// Se utilizará antes de enviar una petición real a Gemini
// u OpenAI.
//
// El saldo se valida por usuario/licencia.
// ============================================================

export async function validarSaldoIA({

  idOrganizacion,
  idUsuario,

  tokensEstimados = 1

}) {

  if (
    !idOrganizacion ||
    !idUsuario
  ) {

    return {

      ok:
        false,

      status:
        403,

      code:
        "USUARIO_ORGANIZACION_REQUERIDOS",

      message:
        "No fue posible identificar al usuario y su organización.",

      saldo:
        null

    };

  }


  const saldo =
    await obtenerSaldoIA(
      idOrganizacion,
      idUsuario
    );


  const necesarios =
    Math.max(
      enteroSeguro(
        tokensEstimados
      ),
      1
    );


  if (
    saldo
      .tokens_total_disponibles <
    necesarios
  ) {

    return {

      ok:
        false,

      status:
        402,

      code:
        "IA_SIN_SALDO",

      message:
        "Ya no tienes tokens de IA disponibles. Puedes esperar la renovación de tu plan o comprar una recarga.",

      saldo

    };

  }


  return {

    ok:
      true,

    saldo

  };

}


// ============================================================
// REGISTRAR RECARGA IA
//
// INDEPENDIENTE:
// todos los tokens son para el usuario.
//
// ORGANIZACIÓN:
// se divide entre licencias_totales.
//
// EJEMPLO:
//
// 2,000,000 / 5 = 400,000 por licencia.
// ============================================================

export async function registrarRecargaIA({

  idOrganizacion,

  idUsuarioCompra = null,

  tokensComprados,

  montoMxn = null,

  estado = "activa",

  proveedorPago = null,

  referenciaPago = null,

  origen = "compra"

}) {

  const organizacion =
    Number(
      idOrganizacion
    );


  const tokens =
    enteroSeguro(
      tokensComprados
    );


  if (
    !organizacion ||
    tokens <= 0
  ) {

    return {

      ok:
        false,

      message:
        "La organización y la cantidad de tokens son obligatorias."

    };

  }


  // ==========================================================
  // PLAN ACTUAL
  // ==========================================================

  const plan =
    await obtenerPlanIAOrganizacion(
      organizacion
    );


  if (!plan) {

    return {

      ok:
        false,

      message:
        "No se encontró una suscripción activa para calcular la recarga."

    };

  }


  const tipoOrganizacion =
    String(
      plan.organizacion_tipo ||
      ""
    )
      .trim()
      .toLowerCase();


  const esIndependiente =
    tipoOrganizacion ===
    "independiente";


  // ==========================================================
  // CUÁNTAS LICENCIAS RECIBEN LA RECARGA
  // ==========================================================

  const licenciasDistribuidas =
    esIndependiente

      ? 1

      : Math.max(
          Number(
            plan.licencias_totales ||
            1
          ),
          1
        );


  // ==========================================================
  // TOKENS POR LICENCIA
  // ==========================================================

  const tokensPorUsuario =
    esIndependiente

      ? tokens

      : Math.floor(
          tokens /
          licenciasDistribuidas
        );


  // ==========================================================
  // NORMALIZAR ESTADO
  // ==========================================================

  const estadoNormalizado =
    String(
      estado ||
      ""
    )
      .trim()
      .toLowerCase();


  const estadosPermitidos = [
    "pendiente",
    "activa",
    "agotada",
    "cancelada"
  ];


  const estadoFinal =
    estadosPermitidos.includes(
      estadoNormalizado
    )

      ? estadoNormalizado

      : "activa";


  // ==========================================================
  // NORMALIZAR ORIGEN
  // ==========================================================

  const origenNormalizado =
    String(
      origen ||
      ""
    )
      .trim()
      .toLowerCase();


  const origenesPermitidos = [
    "compra",
    "cortesia",
    "ajuste"
  ];


  const origenFinal =
    origenesPermitidos.includes(
      origenNormalizado
    )

      ? origenNormalizado

      : "compra";


  const tokensDisponibles =
    estadoFinal ===
    "activa"

      ? tokens

      : 0;


  const tipoDistribucion =
    esIndependiente

      ? "individual"

      : "organizacion";


  // ==========================================================
  // INSERT
  // ==========================================================

  const [resultado] =
    await pool.query(
      `
        INSERT INTO recargas_ia
        (
          id_organizacion,

          id_usuario_compra,

          tokens_comprados,
          tokens_disponibles,

          licencias_distribuidas,

          tokens_por_usuario,

          tipo_distribucion,

          monto_mxn,

          estado,

          proveedor_pago,

          referencia_pago,

          origen,

          fecha_compra,

          fecha_activacion,

          creado_en
        )
        VALUES
        (
          ?,

          ?,

          ?,
          ?,

          ?,

          ?,

          ?,

          ?,

          ?,

          ?,

          ?,

          ?,

          NOW(),

          ?,

          NOW()
        )
      `,
      [

        organizacion,

        idUsuarioCompra
          ? Number(
              idUsuarioCompra
            )
          : null,

        tokens,

        tokensDisponibles,

        licenciasDistribuidas,

        tokensPorUsuario,

        tipoDistribucion,

        montoMxn !== null &&
        montoMxn !== undefined
          ? Number(
              montoMxn
            )
          : null,

        estadoFinal,

        proveedorPago
          ? String(
              proveedorPago
            ).trim()
          : null,

        referenciaPago
          ? String(
              referenciaPago
            ).trim()
          : null,

        origenFinal,

        estadoFinal ===
        "activa"
          ? new Date()
          : null

      ]
    );


  console.log(
    "➕ RECARGA IA REGISTRADA:",
    {

      id_recarga:
        resultado.insertId,

      id_organizacion:
        organizacion,

      tokens_comprados:
        tokens,

      licencias_distribuidas:
        licenciasDistribuidas,

      tokens_por_usuario:
        tokensPorUsuario,

      tipo_distribucion:
        tipoDistribucion,

      monto_mxn:
        montoMxn,

      estado:
        estadoFinal

    }
  );


  return {

    ok:
      true,

    id_recarga:
      resultado.insertId,

    id_organizacion:
      organizacion,

    tokens_comprados:
      tokens,

    tokens_disponibles:
      tokensDisponibles,

    licencias_distribuidas:
      licenciasDistribuidas,

    tokens_por_usuario:
      tokensPorUsuario,

    tipo_distribucion:
      tipoDistribucion,

    monto_mxn:
      montoMxn,

    estado:
      estadoFinal,

    origen:
      origenFinal

  };

}


// ============================================================
// ACTIVAR RECARGA PENDIENTE
//
// Se utilizará después con Mercado Pago:
//
// pago aprobado
//      ↓
// recarga activa.
// ============================================================

export async function activarRecargaIA({

  idRecarga,

  referenciaPago = null

}) {

  const id =
    Number(
      idRecarga
    );


  if (!id) {

    return {

      ok:
        false,

      message:
        "La recarga no es válida."

    };

  }


  const [resultado] =
    await pool.query(
      `
        UPDATE recargas_ia

        SET

          estado = 'activa',

          tokens_disponibles =
            CASE

              WHEN tokens_disponibles <= 0
                THEN tokens_comprados

              ELSE tokens_disponibles

            END,

          referencia_pago =
            COALESCE(
              ?,
              referencia_pago
            ),

          fecha_activacion =
            COALESCE(
              fecha_activacion,
              NOW()
            )

        WHERE
          id_recarga = ?

          AND estado = 'pendiente'
      `,
      [

        referenciaPago
          ? String(
              referenciaPago
            ).trim()
          : null,

        id

      ]
    );


  return {

    ok:
      true,

    afectados:
      resultado.affectedRows

  };

}


// ============================================================
// LISTAR RECARGAS DE UNA ORGANIZACIÓN
// ============================================================

export async function listarRecargasIA(
  idOrganizacion
) {

  if (!idOrganizacion) {

    return [];

  }


  const [rows] =
    await pool.query(
      `
        SELECT

          id_recarga,

          id_organizacion,

          id_usuario_compra,

          tokens_comprados,

          tokens_disponibles,

          licencias_distribuidas,

          tokens_por_usuario,

          tipo_distribucion,

          monto_mxn,

          estado,

          proveedor_pago,

          referencia_pago,

          origen,

          fecha_compra,

          fecha_activacion,

          fecha_agotamiento,

          creado_en

        FROM recargas_ia

        WHERE
          id_organizacion = ?

        ORDER BY
          id_recarga DESC
      `,
      [
        Number(
          idOrganizacion
        )
      ]
    );


  return rows;

}


// ============================================================
// REGISTRAR CONSUMO IA
//
// REGLA:
//
// 1. Cada usuario tiene su propio límite del plan.
// 2. Primero usa tokens de su plan.
// 3. Después usa su porción de recargas.
// 4. Las recargas sobrantes no se pierden.
// ============================================================

export async function registrarConsumoIA({

  idOrganizacion = null,

  idUsuario = null,

  proveedor,

  modelo = null,

  modulo = null,

  operacion = null,

  tokensEntrada = 0,

  tokensSalida = 0,

  tokensRazonamiento = 0,

  tokensTotal = 0,

  exitoso = true

}) {

  const connection =
    await pool.getConnection();


  try {

    await connection
      .beginTransaction();


    // ========================================================
    // TOKENS
    // ========================================================

    const entrada =
      enteroSeguro(
        tokensEntrada
      );


    const salida =
      enteroSeguro(
        tokensSalida
      );


    const razonamiento =
      enteroSeguro(
        tokensRazonamiento
      );


    let total =
      enteroSeguro(
        tokensTotal
      );


    if (
      total <= 0
    ) {

      total =
        entrada +
        salida +
        razonamiento;

    }


    // ========================================================
    // COSTO
    // ========================================================

    const costo =
      calcularCostoIA({

        proveedor,

        modelo,

        tokensEntrada:
          entrada,

        tokensSalida:
          salida,

        tokensRazonamiento:
          razonamiento

      });


    const costoEstimadoUsd =
      costo.costo_total_usd;


    // ========================================================
    // DISTRIBUCIÓN DE CONSUMO
    // ========================================================

    let tokensPlanConsumidos =
      0;


    let tokensRecargaConsumidos =
      0;


    let tokensSinSaldo =
      0;


    if (
      idOrganizacion &&
      idUsuario &&
      total > 0
    ) {

      // ======================================================
      // PLAN
      // ======================================================

      const plan =
        await obtenerPlanIAOrganizacion(
          idOrganizacion,
          connection
        );


      const tipoOrganizacion =
        String(
          plan
            ?.organizacion_tipo ||
          ""
        )
          .trim()
          .toLowerCase();


      const esIndependiente =
        tipoOrganizacion ===
        "independiente";


      const licencias =
        esIndependiente

          ? 1

          : Math.max(
              Number(
                plan
                  ?.licencias_totales ||
                1
              ),
              1
            );


      const totalPlan =
        Number(
          plan
            ?.tokens_ia_mensuales ||
          0
        );


      const limitePlanUsuario =
        esIndependiente

          ? totalPlan

          : Math.floor(
              totalPlan /
              licencias
            );


      // ======================================================
      // CONSUMO DEL USUARIO
      // ======================================================

      const usadosPlan =
        await obtenerTokensPlanConsumidosUsuarioMes(

          idOrganizacion,

          idUsuario,

          connection

        );


      const disponiblesPlan =
        Math.max(
          limitePlanUsuario -
          usadosPlan,
          0
        );


      // ======================================================
      // PRIMERO PLAN
      // ======================================================

      tokensPlanConsumidos =
        Math.min(
          total,
          disponiblesPlan
        );


      let restantes =
        total -
        tokensPlanConsumidos;


      // ======================================================
      // DESPUÉS RECARGAS
      // ======================================================

      if (
        restantes > 0
      ) {

        const saldoRecargas =
          await obtenerSaldoRecargasIA(

            idOrganizacion,

            idUsuario,

            connection

          );


        const disponiblesRecarga =
          Number(
            saldoRecargas
              ?.tokens_recarga_disponibles ||
            0
          );


        tokensRecargaConsumidos =
          Math.min(
            restantes,
            disponiblesRecarga
          );


        restantes -=
          tokensRecargaConsumidos;


        tokensSinSaldo =
          Math.max(
            restantes,
            0
          );

      }

    }


    // ========================================================
    // GUARDAR CONSUMO
    // ========================================================

    const [resultado] =
      await connection.query(
        `
          INSERT INTO consumo_ia
          (
            id_organizacion,

            id_usuario,

            proveedor,

            modelo,

            modulo,

            operacion,

            tokens_entrada,

            tokens_salida,

            tokens_razonamiento,

            tokens_total,

            tokens_plan_consumidos,

            tokens_recarga_consumidos,

            tokens_sin_saldo,

            costo_estimado_usd,

            exitoso,

            creado_en
          )
          VALUES
          (
            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            NOW()
          )
        `,
        [

          idOrganizacion
            ? Number(
                idOrganizacion
              )
            : null,


          idUsuario
            ? Number(
                idUsuario
              )
            : null,


          String(
            proveedor ||
            "desconocido"
          )
            .trim()
            .toLowerCase(),


          modelo
            ? String(
                modelo
              ).trim()
            : null,


          modulo
            ? String(
                modulo
              ).trim()
            : null,


          operacion
            ? String(
                operacion
              ).trim()
            : null,


          entrada,

          salida,

          razonamiento,

          total,

          tokensPlanConsumidos,

          tokensRecargaConsumidos,

          tokensSinSaldo,

          costoEstimadoUsd,

          exitoso
            ? 1
            : 0

        ]
      );


    await connection
      .commit();


    console.log(
      "💰 CONSUMO IA GUARDADO:",
      {

        id_consumo:
          resultado.insertId,

        id_organizacion:
          idOrganizacion ||
          null,

        id_usuario:
          idUsuario ||
          null,

        proveedor,

        modelo,

        tokens_entrada:
          entrada,

        tokens_salida:
          salida,

        tokens_razonamiento:
          razonamiento,

        tokens_total:
          total,

        tokens_plan_consumidos:
          tokensPlanConsumidos,

        tokens_recarga_consumidos:
          tokensRecargaConsumidos,

        tokens_sin_saldo:
          tokensSinSaldo,

        costo_estimado_usd:
          costoEstimadoUsd

      }
    );


    return {

      ok:
        true,

      id_consumo:
        resultado.insertId,

      tokens_entrada:
        entrada,

      tokens_salida:
        salida,

      tokens_razonamiento:
        razonamiento,

      tokens_total:
        total,

      tokens_plan_consumidos:
        tokensPlanConsumidos,

      tokens_recarga_consumidos:
        tokensRecargaConsumidos,

      tokens_sin_saldo:
        tokensSinSaldo,

      costo_estimado_usd:
        costoEstimadoUsd,

      detalle_costo:
        costo

    };


  } catch (error) {

    try {

      await connection
        .rollback();

    } catch {

      // Sin acción.

    }


    console.error(
      "⚠️ No se pudo registrar consumo IA:",
      error.message
    );


    return {

      ok:
        false,

      error:
        error.message

    };


  } finally {

    connection.release();

  }

}


// ============================================================
// OBTENER CONSUMO IA DEL MES POR ORGANIZACIÓN
//
// Se conserva para reportes generales.
// ============================================================

export async function obtenerConsumoIAMes(
  idOrganizacion
) {

  try {

    const [rows] =
      await pool.query(
        `
          SELECT

            COUNT(*)
              AS solicitudes,

            COALESCE(
              SUM(
                tokens_entrada
              ),
              0
            )
              AS tokens_entrada,

            COALESCE(
              SUM(
                tokens_salida
              ),
              0
            )
              AS tokens_salida,

            COALESCE(
              SUM(
                tokens_razonamiento
              ),
              0
            )
              AS tokens_razonamiento,

            COALESCE(
              SUM(
                tokens_total
              ),
              0
            )
              AS tokens_total,

            COALESCE(
              SUM(
                tokens_plan_consumidos
              ),
              0
            )
              AS tokens_plan_consumidos,

            COALESCE(
              SUM(
                tokens_recarga_consumidos
              ),
              0
            )
              AS tokens_recarga_consumidos,

            COALESCE(
              SUM(
                tokens_sin_saldo
              ),
              0
            )
              AS tokens_sin_saldo,

            COALESCE(
              SUM(
                costo_estimado_usd
              ),
              0
            )
              AS costo_estimado_usd

          FROM consumo_ia

          WHERE
            id_organizacion = ?

            AND creado_en >=
              DATE_FORMAT(
                CURRENT_DATE,
                '%Y-%m-01'
              )

            AND creado_en <
              DATE_ADD(
                DATE_FORMAT(
                  CURRENT_DATE,
                  '%Y-%m-01'
                ),
                INTERVAL 1 MONTH
              )
        `,
        [
          idOrganizacion
        ]
      );


    const resultado =
      rows[0] ||
      {};


    return {

      solicitudes:
        Number(
          resultado
            .solicitudes ||
          0
        ),

      tokens_entrada:
        Number(
          resultado
            .tokens_entrada ||
          0
        ),

      tokens_salida:
        Number(
          resultado
            .tokens_salida ||
          0
        ),

      tokens_razonamiento:
        Number(
          resultado
            .tokens_razonamiento ||
          0
        ),

      tokens_total:
        Number(
          resultado
            .tokens_total ||
          0
        ),

      tokens_plan_consumidos:
        Number(
          resultado
            .tokens_plan_consumidos ||
          0
        ),

      tokens_recarga_consumidos:
        Number(
          resultado
            .tokens_recarga_consumidos ||
          0
        ),

      tokens_sin_saldo:
        Number(
          resultado
            .tokens_sin_saldo ||
          0
        ),

      costo_estimado_usd:
        Number(
          resultado
            .costo_estimado_usd ||
          0
        )

    };


  } catch (error) {

    console.error(
      "❌ Error consultando consumo IA mensual:",
      error.message
    );


    throw error;

  }

}


// ============================================================
// OBTENER CONSUMO IA POR USUARIO
//
// ESTE ES EL QUE UTILIZA EL DASHBOARD PERSONAL.
// ============================================================

export async function obtenerConsumoIAUsuarioMes(
  idUsuario
) {

  try {

    const [rows] =
      await pool.query(
        `
          SELECT

            COUNT(*)
              AS solicitudes,

            COALESCE(
              SUM(
                tokens_entrada
              ),
              0
            )
              AS tokens_entrada,

            COALESCE(
              SUM(
                tokens_salida
              ),
              0
            )
              AS tokens_salida,

            COALESCE(
              SUM(
                tokens_razonamiento
              ),
              0
            )
              AS tokens_razonamiento,

            COALESCE(
              SUM(
                tokens_total
              ),
              0
            )
              AS tokens_total,

            COALESCE(
              SUM(
                tokens_plan_consumidos
              ),
              0
            )
              AS tokens_plan_consumidos,

            COALESCE(
              SUM(
                tokens_recarga_consumidos
              ),
              0
            )
              AS tokens_recarga_consumidos,

            COALESCE(
              SUM(
                tokens_sin_saldo
              ),
              0
            )
              AS tokens_sin_saldo,

            COALESCE(
              SUM(
                costo_estimado_usd
              ),
              0
            )
              AS costo_estimado_usd

          FROM consumo_ia

          WHERE
            id_usuario = ?

            AND creado_en >=
              DATE_FORMAT(
                CURRENT_DATE,
                '%Y-%m-01'
              )

            AND creado_en <
              DATE_ADD(
                DATE_FORMAT(
                  CURRENT_DATE,
                  '%Y-%m-01'
                ),
                INTERVAL 1 MONTH
              )
        `,
        [
          idUsuario
        ]
      );


    const resultado =
      rows[0] ||
      {};


    return {

      solicitudes:
        Number(
          resultado
            .solicitudes ||
          0
        ),

      tokens_entrada:
        Number(
          resultado
            .tokens_entrada ||
          0
        ),

      tokens_salida:
        Number(
          resultado
            .tokens_salida ||
          0
        ),

      tokens_razonamiento:
        Number(
          resultado
            .tokens_razonamiento ||
          0
        ),

      tokens_total:
        Number(
          resultado
            .tokens_total ||
          0
        ),

      tokens_plan_consumidos:
        Number(
          resultado
            .tokens_plan_consumidos ||
          0
        ),

      tokens_recarga_consumidos:
        Number(
          resultado
            .tokens_recarga_consumidos ||
          0
        ),

      tokens_sin_saldo:
        Number(
          resultado
            .tokens_sin_saldo ||
          0
        ),

      costo_estimado_usd:
        Number(
          resultado
            .costo_estimado_usd ||
          0
        )

    };


  } catch (error) {

    console.error(
      "❌ Error consultando consumo IA del usuario:",
      error.message
    );


    throw error;

  }

}


// ============================================================
// REGISTRAR ARCHIVO EN ALMACENAMIENTO
// ============================================================

export async function registrarArchivoAlmacenamiento({

  idOrganizacion = null,

  idUsuario = null,

  modulo = null,

  tipoArchivo = null,

  nombreOriginal = null,

  nombreGuardado = null,

  rutaArchivo = null,

  mimeType = null,

  tamanoBytes = 0

},
  connection = pool
) {

  try {

    const tamano =
      enteroSeguro(
        tamanoBytes
      );


    const [resultado] =
      await connection.query(
        `
          INSERT INTO almacenamiento_archivos
          (
            id_organizacion,

            id_usuario,

            modulo,

            tipo_archivo,

            nombre_original,

            nombre_guardado,

            ruta_archivo,

            mime_type,

            tamano_bytes,

            activo,

            creado_en
          )
          VALUES
          (
            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            ?,

            1,

            NOW()
          )
        `,
        [

          idOrganizacion
            ? Number(
                idOrganizacion
              )
            : null,


          idUsuario
            ? Number(
                idUsuario
              )
            : null,


          modulo
            ? String(
                modulo
              ).trim()
            : null,


          tipoArchivo
            ? String(
                tipoArchivo
              ).trim()
            : null,


          nombreOriginal ||
          null,


          nombreGuardado ||
          null,


          rutaArchivo ||
          null,


          mimeType ||
          null,


          tamano

        ]
      );


    console.log(
      "💾 ALMACENAMIENTO REGISTRADO:",
      {

        id_registro:
          resultado.insertId,

        id_organizacion:
          idOrganizacion ||
          null,

        tamano_bytes:
          tamano,

        tamano_mb:
          Number(
            (
              tamano /
              1024 /
              1024
            ).toFixed(
              2
            )
          )

      }
    );


    return {

      ok:
        true,

      id_registro:
        resultado.insertId,

      tamano_bytes:
        tamano,

      tamano_mb:
        Number(
          (
            tamano /
            1024 /
            1024
          ).toFixed(
            2
          )
        )

    };


  } catch (error) {

    console.error(
      "⚠️ No se pudo registrar almacenamiento:",
      error.message
    );


    return {

      ok:
        false,

      error:
        error.message

    };

  }

}


// ============================================================
// MARCAR ARCHIVO COMO ELIMINADO
// ============================================================

export async function eliminarRegistroAlmacenamiento(
  idRegistro
,
  connection = pool
) {

  try {

    const [resultado] =
      await connection.query(
        `
          UPDATE almacenamiento_archivos

          SET

            activo = 0,

            eliminado_en =
              NOW()

          WHERE
            id_registro = ?

            AND activo = 1
        `,
        [
          idRegistro
        ]
      );


    return {

      ok:
        true,

      afectados:
        resultado.affectedRows

    };


  } catch (error) {

    console.error(
      "❌ Error eliminando registro de almacenamiento:",
      error.message
    );


    throw error;

  }

}


// ============================================================
// OBTENER ALMACENAMIENTO USADO POR ORGANIZACIÓN
// ============================================================

export async function obtenerAlmacenamientoUsado(
  idOrganizacion
,
  connection = pool
) {

  try {

    const [rows] =
      await connection.query(
        `
          SELECT

            COUNT(*)
              AS archivos,

            COALESCE(
              SUM(
                tamano_bytes
              ),
              0
            )
              AS bytes_usados

          FROM almacenamiento_archivos

          WHERE
            id_organizacion = ?

            AND activo = 1
        `,
        [
          idOrganizacion
        ]
      );


    const resultado =
      rows[0] ||
      {};


    const bytes =
      Number(
        resultado
          .bytes_usados ||
        0
      );


    const kb =
      bytes /
      1024;


    const mb =
      kb /
      1024;


    const gb =
      mb /
      1024;


    return {

      archivos:
        Number(
          resultado
            .archivos ||
          0
        ),

      bytes_usados:
        bytes,

      kb_usados:
        Number(
          kb.toFixed(
            2
          )
        ),

      mb_usados:
        Number(
          mb.toFixed(
            2
          )
        ),

      gb_usados:
        Number(
          gb.toFixed(
            4
          )
        )

    };


  } catch (error) {

    console.error(
      "❌ Error consultando almacenamiento:",
      error.message
    );


    throw error;

  }

}


// ============================================================
// OBTENER ALMACENAMIENTO POR USUARIO
// ============================================================

export async function obtenerAlmacenamientoUsuario(
  idUsuario
) {

  try {

    const [rows] =
      await pool.query(
        `
          SELECT

            COUNT(*)
              AS archivos,

            COALESCE(
              SUM(
                tamano_bytes
              ),
              0
            )
              AS bytes_usados

          FROM almacenamiento_archivos

          WHERE
            id_usuario = ?

            AND activo = 1
        `,
        [
          idUsuario
        ]
      );


    const resultado =
      rows[0] ||
      {};


    const bytes =
      Number(
        resultado
          .bytes_usados ||
        0
      );


    return {

      archivos:
        Number(
          resultado
            .archivos ||
          0
        ),

      bytes_usados:
        bytes,

      mb_usados:
        Number(
          (
            bytes /
            1024 /
            1024
          ).toFixed(
            2
          )
        ),

      gb_usados:
        Number(
          (
            bytes /
            1024 /
            1024 /
            1024
          ).toFixed(
            4
          )
        )

    };


  } catch (error) {

    console.error(
      "❌ Error consultando almacenamiento del usuario:",
      error.message
    );


    throw error;

  }

}


// ============================================================
// RESUMEN GENERAL DE CONSUMO
//
// Si recibe idUsuario:
//
// IA = consumo de ESA licencia.
// Saldo = saldo de ESA licencia.
//
// Almacenamiento continúa siendo de la organización.
// ============================================================

export async function obtenerResumenConsumo(
  idOrganizacion,
  idUsuario = null
) {

  const ia =
    idUsuario

      ? await obtenerConsumoIAUsuarioMes(
          idUsuario
        )

      : await obtenerConsumoIAMes(
          idOrganizacion
        );


  const almacenamiento =
    await obtenerAlmacenamientoUsado(
      idOrganizacion
    );


  const saldoIA =
    idUsuario

      ? await obtenerSaldoIA(
          idOrganizacion,
          idUsuario
        )

      : null;


  return {

    ia,

    almacenamiento,

    saldo_ia:
      saldoIA

  };

}