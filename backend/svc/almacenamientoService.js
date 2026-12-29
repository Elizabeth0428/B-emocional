// ==================================================
// backend/svc/almacenamientoService.js
// ==================================================

import pool from "../config/database.js";

// ==================================================
// CONSTANTES
// ==================================================

const BYTES_POR_MB = 1024 * 1024;
const MB_POR_GB = 1024;

// ==================================================
// AUXILIARES
// ==================================================

function redondear(valor, decimales = 2) {
  return Number(Number(valor || 0).toFixed(decimales));
}

function validarIdOrganizacion(idOrganizacion) {
  const id = Number(idOrganizacion);

  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new Error("Organización no válida.");
  }

  return id;
}

// ==================================================
// OBTENER ORGANIZACIÓN DEL USUARIO
// ==================================================

export async function obtenerOrganizacionAlmacenamiento(
  idUsuario,
  conexion = pool
) {
  const id = Number(idUsuario);

  if (!Number.isSafeInteger(id) || id <= 0) {
    return null;
  }

  const [usuarios] = await conexion.query(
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
    [id]
  );

  if (!usuarios.length) {
    return null;
  }

  return Number(usuarios[0].id_organizacion) || null;
}

// ==================================================
// OBTENER PLAN DE ALMACENAMIENTO
// ==================================================

export async function obtenerPlanAlmacenamiento(
  idOrganizacion,
  conexion = pool
) {
  const id = validarIdOrganizacion(idOrganizacion);

  const [suscripciones] = await conexion.query(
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

        p.nombre AS plan_nombre,
        p.codigo AS plan_codigo,
        p.tipo AS plan_tipo,
        p.almacenamiento_mb

      FROM suscripciones s

      INNER JOIN planes p
        ON p.id_plan = s.id_plan

      INNER JOIN organizaciones o
        ON o.id_organizacion = s.id_organizacion

      WHERE s.id_organizacion = ?

        AND s.estado IN ('activa', 'prueba')

        AND p.activo = 1

        AND o.estado = 'activa'

        AND s.fecha_inicio <= CURRENT_DATE()

        AND (
          s.fecha_fin IS NULL
          OR s.fecha_fin >= CURRENT_DATE()
        )

      ORDER BY
        CASE
          WHEN s.estado = 'activa' THEN 1
          ELSE 2
        END,
        s.id_suscripcion DESC

      LIMIT 1
    `,
    [id]
  );

  return suscripciones[0] || null;
}

// ==================================================
// OBTENER PAQUETES DISPONIBLES
// ==================================================

export async function obtenerPaquetesAlmacenamiento(
  conexion = pool
) {
  const [paquetes] = await conexion.query(
    `
      SELECT
        id_paquete,
        nombre,
        codigo,
        descripcion,
        almacenamiento_mb,
        precio_mensual,
        activo,
        orden

      FROM paquetes_almacenamiento

      WHERE activo = 1

      ORDER BY orden ASC, almacenamiento_mb ASC
    `
  );

  return paquetes.map((paquete) => ({
    ...paquete,

    almacenamiento_mb:
      Number(paquete.almacenamiento_mb || 0),

    almacenamiento_gb:
      redondear(
        Number(paquete.almacenamiento_mb || 0) /
        MB_POR_GB
      ),

    precio_mensual:
      Number(paquete.precio_mensual || 0),

    moneda: "MXN",

    periodicidad: "mensual"
  }));
}

// ==================================================
// BUSCAR PAQUETE POR CÓDIGO
// ==================================================

export async function buscarPaqueteAlmacenamiento(
  codigo,
  conexion = pool
) {
  const codigoPaquete = String(codigo || "")
    .trim()
    .toUpperCase();

  if (!codigoPaquete) {
    return null;
  }

  const [paquetes] = await conexion.query(
    `
      SELECT
        id_paquete,
        nombre,
        codigo,
        descripcion,
        almacenamiento_mb,
        precio_mensual,
        activo

      FROM paquetes_almacenamiento

      WHERE codigo = ?

        AND activo = 1

      LIMIT 1
    `,
    [codigoPaquete]
  );

  if (!paquetes.length) {
    return null;
  }

  const paquete = paquetes[0];

  return {
    ...paquete,

    almacenamiento_mb:
      Number(paquete.almacenamiento_mb || 0),

    almacenamiento_gb:
      redondear(
        Number(paquete.almacenamiento_mb || 0) /
        MB_POR_GB
      ),

    precio_mensual:
      Number(paquete.precio_mensual || 0),

    moneda: "MXN",

    periodicidad: "mensual"
  };
}

// ==================================================
// OBTENER AMPLIACIONES ACTIVAS
// ==================================================

export async function obtenerAmpliacionesActivas(
  idOrganizacion,
  conexion = pool
) {
  const id = validarIdOrganizacion(idOrganizacion);

  const [ampliaciones] = await conexion.query(
    `
      SELECT
        a.id_ampliacion,
        a.id_organizacion,
        a.id_paquete,
        a.almacenamiento_mb,
        a.precio_mensual,
        a.estado,
        a.origen,
        a.renovacion_automatica,
        a.fecha_inicio,
        a.fecha_vencimiento,
        a.proxima_renovacion,
        a.fecha_cancelacion,

        p.nombre AS paquete_nombre,
        p.codigo AS paquete_codigo

      FROM ampliaciones_almacenamiento a

      LEFT JOIN paquetes_almacenamiento p
        ON p.id_paquete = a.id_paquete

      WHERE a.id_organizacion = ?

        AND a.estado = 'activa'

        AND a.fecha_inicio IS NOT NULL

        AND a.fecha_inicio <= NOW()

        AND a.fecha_vencimiento IS NOT NULL

        AND a.fecha_vencimiento > NOW()

      ORDER BY a.fecha_vencimiento ASC
    `,
    [id]
  );

  return ampliaciones.map((ampliacion) => ({
    ...ampliacion,

    almacenamiento_mb:
      Number(ampliacion.almacenamiento_mb || 0),

    almacenamiento_gb:
      redondear(
        Number(ampliacion.almacenamiento_mb || 0) /
        MB_POR_GB
      ),

    precio_mensual:
      Number(ampliacion.precio_mensual || 0),

    renovacion_automatica:
      Boolean(Number(ampliacion.renovacion_automatica))
  }));
}

// ==================================================
// OBTENER ALMACENAMIENTO ADICIONAL
// ==================================================

export async function obtenerAlmacenamientoAdicional(
  idOrganizacion,
  conexion = pool
) {
  const ampliaciones = await obtenerAmpliacionesActivas(
    idOrganizacion,
    conexion
  );

  const almacenamientoMb = ampliaciones.reduce(
    (total, ampliacion) =>
      total + Number(ampliacion.almacenamiento_mb || 0),
    0
  );

  const costoMensual = ampliaciones.reduce(
    (total, ampliacion) =>
      total + Number(ampliacion.precio_mensual || 0),
    0
  );

  const conRenovacion = ampliaciones.filter(a =>
    a.renovacion_automatica && !a.fecha_cancelacion
  );
  const sinRenovacion = ampliaciones.filter(a =>
    !a.renovacion_automatica || Boolean(a.fecha_cancelacion)
  );
  const costoRenovacion = conRenovacion.reduce(
    (total, a) => total + a.precio_mensual, 0
  );
  const capacidadPorVencer = sinRenovacion.reduce(
    (total, a) => total + a.almacenamiento_mb, 0
  );

  return {
    ampliaciones_activas: ampliaciones.length,
    ampliaciones_con_renovacion: conRenovacion.length,
    ampliaciones_sin_renovacion: sinRenovacion.length,
    costo_mensual_renovacion_mxn: redondear(costoRenovacion),
    capacidad_por_vencer_mb: capacidadPorVencer,
    proximos_vencimientos: sinRenovacion.map(a => ({
      id_ampliacion: a.id_ampliacion,
      almacenamiento_mb: a.almacenamiento_mb,
      fecha_vencimiento: a.fecha_vencimiento,
      origen: a.origen
    })),

    almacenamiento_mb: almacenamientoMb,

    almacenamiento_gb:
      redondear(almacenamientoMb / MB_POR_GB),

    costo_mensual_mxn:
      redondear(costoMensual),

    ampliaciones
  };
}

// ==================================================
// OBTENER ALMACENAMIENTO UTILIZADO
//
// EL ALMACENAMIENTO ES COMPARTIDO POR TODA
// LA ORGANIZACIÓN, NO POR LICENCIA.
// ==================================================

export async function obtenerAlmacenamientoUtilizado(
  idOrganizacion,
  conexion = pool
) {
  const id = validarIdOrganizacion(idOrganizacion);

  const [resultado] = await conexion.query(
    `
      SELECT
        COUNT(*) AS archivos,

        COALESCE(
          SUM(tamano_bytes),
          0
        ) AS bytes_usados

      FROM almacenamiento_archivos

      WHERE id_organizacion = ?

        AND activo = 1
    `,
    [id]
  );

  const archivos = Number(
    resultado[0]?.archivos || 0
  );

  const bytesUsados = Number(
    resultado[0]?.bytes_usados || 0
  );

  return {
    archivos,

    bytes_usados: bytesUsados,

    mb_usados:
      redondear(bytesUsados / BYTES_POR_MB),

    gb_usados:
      redondear(
        bytesUsados / BYTES_POR_MB / MB_POR_GB
      )
  };
}

// ==================================================
// OBTENER RESUMEN COMPLETO DE ALMACENAMIENTO
// ==================================================

export async function obtenerResumenAlmacenamiento(
  idOrganizacion,
  conexion = pool
) {
  const id = validarIdOrganizacion(idOrganizacion);

  // ==================================================
  // PLAN BASE
  // ==================================================

  const plan = await obtenerPlanAlmacenamiento(
    id,
    conexion
  );

  // ==================================================
  // AMPLIACIONES CONTRATADAS
  // ==================================================

  const adicional = await obtenerAlmacenamientoAdicional(
    id,
    conexion
  );

  // ==================================================
  // CONSUMO REAL
  // ==================================================

  const utilizado = await obtenerAlmacenamientoUtilizado(
    id,
    conexion
  );

  // ==================================================
  // CAPACIDAD
  // ==================================================

  const almacenamientoBaseMb = plan
    ? Number(plan.almacenamiento_mb || 0)
    : 0;

  const almacenamientoAdicionalMb = plan
    ? Number(adicional.almacenamiento_mb || 0)
    : 0;

  const limiteTotalMb =
    almacenamientoBaseMb +
    almacenamientoAdicionalMb;

  const limiteTotalBytes =
    limiteTotalMb * BYTES_POR_MB;

  const bytesUsados =
    utilizado.bytes_usados;

  const bytesDisponibles = Math.max(
    limiteTotalBytes - bytesUsados,
    0
  );

  const bytesExcedidos = Math.max(
    bytesUsados - limiteTotalBytes,
    0
  );

  // ==================================================
  // PORCENTAJE REAL
  // ==================================================

  const porcentajeReal = limiteTotalBytes > 0
    ? (bytesUsados / limiteTotalBytes) * 100
    : bytesUsados > 0
      ? 100
      : 0;

  const porcentaje = Math.min(
    porcentajeReal,
    100
  );

  // ==================================================
  // ESTADO DEL ALMACENAMIENTO
  // ==================================================

  let estado = "normal";

  if (!plan) {
    estado = "sin_suscripcion";

  } else if (bytesExcedidos > 0) {
    estado = "excedido";

  } else if (bytesDisponibles <= 0) {
    estado = "agotado";

  } else if (porcentajeReal >= 90) {
    estado = "critico";

  } else if (porcentajeReal >= 80) {
    estado = "advertencia";
  }

  // ==================================================
  // RESPUESTA
  // ==================================================

  return {
    id_organizacion: id,

    suscripcion_activa: Boolean(plan),

    plan: plan
      ? {
          id_plan: plan.id_plan,
          id_suscripcion: plan.id_suscripcion,
          nombre: plan.plan_nombre,
          codigo: plan.plan_codigo,
          tipo: plan.plan_tipo,
          estado: plan.estado,
          licencias_totales:
            Number(plan.licencias_totales || 1)
        }
      : null,

    archivos: utilizado.archivos,

    // PLAN BASE

    base_mb: almacenamientoBaseMb,

    base_gb:
      redondear(
        almacenamientoBaseMb / MB_POR_GB
      ),

    // ALMACENAMIENTO ADICIONAL

    adicional_mb: almacenamientoAdicionalMb,

    adicional_gb:
      redondear(
        almacenamientoAdicionalMb / MB_POR_GB
      ),

    // CAPACIDAD TOTAL

    limite_mb: limiteTotalMb,

    limite_gb:
      redondear(
        limiteTotalMb / MB_POR_GB
      ),

    limite_bytes: limiteTotalBytes,

    // CONSUMO

    usado_mb: utilizado.mb_usados,

    usado_gb: utilizado.gb_usados,

    usado_bytes: bytesUsados,

    // DISPONIBLE

    disponible_mb:
      redondear(
        bytesDisponibles / BYTES_POR_MB
      ),

    disponible_gb:
      redondear(
        bytesDisponibles /
        BYTES_POR_MB /
        MB_POR_GB
      ),

    disponible_bytes: bytesDisponibles,

    // EXCEDENTE

    excedido_mb:
      redondear(
        bytesExcedidos / BYTES_POR_MB
      ),

    excedido_bytes: bytesExcedidos,

    // INDICADORES

    porcentaje:
      redondear(porcentaje, 1),

    porcentaje_real:
      redondear(porcentajeReal, 1),

    estado,

    puede_subir_archivos:
      Boolean(plan) && bytesDisponibles > 0,

    // AMPLIACIONES

    ampliaciones_activas:
      adicional.ampliaciones_activas,

    costo_adicional_mensual_mxn:
      adicional.costo_mensual_mxn,

    ampliaciones_con_renovacion:
      adicional.ampliaciones_con_renovacion,
    ampliaciones_sin_renovacion:
      adicional.ampliaciones_sin_renovacion,
    costo_mensual_renovacion_mxn:
      adicional.costo_mensual_renovacion_mxn,
    capacidad_por_vencer_mb:
      adicional.capacidad_por_vencer_mb,
    capacidad_restante_estimada_mb: plan
      ? Math.max(0, limiteTotalMb - adicional.capacidad_por_vencer_mb)
      : 0,
    proximos_vencimientos:
      adicional.proximos_vencimientos,

    ampliaciones:
      adicional.ampliaciones
  };
}

// ==================================================
// VALIDAR CAPACIDAD ANTES DE SUBIR ARCHIVOS
//
// IMPORTANTE:
// PARA GUARDAR ARCHIVOS DEBE UTILIZARSE DENTRO
// DE UNA TRANSACCIÓN CON BLOQUEO DE ORGANIZACIÓN.
// ==================================================

export async function validarCapacidadAlmacenamiento(
  idOrganizacion,
  tamanoBytes,
  conexion = pool
) {
  const bytesSolicitados = Number(tamanoBytes);

  if (
    !Number.isSafeInteger(bytesSolicitados) ||
    bytesSolicitados <= 0
  ) {
    return {
      ok: false,
      codigo: "TAMANO_INVALIDO",
      message: "El tamaño del archivo no es válido."
    };
  }

  const resumen = await obtenerResumenAlmacenamiento(
    idOrganizacion,
    conexion
  );

  if (!resumen.suscripcion_activa) {
    return {
      ok: false,

      codigo: "SIN_SUSCRIPCION",

      message:
        "No tienes una suscripción activa.",

      almacenamiento: resumen
    };
  }

  if (
    bytesSolicitados >
    resumen.disponible_bytes
  ) {
    return {
      ok: false,

      codigo: "ALMACENAMIENTO_INSUFICIENTE",

      message:
        "No tienes suficiente almacenamiento disponible. " +
        "Puedes contratar espacio adicional para continuar.",

      requerido_mb:
        redondear(
          bytesSolicitados / BYTES_POR_MB
        ),

      disponible_mb:
        resumen.disponible_mb,

      almacenamiento: resumen
    };
  }

  return {
    ok: true,

    codigo: "CAPACIDAD_DISPONIBLE",

    message:
      "Almacenamiento disponible.",

    requerido_bytes:
      bytesSolicitados,

    requerido_mb:
      redondear(
        bytesSolicitados / BYTES_POR_MB
      ),

    restante_bytes:
      resumen.disponible_bytes -
      bytesSolicitados,

    restante_mb:
      redondear(
        (
          resumen.disponible_bytes -
          bytesSolicitados
        ) / BYTES_POR_MB
      ),

    almacenamiento: resumen
  };
}

// ==================================================
// LISTAR HISTORIAL DE AMPLIACIONES
// ==================================================

export async function listarAmpliacionesAlmacenamiento(
  idOrganizacion,
  conexion = pool
) {
  const id = validarIdOrganizacion(idOrganizacion);

  const [ampliaciones] = await conexion.query(
    `
      SELECT
        a.id_ampliacion,
        a.id_organizacion,
        a.id_paquete,
        a.almacenamiento_mb,
        a.precio_mensual,
        a.estado,
        a.origen,

        a.proveedor_pago,
        a.referencia_suscripcion,

        a.renovacion_automatica,
        a.fecha_inicio,
        a.fecha_vencimiento,
        a.proxima_renovacion,
        a.fecha_cancelacion,
        a.creado_en,

        p.nombre AS paquete_nombre,
        p.codigo AS paquete_codigo,

        CASE
          WHEN a.estado = 'activa'
            AND a.fecha_vencimiento <= NOW()
            AND a.fecha_cancelacion IS NOT NULL
          THEN 'cancelada'

          WHEN a.estado = 'activa'
            AND a.fecha_vencimiento <= NOW()
          THEN 'vencida'

          ELSE a.estado
        END AS estado_actual

      FROM ampliaciones_almacenamiento a

      LEFT JOIN paquetes_almacenamiento p
        ON p.id_paquete = a.id_paquete

      WHERE a.id_organizacion = ?

      ORDER BY a.id_ampliacion DESC
    `,
    [id]
  );

  return ampliaciones.map((ampliacion) => ({
    ...ampliacion,

    almacenamiento_mb:
      Number(ampliacion.almacenamiento_mb || 0),

    almacenamiento_gb:
      redondear(
        Number(ampliacion.almacenamiento_mb || 0) /
        MB_POR_GB
      ),

    precio_mensual:
      Number(ampliacion.precio_mensual || 0),

    renovacion_automatica:
      Boolean(
        Number(ampliacion.renovacion_automatica)
      )
  }));
}

// ==================================================
// ACTUALIZAR AMPLIACIONES VENCIDAS
//
// NO ELIMINA ARCHIVOS.
// NO ELIMINA HISTORIAL.
// ==================================================

export async function actualizarAmpliacionesVencidas(
  conexion = pool
) {
  const [resultado] = await conexion.query(
    `
      UPDATE ampliaciones_almacenamiento

      SET
        estado = 'vencida',
        actualizado_en = NOW()

      WHERE estado = 'activa'

        AND fecha_vencimiento IS NOT NULL

        AND fecha_vencimiento <= NOW()
    `
  );

  return {
    ok: true,

    ampliaciones_vencidas:
      Number(resultado.affectedRows || 0)
  };
}