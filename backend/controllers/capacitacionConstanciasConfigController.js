// ==================================================
// backend/controllers/capacitacionConstanciasConfigController.js
// MIRRORSOUL - PERSONALIZACIÓN DE CONSTANCIAS
// ==================================================

import pool from "../config/database.js";

// ==================================================
// CONFIGURACIÓN PREDETERMINADA
// ==================================================

const CONFIG_DEFAULT = {

  nombre_emisor: "",

  subtitulo: "DESARROLLO DEL TALENTO HUMANO",

  logo_url: null,

  nombre_responsable: "",

  cargo_responsable: "Responsable de capacitación",

  color_principal: "#312E81",

  color_secundario: "#BBA36A",

  diseno: "clasico",

  mostrar_calificacion: 1,

  mostrar_resultado: 1,

  mostrar_duracion: 1,

  mostrar_modalidad: 1,

  mostrar_qr: 0,

  texto_pie:
    "Constancia interna generada mediante MirrorSoul"

};

// ==================================================
// DISEÑOS PERMITIDOS
// ==================================================

const DISENOS = [

  "clasico",

  "moderno",

  "elegante",

  "minimalista"

];

// ==================================================
// FUNCIONES DISPONIBLES
// ==================================================

const FUNCIONES_DISPONIBLES = {

  logo_personalizado: true,

  vista_previa_pdf: true,

  qr_verificacion: false,

  qr_configurable: true

};

// ==================================================
// FUNCIONES AUXILIARES
// ==================================================

function crearError(status, message) {

  const error = new Error(message);

  error.status = status;

  return error;

}

function responderError(res, error) {

  console.error(
    "Error en configuración de constancias:",
    error
  );

  return res.status(error.status || 500).json({

    success: false,

    message: error.status
      ? error.message
      : "No fue posible procesar la configuración."

  });

}

// ==================================================
// VALIDAR TEXTO
// ==================================================

function validarTexto(
  valor,
  campo,
  maximo,
  obligatorio = false
) {

  if (
    valor !== null &&
    valor !== undefined &&
    typeof valor !== "string"
  ) {

    throw crearError(
      400,
      `${campo} debe ser un texto.`
    );

  }

  const resultado =
    String(valor ?? "").trim();

  if (obligatorio && !resultado) {

    throw crearError(
      400,
      `${campo} es obligatorio.`
    );

  }

  if (resultado.length > maximo) {

    throw crearError(
      400,
      `${campo} no puede superar ${maximo} caracteres.`
    );

  }

  return resultado;

}

// ==================================================
// VALIDAR COLOR HEXADECIMAL
// ==================================================

function validarColor(valor, campo) {

  const color =
    String(valor ?? "").trim();

  if (!/^#[0-9A-Fa-f]{6}$/.test(color)) {

    throw crearError(
      400,
      `${campo} debe ser un color hexadecimal válido.`
    );

  }

  return color.toUpperCase();

}

// ==================================================
// VALIDAR CAMPOS BOOLEANOS
// ==================================================

function validarBooleano(valor, campo) {

  if (
    valor === true ||
    valor === 1 ||
    valor === "1" ||
    valor === "true"
  ) {

    return 1;

  }

  if (
    valor === false ||
    valor === 0 ||
    valor === "0" ||
    valor === "false"
  ) {

    return 0;

  }

  throw crearError(
    400,
    `${campo} debe estar activado o desactivado.`
  );

}

// ==================================================
// OBTENER ORGANIZACIÓN O PERFIL INDEPENDIENTE
// DEL USUARIO AUTENTICADO
// ==================================================

async function obtenerContexto(
  req,
  db = pool
) {

  const idUsuario = Number(
    req.user?.id_usuario
  );

  if (
    !Number.isSafeInteger(idUsuario) ||
    idUsuario <= 0
  ) {

    throw crearError(
      401,
      "Tu sesión no es válida."
    );

  }

  const [registros] = await db.query(

    `
    SELECT

      u.id_usuario,

      u.rol,

      u.area,

      u.tipo_admin,

      u.id_admin_padre,

      o.id_organizacion,

      o.nombre,

      o.nombre_comercial,

      o.responsable,

      o.logo_url,

      o.tipo,

      o.perfil_independiente,

      o.estado

    FROM usuarios u

    LEFT JOIN usuarios padre

      ON padre.id_usuario = u.id_admin_padre

    INNER JOIN organizaciones o

      ON o.id_organizacion = COALESCE(

        u.id_organizacion,

        padre.id_organizacion

      )

    WHERE u.id_usuario = ?

    LIMIT 1
    `,

    [idUsuario]

  );

  if (!registros.length) {

    throw crearError(
      403,
      "No tienes una organización o perfil asignado."
    );

  }

  const usuario = registros[0];

  // ================================================
  // VALIDAR PERFIL RH
  // ================================================

  const esOrganizacionRH =
    usuario.tipo === "rh";

  const esIndependienteRH =

    usuario.tipo === "independiente" &&

    usuario.perfil_independiente === "rh";

  if (
    !esOrganizacionRH &&
    !esIndependienteRH
  ) {

    throw crearError(
      403,
      "Esta configuración pertenece al módulo de RH."
    );

  }

  // ================================================
  // VALIDAR RESPONSABLE DE LA CONFIGURACIÓN
  // ================================================

  const esAdministrador =

    usuario.tipo_admin === "master" ||

    usuario.tipo_admin === "normal";

  const esIndependiente =

    esIndependienteRH &&

    usuario.rol === "independiente" &&

    (
      !usuario.id_admin_padre ||

      Number(usuario.id_admin_padre) === idUsuario
    );

  if (
    !esAdministrador &&
    !esIndependiente
  ) {

    throw crearError(
      403,
      "No tienes permisos para administrar las constancias."
    );

  }

  // ================================================
  // VALIDAR ESTADO DE LA CUENTA
  // ================================================

  if (usuario.estado !== "activa") {

    throw crearError(

      403,

      esIndependienteRH

        ? "El perfil independiente no se encuentra activo."

        : "La organización no se encuentra activa."

    );

  }

  return usuario;

}

// ==================================================
// OBTENER CONFIGURACIÓN PREDETERMINADA
// ==================================================

function construirConfiguracionDefault(
  organizacion
) {

  const nombreEmisor =

    organizacion.nombre_comercial ||

    organizacion.nombre ||

    "";

  return {

    ...CONFIG_DEFAULT,

    id_configuracion: null,

    id_organizacion:
      organizacion.id_organizacion,

    nombre_emisor:
      nombreEmisor,

    nombre_responsable:
      organizacion.responsable || "",

    logo_url: null,

    id_registro_almacenamiento: null

  };

}

// ==================================================
// CONSULTAR CONFIGURACIÓN GUARDADA
// ==================================================

async function buscarConfiguracion(
  db,
  organizacion
) {

  const [registros] = await db.query(

    `
    SELECT *

    FROM capacitacion_constancias_config

    WHERE id_organizacion = ?

    LIMIT 1
    `,

    [organizacion.id_organizacion]

  );

  if (!registros.length) {

    return construirConfiguracionDefault(
      organizacion
    );

  }

  return registros[0];

}

// ==================================================
// OBTENER CONFIGURACIÓN
// ==================================================

export async function obtenerConfiguracionConstancias(
  req,
  res
) {

  try {

    const organizacion =
      await obtenerContexto(req);

    const configuracion =
      await buscarConfiguracion(
        pool,
        organizacion
      );

    const esIndependiente =

      organizacion.tipo === "independiente";

    return res.json({

      success: true,

      personalizada:
        Boolean(configuracion.id_configuracion),

      configuracion,

      organizacion: {

        id_organizacion:
          organizacion.id_organizacion,

        nombre:
          organizacion.nombre,

        nombre_comercial:
          organizacion.nombre_comercial,

        responsable:
          organizacion.responsable,

        tipo:
          organizacion.tipo,

        perfil_independiente:
          organizacion.perfil_independiente

      },

      perfil: {

        es_independiente:
          esIndependiente,

        tipo:
          esIndependiente
            ? "independiente"
            : "organizacion",

        titulo:
          esIndependiente

            ? "Configuración del perfil independiente"

            : "Configuración de la organización"

      },

      disenos_disponibles:
        DISENOS,

      funciones: {

        ...FUNCIONES_DISPONIBLES

      }

    });

  } catch (error) {

    return responderError(
      res,
      error
    );

  }

}

// ==================================================
// VALIDAR CONFIGURACIÓN
// ==================================================

function validarConfiguracion(datos) {

  const diseno = String(
    datos.diseno || "clasico"
  );

  if (!DISENOS.includes(diseno)) {

    throw crearError(
      400,
      "El diseño seleccionado no es válido."
    );

  }

  return {

    // ==============================================
    // IDENTIDAD DEL EMISOR
    // ==============================================

    nombre_emisor: validarTexto(

      datos.nombre_emisor,

      "Nombre del emisor",

      200,

      true

    ),

    subtitulo: validarTexto(

      datos.subtitulo,

      "Subtítulo",

      200

    ),

    // ==============================================
    // RESPONSABLE DE CAPACITACIÓN
    // ==============================================

    nombre_responsable: validarTexto(

      datos.nombre_responsable,

      "Nombre del responsable",

      200

    ),

    cargo_responsable: validarTexto(

      datos.cargo_responsable,

      "Cargo del responsable",

      150,

      true

    ),

    // ==============================================
    // PERSONALIZACIÓN DE COLORES
    // ==============================================

    color_principal: validarColor(

      datos.color_principal,

      "Color principal"

    ),

    color_secundario: validarColor(

      datos.color_secundario,

      "Color secundario"

    ),

    // ==============================================
    // DISEÑO
    // ==============================================

    diseno,

    // ==============================================
    // MOSTRAR U OCULTAR CALIFICACIÓN
    // ==============================================

    mostrar_calificacion: validarBooleano(

      datos.mostrar_calificacion,

      "Mostrar calificación"

    ),

    // ==============================================
    // MOSTRAR U OCULTAR RESULTADO
    // ==============================================

    mostrar_resultado: validarBooleano(

      datos.mostrar_resultado,

      "Mostrar resultado"

    ),

    // ==============================================
    // MOSTRAR U OCULTAR DURACIÓN
    // ==============================================

    mostrar_duracion: validarBooleano(

      datos.mostrar_duracion,

      "Mostrar duración"

    ),

    // ==============================================
    // MOSTRAR U OCULTAR MODALIDAD
    // ==============================================

    mostrar_modalidad: validarBooleano(

      datos.mostrar_modalidad,

      "Mostrar modalidad"

    ),

    // ==============================================
    // MOSTRAR U OCULTAR CÓDIGO QR
    // ==============================================
    //
    // Guarda la preferencia del usuario.
    //
    // 1 = Mostrar código QR.
    // 0 = Ocultar código QR.
    //
    // La verificación pública se habilitará
    // cuando esté implementada y probada.
    // ==============================================

    mostrar_qr: validarBooleano(

      datos.mostrar_qr ?? 0,

      "Mostrar código QR de verificación"

    ),

    // ==============================================
    // PIE DE PÁGINA
    // ==============================================

    texto_pie: validarTexto(

      datos.texto_pie,

      "Texto del pie de página",

      250

    )

  };

}

// ==================================================
// GUARDAR CONFIGURACIÓN
// ==================================================

export async function guardarConfiguracionConstancias(
  req,
  res
) {

  let conn = null;

  let confirmada = false;

  try {

    conn = await pool.getConnection();

    await conn.beginTransaction();

    // ==============================================
    // VALIDAR USUARIO Y PERFIL
    // ==============================================

    const organizacion =
      await obtenerContexto(
        req,
        conn
      );

    // ==============================================
    // BLOQUEAR ORGANIZACIÓN
    // ==============================================

    const [organizaciones] = await conn.query(

      `
      SELECT

        id_organizacion,

        estado

      FROM organizaciones

      WHERE id_organizacion = ?

      FOR UPDATE
      `,

      [organizacion.id_organizacion]

    );

    if (
      !organizaciones.length ||
      organizaciones[0].estado !== "activa"
    ) {

      throw crearError(
        403,
        "La cuenta no se encuentra activa."
      );

    }

    // ==============================================
    // CONSULTAR CONFIGURACIÓN ANTERIOR
    // ==============================================

    const anterior =
      await buscarConfiguracion(

        conn,

        organizacion

      );

    // ==============================================
    // VALIDAR CUERPO DE LA SOLICITUD
    // ==============================================

    if (

      req.body !== undefined &&

      req.body !== null &&

      (
        typeof req.body !== "object" ||

        Array.isArray(req.body)
      )

    ) {

      throw crearError(
        400,
        "La configuración enviada no es válida."
      );

    }

    // ==============================================
    // COMBINAR CONFIGURACIÓN ANTERIOR Y NUEVA
    // ==============================================

    const datos = validarConfiguracion({

      ...anterior,

      ...(req.body || {})

    });

    // ==============================================
    // INSERTAR O ACTUALIZAR CONFIGURACIÓN
    // ==============================================
    //
    // No se modifica el logotipo.
    //
    // No se modifica el registro de almacenamiento.
    //
    // No se modifican las constancias ya emitidas.
    //
    // No se permite cambiar el ID de organización
    // desde los datos enviados por el frontend.
    // ==============================================

    await conn.query(

      `
      INSERT INTO capacitacion_constancias_config (

        id_organizacion,

        id_usuario_actualizacion,

        nombre_emisor,

        subtitulo,

        nombre_responsable,

        cargo_responsable,

        color_principal,

        color_secundario,

        diseno,

        mostrar_calificacion,

        mostrar_resultado,

        mostrar_duracion,

        mostrar_modalidad,

        mostrar_qr,

        texto_pie

      )

      VALUES (

        ?, ?,

        ?, ?,

        ?, ?,

        ?, ?,

        ?,

        ?, ?, ?, ?, ?,

        ?

      )

      ON DUPLICATE KEY UPDATE

        id_usuario_actualizacion =
          VALUES(id_usuario_actualizacion),

        nombre_emisor =
          VALUES(nombre_emisor),

        subtitulo =
          VALUES(subtitulo),

        nombre_responsable =
          VALUES(nombre_responsable),

        cargo_responsable =
          VALUES(cargo_responsable),

        color_principal =
          VALUES(color_principal),

        color_secundario =
          VALUES(color_secundario),

        diseno =
          VALUES(diseno),

        mostrar_calificacion =
          VALUES(mostrar_calificacion),

        mostrar_resultado =
          VALUES(mostrar_resultado),

        mostrar_duracion =
          VALUES(mostrar_duracion),

        mostrar_modalidad =
          VALUES(mostrar_modalidad),

        mostrar_qr =
          VALUES(mostrar_qr),

        texto_pie =
          VALUES(texto_pie),

        actualizado_en = NOW()
      `,

      [

        organizacion.id_organizacion,

        organizacion.id_usuario,

        datos.nombre_emisor,

        datos.subtitulo,

        datos.nombre_responsable,

        datos.cargo_responsable,

        datos.color_principal,

        datos.color_secundario,

        datos.diseno,

        datos.mostrar_calificacion,

        datos.mostrar_resultado,

        datos.mostrar_duracion,

        datos.mostrar_modalidad,

        datos.mostrar_qr,

        datos.texto_pie

      ]

    );

    // ==============================================
    // CONSULTAR CONFIGURACIÓN ACTUALIZADA
    // ==============================================

    const configuracion =
      await buscarConfiguracion(

        conn,

        organizacion

      );

    // ==============================================
    // CONFIRMAR TRANSACCIÓN
    // ==============================================

    await conn.commit();

    confirmada = true;

    // ==============================================
    // RESPUESTA
    // ==============================================

    return res.json({

      success: true,

      message:
        "Configuración de constancias guardada correctamente.",

      configuracion,

      qr: {

        habilitado:
          Number(configuracion.mostrar_qr) === 1,

        verificacion_publica:
          FUNCIONES_DISPONIBLES.qr_verificacion

      },

      funciones: {

        ...FUNCIONES_DISPONIBLES

      }

    });

  } catch (error) {

    if (conn && !confirmada) {

      try {

        await conn.rollback();

      } catch (rollbackError) {

        console.error(

          "Error al revertir la configuración:",

          rollbackError

        );

      }

    }

    return responderError(
      res,
      error
    );

  } finally {

    if (conn) {

      conn.release();

    }

  }

}

// ==================================================
// RESTABLECER DISEÑO Y DATOS PREDETERMINADOS
// ==================================================
//
// Conserva el logotipo registrado.
//
// Conserva las constancias emitidas anteriormente.
//
// Restablece los colores y el diseño clásico.
//
// Desactiva el QR de manera predeterminada.
//
// ==================================================

export async function restablecerConfiguracionConstancias(
  req,
  res
) {

  try {

    const organizacion =
      await obtenerContexto(req);

    const configuracion =
      construirConfiguracionDefault(
        organizacion
      );

    // ==============================================
    // REUTILIZAR FUNCIÓN DE GUARDADO
    // ==============================================

    req.body = configuracion;

    return guardarConfiguracionConstancias(

      req,

      res

    );

  } catch (error) {

    return responderError(

      res,

      error

    );

  }

}