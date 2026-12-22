// ============================================================
// backend/controllers/capacitacionConstanciasRevocacionController.js
// MIRRORSOUL - REVOCACIÓN DE CONSTANCIAS DE CAPACITACIÓN
// ============================================================

import pool from "../config/database.js";

// ============================================================
// CREAR ERROR CONTROLADO
// ============================================================

function crearError(status, message) {

  const error = new Error(message);

  error.status = status;

  return error;

}

// ============================================================
// VALIDAR ID
// ============================================================

function validarId(valor, nombre = "Identificador") {

  const id = Number(valor);

  if (!Number.isSafeInteger(id) || id <= 0) {

    throw crearError(
      400,
      `${nombre} no válido.`
    );

  }

  return id;

}

// ============================================================
// VALIDAR MOTIVO DE REVOCACIÓN
// ============================================================

function validarMotivo(valor) {

  if (typeof valor !== "string") {

    throw crearError(
      400,
      "Debes indicar el motivo de revocación."
    );

  }

  const motivo = valor.trim();

  if (motivo.length < 10) {

    throw crearError(
      400,
      "El motivo debe contener al menos 10 caracteres."
    );

  }

  if (motivo.length > 250) {

    throw crearError(
      400,
      "El motivo no puede superar los 250 caracteres."
    );

  }

  return motivo;

}

// ============================================================
// RESPONDER ERRORES
// ============================================================

function responderError(res, error) {

  const status = error.status || 500;

  if (status >= 500) {

    console.error(
      "Error en revocación de constancias:",
      error
    );

  }

  return res.status(status).json({

    success: false,

    message:

      status >= 500

        ? "Ocurrió un error al procesar la constancia."

        : error.message

  });

}

// ============================================================
// OBTENER CONTEXTO DEL USUARIO
// ============================================================

async function obtenerContexto(db, req) {

  const idUsuario = validarId(
    req.user?.id_usuario,
    "Usuario"
  );

  const [usuarios] = await db.query(

    `
      SELECT
        u.id_usuario,
        u.rol,
        u.area,
        u.tipo_admin,
        u.id_admin_padre,

        COALESCE(
          u.id_organizacion,
          padre.id_organizacion
        ) AS id_organizacion,

        o.tipo AS tipo_organizacion,

        o.perfil_independiente,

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

  if (!usuarios.length) {

    throw crearError(
      401,
      "No se encontró el usuario."
    );

  }

  const usuario = usuarios[0];

  const tipoAdmin = String(
    usuario.tipo_admin || ""
  ).toLowerCase();

  const area = String(
    usuario.area || ""
  ).toLowerCase();

  const rol = String(
    usuario.rol || ""
  ).toLowerCase();

  const esMaster = tipoAdmin === "master";

  const esAdminRH =

    tipoAdmin === "normal" &&

    area === "rh";

  const esIndependienteRH =

    rol === "independiente" &&

    usuario.tipo_organizacion === "independiente" &&

    usuario.perfil_independiente === "rh";

  // ==========================================================
  // VALIDAR PERMISOS
  // ==========================================================

  if (

    !esMaster &&

    !esAdminRH &&

    !esIndependienteRH

  ) {

    throw crearError(
      403,
      "No tienes permisos para administrar constancias."
    );

  }

  if (

    !esMaster &&

    !usuario.id_organizacion

  ) {

    throw crearError(
      403,
      "No tienes una organización asignada."
    );

  }

  if (

    !esMaster &&

    usuario.estado_organizacion !== "activa"

  ) {

    throw crearError(
      403,
      "La organización no se encuentra activa."
    );

  }

  return {

    idUsuario,

    idAdminPadre: idUsuario,

    idOrganizacion:

      Number(usuario.id_organizacion) || null,

    esMaster,

    esAdminRH,

    esIndependienteRH

  };

}

// ============================================================
// BUSCAR CONSTANCIA Y VALIDAR PROPIEDAD
// ============================================================

async function buscarConstancia(

  db,

  idAsignacion,

  contexto,

  bloquear = false

) {

  const parametros = [idAsignacion];

  let filtroPermisos = "";

  if (!contexto.esMaster) {

    filtroPermisos = `

      AND p.id_admin_padre = ?

      AND e.id_admin_padre = ?

      AND COALESCE(
        administrador.id_organizacion,
        padre.id_organizacion
      ) = ?

      AND aa.id_organizacion = ?

    `;

    parametros.push(

      contexto.idAdminPadre,

      contexto.idAdminPadre,

      contexto.idOrganizacion,

      contexto.idOrganizacion

    );

  }

  const [constancias] = await db.query(

    `
      SELECT

        cc.id_constancia,

        cc.id_asignacion,

        cc.folio,

        cc.estado_verificacion,

        cc.fecha_emision,

        cc.fecha_revocacion,

        cc.motivo_revocacion,

        e.nombre AS nombre_participante,

        c.nombre AS nombre_capacitacion,

        p.id_admin_padre,

        p.id_programacion,

        o.id_organizacion,

        o.estado AS estado_organizacion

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

      INNER JOIN usuarios administrador
        ON administrador.id_usuario = p.id_admin_padre

      LEFT JOIN usuarios padre
        ON padre.id_usuario = administrador.id_admin_padre

      INNER JOIN organizaciones o
        ON o.id_organizacion = COALESCE(
          administrador.id_organizacion,
          padre.id_organizacion
        )

      INNER JOIN almacenamiento_archivos aa
        ON aa.id_registro = cc.id_registro_almacenamiento

        AND aa.id_organizacion = o.id_organizacion

        AND aa.modulo = 'rh'

        AND aa.tipo_archivo = 'constancia_capacitacion'

      WHERE cc.id_asignacion = ?

      ${filtroPermisos}

      LIMIT 1

      ${bloquear ? "FOR UPDATE" : ""}
    `,

    parametros

  );

  if (!constancias.length) {

    throw crearError(

      404,

      "No se encontró una constancia disponible para esta asignación."

    );

  }

  return constancias[0];

}

// ============================================================
// CONSTRUIR RESPUESTA PRIVADA
// ============================================================

function construirRespuesta(constancia) {

  return {

    id_constancia:

      constancia.id_constancia,

    id_asignacion:

      constancia.id_asignacion,

    folio:

      constancia.folio,

    participante:

      constancia.nombre_participante,

    capacitacion:

      constancia.nombre_capacitacion,

    estado_verificacion:

      constancia.estado_verificacion,

    fecha_emision:

      constancia.fecha_emision,

    fecha_revocacion:

      constancia.fecha_revocacion || null,

    motivo_revocacion:

      constancia.motivo_revocacion || null,

    puede_revocar:

      constancia.estado_verificacion === "vigente" &&

      constancia.estado_organizacion === "activa"

  };

}

// ============================================================
// CONSULTAR ESTADO PRIVADO DE LA CONSTANCIA
// GET /asignaciones/:id/constancia/estado
// ============================================================

export async function obtenerEstadoConstancia(req, res) {

  try {

    res.setHeader(
      "Cache-Control",
      "private, no-store"
    );

    const idAsignacion = validarId(

      req.params.id,

      "Asignación"

    );

    const contexto = await obtenerContexto(

      pool,

      req

    );

    const constancia = await buscarConstancia(

      pool,

      idAsignacion,

      contexto

    );

    return res.status(200).json({

      success: true,

      constancia: construirRespuesta(constancia)

    });

  } catch (error) {

    return responderError(res, error);

  }

}

// ============================================================
// REVOCAR CONSTANCIA
// PUT /asignaciones/:id/constancia/revocar
// ============================================================

export async function revocarConstancia(req, res) {

  let conexion = null;

  let transaccionActiva = false;

  try {

    res.setHeader(
      "Cache-Control",
      "private, no-store"
    );

    // ========================================================
    // VALIDAR DATOS RECIBIDOS
    // ========================================================

    const idAsignacion = validarId(

      req.params.id,

      "Asignación"

    );

    const motivo = validarMotivo(

      req.body?.motivo

    );

    if (req.body?.confirmar !== true) {

      throw crearError(

        400,

        "Debes confirmar expresamente la revocación."

      );

    }

    // ========================================================
    // INICIAR TRANSACCIÓN
    // ========================================================

    conexion = await pool.getConnection();

    await conexion.beginTransaction();

    transaccionActiva = true;

    // ========================================================
    // VALIDAR USUARIO Y PERMISOS
    // ========================================================

    const contexto = await obtenerContexto(

      conexion,

      req

    );

    // ========================================================
    // BUSCAR Y BLOQUEAR CONSTANCIA
    // ========================================================

    const constancia = await buscarConstancia(

      conexion,

      idAsignacion,

      contexto,

      true

    );

    // ========================================================
    // VALIDAR ORGANIZACIÓN
    // ========================================================

    if (

      constancia.estado_organizacion !== "activa"

    ) {

      throw crearError(

        403,

        "La organización no se encuentra activa."

      );

    }

    // ========================================================
    // EVITAR REVOCACIONES DUPLICADAS
    // ========================================================

    if (

      constancia.estado_verificacion === "revocada"

    ) {

      throw crearError(

        409,

        "Esta constancia ya fue revocada anteriormente."

      );

    }

    if (

      constancia.estado_verificacion !== "vigente"

    ) {

      throw crearError(

        409,

        "La constancia no se encuentra vigente."

      );

    }

    // ========================================================
    // ACTUALIZAR ESTADO DE VERIFICACIÓN
    // ========================================================

    const [resultado] = await conexion.query(

      `
        UPDATE capacitacion_constancias

        SET

          estado_verificacion = 'revocada',

          fecha_revocacion = NOW(),

          motivo_revocacion = ?

        WHERE id_constancia = ?

          AND estado_verificacion = 'vigente'
      `,

      [

        motivo,

        constancia.id_constancia

      ]

    );

    if (resultado.affectedRows !== 1) {

      throw crearError(

        409,

        "No fue posible revocar la constancia."

      );

    }

    // ========================================================
    // RECUPERAR CONSTANCIA ACTUALIZADA
    // ========================================================

    const actualizada = await buscarConstancia(

      conexion,

      idAsignacion,

      contexto

    );

    // ========================================================
    // CONFIRMAR TRANSACCIÓN
    // ========================================================

    await conexion.commit();

    transaccionActiva = false;

    // ========================================================
    // RESPUESTA
    // ========================================================

    return res.status(200).json({

      success: true,

      message:

        "La constancia fue revocada correctamente.",

      constancia:

        construirRespuesta(actualizada),

      documento_conservado: true,

      folio_conservado: true,

      qr_conservado: true

    });

  } catch (error) {

    if (conexion && transaccionActiva) {

      try {

        await conexion.rollback();

      } catch (rollbackError) {

        console.error(

          "Error al revertir revocación:",

          rollbackError

        );

      }

    }

    return responderError(res, error);

  } finally {

    if (conexion) {

      conexion.release();

    }

  }

}