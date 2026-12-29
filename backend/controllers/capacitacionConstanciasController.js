// ============================================================
// backend/controllers/capacitacionConstanciasController.js
// MIRRORSOUL - CONSTANCIAS DE CAPACITACIÓN
// ============================================================

import {
  logosConstanciasPath,
  MAX_LOGO_BYTES,
  validarContenidoLogo
} from "../config/multerLogoConstancia.js";

import pool from "../config/database.js";

import {
  validarCapacidadAlmacenamiento
} from "../svc/almacenamientoService.js";

import fs from "node:fs/promises";
import { mkdirSync } from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import QRCode from "qrcode";

import {
  fileURLToPath
} from "node:url";

import {
  generarConstanciaCapacitacion,
  generarVistaPreviaConstancia
} from "../svc/constanciaCapacitacionService.js";

// ============================================================
// DIRECTORIO PRIVADO
// ============================================================

const __filename =
  fileURLToPath(import.meta.url);

const __dirname =
  path.dirname(__filename);

const constanciasPath = path.join(
  __dirname,
  "../storage/constancias-capacitacion"
);

mkdirSync(constanciasPath, {
  recursive: true
});

// ============================================================
// FUNCIONES AUXILIARES
// ============================================================

function crearError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function validarId(valor) {

  const id = Number(valor);

  if (
    !Number.isSafeInteger(id) ||
    id <= 0
  ) {
    throw crearError(
      400,
      "Identificador inválido."
    );
  }

  return id;
}

function responderError(res, error) {

  console.error(
    "Error en constancias de capacitación:",
    error
  );

  return res.status(error.status || 500).json({
    success: false,

    message: error.status
      ? error.message
      : "No fue posible procesar la constancia."
  });
}

// ============================================================
// CONTEXTO DEL USUARIO
// ============================================================

async function obtenerContexto(db, req) {

  if (!req.user?.id_usuario) {
    throw crearError(
      401,
      "Tu sesión no es válida."
    );
  }

  const idUsuario =
    validarId(req.user.id_usuario);

  const [usuarios] = await db.query(
    `
    SELECT
      u.id_usuario,
      u.tipo_admin,
      u.id_admin_padre,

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
    [idUsuario]
  );

  if (!usuarios.length) {
    throw crearError(
      401,
      "Usuario no encontrado."
    );
  }

  const usuario = usuarios[0];

  return {
    idUsuario,

    idAdminPadre: Number(
      usuario.id_admin_padre ||
      usuario.id_usuario
    ),

    idOrganizacion:
      Number(usuario.id_organizacion),

    esMaster:
      usuario.tipo_admin === "master"
  };
}

// ============================================================
// OBTENER ASIGNACIÓN Y DATOS DE LA CONSTANCIA
// ============================================================

async function obtenerAsignacion(
  db,
  idAsignacion,
  contexto,
  bloquear = false
) {

  const parametros = [idAsignacion];

  let filtro = "";

  if (!contexto.esMaster) {

    filtro = `
      AND p.id_admin_padre = ?
      AND o.id_organizacion = ?
    `;

    parametros.push(
      contexto.idAdminPadre,
      contexto.idOrganizacion
    );
  }

  const [registros] = await db.query(
    `
    SELECT
      a.id_asignacion,
      a.id_empleado,
      a.estado AS estado_asignacion,
      a.asistencia,
      a.calificacion,
      a.resultado,

      e.nombre AS nombre_empleado,
      e.id_mirror,
      e.puesto,
      e.departamento,

      c.id_capacitacion,
      c.nombre AS nombre_capacitacion,
      c.tipo AS tipo_capacitacion,
      c.duracion_minutos,
      c.instructor AS instructor_catalogo,

      p.id_programacion,
      p.id_admin_padre,
      p.nombre_grupo,
      p.estado AS estado_programacion,
      p.genera_constancia,
      p.modalidad,
      p.instructor,
      p.proveedor,

      TIME_FORMAT(
        p.hora_inicio,
        '%H:%i:%s'
      ) AS hora_inicio,

      TIME_FORMAT(
        p.hora_fin,
        '%H:%i:%s'
      ) AS hora_fin,

      DATE_FORMAT(
        p.fecha_programada,
        '%Y-%m-%d'
      ) AS fecha_programada,

      DATE_FORMAT(
        p.fecha_fin_programada,
        '%Y-%m-%d'
      ) AS fecha_fin_programada,

      o.id_organizacion,
      o.nombre AS nombre_organizacion,
      o.nombre_comercial,
      o.responsable,
      o.logo_url,
      o.estado AS estado_organizacion

    FROM capacitacion_asignaciones a

    INNER JOIN empleados e
      ON e.id_empleado = a.id_empleado

    INNER JOIN capacitacion_programaciones p
      ON p.id_programacion = a.id_programacion
      AND p.id_capacitacion = a.id_capacitacion
      AND e.id_admin_padre = p.id_admin_padre

    INNER JOIN capacitacion_catalogo c
      ON c.id_capacitacion = a.id_capacitacion

    INNER JOIN usuarios admin
      ON admin.id_usuario = p.id_admin_padre

    LEFT JOIN usuarios padre
      ON padre.id_usuario = admin.id_admin_padre

    INNER JOIN organizaciones o
      ON o.id_organizacion = COALESCE(
        admin.id_organizacion,
        padre.id_organizacion
      )

    WHERE a.id_asignacion = ?

    ${filtro}

    LIMIT 1

    ${bloquear ? "FOR UPDATE" : ""}
    `,
    parametros
  );

  if (!registros.length) {
    throw crearError(
      404,
      "Asignación no encontrada o sin permisos."
    );
  }

  return registros[0];
}

// ============================================================
// VALIDAR FECHA DE EMISIÓN
// ============================================================

function validarFechaEmision(
  datos,
  ahora = new Date()
) {

  function fechaValida(fecha) {

    if (
      typeof fecha !== "string" ||
      !/^\d{4}-\d{2}-\d{2}$/.test(fecha)
    ) {
      return false;
    }

    const d =
      new Date(`${fecha}T00:00:00Z`);

    return (
      Number.isFinite(d.getTime()) &&
      d.toISOString().slice(0, 10) === fecha
    );
  }

  const inicio =
    datos.fecha_programada;

  const fin =
    datos.fecha_fin_programada ?? inicio;

  const entrada =
    datos.hora_inicio ?? "00:00:00";

  const salida =
    datos.hora_fin ?? "23:59:59";

  const horaValida = h =>
    typeof h === "string" &&
    /^(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/.test(h);

  if (
    !fechaValida(inicio) ||
    !fechaValida(fin) ||
    !horaValida(entrada) ||
    !horaValida(salida) ||
    `${fin} ${salida}` < `${inicio} ${entrada}`
  ) {
    throw crearError(
      409,
      "El periodo de capacitación no es válido."
    );
  }

  const partes =
    new Intl.DateTimeFormat("en-CA", {

      timeZone:
        process.env.CAPACITACION_ZONA_HORARIA ||
        "America/Mexico_City",

      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23"

    }).formatToParts(ahora);

  const v = Object.fromEntries(
    partes.map(p => [p.type, p.value])
  );

  const actual =
    `${v.year}-${v.month}-${v.day} ${v.hour}:${v.minute}:${v.second}`;

  if (actual < `${fin} ${salida}`) {

    throw crearError(
      409,
      `No puedes emitir la constancia antes del ${fin} a las ${salida}.`
    );
  }
}

// ============================================================
// VALIDAR REQUISITOS DE EMISIÓN
// ============================================================

function validarRequisitos(datos) {

  if (
    datos.estado_organizacion !== "activa"
  ) {
    throw crearError(
      403,
      "La organización no se encuentra activa."
    );
  }

  if (
    datos.estado_programacion !== "completada"
  ) {
    throw crearError(
      409,
      "Primero debes finalizar la capacitación."
    );
  }

  validarFechaEmision(datos);

  if (
    Number(datos.genera_constancia) !== 1
  ) {
    throw crearError(
      409,
      "Esta capacitación no genera constancias."
    );
  }

  if (
    datos.estado_asignacion !== "completada"
  ) {
    throw crearError(
      409,
      "El participante no completó la capacitación."
    );
  }

  const calificacion =
    Number(datos.calificacion);

  if (
    datos.calificacion === null ||
    !Number.isFinite(calificacion) ||
    calificacion < 7 ||
    calificacion > 10
  ) {
    throw crearError(
      409,
      "El participante no tiene una calificación aprobatoria."
    );
  }

  if (
    ![
      "satisfactorio",
      "bueno",
      "excelente"
    ].includes(datos.resultado)
  ) {
    throw crearError(
      409,
      "El resultado del participante no es aprobatorio."
    );
  }
}

// ============================================================
// BUSCAR CONSTANCIA EXISTENTE
// ============================================================

async function buscarConstancia(
  db,
  idAsignacion
) {

  const [registros] = await db.query(
    `
    SELECT
      id_constancia,
      id_asignacion,
      id_registro_almacenamiento,
      folio,
      token_verificacion,
      estado_verificacion,
      fecha_revocacion,
      nombre_archivo,
      ruta_archivo,
      fecha_emision

    FROM capacitacion_constancias

    WHERE id_asignacion = ?

    LIMIT 1
    `,
    [idAsignacion]
  );

  return registros[0] || null;
}

// ============================================================
// DATOS DE LA CONSTANCIA
// ============================================================

function datosPublicos(constancia) {

  return {

    id_constancia:
      constancia.id_constancia,

    id_asignacion:
      constancia.id_asignacion,

    folio:
      constancia.folio,

    estado_verificacion:
      constancia.estado_verificacion,

    tiene_verificacion:
      Boolean(constancia.token_verificacion),

    fecha_revocacion:
      constancia.fecha_revocacion || null,

    nombre_archivo:
      constancia.nombre_archivo,

    fecha_emision:
      constancia.fecha_emision
  };
}

// ============================================================
// VALIDAR ARCHIVO Y ALMACENAMIENTO
// ============================================================

async function verificarArchivo(
  db,
  constancia,
  idOrganizacion
) {

  const [registros] = await db.query(
    `
    SELECT
      nombre_guardado,
      ruta_archivo,
      tamano_bytes

    FROM almacenamiento_archivos

    WHERE id_registro = ?

      AND id_organizacion = ?

      AND modulo = 'rh'

      AND tipo_archivo = 'constancia_capacitacion'

      AND activo = 1

    LIMIT 1
    `,
    [
      constancia.id_registro_almacenamiento,
      idOrganizacion
    ]
  );

  const archivo = registros[0];

  if (
    !archivo ||
    archivo.nombre_guardado !==
      constancia.nombre_archivo ||
    archivo.ruta_archivo !==
      constancia.ruta_archivo
  ) {
    throw crearError(
      409,
      "El registro de almacenamiento no está disponible."
    );
  }

  if (
    !/^constancia-[a-f0-9]{32}\.pdf$/
      .test(constancia.nombre_archivo)
  ) {
    throw crearError(
      409,
      "El nombre del archivo no es válido."
    );
  }

  const rutaFisica = path.join(
    constanciasPath,
    constancia.nombre_archivo
  );

  try {

    const estado =
      await fs.stat(rutaFisica);

    if (
      !estado.isFile() ||
      estado.size !== Number(archivo.tamano_bytes)
    ) {
      throw new Error(
        "Archivo inconsistente."
      );
    }

  } catch {

    throw crearError(
      404,
      "La constancia no está disponible en el servidor."
    );
  }

  return rutaFisica;
}

// ============================================================
// VALIDAR ESPACIO CONTRATADO
// ALMACENAMIENTO BASE + ALMACENAMIENTO ADICIONAL
// ============================================================

async function validarAlmacenamiento(
  conn,
  idOrganizacion,
  tamanoBytes
) {

  const bytesArchivo =
    Number(tamanoBytes);

  if (
    !Number.isSafeInteger(bytesArchivo) ||
    bytesArchivo <= 0
  ) {
    throw crearError(
      400,
      "El tamaño del documento PDF no es válido."
    );
  }

  // ========================================================
  // BLOQUEAR ORGANIZACIÓN
  // ========================================================

  const [organizaciones] = await conn.query(
    `
    SELECT id_organizacion

    FROM organizaciones

    WHERE id_organizacion = ?

    FOR UPDATE
    `,
    [idOrganizacion]
  );

  if (!organizaciones.length) {

    throw crearError(
      404,
      "Organización no encontrada."
    );
  }

  // ========================================================
  // VALIDAR CAPACIDAD TOTAL
  // ========================================================

  const validacion =
    await validarCapacidadAlmacenamiento(
      idOrganizacion,
      bytesArchivo,
      conn
    );

  const resumen =
    validacion.almacenamiento;

  if (!validacion.ok) {

    const status =
      resumen?.suscripcion_activa
        ? 413
        : 403;

    throw crearError(
      status,

      validacion.message ||
      validacion.mensaje ||
      "No tienes espacio suficiente para generar la constancia."
    );
  }

  if (!resumen) {

    throw crearError(
      500,
      "No fue posible verificar el almacenamiento."
    );
  }

  const limiteBytes =
    Number(resumen.limite_bytes);

  const usados =
    Number(resumen.usado_bytes);

  if (
    !Number.isSafeInteger(limiteBytes) ||
    !Number.isSafeInteger(usados) ||
    limiteBytes <= 0 ||
    usados < 0
  ) {
    throw crearError(
      409,
      "No fue posible verificar la capacidad de almacenamiento."
    );
  }

  const totalDespues =
    usados + bytesArchivo;

  if (
    !Number.isSafeInteger(totalDespues) ||
    totalDespues > limiteBytes
  ) {
    throw crearError(
      413,
      "No tienes espacio suficiente para generar la constancia."
    );
  }

  // ========================================================
  // RESPUESTA COMPATIBLE CON EL CONTROLADOR ORIGINAL
  // ========================================================

  return {

    limite_bytes:
      limiteBytes,

    bytes_usados:
      totalDespues,

    bytes_disponibles:
      limiteBytes - totalDespues,

    base_mb:
      Number(resumen.base_mb || 0),

    adicional_mb:
      Number(resumen.adicional_mb || 0),

    limite_mb:
      Number(resumen.limite_mb || 0),

    usado_mb:
      Number(
        (
          totalDespues /
          (1024 * 1024)
        ).toFixed(2)
      ),

    disponible_mb:
      Number(
        (
          (limiteBytes - totalDespues) /
          (1024 * 1024)
        ).toFixed(2)
      ),

    archivo_bytes:
      bytesArchivo,

    archivo_mb:
      Number(
        (
          bytesArchivo /
          (1024 * 1024)
        ).toFixed(2)
      ),

    ampliaciones_activas:
      Number(resumen.ampliaciones_activas || 0)
  };
}

// ============================================================
// GENERAR FOLIO
// ============================================================

function generarFolio(
  idOrganizacion,
  idAsignacion,
  fecha
) {

  const anio =
    fecha.getFullYear();

  const codigo = crypto
    .randomBytes(6)
    .toString("hex")
    .toUpperCase();

  return [
    "MS",
    "CAP",
    anio,
    idOrganizacion,
    idAsignacion,
    codigo
  ].join("-");
}

// ============================================================
// GENERAR TOKEN SEGURO DE VERIFICACIÓN
// ============================================================

function generarTokenVerificacion() {

  return crypto
    .randomBytes(32)
    .toString("hex");
}

// ============================================================
// VALIDAR SI EL QR ESTÁ HABILITADO
// ============================================================

function qrHabilitado(configuracion = {}) {

  return (
    configuracion.mostrar_qr === true ||
    configuracion.mostrar_qr === 1 ||
    configuracion.mostrar_qr === "1"
  );
}

// ============================================================
// CONSTRUIR URL PÚBLICA DE VERIFICACIÓN
// ============================================================

function construirUrlVerificacion(token) {

  if (
    typeof token !== "string" ||
    !/^[a-f0-9]{64}$/.test(token)
  ) {
    throw crearError(
      500,
      "El token de verificación no es válido."
    );
  }

  const base = (
    process.env.CONSTANCIAS_PUBLIC_URL ||
    "https://reflejoyalma.com"
  ).trim();

  let url;

  try {

    url = new URL(base);

  } catch {

    throw crearError(
      500,
      "La dirección pública de verificación no es válida."
    );
  }

  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    throw crearError(
      500,
      "La dirección de verificación debe utilizar HTTPS."
    );
  }

  return new URL(
    `/verificar-constancia/${token}`,
    url.origin
  ).toString();
}

// ============================================================
// GENERAR CÓDIGO QR EN MEMORIA
// ============================================================

async function generarQRConstancia(token) {

  const url =
    construirUrlVerificacion(token);

  const qrBuffer = await QRCode.toBuffer(
    url,
    {
      type: "png",
      errorCorrectionLevel: "M",
      width: 400,
      margin: 4,

      color: {
        dark: "#000000",
        light: "#FFFFFF"
      }
    }
  );

  if (
    !Buffer.isBuffer(qrBuffer) ||
    !qrBuffer.length
  ) {
    throw crearError(
      500,
      "No fue posible generar el código QR."
    );
  }

  return qrBuffer;
}

// ============================================================
// CARGAR PERSONALIZACIÓN Y LOGOTIPO
// ============================================================

async function cargarPersonalizacion(
  db,
  idOrganizacion
) {

  const [orgs] = await db.query(
    `
    SELECT estado

    FROM organizaciones

    WHERE id_organizacion = ?

    FOR UPDATE
    `,
    [idOrganizacion]
  );

  if (
    orgs[0]?.estado !== "activa"
  ) {
    throw crearError(
      403,
      "La organización no está activa."
    );
  }

  const [configs] = await db.query(
    `
    SELECT *

    FROM capacitacion_constancias_config

    WHERE id_organizacion = ?

    FOR UPDATE
    `,
    [idOrganizacion]
  );

  const configuracion =
    configs[0] || {};

  let logoBuffer = null;

  if (
    configuracion.id_registro_almacenamiento ||
    configuracion.logo_url
  ) {

    const [archivos] = await db.query(
      `
      SELECT
        nombre_guardado,
        ruta_archivo,
        mime_type,
        tamano_bytes

      FROM almacenamiento_archivos

      WHERE id_registro = ?

        AND id_organizacion = ?

        AND modulo = 'rh'

        AND tipo_archivo = 'logo_constancia_capacitacion'

        AND activo = 1

      FOR UPDATE
      `,
      [
        configuracion.id_registro_almacenamiento,
        idOrganizacion
      ]
    );

    const archivo = archivos[0];

    if (
      !archivo ||

      !/^logo-constancia-[a-f0-9]{32}\.png$/
        .test(archivo.nombre_guardado) ||

      archivo.mime_type !== "image/png" ||

      archivo.ruta_archivo !==
        `storage/logos-constancias/${archivo.nombre_guardado}` ||

      configuracion.logo_url !==
        archivo.ruta_archivo ||

      !Number.isSafeInteger(
        Number(archivo.tamano_bytes)
      ) ||

      Number(archivo.tamano_bytes) <= 0 ||

      Number(archivo.tamano_bytes) > MAX_LOGO_BYTES
    ) {
      throw crearError(
        409,
        "El registro del logotipo no es válido."
      );
    }

    try {

      const rutaLogo = path.join(
        logosConstanciasPath,
        archivo.nombre_guardado
      );

      const estadoLogo =
        await fs.stat(rutaLogo);

      if (
        !estadoLogo.isFile() ||

        estadoLogo.size > MAX_LOGO_BYTES ||

        estadoLogo.size !==
          Number(archivo.tamano_bytes)
      ) {
        throw crearError(
          409,
          "El archivo del logotipo no es válido."
        );
      }

      logoBuffer =
        await fs.readFile(rutaLogo);

    } catch (error) {

      if (error.code === "ENOENT") {

        throw crearError(
          409,
          "El logotipo no está disponible."
        );
      }

      throw error;
    }

    if (
      logoBuffer.length !==
        Number(archivo.tamano_bytes) ||

      !validarContenidoLogo(
        logoBuffer,
        "image/png"
      )
    ) {
      throw crearError(
        409,
        "El contenido del logotipo no es válido."
      );
    }
  }

  return {
    configuracion,
    logoBuffer
  };
}

// ============================================================
// GENERAR CONSTANCIA DEFINITIVA
// ============================================================

export async function generarConstancia(
  req,
  res
) {

  let conn = null;

  let rutaFisica = null;

  let archivoCreado = false;

  let confirmada = false;

  let commitIniciado = false;

  try {

    const idAsignacion =
      validarId(req.params.id);

    conn =
      await pool.getConnection();

    // ========================================================
    // AISLAMIENTO DE LA TRANSACCIÓN
    // ========================================================

    await conn.query(
      "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"
    );

    await conn.beginTransaction();

    const contexto =
      await obtenerContexto(
        conn,
        req
      );

    const datos =
      await obtenerAsignacion(
        conn,
        idAsignacion,
        contexto,
        true
      );

    // ========================================================
    // EVITAR CONSTANCIAS DUPLICADAS
    // ========================================================

    const existente =
      await buscarConstancia(
        conn,
        idAsignacion
      );

    if (existente) {

      await verificarArchivo(
        conn,
        existente,
        datos.id_organizacion
      );

      await conn.commit();

      confirmada = true;

      return res.json({
        success: true,

        existente: true,

        message:
          "La constancia ya fue generada.",

        constancia:
          datosPublicos(existente)
      });
    }

    // ========================================================
    // VALIDAR PARTICIPANTE
    // ========================================================

    validarRequisitos(datos);

    // ========================================================
    // CARGAR PERSONALIZACIÓN
    // ========================================================

    const {
      configuracion,
      logoBuffer
    } = await cargarPersonalizacion(
      conn,
      datos.id_organizacion
    );

    // ========================================================
    // GENERAR FECHA Y FOLIO
    // ========================================================

    const fechaEmision =
      new Date();

    const folio = generarFolio(
      datos.id_organizacion,
      idAsignacion,
      fechaEmision
    );

    // ========================================================
    // GENERAR TOKEN ÚNICO DE VERIFICACIÓN
    // ========================================================

    const tokenVerificacion =
      generarTokenVerificacion();

    // ========================================================
    // VALIDAR CONFIGURACIÓN DEL QR
    // ========================================================

    const mostrarQR =
      qrHabilitado(configuracion);

    // ========================================================
    // GENERAR IMAGEN QR
    // ========================================================

    let qrBuffer = null;

    if (mostrarQR) {

      qrBuffer =
        await generarQRConstancia(
          tokenVerificacion
        );
    }

    // ========================================================
    // CONSERVAR DATOS ORIGINALES DE EMISIÓN
    // ========================================================

    const datosEmision = {

      version: 1,

      folio,

      fecha_emision:
        fechaEmision.toISOString(),

      participante: {

        nombre:
          datos.nombre_empleado,

        id_mirror:
          datos.id_mirror,

        puesto:
          datos.puesto || null,

        departamento:
          datos.departamento || null
      },

      organizacion: {

        nombre:
          datos.nombre_organizacion,

        nombre_comercial:
          datos.nombre_comercial || null,

        nombre_emisor:
          configuracion.nombre_emisor?.trim() ||
          datos.nombre_comercial ||
          datos.nombre_organizacion,

        subtitulo:
          configuracion.subtitulo || null,

        responsable:
          configuracion.nombre_responsable?.trim() ||
          datos.responsable ||
          null,

        cargo_responsable:
          configuracion.cargo_responsable ||
          "Responsable de capacitación"
      },

      capacitacion: {

        nombre:
          datos.nombre_capacitacion,

        tipo:
          datos.tipo_capacitacion,

        duracion_minutos:
          datos.duracion_minutos === null
            ? null
            : Number(datos.duracion_minutos),

        instructor:
          datos.instructor?.trim() ||
          datos.instructor_catalogo?.trim() ||
          null,

        proveedor:
          datos.proveedor || null,

        modalidad:
          datos.modalidad,

        fecha_inicio:
          datos.fecha_programada,

        fecha_fin:
          datos.fecha_fin_programada ||
          datos.fecha_programada
      },

      resultado: {

        calificacion:
          Number(datos.calificacion),

        resultado:
          datos.resultado,

        asistencia:
          datos.asistencia
      },

      configuracion: {

        diseno:
          configuracion.diseno || "clasico",

        color_principal:
          configuracion.color_principal ||
          "#312E81",

        color_secundario:
          configuracion.color_secundario ||
          "#BBA36A",

        mostrar_calificacion:
          Number(
            configuracion.mostrar_calificacion ?? 1
          ) === 1,

        mostrar_resultado:
          Number(
            configuracion.mostrar_resultado ?? 1
          ) === 1,

        mostrar_duracion:
          Number(
            configuracion.mostrar_duracion ?? 1
          ) === 1,

        mostrar_modalidad:
          Number(
            configuracion.mostrar_modalidad ?? 1
          ) === 1,

        mostrar_qr:
          mostrarQR,

        texto_pie:
          configuracion.texto_pie ||
          "Constancia interna generada mediante MirrorSoul",

        tiene_logo:
          Boolean(logoBuffer)
      }
    };

    const datosEmisionJSON =
      JSON.stringify(datosEmision);

    // ========================================================
    // GENERAR PDF EN MEMORIA
    // ========================================================

    const pdfBuffer =
      await generarConstanciaCapacitacion({

        folio,

        organizacion: {

          nombre:
            datos.nombre_organizacion,

          nombre_comercial:
            datos.nombre_comercial,

          responsable:
            datos.responsable
        },

        empleado: {

          nombre:
            datos.nombre_empleado,

          id_mirror:
            datos.id_mirror,

          puesto:
            datos.puesto,

          departamento:
            datos.departamento
        },

        capacitacion: {

          nombre:
            datos.nombre_capacitacion,

          tipo:
            datos.tipo_capacitacion,

          duracion_minutos:
            datos.duracion_minutos,

          instructor:
            datos.instructor_catalogo
        },

        programacion: {

          estado:
            datos.estado_programacion,

          genera_constancia:
            datos.genera_constancia,

          fecha_programada:
            datos.fecha_programada,

          fecha_fin_programada:
            datos.fecha_fin_programada,

          instructor:
            datos.instructor,

          modalidad:
            datos.modalidad,

          proveedor:
            datos.proveedor
        },

        asignacion: {

          estado:
            datos.estado_asignacion,

          calificacion:
            datos.calificacion,

          resultado:
            datos.resultado
        },

        fechaEmision,

        configuracion,

        logoBuffer,

        qrBuffer
      });

    // ========================================================
    // VALIDAR PDF GENERADO
    // ========================================================

    if (
      !Buffer.isBuffer(pdfBuffer) ||
      !pdfBuffer.length
    ) {
      throw crearError(
        500,
        "No fue posible generar el documento PDF."
      );
    }

    // ========================================================
    // VALIDAR ALMACENAMIENTO BASE + ADICIONAL
    // ========================================================

    const almacenamiento =
      await validarAlmacenamiento(
        conn,
        datos.id_organizacion,
        pdfBuffer.length
      );

    // ========================================================
    // NOMBRE Y RUTA DEL ARCHIVO
    // ========================================================

    const nombreArchivo =
      `constancia-${crypto.randomBytes(16)
        .toString("hex")}.pdf`;

    const nombreOriginal =
      `Constancia-${folio}.pdf`;

    const rutaArchivo =
      `storage/constancias-capacitacion/${nombreArchivo}`;

    rutaFisica = path.join(
      constanciasPath,
      nombreArchivo
    );

    // ========================================================
    // GUARDAR PDF
    // ========================================================

    const archivo =
      await fs.open(
        rutaFisica,
        "wx"
      );

    archivoCreado = true;

    try {

      await archivo.writeFile(pdfBuffer);

    } finally {

      await archivo.close();
    }

    // ========================================================
    // REGISTRAR CONSUMO DE ALMACENAMIENTO
    // ========================================================

    const [registroAlmacenamiento] =
      await conn.query(
        `
        INSERT INTO almacenamiento_archivos (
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

        VALUES (
          ?, ?,
          'rh',
          'constancia_capacitacion',
          ?, ?, ?,
          'application/pdf',
          ?,
          1,
          NOW()
        )
        `,
        [
          datos.id_organizacion,
          contexto.idUsuario,
          nombreOriginal,
          nombreArchivo,
          rutaArchivo,
          pdfBuffer.length
        ]
      );

    const idAlmacenamiento =
      registroAlmacenamiento.insertId;

    // ========================================================
    // REGISTRAR CONSTANCIA, TOKEN Y DATOS ORIGINALES
    // ========================================================

    const [registroConstancia] =
      await conn.query(
        `
        INSERT INTO capacitacion_constancias (
          id_asignacion,
          id_registro_almacenamiento,
          id_usuario_emision,
          folio,
          token_verificacion,
          estado_verificacion,
          datos_emision,
          nombre_archivo,
          ruta_archivo,
          fecha_emision
        )

        VALUES (
          ?, ?, ?, ?, ?,
          'vigente',
          ?, ?, ?, ?
        )
        `,
        [
          idAsignacion,
          idAlmacenamiento,
          contexto.idUsuario,
          folio,
          tokenVerificacion,
          datosEmisionJSON,
          nombreArchivo,
          rutaArchivo,
          fechaEmision
        ]
      );

    // ========================================================
    // CONFIRMAR TRANSACCIÓN
    // ========================================================

    commitIniciado = true;

    await conn.commit();

    confirmada = true;

    // ========================================================
    // RESPUESTA
    // ========================================================

    return res.status(201).json({

      success: true,

      existente: false,

      message:
        "Constancia generada correctamente.",

      constancia: {

        id_constancia:
          registroConstancia.insertId,

        id_asignacion:
          idAsignacion,

        folio,

        estado_verificacion:
          "vigente",

        tiene_verificacion:
          true,

        qr_solicitado:
          mostrarQR,

        fecha_revocacion:
          null,

        nombre_archivo:
          nombreArchivo,

        fecha_emision:
          fechaEmision
      },

      almacenamiento
    });

  } catch (error) {

    // ========================================================
    // REVERTIR TRANSACCIÓN
    // ========================================================

    if (conn && !confirmada) {

      try {

        await conn.rollback();

      } catch (rollbackError) {

        console.error(
          "Error al revertir la constancia:",
          rollbackError
        );
      }
    }

    // ========================================================
    // LIMPIAR ARCHIVO SI FALLÓ LA OPERACIÓN
    // ========================================================

    if (
      archivoCreado &&
      rutaFisica &&
      !confirmada &&
      !commitIniciado
    ) {

      try {

        await fs.unlink(rutaFisica);

      } catch (errorArchivo) {

        console.error(
          "No se pudo limpiar el archivo:",
          errorArchivo
        );
      }
    }

    // ========================================================
    // CONSERVAR ARCHIVO SI EL COMMIT ES INCIERTO
    // ========================================================

    if (
      commitIniciado &&
      !confirmada
    ) {

      console.error(
        "Confirmación incierta de constancia:",
        rutaFisica
      );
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

// ============================================================
// CONSULTAR CONSTANCIA POR ASIGNACIÓN
// ============================================================

export async function obtenerConstancia(
  req,
  res
) {

  try {

    const idAsignacion =
      validarId(req.params.id);

    const contexto =
      await obtenerContexto(
        pool,
        req
      );

    const datos =
      await obtenerAsignacion(
        pool,
        idAsignacion,
        contexto
      );

    const constancia =
      await buscarConstancia(
        pool,
        idAsignacion
      );

    let puedeGenerar = false;

    let motivo = null;

    if (!constancia) {

      try {

        validarRequisitos(datos);

        puedeGenerar = true;

      } catch (error) {

        motivo = error.message;
      }
    }

    return res.json({

      success: true,

      existe:
        Boolean(constancia),

      puede_generar:
        puedeGenerar,

      motivo,

      constancia: constancia
        ? datosPublicos(constancia)
        : null
    });

  } catch (error) {

    return responderError(
      res,
      error
    );
  }
}

// ============================================================
// DESCARGAR CONSTANCIA
// ============================================================

export async function descargarConstancia(
  req,
  res
) {

  try {

    const idAsignacion =
      validarId(req.params.id);

    const contexto =
      await obtenerContexto(
        pool,
        req
      );

    const datos =
      await obtenerAsignacion(
        pool,
        idAsignacion,
        contexto
      );

    const constancia =
      await buscarConstancia(
        pool,
        idAsignacion
      );

    if (!constancia) {

      throw crearError(
        404,
        "Todavía no se ha generado la constancia."
      );
    }

    const rutaFisica =
      await verificarArchivo(
        pool,
        constancia,
        datos.id_organizacion
      );

    const nombreDescarga =
      `Constancia-${constancia.folio}.pdf`;

    res.setHeader(
      "Content-Type",
      "application/pdf"
    );

    res.setHeader(
      "Cache-Control",
      "private, no-store"
    );

    res.setHeader(
      "X-Content-Type-Options",
      "nosniff"
    );

    return res.download(
      rutaFisica,
      nombreDescarga,

      (error) => {

        if (error) {

          console.error(
            "Error al descargar constancia:",
            error
          );

          if (!res.headersSent) {

            return res.status(500).json({

              success: false,

              message:
                "No fue posible descargar la constancia."
            });
          }

          res.destroy(error);
        }
      }
    );

  } catch (error) {

    return responderError(
      res,
      error
    );
  }
}

// ============================================================
// GENERAR QR DE MUESTRA PARA VISTA PREVIA
// ============================================================

async function generarQRVistaPrevia() {

  return await QRCode.toBuffer(

    "MirrorSoul - Vista previa sin validez",

    {
      type: "png",

      errorCorrectionLevel: "M",

      width: 400,

      margin: 4,

      color: {
        dark: "#000000",
        light: "#FFFFFF"
      }
    }
  );
}

// ============================================================
// VISTA PREVIA DE CONSTANCIA
// ============================================================
//
// No genera folio definitivo.
// No registra token de verificación.
// No consume almacenamiento permanente.
// No crea registros en capacitacion_constancias.
//
// ============================================================

export async function vistaPreviaConstancia(
  req,
  res
) {

  let conn = null;

  let confirmada = false;

  try {

    conn =
      await pool.getConnection();

    await conn.beginTransaction();

    const contexto =
      await obtenerContexto(
        conn,
        req
      );

    const [usuarios] =
      await conn.query(
        `
        SELECT
          u.rol,
          u.tipo_admin,
          u.id_admin_padre,
          o.*

        FROM usuarios u

        INNER JOIN organizaciones o
          ON o.id_organizacion = ?

        WHERE u.id_usuario = ?
        `,
        [
          contexto.idOrganizacion,
          contexto.idUsuario
        ]
      );

    const org =
      usuarios[0];

    // ========================================================
    // VALIDAR PERFIL RH
    // ========================================================

    const rh = org && (

      org.tipo === "rh" ||

      (
        org.tipo === "independiente" &&
        org.perfil_independiente === "rh"
      )
    );

    // ========================================================
    // VALIDAR PERMISOS
    // ========================================================

    const autorizado = org && (

      ["master", "normal"]
        .includes(org.tipo_admin) ||

      (
        org.tipo === "independiente" &&

        org.rol === "independiente" &&

        (
          !org.id_admin_padre ||

          Number(org.id_admin_padre) ===
            contexto.idUsuario
        )
      )
    );

    if (!rh || !autorizado) {

      throw crearError(
        403,
        "No tienes permisos para personalizar constancias."
      );
    }

    // ========================================================
    // CARGAR CONFIGURACIÓN Y LOGOTIPO
    // ========================================================

    const {
      configuracion,
      logoBuffer
    } = await cargarPersonalizacion(
      conn,
      contexto.idOrganizacion
    );

    await conn.commit();

    confirmada = true;

    conn.release();

    conn = null;

    // ========================================================
    // GENERAR QR DE MUESTRA
    // ========================================================

    let qrBuffer = null;

    if (qrHabilitado(configuracion)) {

      qrBuffer =
        await generarQRVistaPrevia();
    }

    // ========================================================
    // GENERAR PDF DE VISTA PREVIA
    // ========================================================

    const pdf =
      await generarVistaPreviaConstancia({

        organizacion: org,

        configuracion,

        logoBuffer,

        qrBuffer
      });

    if (
      !Buffer.isBuffer(pdf) ||
      !pdf.length
    ) {
      throw crearError(
        500,
        "No fue posible generar la vista previa."
      );
    }

    // ========================================================
    // ENVIAR PDF
    // ========================================================

    res.setHeader(
      "Content-Type",
      "application/pdf"
    );

    res.setHeader(
      "Content-Disposition",
      'inline; filename="Vista-previa-constancia.pdf"'
    );

    res.setHeader(
      "Cache-Control",
      "private, no-store"
    );

    res.setHeader(
      "X-Content-Type-Options",
      "nosniff"
    );

    return res.send(pdf);

  } catch (error) {

    if (conn && !confirmada) {

      await conn.rollback().catch(

        (rollbackError) => {

          console.error(
            "Error al revertir vista previa:",
            rollbackError
          );
        }
      );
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