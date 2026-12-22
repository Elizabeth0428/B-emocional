// ==================================================
// backend/svc/constanciaCapacitacionService.js
// MIRRORSOUL - CONSTANCIAS DE CAPACITACIÓN
// ==================================================

import PDFDocument from "pdfkit";

// ==================================================
// CONFIGURACIÓN GENERAL
// ==================================================

const COLORES = {
  principal: "#312E81",
  secundario: "#BBA36A",
  texto: "#1E293B",
  gris: "#64748B",
  blanco: "#FFFFFF"
};

const DISENOS = [
  "clasico",
  "moderno",
  "elegante",
  "minimalista"
];

// ==================================================
// CONFIGURACIÓN PREDETERMINADA
// ==================================================

const CONFIG_DEFAULT = {
  nombre_emisor: "",
  subtitulo: "DESARROLLO DEL TALENTO HUMANO",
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
  texto_pie: "Constancia interna generada mediante MirrorSoul"
};

// ==================================================
// FUNCIONES AUXILIARES
// ==================================================

function texto(valor, defecto = "") {

  const resultado =
    String(valor ?? "").trim();

  return resultado || defecto;

}

// ==================================================
// VALIDAR COLOR HEXADECIMAL
// ==================================================

function validarColor(valor, defecto) {

  const color = texto(valor);

  return /^#[0-9A-Fa-f]{6}$/.test(color)
    ? color.toUpperCase()
    : defecto;

}

// ==================================================
// VALIDAR BOOLEANOS
// ==================================================

function mostrarCampo(valor, defecto = true) {

  if (
    valor === undefined ||
    valor === null
  ) {
    return defecto;
  }

  return (
    valor === true ||
    valor === 1 ||
    valor === "1" ||
    valor === "true"
  );

}

// ==================================================
// CONTRASTE PARA TEXTOS PERSONALIZADOS
// ==================================================

function obtenerLuminancia(color) {

  const hexadecimal =
    color.replace("#", "");

  const componentes = [

    parseInt(hexadecimal.slice(0, 2), 16),

    parseInt(hexadecimal.slice(2, 4), 16),

    parseInt(hexadecimal.slice(4, 6), 16)

  ].map((valor) => {

    const canal = valor / 255;

    return canal <= 0.04045
      ? canal / 12.92
      : Math.pow(
          (canal + 0.055) / 1.055,
          2.4
        );

  });

  return (
    componentes[0] * 0.2126 +
    componentes[1] * 0.7152 +
    componentes[2] * 0.0722
  );

}

function obtenerColorTexto(color) {

  const contraste =
    1.05 / (obtenerLuminancia(color) + 0.05);

  return contraste >= 4.5
    ? color
    : COLORES.texto;

}

// ==================================================
// FORMATEAR FECHA
// ==================================================

function formatearFecha(valor) {

  if (!valor) {
    return "No especificada";
  }

  const fecha =
    valor instanceof Date
      ? valor
      : new Date(
          `${String(valor).slice(0, 10)}T12:00:00`
        );

  if (Number.isNaN(fecha.getTime())) {
    return "No especificada";
  }

  return new Intl.DateTimeFormat(
    "es-MX",
    {
      day: "numeric",
      month: "long",
      year: "numeric"
    }
  ).format(fecha);

}

// ==================================================
// FORMATEAR DURACIÓN
// ==================================================

function formatearDuracion(minutos) {

  const total = Number(minutos);

  if (
    !Number.isFinite(total) ||
    total <= 0
  ) {
    return "No especificada";
  }

  const horas =
    Math.floor(total / 60);

  const restantes =
    total % 60;

  const partes = [];

  if (horas > 0) {

    partes.push(
      `${horas} ${
        horas === 1
          ? "hora"
          : "horas"
      }`
    );

  }

  if (restantes > 0) {

    partes.push(
      `${restantes} ${
        restantes === 1
          ? "minuto"
          : "minutos"
      }`
    );

  }

  return partes.join(" y ");

}

// ==================================================
// FORMATEAR MODALIDAD
// ==================================================

function formatearModalidad(modalidad) {

  const modalidades = {
    presencial: "Presencial",
    virtual: "Virtual",
    hibrida: "Híbrida",
    autogestiva: "Autogestiva"
  };

  return (
    modalidades[modalidad] ||
    "No especificada"
  );

}

// ==================================================
// FORMATEAR RESULTADO
// ==================================================

function formatearResultado(resultado) {

  const resultados = {
    excelente: "Excelente",
    bueno: "Bueno",
    satisfactorio: "Satisfactorio",
    no_satisfactorio: "No satisfactorio"
  };

  return (
    resultados[resultado] ||
    "No especificado"
  );

}

// ==================================================
// NORMALIZAR CONFIGURACIÓN PERSONALIZADA
// ==================================================

function normalizarConfiguracion(
  configuracion = {},
  organizacion = {}
) {

  const config = {
    ...CONFIG_DEFAULT,
    ...(configuracion || {})
  };

  const nombreOrganizacion = texto(
    organizacion.nombre_comercial,
    texto(organizacion.nombre)
  );

  const nombreEmisor = texto(
    config.nombre_emisor,
    nombreOrganizacion
  );

  const responsable = texto(
    config.nombre_responsable,
    texto(
      organizacion.responsable,
      "Recursos Humanos"
    )
  );

  const principal = validarColor(
    config.color_principal,
    COLORES.principal
  );

  const secundario = validarColor(
    config.color_secundario,
    COLORES.secundario
  );

  const diseno =
    DISENOS.includes(config.diseno)
      ? config.diseno
      : "clasico";

  return {

    nombre_emisor:
      nombreEmisor,

    subtitulo:
      config.subtitulo === null ||
      config.subtitulo === undefined
        ? CONFIG_DEFAULT.subtitulo
        : texto(config.subtitulo),

    nombre_responsable:
      responsable,

    cargo_responsable: texto(
      config.cargo_responsable,
      CONFIG_DEFAULT.cargo_responsable
    ),

    color_principal:
      principal,

    color_secundario:
      secundario,

    color_texto_principal:
      obtenerColorTexto(principal),

    diseno,

    mostrar_calificacion:
      mostrarCampo(
        config.mostrar_calificacion
      ),

    mostrar_resultado:
      mostrarCampo(
        config.mostrar_resultado
      ),

    mostrar_duracion:
      mostrarCampo(
        config.mostrar_duracion
      ),

    mostrar_modalidad:
      mostrarCampo(
        config.mostrar_modalidad
      ),

    // ==============================================
    // CONFIGURACIÓN DEL CÓDIGO QR
    // ==============================================

    mostrar_qr:
      mostrarCampo(
        config.mostrar_qr,
        false
      ),

    texto_pie:
      config.texto_pie === null ||
      config.texto_pie === undefined
        ? CONFIG_DEFAULT.texto_pie
        : texto(config.texto_pie)

  };

}

// ==================================================
// TEXTO CON AJUSTE AUTOMÁTICO
// ==================================================

function textoAjustado(
  doc,
  contenido,
  x,
  y,
  ancho,
  {
    tamano = 16,
    minimo = 10,
    fuente = "Helvetica",
    color = COLORES.texto,
    altura = 50,
    align = "center"
  } = {}
) {

  const valor = texto(contenido);

  if (!valor) {
    return;
  }

  let size = tamano;

  doc
    .font(fuente)
    .fontSize(size);

  while (
    size > minimo &&
    doc.heightOfString(
      valor,
      {
        width: ancho,
        align,
        lineGap: 0
      }
    ) > altura
  ) {

    size -= 0.5;

    doc.fontSize(size);

  }

  doc
    .fillColor(color)
    .text(
      valor,
      x,
      y,
      {
        width: ancho,
        height: altura,
        align,
        lineGap: 0,
        ellipsis: true
      }
    );

}

// ==================================================
// TEXTO CENTRADO
// ==================================================

function textoCentrado(
  doc,
  contenido,
  y,
  {
    margen = 90,
    ...opciones
  } = {}
) {

  const ancho =
    doc.page.width - margen * 2;

  textoAjustado(
    doc,
    contenido,
    margen,
    y,
    ancho,
    opciones
  );

}

// ==================================================
// DISEÑO 1: CLÁSICO
// ==================================================

function dibujarMarcoClasico(doc, config) {

  const ancho = doc.page.width;

  const alto = doc.page.height;

  const principal =
    config.color_principal;

  const secundario =
    config.color_secundario;

  doc.save();

  // Fondo

  doc
    .rect(0, 0, ancho, alto)
    .fill(COLORES.blanco);

  // Marco exterior

  doc
    .lineWidth(2.5)
    .rect(
      18,
      18,
      ancho - 36,
      alto - 36
    )
    .stroke(principal);

  // Marco interior

  doc
    .lineWidth(0.8)
    .rect(
      27,
      27,
      ancho - 54,
      alto - 54
    )
    .stroke(secundario);

  // Esquina superior izquierda

  doc
    .polygon(
      [18, 18],
      [155, 18],
      [18, 155]
    )
    .fill(principal);

  doc
    .polygon(
      [18, 18],
      [118, 18],
      [18, 118]
    )
    .fill(secundario);

  // Esquina inferior derecha

  doc
    .polygon(
      [ancho - 18, alto - 18],
      [ancho - 155, alto - 18],
      [ancho - 18, alto - 155]
    )
    .fill(principal);

  doc
    .polygon(
      [ancho - 18, alto - 18],
      [ancho - 118, alto - 18],
      [ancho - 18, alto - 118]
    )
    .fill(secundario);

  doc.restore();

}

// ==================================================
// DISEÑO 2: MODERNO
// ==================================================

function dibujarMarcoModerno(doc, config) {

  const ancho = doc.page.width;

  const alto = doc.page.height;

  const principal =
    config.color_principal;

  const secundario =
    config.color_secundario;

  doc.save();

  // Fondo blanco

  doc
    .rect(0, 0, ancho, alto)
    .fill(COLORES.blanco);

  // Franja superior

  doc
    .rect(0, 0, ancho, 25)
    .fill(principal);

  // Franja inferior

  doc
    .rect(
      0,
      alto - 22,
      ancho,
      22
    )
    .fill(principal);

  // Figura superior izquierda

  doc
    .polygon(
      [0, 25],
      [235, 25],
      [0, 110]
    )
    .fill(secundario);

  // Figura superior derecha

  doc
    .polygon(
      [ancho - 150, 0],
      [ancho, 0],
      [ancho, 100]
    )
    .fill(principal);

  // Figura inferior derecha

  doc
    .polygon(
      [ancho, alto - 22],
      [ancho - 220, alto - 22],
      [ancho, alto - 105]
    )
    .fill(secundario);

  // Acento lateral izquierdo

  doc
    .rect(
      0,
      110,
      7,
      alto - 215
    )
    .fill(principal);

  doc.restore();

}

// ==================================================
// DISEÑO 3: ELEGANTE
// ==================================================

function dibujarMarcoElegante(doc, config) {

  const ancho = doc.page.width;

  const alto = doc.page.height;

  const principal =
    config.color_principal;

  const secundario =
    config.color_secundario;

  doc.save();

  // Fondo exterior

  doc
    .rect(0, 0, ancho, alto)
    .fill(principal);

  // Fondo interior

  doc
    .rect(
      17,
      17,
      ancho - 34,
      alto - 34
    )
    .fill("#FFFEFA");

  // Marco exterior decorativo

  doc
    .lineWidth(2)
    .rect(
      22,
      22,
      ancho - 44,
      alto - 44
    )
    .stroke(secundario);

  // Marco interior

  doc
    .lineWidth(0.6)
    .rect(
      31,
      31,
      ancho - 62,
      alto - 62
    )
    .stroke(secundario);

  // Esquinas decorativas

  const esquinas = [

    [31, 31, 1, 1],

    [ancho - 31, 31, -1, 1],

    [31, alto - 31, 1, -1],

    [
      ancho - 31,
      alto - 31,
      -1,
      -1
    ]

  ];

  esquinas.forEach(
    ([x, y, dx, dy]) => {

      doc
        .lineWidth(2)
        .moveTo(
          x,
          y + dy * 40
        )
        .lineTo(x, y)
        .lineTo(
          x + dx * 40,
          y
        )
        .stroke(secundario);

      doc
        .polygon(
          [x + dx * 8, y + dy * 8],
          [x + dx * 15, y + dy * 8],
          [x + dx * 8, y + dy * 15]
        )
        .fill(secundario);

    }
  );

  doc.restore();

}

// ==================================================
// DISEÑO 4: MINIMALISTA
// ==================================================

function dibujarMarcoMinimalista(doc, config) {

  const ancho = doc.page.width;

  const alto = doc.page.height;

  const centro = ancho / 2;

  doc.save();

  // Fondo blanco

  doc
    .rect(0, 0, ancho, alto)
    .fill(COLORES.blanco);

  // Marco fino

  doc
    .lineWidth(0.7)
    .rect(
      23,
      23,
      ancho - 46,
      alto - 46
    )
    .stroke(
      config.color_secundario
    );

  // Línea superior central

  doc
    .lineWidth(2.5)
    .moveTo(
      centro - 90,
      30
    )
    .lineTo(
      centro + 90,
      30
    )
    .stroke(
      config.color_principal
    );

  // Línea inferior central

  doc
    .lineWidth(2.5)
    .moveTo(
      centro - 90,
      alto - 30
    )
    .lineTo(
      centro + 90,
      alto - 30
    )
    .stroke(
      config.color_principal
    );

  doc.restore();

}

// ==================================================
// SELECCIONAR DISEÑO
// ==================================================

function dibujarMarco(doc, config) {

  switch (config.diseno) {

    case "moderno":

      dibujarMarcoModerno(doc, config);

      break;

    case "elegante":

      dibujarMarcoElegante(doc, config);

      break;

    case "minimalista":

      dibujarMarcoMinimalista(doc, config);

      break;

    case "clasico":

    default:

      dibujarMarcoClasico(doc, config);

      break;

  }

}

// ==================================================
// FUENTES SEGÚN DISEÑO
// ==================================================

function obtenerFuentes(diseno) {

  if (diseno === "elegante") {

    return {
      titulo: "Times-Bold",
      nombre: "Times-Bold",
      curso: "Times-Bold"
    };

  }

  if (diseno === "moderno") {

    return {
      titulo: "Helvetica-Bold",
      nombre: "Helvetica-Bold",
      curso: "Helvetica-Bold"
    };

  }

  if (diseno === "minimalista") {

    return {
      titulo: "Helvetica",
      nombre: "Helvetica-Bold",
      curso: "Helvetica"
    };

  }

  return {
    titulo: "Times-Bold",
    nombre: "Times-Bold",
    curso: "Helvetica-Bold"
  };

}

// ==================================================
// DIBUJAR LOGOTIPO
// ==================================================

function dibujarLogo(doc, logoBuffer) {

  if (
    logoBuffer === null ||
    logoBuffer === undefined
  ) {
    return false;
  }

  if (
    !Buffer.isBuffer(logoBuffer) ||
    logoBuffer.length === 0
  ) {

    throw new Error(
      "El logotipo proporcionado no es válido."
    );

  }

  const centro =
    doc.page.width / 2;

  try {

    doc.image(
      logoBuffer,
      centro - 100,
      40,
      {
        fit: [200, 56],
        align: "center",
        valign: "center"
      }
    );

    return true;

  } catch {

    throw new Error(
      "No fue posible incorporar el logotipo al PDF."
    );

  }

}

// ==================================================
// VALIDAR IMAGEN DEL CÓDIGO QR
// ==================================================

function validarQR(qrBuffer) {

  if (
    !Buffer.isBuffer(qrBuffer) ||
    qrBuffer.length < 24 ||
    qrBuffer.length > 2 * 1024 * 1024
  ) {

    throw new Error(
      "La imagen del código QR no es válida."
    );

  }

  const firmaPNG = Buffer.from([
    0x89,
    0x50,
    0x4E,
    0x47,
    0x0D,
    0x0A,
    0x1A,
    0x0A
  ]);

  if (
    !qrBuffer
      .subarray(0, 8)
      .equals(firmaPNG)
  ) {

    throw new Error(
      "El código QR debe estar en formato PNG."
    );

  }

  if (
    qrBuffer.toString("ascii", 12, 16) !== "IHDR"
  ) {

    throw new Error(
      "La estructura del código QR no es válida."
    );

  }

  const ancho =
    qrBuffer.readUInt32BE(16);

  const alto =
    qrBuffer.readUInt32BE(20);

  if (
    ancho !== alto ||
    ancho < 100 ||
    ancho > 2000
  ) {

    throw new Error(
      "Las dimensiones del código QR no son válidas."
    );

  }

  return true;

}

// ==================================================
// DIBUJAR CÓDIGO QR DE VERIFICACIÓN
// ==================================================

function dibujarCodigoQR(
  doc,
  qrBuffer,
  config,
  esVistaPrevia = false
) {

  // Si el usuario desactivó el QR,
  // no se incorpora al documento.

  if (!config.mostrar_qr) {
    return false;
  }

  // Si está habilitado, debe existir una
  // imagen válida enviada por el controlador.

  validarQR(qrBuffer);

  const centro =
    doc.page.width / 2;

  const tamanoQR = 90;

  const x =
    centro - tamanoQR / 2;

  const y = 432;

  doc.save();

  try {

    // Fondo blanco para mantener el contraste
    // y facilitar la lectura del código.

    doc
      .rect(
        x - 3,
        y - 3,
        tamanoQR + 6,
        tamanoQR + 6
      )
      .fill("#FFFFFF");

    // Imagen del QR.

    doc.image(
      qrBuffer,
      x,
      y,
      {
        width: tamanoQR,
        height: tamanoQR
      }
    );

    // Texto debajo del código.

    textoAjustado(
      doc,
      esVistaPrevia
        ? "QR de muestra - Sin validez"
        : "Escanea para verificar",
      centro - 70,
      524,
      140,
      {
        tamano: 7.5,
        minimo: 6.5,
        fuente: "Helvetica-Bold",
        color: config.color_texto_principal,
        altura: 11
      }
    );

    return true;

  } catch (error) {

    throw new Error(
      `No fue posible incorporar el código QR: ${error.message}`
    );

  } finally {

    doc.restore();

  }

}

// ==================================================
// ESPACIOS PARA FIRMAS
// ==================================================

function dibujarFirma(
  doc,
  x,
  y,
  ancho,
  nombre,
  cargo,
  config
) {

  // Línea para firma.

  doc
    .lineWidth(0.8)
    .moveTo(x, y)
    .lineTo(x + ancho, y)
    .stroke(
      config.color_texto_principal
    );

  // Nombre.

  textoAjustado(
    doc,
    nombre,
    x,
    y + 6,
    ancho,
    {
      tamano: 10,
      minimo: 7,
      fuente: "Helvetica-Bold",
      color: COLORES.texto,
      altura: 22
    }
  );

  // Cargo.

  textoAjustado(
    doc,
    cargo,
    x,
    y + 29,
    ancho,
    {
      tamano: 9,
      minimo: 7,
      fuente: "Helvetica",
      color: COLORES.gris,
      altura: 20
    }
  );

}

// ==================================================
// MARCA DE AGUA PARA VISTA PREVIA
// ==================================================

function dibujarMarcaVistaPrevia(doc) {

  const ancho = doc.page.width;

  const alto = doc.page.height;

  doc.save();

  doc
    .opacity(0.16)
    .rotate(
      -25,
      {
        origin: [
          ancho / 2,
          alto / 2
        ]
      }
    );

  doc
    .font("Helvetica-Bold")
    .fontSize(67)
    .fillColor("#64748B")
    .text(
      "VISTA PREVIA",
      50,
      alto / 2 - 40,
      {
        width: ancho - 100,
        height: 90,
        align: "center",
        lineBreak: false
      }
    );

  doc.restore();

}

// ==================================================
// VALIDAR CONSTANCIA DEFINITIVA
// ==================================================

function validarConstancia({
  folio,
  empleado,
  capacitacion,
  programacion,
  asignacion,
  config,
  qrBuffer
}) {

  if (!texto(folio)) {

    throw new Error(
      "El folio de la constancia es obligatorio."
    );

  }

  if (!texto(empleado.nombre)) {

    throw new Error(
      "El nombre del empleado es obligatorio."
    );

  }

  if (!texto(capacitacion.nombre)) {

    throw new Error(
      "El nombre de la capacitación es obligatorio."
    );

  }

  if (!config.nombre_emisor) {

    throw new Error(
      "El nombre del emisor es obligatorio."
    );

  }

  if (
    programacion.estado !== "completada"
  ) {

    throw new Error(
      "La capacitación debe estar completada."
    );

  }

  if (
    Number(programacion.genera_constancia) !== 1
  ) {

    throw new Error(
      "La capacitación no tiene habilitada la constancia."
    );

  }

  if (
    asignacion.estado !== "completada"
  ) {

    throw new Error(
      "El participante no ha completado la capacitación."
    );

  }

  const calificacion =
    Number(asignacion.calificacion);

  if (
    asignacion.calificacion === null ||
    asignacion.calificacion === undefined ||
    !Number.isFinite(calificacion) ||
    calificacion < 7 ||
    calificacion > 10
  ) {

    throw new Error(
      "La calificación debe estar entre 7 y 10."
    );

  }

  if (
    ![
      "satisfactorio",
      "bueno",
      "excelente"
    ].includes(asignacion.resultado)
  ) {

    throw new Error(
      "El participante no tiene un resultado aprobatorio."
    );

  }

  // Validar QR únicamente si está habilitado.

  if (config.mostrar_qr) {

    validarQR(qrBuffer);

  }

}

// ==================================================
// CONSTRUIR DATOS DE EJEMPLO
// ==================================================
//
// Exclusivamente para vista previa.
// No corresponden a empleados reales.
// No generan registros en la base de datos.
// ==================================================

function obtenerDatosVistaPrevia() {

  return {

    empleado: {

      nombre:
        "Nombre del participante"

    },

    capacitacion: {

      nombre:
        "Comunicación efectiva y trabajo en equipo",

      duracion_minutos: 180,

      instructor:
        "Nombre del instructor"

    },

    programacion: {

      instructor:
        "Nombre del instructor",

      fecha_programada:
        "2026-01-15",

      fecha_fin_programada:
        "2026-01-15",

      modalidad:
        "presencial"

    },

    asignacion: {

      calificacion: 9.5,

      resultado: "excelente"

    }

  };

}

// ==================================================
// CONSTRUIR INFORMACIÓN VISIBLE
// ==================================================

function construirInformacion({
  config,
  capacitacion,
  programacion,
  asignacion
}) {

  const fechaInicio =
    formatearFecha(
      programacion.fecha_programada
    );

  const fechaFin =
    formatearFecha(
      programacion.fecha_fin_programada ||
      programacion.fecha_programada
    );

  const periodo =
    fechaInicio === fechaFin
      ? fechaInicio
      : `${fechaInicio} al ${fechaFin}`;

  const detallesCurso = [];

  const detallesResultado = [];

  // ================================================
  // DURACIÓN
  // ================================================

  if (config.mostrar_duracion) {

    detallesCurso.push(
      `Duración del curso: ${
        formatearDuracion(
          capacitacion.duracion_minutos
        )
      }`
    );

  }

  // ================================================
  // MODALIDAD
  // ================================================

  if (config.mostrar_modalidad) {

    detallesCurso.push(
      `Modalidad: ${
        formatearModalidad(
          programacion.modalidad
        )
      }`
    );

  }

  // ================================================
  // CALIFICACIÓN
  // ================================================

  if (config.mostrar_calificacion) {

    const calificacion =
      Number(asignacion.calificacion);

    const valor =
      asignacion.calificacion !== null &&
      asignacion.calificacion !== undefined &&
      Number.isFinite(calificacion)
        ? `${calificacion.toFixed(2)} / 10`
        : "No especificada";

    detallesResultado.push(
      `Calificación: ${valor}`
    );

  }

  // ================================================
  // RESULTADO
  // ================================================

  if (config.mostrar_resultado) {

    detallesResultado.push(
      `Resultado: ${
        formatearResultado(
          asignacion.resultado
        )
      }`
    );

  }

  return {

    periodo,

    detallesCurso:
      detallesCurso.join("  |  "),

    detallesResultado:
      detallesResultado.join("  |  ")

  };

}

// ==================================================
// RENDERIZAR CONTENIDO DE LA CONSTANCIA
// ==================================================

function dibujarContenido(
  doc,
  {
    folio,
    empleado,
    capacitacion,
    programacion,
    asignacion,
    fechaEmision,
    logoBuffer,
    qrBuffer,
    config,
    esVistaPrevia
  }
) {

  const ancho =
    doc.page.width;

  const fuentes =
    obtenerFuentes(config.diseno);

  const colorPrincipal =
    config.color_texto_principal;

  const colorSecundario =
    config.color_secundario;

  const tieneQR =
    config.mostrar_qr;

  // ================================================
  // MARCO SEGÚN DISEÑO
  // ================================================

  dibujarMarco(
    doc,
    config
  );

  // ================================================
  // LOGOTIPO
  // ================================================

  const tieneLogo =
    dibujarLogo(
      doc,
      logoBuffer
    );

  // ================================================
  // NOMBRE DEL EMISOR
  // ================================================

  const posicionEmisor =
    tieneLogo
      ? 102
      : 65;

  textoCentrado(
    doc,
    config.nombre_emisor,
    posicionEmisor,
    {
      tamano: 21,
      minimo: 11,
      fuente: "Helvetica-Bold",
      color: colorPrincipal,
      margen: 130,
      altura: 44
    }
  );

  // ================================================
  // SUBTÍTULO PERSONALIZADO
  // ================================================

  if (config.subtitulo) {

    textoCentrado(
      doc,
      config.subtitulo,
      tieneLogo ? 148 : 112,
      {
        tamano: 10,
        minimo: 8,
        color: COLORES.gris,
        margen: 120,
        altura: 25
      }
    );

  }

  // ================================================
  // TÍTULO PRINCIPAL
  // ================================================

  textoCentrado(
    doc,
    "CONSTANCIA DE CAPACITACIÓN",
    tieneLogo ? 178 : 153,
    {
      tamano: 30,
      minimo: 22,
      fuente: fuentes.titulo,
      color: colorPrincipal,
      margen: 85,
      altura: 40
    }
  );

  // ================================================
  // TEXTO INTRODUCTORIO
  // ================================================

  textoCentrado(
    doc,
    "Se otorga la presente constancia a",
    tieneLogo ? 222 : 202,
    {
      tamano: 13,
      altura: 20
    }
  );

  // ================================================
  // NOMBRE DEL PARTICIPANTE
  // ================================================

  textoCentrado(
    doc,
    empleado.nombre,
    tieneLogo ? 247 : 227,
    {
      tamano: 29,
      minimo: 13,
      fuente: fuentes.nombre,
      color: colorPrincipal,
      margen: 110,
      altura: tieneQR ? 48 : 56
    }
  );

  // ================================================
  // LÍNEA DECORATIVA
  // ================================================

  const posicionLinea =
    tieneQR
      ? (tieneLogo ? 299 : 279)
      : (tieneLogo ? 307 : 287);

  doc
    .lineWidth(1)
    .moveTo(
      150,
      posicionLinea
    )
    .lineTo(
      ancho - 150,
      posicionLinea
    )
    .stroke(colorSecundario);

  // ================================================
  // TEXTO DE RECONOCIMIENTO
  // ================================================

  textoCentrado(
    doc,
    "Por haber completado satisfactoriamente la capacitación",
    tieneQR
      ? (tieneLogo ? 308 : 290)
      : (tieneLogo ? 318 : 300),
    {
      tamano: 12,
      minimo: 10,
      altura: 20
    }
  );

  // ================================================
  // NOMBRE DE LA CAPACITACIÓN
  // ================================================

  textoCentrado(
    doc,
    capacitacion.nombre,
    tieneQR
      ? (tieneLogo ? 331 : 313)
      : (tieneLogo ? 343 : 325),
    {
      tamano: 21,
      minimo: 12,
      fuente: fuentes.curso,
      color: COLORES.texto,
      margen: 110,
      altura: tieneQR ? 40 : 50
    }
  );

  // ================================================
  // INFORMACIÓN DE LA CAPACITACIÓN
  // ================================================

  const informacion =
    construirInformacion({
      config,
      capacitacion,
      programacion,
      asignacion
    });

  const lineas = [

    {
      contenido:
        `Periodo programado: ${informacion.periodo}`,

      fuente:
        "Helvetica"
    }

  ];

  if (informacion.detallesCurso) {

    lineas.push({

      contenido:
        informacion.detallesCurso,

      fuente:
        "Helvetica"

    });

  }

  if (informacion.detallesResultado) {

    lineas.push({

      contenido:
        informacion.detallesResultado,

      fuente:
        "Helvetica-Bold"

    });

  }

  // ================================================
  // AJUSTAR ESPACIOS CUANDO EXISTE QR
  // ================================================

  const inicioInformacion =
    tieneQR
      ? 378 + ((3 - lineas.length) * 8)
      : 400 + ((3 - lineas.length) * 9);

  const separacion =
    tieneQR ? 16 : 18;

  lineas.forEach(
    (linea, indice) => {

      textoCentrado(
        doc,
        linea.contenido,
        inicioInformacion +
          indice * separacion,
        {
          tamano: 11,
          minimo: 9,
          fuente: linea.fuente,
          margen: 110,
          altura: tieneQR ? 15 : 17
        }
      );

    }
  );

  // ================================================
  // OBTENER NOMBRE REAL DEL INSTRUCTOR
  // ================================================

  const instructor = texto(
    programacion.instructor,
    texto(
      capacitacion.instructor,
      "Instructor"
    )
  );

  // ================================================
  // POSICIONES DE FIRMAS
  // ================================================

  const anchoFirma =
    tieneQR ? 210 : 225;

  const margenFirma =
    tieneQR ? 105 : 120;

  const posicionFirma =
    tieneQR ? 474 : 474;

  // Firma del instructor.

  dibujarFirma(
    doc,
    margenFirma,
    posicionFirma,
    anchoFirma,
    instructor,
    "Instructor",
    config
  );

  // Firma del responsable.

  dibujarFirma(
    doc,
    ancho - margenFirma - anchoFirma,
    posicionFirma,
    anchoFirma,
    config.nombre_responsable,
    config.cargo_responsable,
    config
  );

  // ================================================
  // MARCA DE AGUA PARA VISTA PREVIA
  // ================================================

  if (esVistaPrevia) {

    dibujarMarcaVistaPrevia(doc);

  }

  // ================================================
  // CÓDIGO QR DE VERIFICACIÓN
  // ================================================
  //
  // Se coloca después de la marca de agua para
  // conservar la claridad de la imagen del QR.
  // ================================================

  if (tieneQR) {

    dibujarCodigoQR(
      doc,
      qrBuffer,
      config,
      esVistaPrevia
    );

  }

  // ================================================
  // FOLIO Y FECHA DE EMISIÓN
  // ================================================

  const textoFolio =
    esVistaPrevia

      ? "DOCUMENTO DE MUESTRA — SIN VALIDEZ"

      : `Folio: ${folio}  |  Emisión: ${
          formatearFecha(fechaEmision)
        }`;

  textoCentrado(
    doc,
    textoFolio,
    tieneQR ? 537 : 530,
    {
      tamano: 9,
      minimo: 7,
      margen: 150,
      altura: 14,
      fuente: esVistaPrevia
        ? "Helvetica-Bold"
        : "Helvetica",
      color: COLORES.gris
    }
  );

  // ================================================
  // PIE DE PÁGINA PERSONALIZADO
  // ================================================

  if (config.texto_pie) {

    textoCentrado(
      doc,
      config.texto_pie,
      tieneQR ? 551 : 547,
      {
        tamano: 8,
        minimo: 6.5,
        margen: 150,
        altura: tieneQR ? 12 : 15,
        color: COLORES.gris
      }
    );

  }

}

// ==================================================
// CREAR DOCUMENTO PDF
// ==================================================

function crearDocumentoPDF(datos) {

  return new Promise(
    (resolve, reject) => {

      const doc =
        new PDFDocument({

          size: "A4",

          layout: "landscape",

          margin: 0,

          autoFirstPage: true,

          info: {

            Title: datos.esVistaPrevia

              ? "Vista previa de constancia"

              : `Constancia - ${
                  datos.empleado.nombre
                }`,

            Author:
              datos.config.nombre_emisor,

            Subject:
              datos.capacitacion.nombre,

            Creator:
              "MirrorSoul"

          }

        });

      const fragmentos = [];

      let totalPaginas = 1;

      // ============================================
      // RECIBIR CONTENIDO
      // ============================================

      doc.on(
        "data",
        (fragmento) => {

          fragmentos.push(fragmento);

        }
      );

      // ============================================
      // CONTROL DE PÁGINAS
      // ============================================

      doc.on(
        "pageAdded",
        () => {

          totalPaginas += 1;

        }
      );

      // ============================================
      // CONTROL DE ERRORES
      // ============================================

      doc.on(
        "error",
        reject
      );

      // ============================================
      // FINALIZAR PDF
      // ============================================

      doc.on(
        "end",
        () => {

          if (totalPaginas !== 1) {

            return reject(
              new Error(
                "El contenido de la constancia excede una página."
              )
            );

          }

          resolve(
            Buffer.concat(fragmentos)
          );

        }
      );

      // ============================================
      // DIBUJAR DOCUMENTO
      // ============================================

      try {

        dibujarContenido(
          doc,
          datos
        );

        doc.end();

      } catch (error) {

        doc.destroy();

        reject(error);

      }

    }
  );

}

// ==================================================
// GENERAR CONSTANCIA DEFINITIVA
// ==================================================
//
// Recibe los datos reales enviados por el controlador.
//
// - Folio único
// - Organización o perfil independiente
// - Participante
// - Capacitación
// - Programación
// - Calificación y resultado
// - Personalización
// - Logotipo
// - Código QR de verificación
// ==================================================

export async function generarConstanciaCapacitacion({

  folio,

  organizacion = {},

  empleado = {},

  capacitacion = {},

  programacion = {},

  asignacion = {},

  fechaEmision = new Date(),

  logoBuffer = null,

  qrBuffer = null,

  configuracion = {}

} = {}) {

  // ================================================
  // NORMALIZAR CONFIGURACIÓN
  // ================================================

  const config =
    normalizarConfiguracion(
      configuracion,
      organizacion
    );

  // ================================================
  // VALIDAR REQUISITOS DE EMISIÓN
  // ================================================

  validarConstancia({

    folio,

    empleado,

    capacitacion,

    programacion,

    asignacion,

    config,

    qrBuffer

  });

  // ================================================
  // GENERAR PDF DEFINITIVO
  // ================================================

  return crearDocumentoPDF({

    folio: texto(folio),

    empleado,

    capacitacion,

    programacion,

    asignacion,

    fechaEmision,

    logoBuffer,

    qrBuffer:
      config.mostrar_qr
        ? qrBuffer
        : null,

    config,

    esVistaPrevia: false

  });

}

// ==================================================
// GENERAR VISTA PREVIA DE CONSTANCIA
// ==================================================
//
// No requiere una capacitación completada.
//
// Utiliza datos de ejemplo.
//
// No genera un folio definitivo.
//
// No genera un token de verificación.
//
// No guarda archivos.
//
// No registra consumo de almacenamiento.
//
// El QR de muestra no permite verificar
// ninguna constancia real.
//
// Devuelve únicamente un Buffer PDF.
// ==================================================

export async function generarVistaPreviaConstancia({

  organizacion = {},

  configuracion = {},

  logoBuffer = null,

  qrBuffer = null

} = {}) {

  // ================================================
  // NORMALIZAR CONFIGURACIÓN
  // ================================================

  const config =
    normalizarConfiguracion(
      configuracion,
      organizacion
    );

  // ================================================
  // NOMBRE PREDETERMINADO DEL EMISOR
  // ================================================

  if (!config.nombre_emisor) {

    config.nombre_emisor =
      organizacion.tipo === "independiente"

        ? "Nombre profesional o comercial"

        : "Nombre de la empresa";

  }

  // ================================================
  // VALIDAR QR DE MUESTRA
  // ================================================

  if (config.mostrar_qr) {

    validarQR(qrBuffer);

  }

  // ================================================
  // OBTENER DATOS DE EJEMPLO
  // ================================================

  const datosEjemplo =
    obtenerDatosVistaPrevia();

  // ================================================
  // GENERAR PDF DE VISTA PREVIA
  // ================================================

  return crearDocumentoPDF({

    folio: null,

    empleado:
      datosEjemplo.empleado,

    capacitacion:
      datosEjemplo.capacitacion,

    programacion:
      datosEjemplo.programacion,

    asignacion:
      datosEjemplo.asignacion,

    fechaEmision:
      new Date(),

    logoBuffer,

    qrBuffer:
      config.mostrar_qr
        ? qrBuffer
        : null,

    config,

    esVistaPrevia: true

  });

}