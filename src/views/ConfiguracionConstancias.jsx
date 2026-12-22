// ==================================================
// frontend/src/views/ConfiguracionConstancias.jsx
// ==================================================

import React, {
  useState,
  useEffect,
  useRef
} from "react";

import {
  getToken
} from "../services/AuthService";


// ==================================================
// CONFIGURACIÓN API
// ==================================================

const API_URL = (
  import.meta.env.VITE_API_URL ||
  `http://${window.location.hostname}:5000`
).replace(/\/+$/, "");

const ENDPOINT =
  `${API_URL}/api/capacitacion/constancias/configuracion`;


// ==================================================
// CONFIGURACIÓN PREDETERMINADA
// ==================================================

const CONFIG_DEFAULT = {

  nombre_emisor: "",

  subtitulo:
    "DESARROLLO DEL TALENTO HUMANO",

  nombre_responsable: "",

  cargo_responsable:
    "Responsable de capacitación",

  color_principal: "#312E81",

  color_secundario: "#BBA36A",

  diseno: "clasico",

  mostrar_calificacion: true,

  mostrar_resultado: true,

  mostrar_duracion: true,

  mostrar_modalidad: true,

  mostrar_qr: false,

  texto_pie:
    "Constancia interna generada mediante MirrorSoul"

};


// ==================================================
// DISEÑOS DISPONIBLES
// ==================================================

const DISENOS = [

  {
    id: "clasico",
    nombre: "Clásico",
    descripcion: "Tradicional e institucional"
  },

  {
    id: "moderno",
    nombre: "Moderno",
    descripcion: "Corporativo y contemporáneo"
  },

  {
    id: "elegante",
    nombre: "Elegante",
    descripcion: "Formal y distinguido"
  },

  {
    id: "minimalista",
    nombre: "Minimalista",
    descripcion: "Sencillo y profesional"
  }

];


// ==================================================
// PALETAS DE COLORES
// ==================================================

const PALETAS = [

  {
    nombre: "Institucional",
    principal: "#312E81",
    secundario: "#BBA36A"
  },

  {
    nombre: "Corporativo",
    principal: "#1D4ED8",
    secundario: "#93C5FD"
  },

  {
    nombre: "Elegante",
    principal: "#171717",
    secundario: "#C5A059"
  },

  {
    nombre: "Natural",
    principal: "#14532D",
    secundario: "#86A789"
  },

  {
    nombre: "Vino",
    principal: "#701A35",
    secundario: "#D4AF77"
  },

  {
    nombre: "Minimalista",
    principal: "#334155",
    secundario: "#94A3B8"
  }

];


// ==================================================
// FUNCIONES AUXILIARES
// ==================================================

function normalizarBooleano(valor) {

  return (
    valor === true ||
    valor === 1 ||
    valor === "1" ||
    valor === "true"
  );

}


function normalizarConfiguracion(datos = {}) {

  const config = {

    ...CONFIG_DEFAULT,

    ...datos

  };

  return {

    ...config,

    nombre_emisor:
      config.nombre_emisor ?? "",

    subtitulo:
      config.subtitulo ?? "",

    nombre_responsable:
      config.nombre_responsable ?? "",

    cargo_responsable:
      config.cargo_responsable ?? "",

    texto_pie:
      config.texto_pie ?? "",

    mostrar_calificacion:
      normalizarBooleano(
        config.mostrar_calificacion
      ),

    mostrar_resultado:
      normalizarBooleano(
        config.mostrar_resultado
      ),

    mostrar_duracion:
      normalizarBooleano(
        config.mostrar_duracion
      ),

    mostrar_modalidad:
      normalizarBooleano(
        config.mostrar_modalidad
      ),

    mostrar_qr: normalizarBooleano(config.mostrar_qr)

  };

}


// ==================================================
// PREPARAR DATOS PARA EL BACKEND
// ==================================================

function prepararConfiguracion(config) {

  return {

    nombre_emisor:
      config.nombre_emisor.trim(),

    subtitulo:
      config.subtitulo.trim(),

    nombre_responsable:
      config.nombre_responsable.trim(),

    cargo_responsable:
      config.cargo_responsable.trim(),

    color_principal:
      config.color_principal,

    color_secundario:
      config.color_secundario,

    diseno:
      config.diseno,

    mostrar_calificacion:
      config.mostrar_calificacion ? 1 : 0,

    mostrar_resultado:
      config.mostrar_resultado ? 1 : 0,

    mostrar_duracion:
      config.mostrar_duracion ? 1 : 0,

    mostrar_modalidad:
      config.mostrar_modalidad ? 1 : 0,

    mostrar_qr: config.mostrar_qr ? 1 : 0,

    texto_pie:
      config.texto_pie.trim()

  };

}


// ==================================================
// PETICIONES AUTENTICADAS
// ==================================================

async function solicitar(
  url,
  opciones = {}
) {

  const token = getToken();

  if (!token) {

    throw new Error(
      "Tu sesión no es válida."
    );

  }

  const headers = {

    ...(opciones.headers || {}),

    Authorization: `Bearer ${token}`

  };

  if (
    opciones.body &&
    !(opciones.body instanceof FormData)
  ) {

    headers["Content-Type"] =
      "application/json";

  }

  const respuesta = await fetch(url, {

    ...opciones,

    headers,

    cache: "no-store"

  });

  if (!respuesta.ok) {

    let mensaje =
      "No fue posible completar la solicitud.";

    try {

      const datos =
        await respuesta.json();

      mensaje =
        datos.message || mensaje;

    } catch {

      if (respuesta.status === 401) {

        mensaje =
          "Tu sesión ha expirado.";

      }

    }

    throw new Error(mensaje);

  }

  return respuesta;

}


// ==================================================
// ICONOS SVG
// ==================================================

function Icono({
  nombre,
  size = 20
}) {

  const iconos = {

    regresar: (
      <>
        <path d="M19 12H5" />
        <path d="m12 19-7-7 7-7" />
      </>
    ),

    guardar: (
      <>
        <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h12l4 4v12a2 2 0 0 1-2 2Z" />
        <path d="M7 3v6h10V3" />
        <path d="M7 21v-8h10v8" />
      </>
    ),

    imagen: (
      <>
        <rect
          x="3"
          y="3"
          width="18"
          height="18"
          rx="2"
        />
        <circle cx="8.5" cy="8.5" r="1.5" />
        <path d="m21 15-5-5L5 21" />
      </>
    ),

    subir: (
      <>
        <path d="M12 16V4" />
        <path d="m7 9 5-5 5 5" />
        <path d="M4 16v4h16v-4" />
      </>
    ),

    eliminar: (
      <>
        <path d="M3 6h18" />
        <path d="M8 6V3h8v3" />
        <path d="m5 6 1 15h12l1-15" />
        <path d="M10 10v7M14 10v7" />
      </>
    ),

    ojo: (
      <>
        <path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7-10-7-10-7Z" />
        <circle cx="12" cy="12" r="3" />
      </>
    ),

    descargar: (
      <>
        <path d="M12 3v12" />
        <path d="m7 10 5 5 5-5" />
        <path d="M4 17v4h16v-4" />
      </>
    ),

    reiniciar: (
      <>
        <path d="M3 12a9 9 0 1 1 3 7" />
        <path d="M3 4v8h8" />
      </>
    ),

    check: (
      <path d="m5 12 4 4L19 6" />
    ),

    certificado: (
      <>
        <rect
          x="3"
          y="3"
          width="18"
          height="14"
          rx="2"
        />
        <path d="M7 7h10M7 10h7" />
        <circle cx="16" cy="16" r="3" />
        <path d="m14 19-1 3 3-1 3 1-1-3" />
      </>
    ),

    cerrar: (
      <>
        <path d="m6 6 12 12" />
        <path d="M18 6 6 18" />
      </>
    ),

    alerta: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M12 7v6M12 17h.01" />
      </>
    )

  };

  return (

    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >

      {iconos[nombre] || iconos.certificado}

    </svg>

  );

}


// ==================================================
// CAMPO DE TEXTO
// ==================================================

function CampoTexto({

  label,

  value,

  onChange,

  maxLength = 200,

  placeholder = "",

  multiline = false,

  required = false,

  disabled = false

}) {

  return (

    <label className="cc-campo">

      <span className="cc-label">

        {label}

        {required && (

          <span className="cc-requerido">
            {" *"}
          </span>

        )}

      </span>

      {multiline ? (

        <textarea

          value={value}

          onChange={(e) =>
            onChange(e.target.value)
          }

          maxLength={maxLength}

          placeholder={placeholder}

          rows={3}

          disabled={disabled}

        />

      ) : (

        <input

          type="text"

          value={value}

          onChange={(e) =>
            onChange(e.target.value)
          }

          maxLength={maxLength}

          placeholder={placeholder}

          required={required}

          disabled={disabled}

        />

      )}

      <small className="cc-contador">

        {String(value || "").length}
        /{maxLength}

      </small>

    </label>

  );

}


// ==================================================
// INTERRUPTOR
// ==================================================

function Interruptor({

  titulo,

  descripcion,

  checked,

  onChange,

  disabled = false

}) {

  return (

    <label className="cc-interruptor">

      <div className="cc-interruptor-texto">

        <strong>{titulo}</strong>

        <small>{descripcion}</small>

      </div>

      <input

        type="checkbox"

        checked={checked}

        disabled={disabled}

        onChange={(e) =>
          onChange(e.target.checked)
        }

      />

      <span className="cc-switch" />

    </label>

  );

}


// ==================================================
// MINIATURA DE DISEÑO
// ==================================================

function MiniaturaDiseno({

  diseno,

  principal,

  secundario

}) {

  return (

    <svg

      viewBox="0 0 240 165"

      className="cc-miniatura"

      aria-hidden="true"

    >

      <rect
        width="240"
        height="165"
        fill="#FFFFFF"
      />

      {diseno === "clasico" && (

        <>

          <rect
            x="5"
            y="5"
            width="230"
            height="155"
            fill="none"
            stroke={principal}
            strokeWidth="2"
          />

          <rect
            x="10"
            y="10"
            width="220"
            height="145"
            fill="none"
            stroke={secundario}
          />

          <path
            d="M5 5H55L5 55Z"
            fill={principal}
          />

          <path
            d="M5 5H40L5 40Z"
            fill={secundario}
          />

          <path
            d="M235 160H185L235 110Z"
            fill={principal}
          />

          <path
            d="M235 160H200L235 125Z"
            fill={secundario}
          />

        </>

      )}

      {diseno === "moderno" && (

        <>

          <rect
            width="240"
            height="10"
            fill={principal}
          />

          <rect
            y="155"
            width="240"
            height="10"
            fill={principal}
          />

          <path
            d="M0 10H80L0 40Z"
            fill={secundario}
          />

          <path
            d="M240 155H165L240 125Z"
            fill={secundario}
          />

        </>

      )}

      {diseno === "elegante" && (

        <>

          <rect
            width="240"
            height="165"
            fill={principal}
          />

          <rect
            x="7"
            y="7"
            width="226"
            height="151"
            fill="#FFFEFA"
            stroke={secundario}
            strokeWidth="2"
          />

          <rect
            x="12"
            y="12"
            width="216"
            height="141"
            fill="none"
            stroke={secundario}
          />

        </>

      )}

      {diseno === "minimalista" && (

        <>

          <rect
            x="8"
            y="8"
            width="224"
            height="149"
            fill="none"
            stroke={secundario}
          />

          <path
            d="M85 13H155M85 152H155"
            stroke={principal}
            strokeWidth="2"
          />

        </>

      )}

      <text
        x="120"
        y="34"
        textAnchor="middle"
        fontSize="7"
        fill="#475569"
      >
        NOMBRE DEL EMISOR
      </text>

      <text
        x="120"
        y="55"
        textAnchor="middle"
        fontSize="14"
        fontWeight="bold"
        fill="#1E293B"
      >
        CONSTANCIA
      </text>

      <text
        x="120"
        y="68"
        textAnchor="middle"
        fontSize="6"
        fill="#64748B"
      >
        DE CAPACITACIÓN
      </text>

      <text
        x="120"
        y="89"
        textAnchor="middle"
        fontSize="9"
        fontWeight="bold"
        fill="#1E293B"
      >
        Nombre del participante
      </text>

      <path
        d="M45 97H195"
        stroke={secundario}
      />

      <text
        x="120"
        y="110"
        textAnchor="middle"
        fontSize="7"
        fill="#475569"
      >
        Nombre de la capacitación
      </text>

      <path
        d="M35 136H95M145 136H205"
        stroke="#64748B"
        strokeWidth="0.7"
      />

      <text
        x="65"
        y="144"
        textAnchor="middle"
        fontSize="5"
        fill="#64748B"
      >
        Instructor
      </text>

      <text
        x="175"
        y="144"
        textAnchor="middle"
        fontSize="5"
        fill="#64748B"
      >
        Responsable
      </text>

    </svg>

  );

}


// ==================================================
// VISTA PREVIA VISUAL
//
// Representación inmediata de la configuración.
// El PDF real se genera desde el backend.
// ==================================================

function VistaPreviaVisual({

  config,

  logoUrl

}) {

  const principal =
    config.color_principal;

  const secundario =
    config.color_secundario;

  return (

    <div

      className={
        `cc-certificado cc-diseno-${config.diseno}`
      }

      style={{

        "--cert-principal": principal,

        "--cert-secundario": secundario

      }}

    >

      <div className="cc-certificado-interior">

        {logoUrl && (

          <img

            className="cc-cert-logo"

            src={logoUrl}

            alt="Logotipo del emisor"

          />

        )}

        <div className="cc-cert-emisor">

          {config.nombre_emisor ||
            "Nombre del emisor"}

        </div>

        {config.subtitulo && (

          <div className="cc-cert-subtitulo">

            {config.subtitulo}

          </div>

        )}

        <div className="cc-cert-titulo">

          CONSTANCIA DE CAPACITACIÓN

        </div>

        <div className="cc-cert-intro">

          Se otorga la presente constancia a

        </div>

        <div className="cc-cert-participante">

          Nombre del participante

        </div>

        <div className="cc-cert-linea" />

        <div className="cc-cert-intro">

          Por haber completado
          satisfactoriamente la capacitación

        </div>

        <div className="cc-cert-curso">

          Comunicación efectiva y trabajo en equipo

        </div>

        <div className="cc-cert-detalles">

          Periodo programado:
          15 de enero de 2026

        </div>

        {(config.mostrar_duracion ||
          config.mostrar_modalidad) && (

          <div className="cc-cert-detalles">

            {[
              config.mostrar_duracion
                ? "Duración: 3 horas"
                : null,

              config.mostrar_modalidad
                ? "Modalidad: Presencial"
                : null

            ].filter(Boolean).join(" | ")}

          </div>

        )}

        {(config.mostrar_calificacion ||
          config.mostrar_resultado) && (

          <div className="cc-cert-detalles">

            {[
              config.mostrar_calificacion
                ? "Calificación: 9.50 / 10"
                : null,

              config.mostrar_resultado
                ? "Resultado: Excelente"
                : null

            ].filter(Boolean).join(" | ")}

          </div>

        )}

        <div className="cc-cert-firmas">

          <div>

            <div className="cc-cert-firma-linea" />

            <strong>
              Nombre del instructor
            </strong>

            <small>Instructor</small>

          </div>

          <div>

            <div className="cc-cert-firma-linea" />

            <strong>

              {config.nombre_responsable ||
                "Recursos Humanos"}

            </strong>

            <small>

              {config.cargo_responsable ||
                "Responsable de capacitación"}

            </small>

          </div>

        </div>

        {config.mostrar_qr && (
          <div style={{ display: "flex", justifyContent: "center", margin: "6px 0" }}>
            <span style={{ border: "1px dashed #64748b", padding: "6px", fontSize: "9px", color: "#475569", background: "#fff" }}>
              QR de muestra · Sin validez
            </span>
          </div>
        )}

        <div className="cc-cert-folio">

          DOCUMENTO DE MUESTRA — SIN VALIDEZ

        </div>

        <div className="cc-cert-pie">

          {config.texto_pie}

        </div>

      </div>

      <div className="cc-cert-marca">

        VISTA PREVIA

      </div>

    </div>

  );

}


// ==================================================
// COMPONENTE PRINCIPAL
// ==================================================

export default function ConfiguracionConstancias({

  onBack,

  onNavigate

}) {

  // ================================================
  // ESTADOS
  // ================================================

  const [config, setConfig] =
    useState(CONFIG_DEFAULT);

  const [configGuardada, setConfigGuardada] =
    useState(CONFIG_DEFAULT);

  const [organizacion, setOrganizacion] =
    useState(null);

  const esIndependiente =
    organizacion?.tipo === "independiente";

  const [logo, setLogo] =
    useState(null);

  const [logoUrl, setLogoUrl] =
    useState("");

  const [pdfUrl, setPdfUrl] =
    useState("");

  const [mostrarPdf, setMostrarPdf] =
    useState(false);

  const [cargando, setCargando] =
    useState(true);

  const [guardando, setGuardando] =
    useState(false);

  const [subiendoLogo, setSubiendoLogo] =
    useState(false);

  const [eliminandoLogo, setEliminandoLogo] =
    useState(false);

  const [generandoPdf, setGenerandoPdf] =
    useState(false);

  const [restableciendo, setRestableciendo] =
    useState(false);

  const [mensaje, setMensaje] =
    useState("");

  const [error, setError] =
    useState("");

  const [errorCarga, setErrorCarga] =
    useState(false);

  const [confirmacion, setConfirmacion] =
    useState(null);

  const inputLogoRef =
    useRef(null);

  const logoObjectUrlRef =
    useRef("");

  const pdfObjectUrlRef =
    useRef("");

  const montadoRef =
    useRef(true);


  // ================================================
  // CONTROL DE CAMBIOS
  // ================================================

  const hayCambios =

    JSON.stringify(
      prepararConfiguracion(config)
    ) !==

    JSON.stringify(
      prepararConfiguracion(configGuardada)
    );


  const ocupado =

    guardando ||

    subiendoLogo ||

    eliminandoLogo ||

    generandoPdf ||

    restableciendo;


  // ================================================
  // MENSAJES
  // ================================================

  function limpiarMensajes() {

    setMensaje("");

    setError("");

  }


  // ================================================
  // LIBERAR PDF ANTERIOR
  // ================================================

  function limpiarPdf() {

    if (pdfObjectUrlRef.current) {

      URL.revokeObjectURL(
        pdfObjectUrlRef.current
      );

      pdfObjectUrlRef.current = "";

    }

    setPdfUrl("");

    setMostrarPdf(false);

  }


  // ================================================
  // ACTUALIZAR CAMPO
  // ================================================

  function actualizarCampo(
    campo,
    valor
  ) {

    setConfig((anterior) => ({

      ...anterior,

      [campo]: valor

    }));

    limpiarPdf();

    limpiarMensajes();

  }


  // ================================================
  // SELECCIONAR PALETA
  // ================================================

  function seleccionarPaleta(paleta) {

    setConfig((anterior) => ({

      ...anterior,

      color_principal:
        paleta.principal,

      color_secundario:
        paleta.secundario

    }));

    limpiarPdf();

    limpiarMensajes();

  }


  // ================================================
  // CARGAR IMAGEN PRIVADA
  // ================================================

  async function cargarImagenLogo() {

    const respuesta = await solicitar(

      `${ENDPOINT}/logo/imagen`

    );

    const blob =
      await respuesta.blob();

    if (!blob.type.startsWith("image/")) {

      throw new Error(
        "La respuesta del logotipo no es válida."
      );

    }

    if (!montadoRef.current) {

      return;

    }

    if (logoObjectUrlRef.current) {

      URL.revokeObjectURL(
        logoObjectUrlRef.current
      );

    }

    const url =
      URL.createObjectURL(blob);

    logoObjectUrlRef.current = url;

    setLogoUrl(url);

  }


  // ================================================
  // LIMPIAR IMAGEN
  // ================================================

  function limpiarImagenLogo() {

    if (logoObjectUrlRef.current) {

      URL.revokeObjectURL(
        logoObjectUrlRef.current
      );

      logoObjectUrlRef.current = "";

    }

    setLogoUrl("");

  }


  // ================================================
  // CARGAR INFORMACIÓN DEL LOGOTIPO
  // ================================================

  async function cargarLogo() {

    const respuesta = await solicitar(

      `${ENDPOINT}/logo`

    );

    const datos =
      await respuesta.json();

    if (!montadoRef.current) {

      return;

    }

    if (datos.existe && datos.logo) {

      setLogo(datos.logo);

      await cargarImagenLogo();

    } else {

      setLogo(null);

      limpiarImagenLogo();

    }

  }


  // ================================================
  // CARGAR CONFIGURACIÓN
  // ================================================

  async function cargarConfiguracion() {

    setCargando(true);

    setErrorCarga(false);

    limpiarMensajes();

    try {

      const respuesta =
        await solicitar(ENDPOINT);

      const datos =
        await respuesta.json();

      if (
        !datos.success ||
        !datos.configuracion
      ) {

        throw new Error(

          datos.message ||
          "No se encontró la configuración."

        );

      }

      if (!montadoRef.current) {

        return;

      }

      const configuracion =
        normalizarConfiguracion(
          datos.configuracion
        );

      setConfig(configuracion);

      setConfigGuardada(configuracion);

      setOrganizacion(
        datos.organizacion || null
      );

      try {

        await cargarLogo();

      } catch (errorLogo) {

        if (montadoRef.current) {

          setError(
            errorLogo.message
          );

        }

      }

    } catch (err) {

      if (montadoRef.current) {

        setError(err.message);

        setErrorCarga(true);

      }

    } finally {

      if (montadoRef.current) {

        setCargando(false);

      }

    }

  }


  // ================================================
  // CARGA INICIAL
  // ================================================

  useEffect(() => {

    montadoRef.current = true;

    cargarConfiguracion();

    return () => {

      montadoRef.current = false;

      if (logoObjectUrlRef.current) {

        URL.revokeObjectURL(
          logoObjectUrlRef.current
        );

        logoObjectUrlRef.current = "";

      }

      if (pdfObjectUrlRef.current) {

        URL.revokeObjectURL(
          pdfObjectUrlRef.current
        );

        pdfObjectUrlRef.current = "";

      }

    };

  }, []);


  // ================================================
  // VALIDAR CONFIGURACIÓN
  // ================================================

  function validarConfiguracion() {

    if (!config.nombre_emisor.trim()) {

      throw new Error(
        "Debes ingresar el nombre del emisor."
      );

    }

    if (!config.cargo_responsable.trim()) {

      throw new Error(
        "Debes ingresar el cargo del responsable."
      );

    }

    const regexColor =
      /^#[0-9A-Fa-f]{6}$/;

    if (
      !regexColor.test(config.color_principal) ||
      !regexColor.test(config.color_secundario)
    ) {

      throw new Error(
        "Los colores seleccionados no son válidos."
      );

    }

    if (
      !DISENOS.some(
        (item) => item.id === config.diseno
      )
    ) {

      throw new Error(
        "Selecciona un diseño válido."
      );

    }

  }


  // ================================================
  // GUARDAR CONFIGURACIÓN
  // ================================================

  async function guardarConfiguracion() {

    limpiarMensajes();

    setGuardando(true);

    try {

      validarConfiguracion();

      const respuesta =
        await solicitar(

          ENDPOINT,

          {

            method: "PUT",

            body: JSON.stringify(

              prepararConfiguracion(config)

            )

          }

        );

      const datos =
        await respuesta.json();

      if (!datos.success) {

        throw new Error(

          datos.message ||
          "No fue posible guardar la configuración."

        );

      }

      let configuracion;

      if (datos.configuracion) {

        configuracion =
          normalizarConfiguracion(
            datos.configuracion
          );

      } else {

        const consulta =
          await solicitar(ENDPOINT);

        const resultado =
          await consulta.json();

        configuracion =
          normalizarConfiguracion(
            resultado.configuracion
          );

      }

      setConfig(configuracion);

      setConfigGuardada(configuracion);

      limpiarPdf();

      setMensaje(

        "Configuración guardada correctamente."

      );

      return true;

    } catch (err) {

      setError(err.message);

      return false;

    } finally {

      setGuardando(false);

    }

  }


  // ================================================
  // SUBIR LOGOTIPO
  // ================================================

  async function subirLogotipo(archivo) {

    if (!archivo) {

      return;

    }

    limpiarMensajes();

    const tiposPermitidos = [

      "image/png",

      "image/jpeg"

    ];

    if (
      !tiposPermitidos.includes(
        archivo.type
      )
    ) {

      setError(

        "Solo se permiten imágenes PNG o JPG."

      );

      return;

    }

    if (
      archivo.size >
      2 * 1024 * 1024
    ) {

      setError(

        "El logotipo no puede superar los 2 MB."

      );

      return;

    }

    setSubiendoLogo(true);

    try {

      const formData =
        new FormData();

      formData.append(

        "logo",

        archivo

      );

      const respuesta =
        await solicitar(

          `${ENDPOINT}/logo`,

          {

            method: "POST",

            body: formData

          }

        );

      const datos =
        await respuesta.json();

      if (!datos.success) {

        throw new Error(

          datos.message ||
          "No fue posible guardar el logotipo."

        );

      }

      limpiarPdf();

      await cargarLogo();

      setMensaje(

        datos.message ||
        "Logotipo guardado correctamente."

      );

    } catch (err) {

      setError(err.message);

    } finally {

      setSubiendoLogo(false);

      if (inputLogoRef.current) {

        inputLogoRef.current.value = "";

      }

    }

  }


  // ================================================
  // ELIMINAR LOGOTIPO
  // ================================================

  async function eliminarLogotipo() {

    setConfirmacion(null);

    limpiarMensajes();

    setEliminandoLogo(true);

    try {

      const respuesta =
        await solicitar(

          `${ENDPOINT}/logo`,

          {

            method: "DELETE"

          }

        );

      const datos =
        await respuesta.json();

      if (!datos.success) {

        throw new Error(

          datos.message ||
          "No fue posible eliminar el logotipo."

        );

      }

      setLogo(null);

      limpiarImagenLogo();

      limpiarPdf();

      setMensaje(

        "Logotipo eliminado correctamente."

      );

    } catch (err) {

      setError(err.message);

    } finally {

      setEliminandoLogo(false);

    }

  }


  // ================================================
  // RESTABLECER CONFIGURACIÓN
  // ================================================

  async function restablecerConfiguracion() {

    setConfirmacion(null);

    limpiarMensajes();

    setRestableciendo(true);

    try {

      const respuesta =
        await solicitar(

          `${ENDPOINT}/restablecer`,

          {

            method: "POST",

            body: JSON.stringify({})

          }

        );

      const datos =
        await respuesta.json();

      if (!datos.success) {

        throw new Error(

          datos.message ||
          "No fue posible restablecer la configuración."

        );

      }

      const consulta =
        await solicitar(ENDPOINT);

      const resultado =
        await consulta.json();

      const configuracion =
        normalizarConfiguracion(
          resultado.configuracion
        );

      setConfig(configuracion);

      setConfigGuardada(configuracion);

      limpiarPdf();

      setMensaje(

        "Configuración predeterminada restaurada."

      );

    } catch (err) {

      setError(err.message);

    } finally {

      setRestableciendo(false);

    }

  }


  // ================================================
  // GENERAR VISTA PREVIA PDF
  //
  // El backend utiliza la configuración guardada.
  // Si existen cambios, se solicita confirmación
  // antes de guardarlos.
  // ================================================

  async function generarVistaPrevia({

    guardarCambios = false

  } = {}) {

    setConfirmacion(null);

    limpiarMensajes();

    setGenerandoPdf(true);

    try {

      if (guardarCambios) {

        const guardado =
          await guardarConfiguracion();

        if (!guardado) {

          return;

        }

      }

      const respuesta =
        await solicitar(

          `${ENDPOINT}/vista-previa`,

          {

            method: "POST",

            body: JSON.stringify({})

          }

        );

      const blob =
        await respuesta.blob();

      if (
        !blob.size ||
        !blob.type.includes("application/pdf")
      ) {

        throw new Error(

          "El servidor no devolvió un documento PDF válido."

        );

      }

      if (pdfObjectUrlRef.current) {

        URL.revokeObjectURL(
          pdfObjectUrlRef.current
        );

      }

      const url =
        URL.createObjectURL(blob);

      pdfObjectUrlRef.current = url;

      setPdfUrl(url);

      setMostrarPdf(true);

      setMensaje(

        "Vista previa generada correctamente."

      );

    } catch (err) {

      setError(err.message);

    } finally {

      setGenerandoPdf(false);

    }

  }


  // ================================================
  // SOLICITAR VISTA PREVIA
  // ================================================

  function solicitarVistaPrevia() {

    if (hayCambios) {

      setConfirmacion({

        titulo:
          "Guardar y generar vista previa",

        descripcion:
          "Tienes cambios sin guardar. Para generar el PDF con el diseño actual, primero debemos guardar la configuración.",

        textoBoton:
          "Guardar y visualizar",

        peligro: false,

        accion: () =>
          generarVistaPrevia({

            guardarCambios: true

          })

      });

      return;

    }

    generarVistaPrevia();

  }


  // ================================================
  // DESCARGAR VISTA PREVIA
  // ================================================

  function descargarVistaPrevia() {

    if (!pdfUrl) {

      return;

    }

    const enlace =
      document.createElement("a");

    enlace.href = pdfUrl;

    enlace.download =
      "Vista-previa-constancia-MirrorSoul.pdf";

    document.body.appendChild(enlace);

    enlace.click();

    enlace.remove();

  }


  // ================================================
  // REGRESAR
  // ================================================

  function regresar() {

    const accion = () => {

      if (typeof onBack === "function") {

        onBack();

      } else if (
        typeof onNavigate === "function"
      ) {

        onNavigate("capacitacionRH");

      } else {

        window.history.back();

      }

    };

    if (hayCambios) {

      setConfirmacion({

        titulo:
          "Cambios sin guardar",

        descripcion:
          "Si regresas ahora, perderás los cambios de diseño que todavía no has guardado. Los logotipos guardados no se eliminarán.",

        textoBoton:
          "Salir sin guardar",

        peligro: true,

        accion

      });

      return;

    }

    accion();

  }


  // ================================================
  // CONFIRMAR ACCIÓN
  // ================================================

  function confirmarAccion() {

    const accion =
      confirmacion?.accion;

    setConfirmacion(null);

    if (typeof accion === "function") {

      accion();

    }

  }


  // ================================================
  // RENDER PRINCIPAL
  // ================================================

  return (

    <div className="cc-page">

      <style>{estilos}</style>

      {/* =========================================
          ENCABEZADO
      ========================================= */}

      <header className="cc-header">

        <div className="cc-header-info">

          <button

            type="button"

            className="cc-btn cc-btn-secundario"

            onClick={regresar}

            disabled={ocupado}

          >

            <Icono nombre="regresar" />

            Regresar

          </button>

          <div>

            <div className="cc-etiqueta">

              CAPACITACIÓN / CONSTANCIAS

            </div>

            <h1>

              Personalización de constancias

            </h1>

            <p>

              Configura la identidad del emisor y el diseño
              de los documentos de capacitación.

            </p>

          </div>

        </div>

        <div className="cc-header-icono">

          <Icono

            nombre="certificado"

            size={38}

          />

        </div>

      </header>


      {/* =========================================
          MENSAJES
      ========================================= */}

      {error && (

        <div

          className="cc-alerta cc-alerta-error"

          role="alert"

        >

          <Icono nombre="alerta" />

          <span>{error}</span>

          <button

            type="button"

            className="cc-alerta-cerrar"

            onClick={() => setError("")}

            aria-label="Cerrar mensaje de error"

          >

            <Icono nombre="cerrar" size={17} />

          </button>

        </div>

      )}

      {mensaje && (

        <div

          className="cc-alerta cc-alerta-exito"

          role="status"

        >

          <Icono nombre="check" />

          <span>{mensaje}</span>

          <button

            type="button"

            className="cc-alerta-cerrar"

            onClick={() => setMensaje("")}

            aria-label="Cerrar mensaje"

          >

            <Icono nombre="cerrar" size={17} />

          </button>

        </div>

      )}


      {/* =========================================
          CARGANDO
      ========================================= */}

      {cargando ? (

        <div className="cc-cargando">

          <div className="cc-spinner" />

          <h3>

            Cargando configuración

          </h3>

          <p>

            Consultando la información
            de tu cuenta.

          </p>

        </div>

      ) : errorCarga ? (

        <div className="cc-cargando">

          <Icono

            nombre="alerta"

            size={36}

          />

          <h3>

            No fue posible cargar la configuración

          </h3>

          <button

            type="button"

            className="cc-btn cc-btn-principal"

            onClick={cargarConfiguracion}

          >

            Volver a intentar

          </button>

        </div>

      ) : (

        <>

          {/* =====================================
              ORGANIZACIÓN Y ESTADO
          ===================================== */}

          <div className="cc-barra-organizacion">

            <div>

              <span>

                {esIndependiente
                  ? "Configuración del perfil independiente"
                  : "Configuración de la organización"}

              </span>

              <strong>

                {organizacion?.nombre_comercial ||

                  organizacion?.nombre ||

                  (esIndependiente ? "Mi perfil independiente" : "Mi organización")}

              </strong>

              {esIndependiente && (
                <span style={{ display: "block", marginTop: "5px" }}>
                  Profesional independiente de Recursos Humanos
                </span>
              )}

            </div>

            <div

              className={

                hayCambios

                  ? "cc-estado cc-estado-pendiente"

                  : "cc-estado cc-estado-guardado"

              }

            >

              <span className="cc-punto" />

              {hayCambios

                ? "Cambios sin guardar"

                : "Configuración guardada"}

            </div>

          </div>


          {/* =====================================
              DISTRIBUCIÓN PRINCIPAL
          ===================================== */}

          <div className="cc-layout">

            {/* ===================================
                COLUMNA DE CONFIGURACIÓN
            =================================== */}

            <div className="cc-columna-config">


              {/* ===============================
                  IDENTIDAD INSTITUCIONAL
              =============================== */}

              <section className="cc-panel">

                <div className="cc-panel-titulo">

                  <span className="cc-numero">
                    01
                  </span>

                  <div>

                    <h2>

                      {esIndependiente ? "Identidad profesional" : "Identidad institucional"}

                    </h2>

                    <p>

                      Información que aparecerá
                      en la parte superior.

                    </p>

                  </div>

                </div>

                <CampoTexto

                  label={esIndependiente ? "Nombre profesional o comercial del emisor" : "Nombre del emisor"}

                  value={config.nombre_emisor}

                  onChange={(valor) =>

                    actualizarCampo(

                      "nombre_emisor",

                      valor

                    )

                  }

                  placeholder={esIndependiente ? "Nombre de tu consultoría o nombre profesional" : "Nombre de la empresa"}

                  required

                  disabled={ocupado}

                />

                <CampoTexto

                  label={esIndependiente ? "Subtítulo profesional" : "Subtítulo institucional"}

                  value={config.subtitulo}

                  onChange={(valor) =>

                    actualizarCampo(

                      "subtitulo",

                      valor

                    )

                  }

                  placeholder="Desarrollo del talento humano"

                  disabled={ocupado}

                />


                {/* =============================
                    LOGOTIPO
                ============================= */}

                <div className="cc-logo-seccion">

                  <span className="cc-label">

                    {esIndependiente ? "Logotipo profesional o comercial" : "Logotipo institucional"}

                  </span>

                  <div className="cc-logo-contenedor">

                    {logoUrl ? (

                      <img

                        src={logoUrl}

                        alt="Logotipo personalizado"

                      />

                    ) : (

                      <div className="cc-logo-vacio">

                        <Icono

                          nombre="imagen"

                          size={38}

                        />

                        <span>

                          Sin logotipo personalizado

                        </span>

                      </div>

                    )}

                  </div>

                  {logo && (

                    <div className="cc-logo-info">

                      <strong>

                        {logo.nombre_original}

                      </strong>

                      <small>

                        {(Number(

                          logo.tamano_bytes || 0

                        ) / 1024).toFixed(1)} KB

                      </small>

                    </div>

                  )}

                  <input

                    ref={inputLogoRef}

                    type="file"

                    accept="image/png,image/jpeg,.png,.jpg,.jpeg"

                    hidden

                    onChange={(e) => {

                      const archivo =
                        e.target.files?.[0];

                      e.target.value = "";

                      subirLogotipo(archivo);

                    }}

                  />

                  <div className="cc-botones-logo">

                    <button

                      type="button"

                      className="cc-btn cc-btn-secundario"

                      disabled={ocupado}

                      onClick={() =>

                        inputLogoRef.current?.click()

                      }

                    >

                      <Icono nombre="subir" />

                      {subiendoLogo

                        ? "Subiendo..."

                        : logo

                          ? "Cambiar logotipo"

                          : "Subir logotipo"}

                    </button>

                    {logo && (

                      <button

                        type="button"

                        className="cc-btn cc-btn-peligro"

                        disabled={ocupado}

                        onClick={() =>

                          setConfirmacion({

                            titulo:
                              "Eliminar logotipo",

                            descripcion:
                              "El logotipo se eliminará de la configuración y se liberará su almacenamiento. Las constancias emitidas anteriormente no cambiarán.",

                            textoBoton:
                              "Eliminar logotipo",

                            peligro: true,

                            accion:
                              eliminarLogotipo

                          })

                        }

                      >

                        <Icono nombre="eliminar" />

                        {eliminandoLogo

                          ? "Eliminando..."

                          : "Eliminar"}

                      </button>

                    )}

                  </div>

                  <small className="cc-ayuda">

                    PNG, JPG o JPEG.
                    Tamaño máximo de 2 MB.
                    Se recomienda un fondo transparente.
                    El logotipo se guarda inmediatamente.

                  </small>

                </div>

              </section>


              {/* ===============================
                  DISEÑO Y COLORES
              =============================== */}

              <section className="cc-panel">

                <div className="cc-panel-titulo">

                  <span className="cc-numero">

                    02

                  </span>

                  <div>

                    <h2>

                      Diseño y colores

                    </h2>

                    <p>

                      Selecciona la apariencia
                      de tus constancias.

                    </p>

                  </div>

                </div>

                <div className="cc-disenos-grid">

                  {DISENOS.map((diseno) => (

                    <button

                      key={diseno.id}

                      type="button"

                      disabled={ocupado}

                      aria-pressed={
                        config.diseno === diseno.id
                      }

                      className={

                        `cc-diseno-card ${

                          config.diseno === diseno.id

                            ? "cc-diseno-activo"

                            : ""

                        }`

                      }

                      onClick={() =>

                        actualizarCampo(

                          "diseno",

                          diseno.id

                        )

                      }

                    >

                      <MiniaturaDiseno

                        diseno={diseno.id}

                        principal={
                          config.color_principal
                        }

                        secundario={
                          config.color_secundario
                        }

                      />

                      <div className="cc-diseno-info">

                        <strong>

                          {diseno.nombre}

                        </strong>

                        {config.diseno ===
                          diseno.id && (

                          <Icono

                            nombre="check"

                            size={17}

                          />

                        )}

                      </div>

                      <small>

                        {diseno.descripcion}

                      </small>

                    </button>

                  ))}

                </div>

                <div className="cc-separador" />

                <span className="cc-label">

                  Colores personalizados

                </span>

                <div className="cc-colores-grid">

                  <label className="cc-color-campo">

                    <span>

                      Color principal

                    </span>

                    <div>

                      <input

                        type="color"

                        value={
                          config.color_principal
                        }

                        disabled={ocupado}

                        onChange={(e) =>

                          actualizarCampo(

                            "color_principal",

                            e.target.value.toUpperCase()

                          )

                        }

                      />

                      <strong>

                        {config.color_principal}

                      </strong>

                    </div>

                  </label>

                  <label className="cc-color-campo">

                    <span>

                      Color secundario

                    </span>

                    <div>

                      <input

                        type="color"

                        value={
                          config.color_secundario
                        }

                        disabled={ocupado}

                        onChange={(e) =>

                          actualizarCampo(

                            "color_secundario",

                            e.target.value.toUpperCase()

                          )

                        }

                      />

                      <strong>

                        {config.color_secundario}

                      </strong>

                    </div>

                  </label>

                </div>

                <span className="cc-label">

                  Paletas sugeridas

                </span>

                <div className="cc-paletas">

                  {PALETAS.map((paleta) => (

                    <button

                      key={paleta.nombre}

                      type="button"

                      className="cc-paleta"

                      disabled={ocupado}

                      title={paleta.nombre}

                      onClick={() =>

                        seleccionarPaleta(paleta)

                      }

                    >

                      <div>

                        <span

                          style={{

                            background:
                              paleta.principal

                          }}

                        />

                        <span

                          style={{

                            background:
                              paleta.secundario

                          }}

                        />

                      </div>

                      <small>

                        {paleta.nombre}

                      </small>

                    </button>

                  ))}

                </div>

              </section>


              {/* ===============================
                  RESPONSABLE
              =============================== */}

              <section className="cc-panel">

                <div className="cc-panel-titulo">

                  <span className="cc-numero">

                    03

                  </span>

                  <div>

                    <h2>

                      Responsable de capacitación

                    </h2>

                    <p>

                      Información que aparecerá
                      debajo de la línea de firma.

                    </p>

                  </div>

                </div>

                <CampoTexto

                  label="Nombre del responsable"

                  value={config.nombre_responsable}

                  disabled={ocupado}

                  onChange={(valor) =>

                    actualizarCampo(

                      "nombre_responsable",

                      valor

                    )

                  }

                  placeholder="Nombre completo"

                />

                <CampoTexto

                  label="Cargo del responsable"

                  value={config.cargo_responsable}

                  maxLength={150}

                  required

                  disabled={ocupado}

                  onChange={(valor) =>

                    actualizarCampo(

                      "cargo_responsable",

                      valor

                    )

                  }

                  placeholder="Responsable de capacitación"

                />

              </section>


              {/* ===============================
                  CAMPOS VISIBLES
              =============================== */}

              <section className="cc-panel">

                <div className="cc-panel-titulo">

                  <span className="cc-numero">

                    04

                  </span>

                  <div>

                    <h2>

                      Información visible

                    </h2>

                    <p>

                      Selecciona qué información
                      deseas incluir en el documento.

                    </p>

                  </div>

                </div>

                <Interruptor

                  titulo="Mostrar calificación"

                  descripcion="Incluye la calificación final del participante."

                  checked={
                    config.mostrar_calificacion
                  }

                  disabled={ocupado}

                  onChange={(valor) =>

                    actualizarCampo(

                      "mostrar_calificacion",

                      valor

                    )

                  }

                />

                <Interruptor

                  titulo="Mostrar resultado"

                  descripcion="Satisfactorio, bueno o excelente."

                  checked={
                    config.mostrar_resultado
                  }

                  disabled={ocupado}

                  onChange={(valor) =>

                    actualizarCampo(

                      "mostrar_resultado",

                      valor

                    )

                  }

                />

                <Interruptor

                  titulo="Mostrar duración"

                  descripcion="Horas y minutos de la capacitación."

                  checked={
                    config.mostrar_duracion
                  }

                  disabled={ocupado}

                  onChange={(valor) =>

                    actualizarCampo(

                      "mostrar_duracion",

                      valor

                    )

                  }

                />

                <Interruptor

                  titulo="Mostrar modalidad"

                  descripcion="Presencial, virtual, híbrida o autogestiva."

                  checked={
                    config.mostrar_modalidad
                  }

                  disabled={ocupado}

                  onChange={(valor) =>

                    actualizarCampo(

                      "mostrar_modalidad",

                      valor

                    )

                  }

                />

                <Interruptor

                  titulo="Código QR de verificación"

                  descripcion="Incluye un código QR en las nuevas constancias. La consulta pública aún está en preparación."

                  checked={config.mostrar_qr}

                  disabled={ocupado}

                  onChange={(valor) => actualizarCampo("mostrar_qr", valor)}

                />

                <div className="cc-nota">

                  <Icono

                    nombre="alerta"

                    size={18}

                  />

                  <span>

                    El folio y la fecha de emisión
                    siempre estarán presentes
                    en las constancias definitivas.

                  </span>

                </div>

              </section>


              {/* ===============================
                  PIE DE PÁGINA
              =============================== */}

              <section className="cc-panel">

                <div className="cc-panel-titulo">

                  <span className="cc-numero">

                    05

                  </span>

                  <div>

                    <h2>

                      Pie de página

                    </h2>

                    <p>

                      Agrega un mensaje personalizado
                      al final del documento.

                    </p>

                  </div>

                </div>

                <CampoTexto

                  label="Texto del pie de página"

                  value={config.texto_pie}

                  maxLength={250}

                  multiline

                  disabled={ocupado}

                  onChange={(valor) =>

                    actualizarCampo(

                      "texto_pie",

                      valor

                    )

                  }

                  placeholder="Texto personalizado"

                />

              </section>

            </div>


            {/* ===================================
                COLUMNA DE VISTA PREVIA
            =================================== */}

            <aside className="cc-columna-preview">

              <section className="cc-panel cc-preview-panel">

                <div className="cc-preview-header">

                  <div>

                    <h2>

                      Vista previa

                    </h2>

                    <p>

                      Visualiza los cambios
                      en tiempo real.

                    </p>

                  </div>

                  <Icono

                    nombre="ojo"

                    size={23}

                  />

                </div>

                <div className="cc-preview-fondo">

                  <VistaPreviaVisual

                    config={config}

                    logoUrl={logoUrl}

                  />

                </div>

                <div className="cc-preview-info">

                  <span>

                    Diseño seleccionado

                  </span>

                  <strong>

                    {DISENOS.find(

                      (item) =>

                        item.id === config.diseno

                    )?.nombre || "Clásico"}

                  </strong>

                </div>

                <small className="cc-ayuda">

                  Esta representación es aproximada.
                  Genera el PDF para revisar
                  el diseño definitivo.

                </small>

                <button

                  type="button"

                  className="cc-btn cc-btn-principal cc-btn-completo"

                  disabled={ocupado}

                  onClick={solicitarVistaPrevia}

                >

                  <Icono nombre="ojo" />

                  {generandoPdf

                    ? "Generando PDF..."

                    : "Generar vista previa PDF"}

                </button>

                {pdfUrl && (

                  <>

                    <button

                      type="button"

                      className="cc-btn cc-btn-secundario cc-btn-completo"

                      disabled={ocupado}

                      onClick={() =>

                        setMostrarPdf(true)

                      }

                    >

                      <Icono nombre="ojo" />

                      Abrir PDF generado

                    </button>

                    <button

                      type="button"

                      className="cc-btn cc-btn-secundario cc-btn-completo"

                      disabled={ocupado}

                      onClick={descargarVistaPrevia}

                    >

                      <Icono nombre="descargar" />

                      Descargar vista previa

                    </button>

                  </>

                )}

                <div className="cc-nota">

                  <Icono

                    nombre="alerta"

                    size={18}

                  />

                  <span>

                    La vista previa no genera
                    una constancia definitiva,
                    no asigna folio y no consume
                    almacenamiento permanente.

                  </span>

                </div>

              </section>


              {/* ===============================
                  INFORMACIÓN IMPORTANTE
              =============================== */}

              <section className="cc-panel">

                <h3 className="cc-info-titulo">

                  Información importante

                </h3>

                <div className="cc-info-item">

                  <Icono

                    nombre="check"

                    size={18}

                  />

                  <span>

                    La configuración es independiente
                    para cada cuenta.

                  </span>

                </div>

                <div className="cc-info-item">

                  <Icono

                    nombre="check"

                    size={18}

                  />

                  <span>

                    Los cambios se aplicarán
                    a las nuevas constancias.

                  </span>

                </div>

                <div className="cc-info-item">

                  <Icono

                    nombre="check"

                    size={18}

                  />

                  <span>

                    Las constancias emitidas
                    anteriormente conservarán
                    su diseño original.

                  </span>

                </div>

                <div className="cc-info-item">

                  <Icono

                    nombre="check"

                    size={18}

                  />

                  <span>

                    Ocultar la calificación
                    no modifica los requisitos
                    de aprobación.

                  </span>

                </div>

                <div className="cc-nota">

                  <span>

                    Las constancias generadas
                    corresponden a documentos
                    internos de capacitación,
                    no al formato oficial DC-3.

                  </span>

                </div>

              </section>

            </aside>

          </div>


          {/* =====================================
              BARRA DE ACCIONES
          ===================================== */}

          <footer className="cc-barra-acciones">

            <div className="cc-barra-texto">

              <strong>

                Configuración de constancias

              </strong>

              <small>

                {hayCambios

                  ? "Tienes modificaciones pendientes de guardar."

                  : "No tienes cambios pendientes."}

              </small>

            </div>

            <div className="cc-acciones">

              <button

                type="button"

                className="cc-btn cc-btn-secundario"

                disabled={ocupado}

                onClick={() =>

                  setConfirmacion({

                    titulo:
                      "Restablecer configuración",

                    descripcion:
                      "Se restaurarán los valores predeterminados de la constancia. El logotipo y las constancias emitidas anteriormente se conservarán.",

                    textoBoton:
                      "Restablecer",

                    peligro: false,

                    accion:
                      restablecerConfiguracion

                  })

                }

              >

                <Icono nombre="reiniciar" />

                {restableciendo

                  ? "Restableciendo..."

                  : "Restablecer"}

              </button>

              <button

                type="button"

                className="cc-btn cc-btn-principal"

                disabled={

                  ocupado || !hayCambios

                }

                onClick={guardarConfiguracion}

              >

                <Icono nombre="guardar" />

                {guardando

                  ? "Guardando..."

                  : "Guardar configuración"}

              </button>

            </div>

          </footer>

        </>

      )}


      {/* =========================================
          MODAL DE CONFIRMACIÓN
      ========================================= */}

      {confirmacion && (

        <div

          className="cc-modal-fondo"

          onClick={() =>

            setConfirmacion(null)

          }

        >

          <div

            className="cc-modal-confirmacion"

            role="dialog"

            aria-modal="true"

            aria-labelledby="cc-confirmacion-titulo"

            onClick={(e) =>

              e.stopPropagation()

            }

          >

            <div className="cc-modal-icono">

              <Icono

                nombre="alerta"

                size={30}

              />

            </div>

            <h2 id="cc-confirmacion-titulo">

              {confirmacion.titulo}

            </h2>

            <p>

              {confirmacion.descripcion}

            </p>

            <div className="cc-modal-acciones">

              <button

                type="button"

                className="cc-btn cc-btn-secundario"

                onClick={() =>

                  setConfirmacion(null)

                }

              >

                Cancelar

              </button>

              <button

                type="button"

                className={

                  confirmacion.peligro

                    ? "cc-btn cc-btn-peligro"

                    : "cc-btn cc-btn-principal"

                }

                onClick={confirmarAccion}

              >

                {confirmacion.textoBoton}

              </button>

            </div>

          </div>

        </div>

      )}


      {/* =========================================
          MODAL PDF
      ========================================= */}

      {mostrarPdf && pdfUrl && (

        <div className="cc-modal-fondo">

          <div

            className="cc-modal-pdf"

            role="dialog"

            aria-modal="true"

            aria-labelledby="cc-pdf-titulo"

          >

            <div className="cc-modal-pdf-header">

              <div>

                <h2 id="cc-pdf-titulo">

                  Vista previa de constancia

                </h2>

                <p>

                  Documento de muestra sin validez.

                </p>

              </div>

              <div className="cc-modal-pdf-acciones">

                <button

                  type="button"

                  className="cc-btn cc-btn-principal"

                  onClick={descargarVistaPrevia}

                >

                  <Icono nombre="descargar" />

                  Descargar

                </button>

                <button

                  type="button"

                  className="cc-btn cc-btn-secundario"

                  onClick={() =>

                    setMostrarPdf(false)

                  }

                >

                  <Icono nombre="cerrar" />

                  Cerrar

                </button>

              </div>

            </div>

            <iframe

              src={pdfUrl}

              title="Vista previa PDF de constancia"

              className="cc-pdf-frame"

            />

          </div>

        </div>

      )}

    </div>

  );

}


// ==================================================
// ESTILOS
// ==================================================

const estilos = `

/* ==================================================
   VARIABLES MODO CLARO
================================================== */

.cc-page {

  --cc-fondo: #F1F5F9;
  --cc-panel: #FFFFFF;
  --cc-texto: #1E293B;
  --cc-secundario: #64748B;
  --cc-borde: #E2E8F0;
  --cc-input: #F8FAFC;
  --cc-hover: #F1F5F9;
  --cc-acento: #4F46E5;
  --cc-acento-suave: #EEF2FF;
  --cc-sombra: 0 4px 18px rgba(15,23,42,.05);

  width: 100%;
  min-height: 100vh;

  padding: 28px;

  background: var(--cc-fondo);
  color: var(--cc-texto);

  font-family: Arial, sans-serif;
  font-size: 15px;

  box-sizing: border-box;

}

.cc-page * {

  box-sizing: border-box;

}


/* ==================================================
   MODO OSCURO
================================================== */

.dark .cc-page,
.dark-mode .cc-page,
[data-theme="dark"] .cc-page,
.cc-page.dark {

  --cc-fondo: #0F172A;
  --cc-panel: #172033;
  --cc-texto: #E2E8F0;
  --cc-secundario: #94A3B8;
  --cc-borde: #334155;
  --cc-input: #111827;
  --cc-hover: #1E293B;
  --cc-acento: #818CF8;
  --cc-acento-suave: #25294D;
  --cc-sombra: 0 4px 18px rgba(0,0,0,.18);

  color-scheme: dark;

}


/* ==================================================
   ENCABEZADO
================================================== */

.cc-header {

  display: flex;
  align-items: center;
  justify-content: space-between;

  gap: 20px;

  margin-bottom: 25px;

}

.cc-header-info {

  display: flex;
  align-items: flex-start;

  gap: 20px;

}

.cc-header h1 {

  font-size: 28px;
  line-height: 1.25;

  margin: 7px 0 10px;

  color: var(--cc-texto);

}

.cc-header p {

  color: var(--cc-secundario);

  font-size: 15px;
  line-height: 1.6;

  margin: 0;

}

.cc-etiqueta {

  color: var(--cc-acento);

  font-size: 11px;
  font-weight: 700;
  letter-spacing: 1.4px;

}

.cc-header-icono {

  width: 72px;
  height: 72px;

  display: flex;
  align-items: center;
  justify-content: center;

  flex-shrink: 0;

  color: var(--cc-acento);
  background: var(--cc-acento-suave);

  border-radius: 18px;

}


/* ==================================================
   ORGANIZACIÓN
================================================== */

.cc-barra-organizacion {

  display: flex;
  align-items: center;
  justify-content: space-between;

  gap: 15px;

  padding: 18px 22px;

  margin-bottom: 24px;

  background: var(--cc-panel);

  border: 1px solid var(--cc-borde);
  border-radius: 12px;

}

.cc-barra-organizacion > div:first-child {

  display: flex;
  flex-direction: column;

  gap: 6px;

}

.cc-barra-organizacion > div:first-child span {

  font-size: 13px;

  color: var(--cc-secundario);

}

.cc-barra-organizacion strong {

  font-size: 18px;

}

.cc-estado {

  display: inline-flex;
  align-items: center;

  gap: 8px;

  padding: 8px 12px;

  border-radius: 20px;

  font-size: 12px;
  font-weight: 600;

}

.cc-estado-guardado {

  color: #16A34A;

  background: rgba(22,163,74,.1);

}

.cc-estado-pendiente {

  color: #D97706;

  background: rgba(217,119,6,.12);

}

.cc-punto {

  width: 7px;
  height: 7px;

  border-radius: 50%;

  background: currentColor;

}


/* ==================================================
   DISTRIBUCIÓN
================================================== */

.cc-layout {

  display: grid;

  grid-template-columns:

    minmax(0, 1fr)

    minmax(0, 1.15fr);

  gap: 24px;

  align-items: start;

}

.cc-columna-config,
.cc-columna-preview {

  display: flex;
  flex-direction: column;

  gap: 22px;

  min-width: 0;

}

.cc-columna-preview {

  position: sticky;

  top: 20px;

}


/* ==================================================
   PANELES
================================================== */

.cc-panel {

  padding: 24px;

  background: var(--cc-panel);

  border: 1px solid var(--cc-borde);

  border-radius: 14px;

  box-shadow: var(--cc-sombra);

  min-width: 0;

}

.cc-panel-titulo {

  display: flex;
  align-items: flex-start;

  gap: 13px;

  margin-bottom: 24px;

}

.cc-numero {

  display: flex;
  align-items: center;
  justify-content: center;

  width: 38px;
  height: 38px;

  flex-shrink: 0;

  border-radius: 10px;

  background: var(--cc-acento-suave);
  color: var(--cc-acento);

  font-weight: 700;
  font-size: 13px;

}

.cc-panel h2 {

  margin: 0 0 6px;

  font-size: 19px;

  color: var(--cc-texto);

}

.cc-panel-titulo p,
.cc-preview-header p {

  margin: 0;

  font-size: 13px;
  line-height: 1.6;

  color: var(--cc-secundario);

}

.cc-separador {

  height: 1px;

  background: var(--cc-borde);

  margin: 24px 0;

}


/* ==================================================
   CAMPOS
================================================== */

.cc-campo {

  display: flex;
  flex-direction: column;

  gap: 8px;

  margin-bottom: 19px;

}

.cc-label {

  display: block;

  color: var(--cc-texto);

  font-size: 14px;
  font-weight: 600;

  margin-bottom: 4px;

}

.cc-requerido {

  color: #EF4444;

}

.cc-campo input,
.cc-campo textarea {

  width: 100%;

  padding: 12px 13px;

  color: var(--cc-texto);
  background: var(--cc-input);

  border: 1px solid var(--cc-borde);
  border-radius: 8px;

  font-family: inherit;
  font-size: 14px;

  outline: none;

  transition: border-color .2s;

}

.cc-campo input:focus,
.cc-campo textarea:focus {

  border-color: var(--cc-acento);

  box-shadow: 0 0 0 3px var(--cc-acento-suave);

}

.cc-campo textarea {

  resize: vertical;

  min-height: 85px;

}

.cc-campo input::placeholder,
.cc-campo textarea::placeholder {

  color: var(--cc-secundario);

  opacity: .8;

}

.cc-contador {

  text-align: right;

  font-size: 11px;

  color: var(--cc-secundario);

}

.cc-ayuda {

  display: block;

  color: var(--cc-secundario);

  font-size: 12px;
  line-height: 1.65;

  margin: 10px 0;

}


/* ==================================================
   BOTONES
================================================== */

.cc-btn {

  display: inline-flex;
  align-items: center;
  justify-content: center;

  gap: 8px;

  padding: 11px 16px;

  border-radius: 8px;

  font-family: inherit;
  font-size: 13px;
  font-weight: 600;

  border: 1px solid transparent;

  cursor: pointer;

  transition:

    background .2s,

    border-color .2s,

    opacity .2s;

}

.cc-btn svg {

  flex-shrink: 0;

}

.cc-btn:disabled {

  opacity: .5;

  cursor: not-allowed;

}

.cc-btn-principal {

  background: #4F46E5;

  color: #FFFFFF;

  border-color: #4F46E5;

}

.cc-btn-principal:hover:not(:disabled) {

  background: #4338CA;

}

.cc-btn-secundario {

  color: var(--cc-texto);

  background: var(--cc-panel);

  border-color: var(--cc-borde);

}

.cc-btn-secundario:hover:not(:disabled) {

  background: var(--cc-hover);

  border-color: var(--cc-acento);

}

.cc-btn-peligro {

  color: #EF4444;

  background: rgba(239,68,68,.08);

  border-color: rgba(239,68,68,.25);

}

.cc-btn-peligro:hover:not(:disabled) {

  background: rgba(239,68,68,.16);

}

.cc-btn-completo {

  width: 100%;

  margin-top: 10px;

}


/* ==================================================
   LOGOTIPO
================================================== */

.cc-logo-seccion {

  margin-top: 10px;

}

.cc-logo-contenedor {

  display: flex;
  align-items: center;
  justify-content: center;

  min-height: 155px;

  padding: 20px;

  margin: 12px 0;

  border: 1px dashed var(--cc-borde);

  border-radius: 10px;

  background: var(--cc-input);

}

.cc-logo-contenedor img {

  max-width: 100%;
  max-height: 120px;

  object-fit: contain;

  padding: 10px;

  background: #FFFFFF;

  border-radius: 5px;

}

.cc-logo-vacio {

  display: flex;
  align-items: center;
  flex-direction: column;

  gap: 12px;

  color: var(--cc-secundario);

  font-size: 13px;

}

.cc-logo-info {

  display: flex;
  flex-direction: column;

  gap: 6px;

  margin-bottom: 14px;

  overflow-wrap: anywhere;

}

.cc-logo-info strong {

  font-size: 13px;

}

.cc-logo-info small {

  color: var(--cc-secundario);

  font-size: 12px;

}

.cc-botones-logo {

  display: flex;
  flex-wrap: wrap;

  gap: 9px;

}


/* ==================================================
   DISEÑOS
================================================== */

.cc-disenos-grid {

  display: grid;

  grid-template-columns:

    repeat(2, minmax(0, 1fr));

  gap: 12px;

}

.cc-diseno-card {

  text-align: left;

  min-width: 0;

  padding: 9px;

  color: var(--cc-texto);

  background: var(--cc-input);

  border: 2px solid var(--cc-borde);

  border-radius: 10px;

  cursor: pointer;

  font-family: inherit;

}

.cc-diseno-card:hover:not(:disabled) {

  border-color: var(--cc-acento);

}

.cc-diseno-activo {

  border-color: var(--cc-acento);

  background: var(--cc-acento-suave);

}

.cc-miniatura {

  display: block;

  width: 100%;

  border-radius: 5px;

  overflow: hidden;

}

.cc-diseno-info {

  display: flex;
  align-items: center;
  justify-content: space-between;

  gap: 4px;

  margin: 11px 0 5px;

}

.cc-diseno-info strong {

  font-size: 14px;

}

.cc-diseno-info svg {

  color: var(--cc-acento);

}

.cc-diseno-card small {

  display: block;

  color: var(--cc-secundario);

  font-size: 11px;
  line-height: 1.5;

}


/* ==================================================
   COLORES
================================================== */

.cc-colores-grid {

  display: grid;

  grid-template-columns:

    repeat(2, minmax(0, 1fr));

  gap: 12px;

  margin: 14px 0 24px;

}

.cc-color-campo {

  min-width: 0;

  padding: 12px;

  border: 1px solid var(--cc-borde);

  border-radius: 9px;

  background: var(--cc-input);

}

.cc-color-campo > span {

  font-size: 12px;

  color: var(--cc-secundario);

}

.cc-color-campo > div {

  display: flex;
  align-items: center;

  gap: 10px;

  margin-top: 10px;

}

.cc-color-campo input {

  width: 40px;
  height: 35px;

  padding: 0;

  border: none;

  background: transparent;

  cursor: pointer;

}

.cc-color-campo strong {

  font-size: 12px;

  overflow-wrap: anywhere;

}

.cc-paletas {

  display: grid;

  grid-template-columns:

    repeat(3, minmax(0, 1fr));

  gap: 10px;

  margin-top: 12px;

}

.cc-paleta {

  padding: 8px;

  background: var(--cc-input);

  color: var(--cc-texto);

  border: 1px solid var(--cc-borde);

  border-radius: 8px;

  cursor: pointer;

}

.cc-paleta:hover:not(:disabled) {

  border-color: var(--cc-acento);

}

.cc-paleta > div {

  display: flex;

  height: 27px;

  overflow: hidden;

  border-radius: 4px;

  margin-bottom: 7px;

}

.cc-paleta > div span {

  flex: 1;

}

.cc-paleta small {

  font-size: 10px;

}


/* ==================================================
   INTERRUPTORES
================================================== */

.cc-interruptor {

  position: relative;

  display: flex;
  align-items: center;
  justify-content: space-between;

  gap: 16px;

  padding: 15px 0;

  border-bottom: 1px solid var(--cc-borde);

  cursor: pointer;

}

.cc-interruptor-texto {

  display: flex;
  flex-direction: column;

  gap: 6px;

}

.cc-interruptor-texto strong {

  font-size: 14px;

}

.cc-interruptor-texto small {

  color: var(--cc-secundario);

  font-size: 12px;
  line-height: 1.5;

}

.cc-interruptor input {

  position: absolute;

  width: 1px;
  height: 1px;

  opacity: 0;

}

.cc-switch {

  position: relative;

  width: 43px;
  height: 24px;

  flex-shrink: 0;

  border-radius: 20px;

  background: #94A3B8;

  transition: background .2s;

}

.cc-switch::after {

  content: "";

  position: absolute;

  top: 3px;
  left: 3px;

  width: 18px;
  height: 18px;

  background: #FFFFFF;

  border-radius: 50%;

  transition: transform .2s;

}

.cc-interruptor input:checked + .cc-switch {

  background: #4F46E5;

}

.cc-interruptor input:checked + .cc-switch::after {

  transform: translateX(19px);

}

.cc-interruptor input:disabled + .cc-switch {

  opacity: .4;

  cursor: not-allowed;

}

.cc-interruptor input:focus-visible + .cc-switch {

  outline: 3px solid var(--cc-acento);

  outline-offset: 3px;

}


/* ==================================================
   VISTA PREVIA
================================================== */

.cc-preview-header {

  display: flex;
  align-items: center;
  justify-content: space-between;

  gap: 12px;

  margin-bottom: 20px;

}

.cc-preview-header > svg {

  color: var(--cc-acento);

}

.cc-preview-fondo {

  padding: 12px;

  background: var(--cc-input);

  border: 1px solid var(--cc-borde);

  border-radius: 10px;

}

.cc-preview-info {

  display: flex;
  align-items: center;
  justify-content: space-between;

  gap: 12px;

  margin-top: 18px;

  font-size: 13px;

}

.cc-preview-info span {

  color: var(--cc-secundario);

}


/* ==================================================
   CONSTANCIA VISUAL
================================================== */

.cc-certificado {

  position: relative;

  width: 100%;

  aspect-ratio: 1.414;

  overflow: hidden;

  container-type: inline-size;

  color: #1E293B;

  background: #FFFFFF;

  box-shadow: 0 4px 12px rgba(0,0,0,.1);

}

.cc-certificado-interior {

  position: absolute;

  inset: 4%;

  display: flex;
  align-items: center;
  justify-content: center;
  flex-direction: column;

  padding: 3% 7%;

  text-align: center;

  border: 1px solid var(--cert-secundario);

  overflow: hidden;

}

.cc-diseno-clasico {

  border: 3px solid var(--cert-principal);

}

.cc-diseno-clasico::before {

  content: "";

  position: absolute;

  top: 0;
  left: 0;

  width: 17%;
  aspect-ratio: 1;

  background: var(--cert-secundario);

  clip-path: polygon(0 0,100% 0,0 100%);

}

.cc-diseno-clasico::after {

  content: "";

  position: absolute;

  bottom: 0;
  right: 0;

  width: 17%;
  aspect-ratio: 1;

  background: var(--cert-secundario);

  clip-path: polygon(100% 0,100% 100%,0 100%);

}

.cc-diseno-moderno {

  border-top: 8px solid var(--cert-principal);

  border-bottom: 8px solid var(--cert-principal);

}

.cc-diseno-moderno .cc-certificado-interior {

  border: none;

}

.cc-diseno-moderno::before {

  content: "";

  position: absolute;

  top: 0;
  left: 0;

  width: 25%;
  height: 17%;

  background: var(--cert-secundario);

  clip-path: polygon(0 0,100% 0,0 100%);

}

.cc-diseno-elegante {

  background: #FFFEFA;

  border: 8px solid var(--cert-principal);

}

.cc-diseno-elegante .cc-certificado-interior {

  border: 3px double var(--cert-secundario);

}

.cc-diseno-minimalista {

  border: 1px solid var(--cert-secundario);

}

.cc-diseno-minimalista .cc-certificado-interior {

  border: none;

}

.cc-diseno-minimalista::before {

  content: "";

  position: absolute;

  top: 3%;
  left: 35%;

  width: 30%;
  height: 2px;

  background: var(--cert-principal);

}

.cc-cert-logo {

  display: block;

  max-width: 28%;
  max-height: 14%;

  object-fit: contain;

  margin-bottom: 1.5%;

}

.cc-cert-emisor {

  max-width: 100%;

  font-size: 3.2cqw;
  font-weight: 700;

  color: #1E293B;

  overflow-wrap: anywhere;

}

.cc-cert-subtitulo {

  margin-top: 1%;

  font-size: 1.5cqw;

  letter-spacing: .4px;

  color: #64748B;

  overflow-wrap: anywhere;

}

.cc-cert-titulo {

  font-family: Georgia, serif;

  font-size: 4.3cqw;
  font-weight: 700;

  line-height: 1.15;

  margin: 3% 0 2%;

  color: #1E293B;

}

.cc-diseno-moderno .cc-cert-titulo,
.cc-diseno-minimalista .cc-cert-titulo {

  font-family: Arial, sans-serif;

}

.cc-cert-intro {

  font-size: 1.8cqw;

  line-height: 1.4;

  color: #475569;

}

.cc-cert-participante {

  font-family: Georgia, serif;

  font-size: 3.6cqw;
  font-weight: 700;

  margin: 2% 0 1%;

  color: #1E293B;

}

.cc-cert-linea {

  width: 78%;

  height: 1px;

  flex-shrink: 0;

  background: var(--cert-secundario);

  margin: 1% 0 2%;

}

.cc-cert-curso {

  font-size: 2.6cqw;
  font-weight: 700;

  margin: 1.8% 0 2%;

}

.cc-cert-detalles {

  font-size: 1.65cqw;

  line-height: 1.6;

  color: #475569;

}

.cc-cert-firmas {

  display: grid;

  grid-template-columns:

    repeat(2, minmax(0, 1fr));

  width: 100%;

  gap: 15%;

  margin-top: 6%;

}

.cc-cert-firmas > div {

  display: flex;
  flex-direction: column;

  gap: 3px;

  min-width: 0;

}

.cc-cert-firma-linea {

  width: 100%;
  height: 1px;

  background: var(--cert-principal);

}

.cc-cert-firmas strong {

  font-size: 1.5cqw;

  overflow-wrap: anywhere;

}

.cc-cert-firmas small {

  font-size: 1.3cqw;

  color: #64748B;

  overflow-wrap: anywhere;

}

.cc-cert-folio {

  font-size: 1.25cqw;

  color: #64748B;

  margin-top: 3%;

}

.cc-cert-pie {

  font-size: 1.2cqw;

  color: #64748B;

  margin-top: 1%;

  overflow-wrap: anywhere;

}

.cc-cert-marca {

  position: absolute;

  top: 50%;
  left: 50%;

  transform:

    translate(-50%,-50%)

    rotate(-25deg);

  font-size: 8cqw;
  font-weight: 800;

  color: rgba(100,116,139,.16);

  white-space: nowrap;

  pointer-events: none;

}


/* ==================================================
   NOTAS E INFORMACIÓN
================================================== */

.cc-nota {

  display: flex;
  align-items: flex-start;

  gap: 9px;

  padding: 13px;

  margin-top: 18px;

  border-radius: 8px;

  background: var(--cc-input);

  border: 1px solid var(--cc-borde);

  color: var(--cc-secundario);

  font-size: 12px;
  line-height: 1.6;

}

.cc-nota svg {

  flex-shrink: 0;

  color: var(--cc-acento);

}

.cc-info-titulo {

  margin: 0 0 18px;

  font-size: 17px;

}

.cc-info-item {

  display: flex;
  align-items: flex-start;

  gap: 10px;

  margin: 14px 0;

  font-size: 13px;
  line-height: 1.6;

  color: var(--cc-secundario);

}

.cc-info-item svg {

  color: #16A34A;

  flex-shrink: 0;

}


/* ==================================================
   BARRA DE ACCIONES
================================================== */

.cc-barra-acciones {

  position: sticky;

  bottom: 0;

  z-index: 10;

  display: flex;
  align-items: center;
  justify-content: space-between;

  gap: 20px;

  padding: 18px 22px;

  margin-top: 25px;

  background: var(--cc-panel);

  border: 1px solid var(--cc-borde);

  border-radius: 12px;

  box-shadow: 0 -4px 20px rgba(0,0,0,.06);

}

.cc-barra-texto {

  display: flex;
  flex-direction: column;

  gap: 6px;

}

.cc-barra-texto strong {

  font-size: 14px;

}

.cc-barra-texto small {

  color: var(--cc-secundario);

  font-size: 12px;

}

.cc-acciones {

  display: flex;
  flex-wrap: wrap;

  gap: 10px;

}


/* ==================================================
   ALERTAS
================================================== */

.cc-alerta {

  display: flex;
  align-items: center;

  gap: 12px;

  padding: 15px 18px;

  margin-bottom: 20px;

  border-radius: 10px;

  font-size: 14px;

  line-height: 1.5;

}

.cc-alerta > span {

  flex: 1;

}

.cc-alerta > svg {

  flex-shrink: 0;

}

.cc-alerta-exito {

  color: #16A34A;

  background: rgba(22,163,74,.09);

  border: 1px solid rgba(22,163,74,.25);

}

.cc-alerta-error {

  color: #EF4444;

  background: rgba(239,68,68,.09);

  border: 1px solid rgba(239,68,68,.25);

}

.cc-alerta-cerrar {

  display: flex;
  align-items: center;

  background: transparent;

  color: inherit;

  border: none;

  cursor: pointer;

}


/* ==================================================
   CARGANDO
================================================== */

.cc-cargando {

  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;

  gap: 14px;

  min-height: 350px;

  padding: 30px;

  text-align: center;

  background: var(--cc-panel);

  border: 1px solid var(--cc-borde);

  border-radius: 12px;

}

.cc-cargando h3 {

  margin: 0;

  font-size: 18px;

}

.cc-cargando p {

  margin: 0;

  color: var(--cc-secundario);

  font-size: 14px;

}

.cc-spinner {

  width: 38px;
  height: 38px;

  border: 3px solid var(--cc-borde);

  border-top-color: var(--cc-acento);

  border-radius: 50%;

  animation: cc-girar .8s linear infinite;

}

@keyframes cc-girar {

  to {

    transform: rotate(360deg);

  }

}


/* ==================================================
   MODALES
================================================== */

.cc-modal-fondo {

  position: fixed;

  inset: 0;

  z-index: 9999;

  display: flex;
  align-items: center;
  justify-content: center;

  padding: 24px;

  background: rgba(2,6,23,.78);

  backdrop-filter: blur(3px);

}

.cc-modal-confirmacion {

  width: 100%;
  max-width: 470px;

  padding: 28px;

  color: var(--cc-texto);

  background: var(--cc-panel);

  border: 1px solid var(--cc-borde);

  border-radius: 15px;

  box-shadow: 0 20px 60px rgba(0,0,0,.25);

}

.cc-modal-icono {

  display: flex;
  align-items: center;
  justify-content: center;

  width: 55px;
  height: 55px;

  color: var(--cc-acento);

  background: var(--cc-acento-suave);

  border-radius: 13px;

  margin-bottom: 18px;

}

.cc-modal-confirmacion h2 {

  font-size: 21px;

  margin: 0 0 12px;

}

.cc-modal-confirmacion p {

  font-size: 14px;

  line-height: 1.7;

  color: var(--cc-secundario);

  margin-bottom: 24px;

}

.cc-modal-acciones {

  display: flex;
  justify-content: flex-end;
  flex-wrap: wrap;

  gap: 10px;

}


/* ==================================================
   MODAL PDF
================================================== */

.cc-modal-pdf {

  display: flex;
  flex-direction: column;

  width: 95vw;
  max-width: 1250px;

  height: 90vh;

  background: var(--cc-panel);

  border: 1px solid var(--cc-borde);

  border-radius: 14px;

  overflow: hidden;

}

.cc-modal-pdf-header {

  display: flex;
  align-items: center;
  justify-content: space-between;

  gap: 15px;

  padding: 18px 22px;

  border-bottom: 1px solid var(--cc-borde);

}

.cc-modal-pdf-header h2 {

  font-size: 20px;

  margin: 0 0 6px;

}

.cc-modal-pdf-header p {

  margin: 0;

  font-size: 13px;

  color: var(--cc-secundario);

}

.cc-modal-pdf-acciones {

  display: flex;

  gap: 10px;

}

.cc-pdf-frame {

  flex: 1;

  width: 100%;

  min-height: 0;

  border: none;

  background: #525659;

}


/* ==================================================
   RESPONSIVE
================================================== */

@media (max-width: 1200px) {

  .cc-page {

    padding: 20px;

  }

  .cc-layout {

    grid-template-columns:

      minmax(0,1fr)

      minmax(0,1fr);

    gap: 18px;

  }

  .cc-panel {

    padding: 18px;

  }

}

@media (max-width: 950px) {

  .cc-layout {

    grid-template-columns: minmax(0,1fr);

  }

  .cc-columna-preview {

    position: static;

  }

  .cc-preview-panel {

    max-width: 100%;

  }

  .cc-disenos-grid {

    grid-template-columns:

      repeat(4,minmax(0,1fr));

  }

}

@media (max-width: 650px) {

  .cc-page {

    padding: 14px;

  }

  .cc-header-info {

    flex-direction: column;

    gap: 15px;

  }

  .cc-header h1 {

    font-size: 23px;

  }

  .cc-header-icono {

    display: none;

  }

  .cc-barra-organizacion {

    align-items: flex-start;

    flex-direction: column;

  }

  .cc-disenos-grid {

    grid-template-columns:

      repeat(2,minmax(0,1fr));

  }

  .cc-panel {

    padding: 16px;

  }

  .cc-barra-acciones {

    align-items: stretch;

    flex-direction: column;

  }

  .cc-acciones {

    flex-direction: column;

  }

  .cc-acciones .cc-btn {

    width: 100%;

  }

  .cc-modal-fondo {

    padding: 10px;

  }

  .cc-modal-pdf-header {

    align-items: flex-start;

    flex-direction: column;

  }

  .cc-modal-pdf {

    height: 94vh;

  }

  .cc-modal-pdf-acciones {

    width: 100%;

  }

  .cc-modal-pdf-acciones .cc-btn {

    flex: 1;

  }

}

`;