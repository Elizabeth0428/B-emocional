// ============================================================
// frontend/src/views/VerificarConstancia.jsx
// MIRRORSOUL - VERIFICACIÓN PÚBLICA DE CONSTANCIAS
// ============================================================

import React, {
  useState,
  useEffect
} from "react";

import {
  useParams
} from "react-router-dom";

// ============================================================
// CONFIGURACIÓN DE API
// ============================================================

const API_URL = (
  import.meta.env.VITE_API_URL ||
  `http://${window.location.hostname}:5000`
).replace(/\/+$/, "");

// ============================================================
// FORMATEAR FECHAS
// ============================================================

function formatearFecha(fecha) {

  if (!fecha) {

    return "No especificada";

  }

  const valor = String(fecha);

  const coincidencia = valor.match(
    /^(\d{4})-(\d{2})-(\d{2})/
  );

  if (!coincidencia) {

    return valor;

  }

  const [, anio, mes, dia] = coincidencia;

  return `${dia}/${mes}/${anio}`;

}

// ============================================================
// FORMATEAR FECHA DE CONSULTA
// ============================================================

function formatearFechaConsulta(fecha) {

  if (!fecha) {

    return "";

  }

  const valor = new Date(fecha);

  if (Number.isNaN(valor.getTime())) {

    return "";

  }

  return valor.toLocaleString("es-MX", {

    dateStyle: "long",

    timeStyle: "short"

  });

}

// ============================================================
// FORMATEAR TIPO DE CAPACITACIÓN
// ============================================================

function formatearTipo(tipo) {

  const tipos = {

    curso: "Curso",

    taller: "Taller",

    dinamica: "Dinámica",

    coaching: "Coaching",

    mentoria: "Mentoría",

    certificacion: "Certificación",

    conferencia: "Conferencia",

    otro: "Otro"

  };

  return tipos[tipo] || tipo || "No especificado";

}

// ============================================================
// ICONOS SVG
// ============================================================

function IconoEscudo({
  color = "#34d399",
  tipo = "correcto",
  size = 64
}) {

  return (

    <svg

      width={size}

      height={size}

      viewBox="0 0 24 24"

      fill="none"

      stroke={color}

      strokeWidth="1.6"

      strokeLinecap="round"

      strokeLinejoin="round"

      aria-hidden="true"

    >

      <path
        d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z"
      />

      {

        tipo === "correcto" ? (

          <path d="m9 12 2 2 4-4" />

        ) : tipo === "error" ? (

          <>

            <path d="m9 9 6 6" />

            <path d="m15 9-6 6" />

          </>

        ) : (

          <>

            <path d="M12 8v4" />

            <path d="M12 16h.01" />

          </>

        )

      }

    </svg>

  );

}

// ============================================================
// ICONO DE CARGA
// ============================================================

function IconoCarga() {

  return (

    <div

      className="ms-verificacion-spinner"

      aria-hidden="true"

    />

  );

}

// ============================================================
// CAMPO DE INFORMACIÓN
// ============================================================

function CampoInformacion({
  etiqueta,
  valor,
  completo = false
}) {

  return (

    <div

      className={

        `ms-verificacion-campo ${
          completo
            ? "ms-verificacion-campo-completo"
            : ""
        }`

      }

    >

      <span className="ms-verificacion-etiqueta">

        {etiqueta}

      </span>

      <strong className="ms-verificacion-valor">

        {valor || "No especificado"}

      </strong>

    </div>

  );

}

// ============================================================
// COMPONENTE PRINCIPAL
// ============================================================

export default function VerificarConstancia() {

  // ==========================================================
  // TOKEN PÚBLICO DEL QR
  // ==========================================================

  const { token } = useParams();

  // ==========================================================
  // ESTADOS
  // ==========================================================

  const [cargando, setCargando] = useState(true);

  const [datos, setDatos] = useState(null);

  const [estado, setEstado] = useState("cargando");

  const [mensaje, setMensaje] = useState("");

  const [intento, setIntento] = useState(0);

  const [tokenConsultado, setTokenConsultado] =
    useState(null);

  // ==========================================================
  // CONFIGURACIÓN DE LA PÁGINA PÚBLICA
  // ==========================================================

  useEffect(() => {

    const tituloAnterior = document.title;

    document.title =
      "Verificación de constancias | MirrorSoul";

    let metaRobots = document.querySelector(
      'meta[name="robots"]'
    );

    let metaReferrer = document.querySelector(
      'meta[name="referrer"]'
    );

    const robotsExistia = Boolean(metaRobots);

    const referrerExistia = Boolean(metaReferrer);

    const robotsAnterior =
      metaRobots?.getAttribute("content");

    const referrerAnterior =
      metaReferrer?.getAttribute("content");

    if (!metaRobots) {

      metaRobots = document.createElement("meta");

      metaRobots.name = "robots";

      document.head.appendChild(metaRobots);

    }

    if (!metaReferrer) {

      metaReferrer = document.createElement("meta");

      metaReferrer.name = "referrer";

      document.head.appendChild(metaReferrer);

    }

    metaRobots.setAttribute(
      "content",
      "noindex, nofollow, noarchive"
    );

    metaReferrer.setAttribute(
      "content",
      "no-referrer"
    );

    return () => {

      document.title = tituloAnterior;

      if (!robotsExistia) {

        metaRobots.remove();

      } else if (robotsAnterior !== null) {

        metaRobots.setAttribute(
          "content",
          robotsAnterior
        );

      } else {

        metaRobots.removeAttribute("content");

      }

      if (!referrerExistia) {

        metaReferrer.remove();

      } else if (referrerAnterior !== null) {

        metaReferrer.setAttribute(
          "content",
          referrerAnterior
        );

      } else {

        metaReferrer.removeAttribute("content");

      }

    };

  }, []);

  // ==========================================================
  // CONSULTAR CONSTANCIA
  // ==========================================================

  useEffect(() => {

    const controlador = new AbortController();

    let activo = true;

    let tiempoAgotado = false;

    const temporizador = window.setTimeout(() => {

      tiempoAgotado = true;

      controlador.abort();

    }, 15000);

    async function verificarConstancia() {

      setCargando(true);

      setEstado("cargando");

      setDatos(null);

      setMensaje("");

      setTokenConsultado(token);

      try {

        // ====================================================
        // VALIDAR TOKEN
        // ====================================================

        if (

          typeof token !== "string" ||

          !/^[a-f0-9]{64}$/.test(token)

        ) {

          if (!activo) return;

          setEstado("no_encontrada");

          setMensaje(
            "El código de verificación no es válido."
          );

          return;

        }

        // ====================================================
        // CONSULTAR API PÚBLICA
        // ====================================================

        const respuesta = await fetch(

          `${API_URL}/api/capacitacion/constancias/verificar/${encodeURIComponent(token)}`,

          {

            method: "GET",

            headers: {

              Accept: "application/json"

            },

            credentials: "omit",

            cache: "no-store",

            referrerPolicy: "no-referrer",

            signal: controlador.signal

          }

        );

        const resultado = await respuesta.json();

        if (!activo) return;

        // ====================================================
        // CONSTANCIA NO ENCONTRADA
        // ====================================================

        if (

          respuesta.status === 404 ||

          resultado.estado === "no_encontrada"

        ) {

          setEstado("no_encontrada");

          setMensaje(

            resultado.message ||

            "No se encontró una constancia asociada a este código."

          );

          return;

        }

        // ====================================================
        // DEMASIADAS SOLICITUDES
        // ====================================================

        if (respuesta.status === 429) {

          setEstado("error");

          setMensaje(

            "Se realizaron demasiadas consultas. Espera unos minutos e intenta nuevamente."

          );

          return;

        }

        // ====================================================
        // ERROR DEL SERVIDOR
        // ====================================================

        if (!respuesta.ok) {

          throw new Error(

            "No fue posible consultar la constancia."

          );

        }

        // ====================================================
        // CONSTANCIA REVOCADA
        // ====================================================

        if (resultado.estado === "revocada") {

          setDatos(resultado);

          setEstado("revocada");

          setMensaje(

            resultado.message ||

            "Esta constancia fue revocada y ya no se encuentra vigente."

          );

          return;

        }

        // ====================================================
        // CONSTANCIA VIGENTE
        // ====================================================

        if (

          resultado.success === true &&

          resultado.valida === true &&

          resultado.estado === "vigente" &&

          resultado.constancia?.estado_verificacion
            === "vigente" &&

          resultado.constancia?.folio

        ) {

          setDatos(resultado);

          setEstado("vigente");

          setMensaje(

            resultado.message ||

            "La constancia se encuentra registrada y vigente en MirrorSoul."

          );

          return;

        }

        // ====================================================
        // CONSTANCIA NO VIGENTE
        // ====================================================

        if (resultado.estado === "no_vigente") {

          setEstado("no_vigente");

          setMensaje(

            resultado.message ||

            "Esta constancia no se encuentra vigente."

          );

          return;

        }

        // ====================================================
        // RESPUESTA INESPERADA
        // ====================================================

        throw new Error(
          "La respuesta del servidor no es válida."
        );

      } catch (error) {

        if (!activo) return;

        if (

          error.name === "AbortError" &&

          !tiempoAgotado

        ) {

          return;

        }

        setEstado("error");

        setMensaje(

          tiempoAgotado

            ? "El servidor tardó demasiado en responder. Intenta nuevamente."

            : "No fue posible conectar con el sistema de verificación. Comprueba tu conexión e intenta nuevamente."

        );

      } finally {

        window.clearTimeout(temporizador);

        if (activo) {

          setCargando(false);

        }

      }

    }

    verificarConstancia();

    return () => {

      activo = false;

      window.clearTimeout(temporizador);

      controlador.abort();

    };

  }, [token, intento]);

  // ==========================================================
  // REINTENTAR CONSULTA
  // ==========================================================

  function reintentar() {

    setCargando(true);

    setIntento(
      anterior => anterior + 1
    );

  }

  // ==========================================================
  // REGRESAR A LA PÁGINA PRINCIPAL
  // ==========================================================

  function irInicio() {

    window.location.assign("/");

  }

  // ==========================================================
  // DATOS DE LA CONSTANCIA
  // ==========================================================

  const constancia =
    datos?.constancia || null;

  const verificacion =
    datos?.verificacion || null;

  const consultaPendiente =

    cargando ||

    tokenConsultado !== token;

  // ==========================================================
  // CONFIGURACIÓN VISUAL POR ESTADO
  // ==========================================================

  const estadosVisuales = {

    vigente: {

      titulo: "Constancia verificada",

      color: "#34d399",

      tipo: "correcto",

      clase: "ms-verificacion-vigente",

      etiqueta: "Vigente"

    },

    revocada: {

      titulo: "Constancia revocada",

      color: "#f87171",

      tipo: "error",

      clase: "ms-verificacion-revocada",

      etiqueta: "Revocada"

    },

    no_encontrada: {

      titulo: "Constancia no encontrada",

      color: "#fbbf24",

      tipo: "advertencia",

      clase: "ms-verificacion-advertencia",

      etiqueta: "No encontrada"

    },

    no_vigente: {

      titulo: "Constancia no vigente",

      color: "#fbbf24",

      tipo: "advertencia",

      clase: "ms-verificacion-advertencia",

      etiqueta: "No vigente"

    },

    error: {

      titulo: "Error de verificación",

      color: "#f87171",

      tipo: "error",

      clase: "ms-verificacion-revocada",

      etiqueta: "Error de conexión"

    }

  };

  const visual =

    estadosVisuales[estado] ||

    estadosVisuales.error;

  // ==========================================================
  // INTERFAZ
  // ==========================================================

  return (

    <main className="ms-verificacion-pagina">

      <style>{estilos}</style>

      <div className="ms-verificacion-contenedor">

        {/* ================================================
            ENCABEZADO
        ================================================ */}

        <header className="ms-verificacion-header">

          <div className="ms-verificacion-marca">

            <div className="ms-verificacion-marca-icono">

              <IconoEscudo

                color="#93c5fd"

                size={30}

              />

            </div>

            <div>

              <h1>MirrorSoul</h1>

              <p>

                Sistema de verificación documental

              </p>

            </div>

          </div>

          <span className="ms-verificacion-publica">

            Verificación pública

          </span>

        </header>

        {/* ================================================
            TARJETA PRINCIPAL
        ================================================ */}

        <section

          className="ms-verificacion-tarjeta"

          aria-busy={consultaPendiente}

        >

          {

            consultaPendiente ? (

              // ==========================================
              // CARGANDO
              // ==========================================

              <div

                className="ms-verificacion-cargando"

                role="status"

              >

                <IconoCarga />

                <h2>

                  Verificando constancia

                </h2>

                <p>

                  Estamos consultando el registro

                  de capacitación en MirrorSoul.

                </p>

              </div>

            ) : (

              <>

                {/* ========================================
                    ESTADO DE VERIFICACIÓN
                ======================================== */}

                <div

                  className={

                    `ms-verificacion-estado ${visual.clase}`

                  }

                  role="status"

                  aria-live="polite"

                >

                  <div className="ms-verificacion-escudo">

                    <IconoEscudo

                      color={visual.color}

                      tipo={visual.tipo}

                      size={68}

                    />

                  </div>

                  <span

                    className="ms-verificacion-insignia"

                    style={{

                      color: visual.color,

                      borderColor: visual.color

                    }}

                  >

                    <span

                      className="ms-verificacion-punto"

                      style={{

                        background: visual.color

                      }}

                    />

                    {visual.etiqueta}

                  </span>

                  <h2 style={{ color: visual.color }}>

                    {visual.titulo}

                  </h2>

                  <p>

                    {mensaje}

                  </p>

                </div>

                {/* ========================================
                    CONSTANCIA VIGENTE
                ======================================== */}

                {

                  estado === "vigente" &&

                  constancia && (

                    <>

                      <div className="ms-verificacion-seccion">

                        <span className="ms-verificacion-seccion-titulo">

                          INFORMACIÓN DEL PARTICIPANTE

                        </span>

                        <span className="ms-verificacion-etiqueta">

                          Nombre completo

                        </span>

                        <h3 className="ms-verificacion-participante">

                          {constancia.participante}

                        </h3>

                      </div>

                      <div className="ms-verificacion-seccion">

                        <span className="ms-verificacion-seccion-titulo">

                          INFORMACIÓN DE CAPACITACIÓN

                        </span>

                        <span className="ms-verificacion-etiqueta">

                          Nombre de la capacitación

                        </span>

                        <h3 className="ms-verificacion-capacitacion">

                          {constancia.capacitacion}

                        </h3>

                        <div className="ms-verificacion-grid">

                          <CampoInformacion

                            etiqueta="Tipo de capacitación"

                            valor={

                              formatearTipo(

                                constancia.tipo_capacitacion

                              )

                            }

                          />

                          <CampoInformacion

                            etiqueta="Instructor"

                            valor={constancia.instructor}

                          />

                          {

                            constancia.duracion && (

                              <CampoInformacion

                                etiqueta="Duración"

                                valor={constancia.duracion}

                              />

                            )

                          }

                          {

                            constancia.modalidad && (

                              <CampoInformacion

                                etiqueta="Modalidad"

                                valor={constancia.modalidad}

                              />

                            )

                          }

                          <CampoInformacion

                            etiqueta="Fecha de inicio"

                            valor={

                              formatearFecha(

                                constancia.fecha_inicio

                              )

                            }

                          />

                          <CampoInformacion

                            etiqueta="Fecha de finalización"

                            valor={

                              formatearFecha(

                                constancia.fecha_fin

                              )

                            }

                          />

                          <CampoInformacion

                            etiqueta="Fecha de emisión"

                            valor={

                              formatearFecha(

                                constancia.fecha_emision

                              )

                            }

                          />

                          <CampoInformacion

                            etiqueta="Tipo de documento"

                            valor={

                              verificacion?.tipo_documento ||

                              "Constancia interna de capacitación"

                            }

                          />

                        </div>

                      </div>

                      {/* ==================================
                          FOLIO
                      ================================== */}

                      <div className="ms-verificacion-folio">

                        <span>

                          FOLIO ÚNICO DE VERIFICACIÓN

                        </span>

                        <strong>

                          {constancia.folio}

                        </strong>

                        <div className="ms-verificacion-folio-estado">

                          <IconoEscudo size={19} />

                          Registro vigente en MirrorSoul

                        </div>

                      </div>

                      {/* ==================================
                          INFORMACIÓN DE VERIFICACIÓN
                      ================================== */}

                      <div className="ms-verificacion-aviso">

                        <strong>

                          Información de autenticidad

                        </strong>

                        <p>

                          Este código corresponde a una

                          constancia registrada en MirrorSoul.

                          Compara el folio y los datos

                          mostrados con el documento recibido.

                        </p>

                        <p>

                          Los datos de capacitación mostrados

                          corresponden al registro actual del

                          sistema. Esta consulta no certifica

                          que el PDF recibido no haya sido

                          modificado.

                        </p>

                        {

                          verificacion?.fecha_consulta && (

                            <small>

                              Fecha de consulta: {

                                formatearFechaConsulta(

                                  verificacion.fecha_consulta

                                )

                              }

                            </small>

                          )

                        }

                      </div>

                    </>

                  )

                }

                {/* ========================================
                    CONSTANCIA REVOCADA
                ======================================== */}

                {

                  estado === "revocada" &&

                  constancia && (

                    <div className="ms-verificacion-seccion">

                      <div className="ms-verificacion-grid">

                        <CampoInformacion

                          etiqueta="Folio de la constancia"

                          valor={constancia.folio}

                          completo

                        />

                        <CampoInformacion

                          etiqueta="Fecha de emisión"

                          valor={

                            formatearFecha(

                              constancia.fecha_emision

                            )

                          }

                        />

                        <CampoInformacion

                          etiqueta="Fecha de revocación"

                          valor={

                            formatearFecha(

                              constancia.fecha_revocacion

                            )

                          }

                        />

                      </div>

                      <div className="ms-verificacion-aviso-error">

                        Esta constancia ya no se encuentra

                        vigente. Para obtener más información,

                        contacta a la organización emisora.

                      </div>

                    </div>

                  )

                }

                {/* ========================================
                    CONSTANCIA NO ENCONTRADA
                ======================================== */}

                {

                  estado === "no_encontrada" && (

                    <div className="ms-verificacion-seccion">

                      <div className="ms-verificacion-aviso">

                        <strong>

                          ¿Qué puedes hacer?

                        </strong>

                        <p>

                          Comprueba que el código QR

                          corresponda a una constancia

                          emitida mediante MirrorSoul.

                        </p>

                        <p>

                          Intenta escanear nuevamente

                          el código o contacta a la

                          organización que emitió el documento.

                        </p>

                      </div>

                    </div>

                  )

                }

                {/* ========================================
                    CONSTANCIA NO VIGENTE
                ======================================== */}

                {

                  estado === "no_vigente" && (

                    <div className="ms-verificacion-seccion">

                      <div className="ms-verificacion-aviso">

                        Contacta a la organización emisora

                        para consultar el estado del documento.

                      </div>

                    </div>

                  )

                }

                {/* ========================================
                    BOTONES
                ======================================== */}

                <div className="ms-verificacion-acciones">

                  {

                    estado === "error" && (

                      <button

                        type="button"

                        className="ms-verificacion-boton-principal"

                        onClick={reintentar}

                      >

                        Intentar nuevamente

                      </button>

                    )

                  }

                  <button

                    type="button"

                    className="ms-verificacion-boton-secundario"

                    onClick={irInicio}

                  >

                    Ir a MirrorSoul

                  </button>

                </div>

              </>

            )

          }

        </section>

        {/* ================================================
            PIE DE PÁGINA
        ================================================ */}

        <footer className="ms-verificacion-footer">

          <div className="ms-verificacion-footer-seguridad">

            <IconoEscudo

              size={17}

              color="#94a3b8"

            />

            Sistema de verificación documental

          </div>

          <p>

            MirrorSoul · Tecnología para el desarrollo

            del talento humano.

          </p>

          <p>

            © {new Date().getFullYear()} MirrorSoul.

            Todos los derechos reservados.

          </p>

        </footer>

      </div>

    </main>

  );

}

// ============================================================
// ESTILOS DE LA PÁGINA
// ============================================================

const estilos = `

  .ms-verificacion-pagina {

    min-height: 100vh;

    box-sizing: border-box;

    padding: 45px 20px;

    background:

      radial-gradient(

        ellipse at top left,

        rgba(37, 99, 235, 0.16),

        transparent 45%

      ),

      radial-gradient(

        ellipse at bottom right,

        rgba(16, 185, 129, 0.08),

        transparent 40%

      ),

      #080f1e;

    color: #f1f5f9;

    font-family:

      Inter,

      "Segoe UI",

      Arial,

      sans-serif;

    line-height: 1.6;

  }

  .ms-verificacion-pagina * {

    box-sizing: border-box;

  }

  .ms-verificacion-contenedor {

    width: 100%;

    max-width: 850px;

    margin: 0 auto;

  }

  /* ========================================================
     ENCABEZADO
  ======================================================== */

  .ms-verificacion-header {

    display: flex;

    align-items: center;

    justify-content: space-between;

    gap: 20px;

    margin-bottom: 30px;

  }

  .ms-verificacion-marca {

    display: flex;

    align-items: center;

    gap: 15px;

  }

  .ms-verificacion-marca-icono {

    width: 58px;

    height: 58px;

    flex-shrink: 0;

    display: flex;

    align-items: center;

    justify-content: center;

    border-radius: 16px;

    border: 1px solid #334e80;

    background: #142440;

  }

  .ms-verificacion-marca h1 {

    margin: 0;

    color: #f8fafc;

    font-size: 29px;

    font-weight: 750;

    letter-spacing: -0.8px;

  }

  .ms-verificacion-marca p {

    margin: 0;

    color: #94a3b8;

    font-size: 14px;

  }

  .ms-verificacion-publica {

    border: 1px solid #334155;

    border-radius: 8px;

    padding: 7px 12px;

    font-size: 13px;

    color: #cbd5e1;

    background: #111c2f;

    white-space: nowrap;

  }

  /* ========================================================
     TARJETA PRINCIPAL
  ======================================================== */

  .ms-verificacion-tarjeta {

    overflow: hidden;

    border: 1px solid #26354b;

    border-radius: 22px;

    background: #111b2d;

    box-shadow:

      0 25px 65px rgba(0, 0, 0, 0.28);

  }

  /* ========================================================
     ESTADO
  ======================================================== */

  .ms-verificacion-estado {

    padding: 40px 30px;

    text-align: center;

    border-bottom: 1px solid #26354b;

  }

  .ms-verificacion-vigente {

    background:

      radial-gradient(

        ellipse at top,

        rgba(16, 185, 129, 0.14),

        transparent 75%

      );

  }

  .ms-verificacion-revocada {

    background:

      radial-gradient(

        ellipse at top,

        rgba(239, 68, 68, 0.13),

        transparent 75%

      );

  }

  .ms-verificacion-advertencia {

    background:

      radial-gradient(

        ellipse at top,

        rgba(245, 158, 11, 0.12),

        transparent 75%

      );

  }

  .ms-verificacion-escudo {

    width: 110px;

    height: 110px;

    margin: 0 auto 20px;

    border-radius: 50%;

    display: flex;

    align-items: center;

    justify-content: center;

    background: rgba(255, 255, 255, 0.025);

    border: 1px solid rgba(255, 255, 255, 0.09);

  }

  .ms-verificacion-insignia {

    display: inline-flex;

    align-items: center;

    gap: 8px;

    padding: 5px 15px;

    border: 1px solid;

    border-radius: 30px;

    font-size: 13px;

    font-weight: 600;

  }

  .ms-verificacion-punto {

    width: 7px;

    height: 7px;

    border-radius: 50%;

  }

  .ms-verificacion-estado h2 {

    margin: 16px 0 10px;

    font-size: 32px;

    font-weight: 750;

    line-height: 1.3;

  }

  .ms-verificacion-estado p {

    max-width: 600px;

    margin: 0 auto;

    color: #cbd5e1;

    font-size: 16px;

  }

  /* ========================================================
     SECCIONES
  ======================================================== */

  .ms-verificacion-seccion {

    padding: 28px 35px;

    border-bottom: 1px solid #26354b;

  }

  .ms-verificacion-seccion-titulo {

    display: block;

    color: #93c5fd;

    font-size: 12px;

    font-weight: 750;

    letter-spacing: 1.5px;

    margin-bottom: 22px;

  }

  .ms-verificacion-etiqueta {

    display: block;

    color: #94a3b8;

    font-size: 14px;

    font-weight: 500;

    margin-bottom: 5px;

  }

  .ms-verificacion-participante {

    margin: 0;

    color: #f8fafc;

    font-size: 27px;

    font-weight: 700;

    overflow-wrap: anywhere;

  }

  .ms-verificacion-capacitacion {

    margin: 0 0 25px;

    color: #e2e8f0;

    font-size: 23px;

    font-weight: 650;

    overflow-wrap: anywhere;

  }

  /* ========================================================
     CAMPOS DE INFORMACIÓN
  ======================================================== */

  .ms-verificacion-grid {

    display: grid;

    grid-template-columns:

      repeat(2, minmax(0, 1fr));

    gap: 14px;

  }

  .ms-verificacion-campo {

    min-width: 0;

    padding: 16px 18px;

    background: #0c1526;

    border: 1px solid #26354b;

    border-radius: 12px;

  }

  .ms-verificacion-campo-completo {

    grid-column: 1 / -1;

  }

  .ms-verificacion-valor {

    display: block;

    color: #f1f5f9;

    font-size: 16px;

    font-weight: 600;

    overflow-wrap: anywhere;

  }

  /* ========================================================
     FOLIO
  ======================================================== */

  .ms-verificacion-folio {

    margin: 28px 35px;

    padding: 25px 20px;

    border: 1px dashed #3c567c;

    border-radius: 13px;

    background: #0c172b;

    text-align: center;

  }

  .ms-verificacion-folio > span {

    display: block;

    color: #94a3b8;

    font-size: 12px;

    font-weight: 600;

    letter-spacing: 1.5px;

  }

  .ms-verificacion-folio > strong {

    display: block;

    margin: 10px 0;

    color: #bfdbfe;

    font-size: 20px;

    font-family: Consolas, monospace;

    letter-spacing: 0.5px;

    overflow-wrap: anywhere;

  }

  .ms-verificacion-folio-estado {

    display: flex;

    align-items: center;

    justify-content: center;

    gap: 8px;

    color: #34d399;

    font-size: 13px;

  }

  /* ========================================================
     AVISOS
  ======================================================== */

  .ms-verificacion-aviso {

    margin: 0 35px 25px;

    padding: 20px;

    border-left: 3px solid #60a5fa;

    border-radius: 8px;

    background: #14233a;

    color: #cbd5e1;

    font-size: 14px;

  }

  .ms-verificacion-seccion .ms-verificacion-aviso {

    margin: 0;

  }

  .ms-verificacion-aviso strong {

    color: #bfdbfe;

    font-size: 15px;

  }

  .ms-verificacion-aviso p {

    margin: 8px 0;

  }

  .ms-verificacion-aviso small {

    display: block;

    margin-top: 12px;

    color: #94a3b8;

    font-size: 12px;

  }

  .ms-verificacion-aviso-error {

    margin-top: 20px;

    padding: 18px;

    color: #fecaca;

    background: rgba(239, 68, 68, 0.08);

    border: 1px solid rgba(239, 68, 68, 0.25);

    border-radius: 10px;

    font-size: 14px;

  }

  /* ========================================================
     BOTONES
  ======================================================== */

  .ms-verificacion-acciones {

    display: flex;

    align-items: center;

    justify-content: center;

    flex-wrap: wrap;

    gap: 12px;

    padding: 12px 35px 32px;

  }

  .ms-verificacion-boton-principal,

  .ms-verificacion-boton-secundario {

    padding: 12px 26px;

    border-radius: 9px;

    font-family: inherit;

    font-size: 14px;

    font-weight: 600;

    cursor: pointer;

    transition:

      background 0.2s ease,

      border-color 0.2s ease;

  }

  .ms-verificacion-boton-principal {

    color: #ffffff;

    background: #2563eb;

    border: 1px solid #2563eb;

  }

  .ms-verificacion-boton-principal:hover {

    background: #1d4ed8;

  }

  .ms-verificacion-boton-secundario {

    color: #bfdbfe;

    background: #15243b;

    border: 1px solid #3b5275;

  }

  .ms-verificacion-boton-secundario:hover {

    background: #203554;

    border-color: #60a5fa;

  }

  .ms-verificacion-boton-principal:focus-visible,

  .ms-verificacion-boton-secundario:focus-visible {

    outline: 3px solid #93c5fd;

    outline-offset: 4px;

  }

  /* ========================================================
     CARGANDO
  ======================================================== */

  .ms-verificacion-cargando {

    padding: 90px 25px;

    text-align: center;

  }

  .ms-verificacion-cargando h2 {

    margin: 25px 0 8px;

    font-size: 24px;

    color: #e2e8f0;

  }

  .ms-verificacion-cargando p {

    color: #94a3b8;

    font-size: 15px;

  }

  .ms-verificacion-spinner {

    width: 50px;

    height: 50px;

    margin: 0 auto;

    border: 4px solid #26354b;

    border-top-color: #60a5fa;

    border-radius: 50%;

    animation:

      ms-verificacion-girar 0.9s linear infinite;

  }

  @keyframes ms-verificacion-girar {

    to {

      transform: rotate(360deg);

    }

  }

  /* ========================================================
     PIE DE PÁGINA
  ======================================================== */

  .ms-verificacion-footer {

    padding: 28px 15px 0;

    color: #94a3b8;

    text-align: center;

    font-size: 12px;

  }

  .ms-verificacion-footer-seguridad {

    display: flex;

    align-items: center;

    justify-content: center;

    gap: 8px;

    color: #cbd5e1;

    font-size: 13px;

    font-weight: 600;

    margin-bottom: 12px;

  }

  .ms-verificacion-footer p {

    margin: 4px 0;

  }

  /* ========================================================
     DISEÑO RESPONSIVO
  ======================================================== */

  @media (max-width: 600px) {

    .ms-verificacion-pagina {

      padding: 25px 12px;

    }

    .ms-verificacion-header {

      flex-direction: column;

      align-items: flex-start;

      gap: 14px;

      margin-bottom: 22px;

    }

    .ms-verificacion-marca h1 {

      font-size: 25px;

    }

    .ms-verificacion-marca p {

      font-size: 12px;

    }

    .ms-verificacion-marca-icono {

      width: 48px;

      height: 48px;

      border-radius: 12px;

    }

    .ms-verificacion-tarjeta {

      border-radius: 16px;

    }

    .ms-verificacion-estado {

      padding: 30px 18px;

    }

    .ms-verificacion-estado h2 {

      font-size: 26px;

    }

    .ms-verificacion-estado p {

      font-size: 14px;

    }

    .ms-verificacion-seccion {

      padding: 24px 18px;

    }

    .ms-verificacion-participante {

      font-size: 23px;

    }

    .ms-verificacion-capacitacion {

      font-size: 20px;

    }

    .ms-verificacion-grid {

      gap: 10px;

    }

    .ms-verificacion-campo {

      padding: 13px;

    }

    .ms-verificacion-etiqueta {

      font-size: 12px;

    }

    .ms-verificacion-valor {

      font-size: 14px;

    }

    .ms-verificacion-folio {

      margin: 20px 18px;

      padding: 20px 12px;

    }

    .ms-verificacion-folio > strong {

      font-size: 16px;

    }

    .ms-verificacion-aviso {

      margin: 0 18px 22px;

      padding: 15px;

    }

    .ms-verificacion-acciones {

      padding: 10px 18px 25px;

    }

    .ms-verificacion-boton-principal,

    .ms-verificacion-boton-secundario {

      width: 100%;

    }

  }

  @media (max-width: 350px) {

    .ms-verificacion-grid {

      grid-template-columns: 1fr;

    }

  }

  @media (prefers-reduced-motion: reduce) {

    .ms-verificacion-spinner {

      animation: none;

    }

    .ms-verificacion-boton-principal,

    .ms-verificacion-boton-secundario {

      transition: none;

    }

  }

`;