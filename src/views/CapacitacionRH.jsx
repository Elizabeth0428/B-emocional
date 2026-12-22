// ============================================================
// src/views/CapacitacionRH.jsx
// ============================================================
//
// MIRRORSOUL - RH
// CAPACITACIÓN Y DESARROLLO
//
// Pantalla principal del módulo.
//
// ============================================================

import React, {
  useEffect,
  useState
} from "react";

import {
  getToken
} from "../services/AuthService";

import ProgramacionesCapacitacion
  from "./ProgramacionesCapacitacion";

import ConfiguracionConstancias
  from "./ConfiguracionConstancias";


// ============================================================
// COMPONENTE
// ============================================================

export default function CapacitacionRH({
  onNavigate,
  onBack
}) {

  const [vistaInterna, setVistaInterna] =
    useState(null);

  const token = getToken();

  const [cargando, setCargando] =
    useState(true);

  const [error, setError] =
    useState("");

  const [resumen, setResumen] =
    useState({

      necesidades_total: 0,

      necesidades_pendientes: 0,

      necesidades_prioritarias: 0,

      asignaciones_activas: 0,

      capacitaciones_completadas: 0,

      dinamicas_disponibles: 0

    });


  // ==========================================================
  // API BASE
  // ==========================================================

  const API =
    import.meta.env.VITE_API_URL ||
    "http://localhost:5000";


  // ==========================================================
  // CARGAR RESUMEN
  // ==========================================================

  const cargarResumen = async () => {

    try {

      setCargando(true);

      setError("");

      const response = await fetch(

        `${API}/api/capacitacion/resumen`,

        {

          method: "GET",

          headers: {

            Authorization:
              `Bearer ${token}`,

            "Content-Type":
              "application/json"

          }

        }

      );

      const data = await response.json();

      if (
        !response.ok ||
        !data.success
      ) {

        throw new Error(

          data.message ||
          "No se pudo cargar el módulo."

        );

      }

      setResumen({

        necesidades_total:
          Number(
            data.resumen
              ?.necesidades_total || 0
          ),

        necesidades_pendientes:
          Number(
            data.resumen
              ?.necesidades_pendientes || 0
          ),

        necesidades_prioritarias:
          Number(
            data.resumen
              ?.necesidades_prioritarias || 0
          ),

        asignaciones_activas:
          Number(
            data.resumen
              ?.asignaciones_activas || 0
          ),

        capacitaciones_completadas:
          Number(
            data.resumen
              ?.capacitaciones_completadas || 0
          ),

        dinamicas_disponibles:
          Number(
            data.resumen
              ?.dinamicas_disponibles || 0
          )

      });

    } catch (err) {

      console.error(

        "❌ Error cargando capacitación:",

        err

      );

      setError(

        err.message ||
        "Error al cargar capacitación."

      );

    } finally {

      setCargando(false);

    }

  };


  // ==========================================================
  // CARGAR AL ENTRAR
  // ==========================================================

  useEffect(() => {

    cargarResumen();

  }, []);


  // ==========================================================
  // NAVEGAR
  // ==========================================================

  const irA = vista => {

    // ========================================================
    // VISTAS INTERNAS DEL MÓDULO
    // ========================================================

    if (

      vista === "programacionesCapacitacion" ||

      vista === "configuracionConstancias"

    ) {

      setVistaInterna(vista);

      return;

    }

    // ========================================================
    // VISTAS ADMINISTRADAS POR EL DASHBOARD
    // ========================================================

    if (
      typeof onNavigate === "function"
    ) {

      onNavigate(vista);

    }

  };


  // ==========================================================
  // REGRESAR AL MENÚ DE CAPACITACIÓN
  // ==========================================================

  const regresarCapacitacion = () => {

    setVistaInterna(null);

    cargarResumen();

  };


  // ==========================================================
  // TARJETAS PRINCIPALES
  // ==========================================================

  const modulos = [

    // ========================================================
    // DETECCIÓN DE NECESIDADES
    // ========================================================

    {

      id:
        "necesidadesCapacitacion",

      icono:
        "🎯",

      titulo:
        "Detección de necesidades",

      descripcion:
        "Registra competencias, brechas y áreas de desarrollo del personal.",

      dato:
        resumen.necesidades_pendientes,

      etiqueta:
        "pendientes"

    },


    // ========================================================
    // EVALUACIÓN DE DIRECTIVOS
    // ========================================================

    {

      id:
        "evaluacionDirectivos",

      icono:
        "👔",

      titulo:
        "Evaluación de directivos",

      descripcion:
        "Evalúa liderazgo, comunicación, toma de decisiones y desempeño directivo.",

      dato:
        resumen.necesidades_prioritarias,

      etiqueta:
        "prioridades"

    },


    // ========================================================
    // CURSOS Y TALLERES
    // ========================================================

    {

      id:
        "catalogoCapacitacion",

      icono:
        "🎓",

      titulo:
        "Cursos y talleres",

      descripcion:
        "Administra cursos, talleres, coaching, mentorías y certificaciones.",

      dato:
        resumen.necesidades_total,

      etiqueta:
        "necesidades detectadas"

    },


    // ========================================================
    // CAPACITACIONES PROGRAMADAS
    // ========================================================

    {

      id:
        "programacionesCapacitacion",

      icono:
        "📅",

      titulo:
        "Capacitaciones programadas",

      descripcion:
        "Consulta grupos, fechas, participantes y administra el estado de los cursos programados.",

      dato:
        "Ver",

      etiqueta:
        "programaciones"

    },


    // ========================================================
    // DINÁMICAS
    // ========================================================

    {

      id:
        "dinamicasCapacitacion",

      icono:
        "🧩",

      titulo:
        "Dinámicas",

      descripcion:
        "Actividades de liderazgo, integración, comunicación y trabajo en equipo.",

      dato:
        resumen.dinamicas_disponibles,

      etiqueta:
        "disponibles"

    },


    // ========================================================
    // ASIGNACIONES
    // ========================================================

    {

      id:
        "asignacionesCapacitacion",

      icono:
        "📋",

      titulo:
        "Asignaciones",

      descripcion:
        "Asigna capacitaciones o dinámicas al personal y controla su avance.",

      dato:
        resumen.asignaciones_activas,

      etiqueta:
        "activas"

    },


    // ========================================================
    // RESULTADOS Y SEGUIMIENTO
    // ========================================================

    {

      id:
        "resultadosCapacitacion",

      icono:
        "📈",

      titulo:
        "Resultados y seguimiento",

      descripcion:
        "Compara evaluaciones antes y después para medir la mejora obtenida.",

      dato:
        resumen.capacitaciones_completadas,

      etiqueta:
        "completadas"

    },


    // ========================================================
    // PERSONALIZACIÓN DE CONSTANCIAS
    // ========================================================

    {

      id:
        "configuracionConstancias",

      icono:
        "📜",

      titulo:
        "Personalización de constancias",

      descripcion:
        "Personaliza el diseño, logotipo, colores institucionales, firmas e información de las constancias de capacitación.",

      dato:
        "Configurar",

      etiqueta:
        "constancias"

    }

  ];


  // ==========================================================
  // RENDER DE CAPACITACIONES PROGRAMADAS
  // ==========================================================

  if (
    vistaInterna === "programacionesCapacitacion"
  ) {

    return (

      <ProgramacionesCapacitacion

        onBack={regresarCapacitacion}

      />

    );

  }


  // ==========================================================
  // RENDER DE PERSONALIZACIÓN DE CONSTANCIAS
  // ==========================================================

  if (
    vistaInterna === "configuracionConstancias"
  ) {

    return (

      <ConfiguracionConstancias

        onBack={regresarCapacitacion}

        onNavigate={onNavigate}

      />

    );

  }


  // ==========================================================
  // RENDER PRINCIPAL
  // ==========================================================

  return (

    <div style={pagina}>

      {/* =====================================================
          ENCABEZADO
      ===================================================== */}

      <div style={encabezado}>

        <div>

          <div style={subtituloSuperior}>

            RECURSOS HUMANOS

          </div>

          <h1 style={tituloPrincipal}>

            Capacitación y Desarrollo

          </h1>

          <p style={descripcionPrincipal}>

            Detecta necesidades,
            programa capacitaciones,
            organiza dinámicas y
            evalúa el desarrollo del
            personal.

          </p>

        </div>

        <button

          type="button"

          style={botonVolver}

          onClick={() => {

            if (
              typeof onBack === "function"
            ) {

              onBack();

            } else {

              irA("dashboard");

            }

          }}

        >

          ← Volver

        </button>

      </div>


      {/* =====================================================
          MENSAJE DE ERROR
      ===================================================== */}

      {error && (

        <div style={alertaError}>

          ⚠️ {error}

          <button

            type="button"

            style={botonReintentar}

            onClick={cargarResumen}

          >

            Reintentar

          </button>

        </div>

      )}


      {/* =====================================================
          RESUMEN GENERAL
      ===================================================== */}

      <div style={resumenGrid}>

        <ResumenCard

          titulo="Necesidades pendientes"

          valor={
            resumen.necesidades_pendientes
          }

          icono="🎯"

        />

        <ResumenCard

          titulo="Prioridad alta"

          valor={
            resumen.necesidades_prioritarias
          }

          icono="🚨"

        />

        <ResumenCard

          titulo="Asignaciones activas"

          valor={
            resumen.asignaciones_activas
          }

          icono="📋"

        />

        <ResumenCard

          titulo="Completadas"

          valor={
            resumen.capacitaciones_completadas
          }

          icono="✅"

        />

      </div>


      {/* =====================================================
          TÍTULO DE SECCIÓN
      ===================================================== */}

      <div style={encabezadoSeccion}>

        <div>

          <h2 style={tituloSeccion}>

            Gestión de capacitación

          </h2>

          <p style={descripcionSeccion}>

            Selecciona una sección
            para comenzar.

          </p>

        </div>

      </div>


      {/* =====================================================
          CARGANDO
      ===================================================== */}

      {cargando ? (

        <div style={cargandoBox}>

          ⏳ Cargando información...

        </div>

      ) : (

        // ====================================================
        // MÓDULOS
        // ====================================================

        <div style={gridModulos}>

          {modulos.map(modulo => (

            <button

              type="button"

              key={modulo.id}

              style={tarjetaModulo}

              onClick={() => irA(modulo.id)}

            >

              <div style={iconoModulo}>

                {modulo.icono}

              </div>

              <div style={contenidoModulo}>

                <h3 style={tituloModulo}>

                  {modulo.titulo}

                </h3>

                <p style={textoModulo}>

                  {modulo.descripcion}

                </p>

                <div style={indicadorModulo}>

                  <strong>

                    {modulo.dato}

                  </strong>

                  <span>

                    {modulo.etiqueta}

                  </span>

                </div>

              </div>

              <div style={flecha}>

                →

              </div>

            </button>

          ))}

        </div>

      )}


      {/* =====================================================
          FLUJO DEL MÓDULO
      ===================================================== */}

      <div style={flujoBox}>

        <h3 style={flujoTitulo}>

          Flujo de capacitación

        </h3>

        <div style={flujo}>

          <FlujoPaso

            numero="1"

            titulo="Detectar"

            texto="Necesidad o brecha"

          />

          <div style={flechaFlujo}>

            →

          </div>

          <FlujoPaso

            numero="2"

            titulo="Asignar"

            texto="Curso o dinámica"

          />

          <div style={flechaFlujo}>

            →

          </div>

          <FlujoPaso

            numero="3"

            titulo="Evaluar"

            texto="Antes y después"

          />

          <div style={flechaFlujo}>

            →

          </div>

          <FlujoPaso

            numero="4"

            titulo="Medir"

            texto="Resultados"

          />

        </div>

      </div>

    </div>

  );

}


// ============================================================
// TARJETA RESUMEN
// ============================================================

function ResumenCard({

  titulo,

  valor,

  icono

}) {

  return (

    <div style={resumenCard}>

      <div style={resumenIcono}>

        {icono}

      </div>

      <div>

        <div style={resumenValor}>

          {valor}

        </div>

        <div style={resumenTitulo}>

          {titulo}

        </div>

      </div>

    </div>

  );

}


// ============================================================
// PASO DEL FLUJO
// ============================================================

function FlujoPaso({

  numero,

  titulo,

  texto

}) {

  return (

    <div style={flujoPaso}>

      <div style={numeroPaso}>

        {numero}

      </div>

      <div>

        <div style={pasoTitulo}>

          {titulo}

        </div>

        <div style={pasoTexto}>

          {texto}

        </div>

      </div>

    </div>

  );

}


// ============================================================
// ESTILOS
// ============================================================

const pagina = {

  padding: "28px",

  minHeight: "100%",

  background: "#f5f7fb",

  color: "#1e293b",

  boxSizing: "border-box"

};


const encabezado = {

  display: "flex",

  justifyContent: "space-between",

  alignItems: "flex-start",

  gap: "20px",

  marginBottom: "26px"

};


const subtituloSuperior = {

  fontSize: "12px",

  fontWeight: "900",

  color: "#7c3aed",

  letterSpacing: "1.3px",

  marginBottom: "7px"

};


const tituloPrincipal = {

  margin: "0 0 8px",

  fontSize: "30px",

  color: "#172554",

  fontWeight: "900"

};


const descripcionPrincipal = {

  margin: 0,

  maxWidth: "650px",

  color: "#64748b",

  fontSize: "15px",

  lineHeight: "1.6"

};


const botonVolver = {

  border: "1px solid #d8deea",

  background: "#ffffff",

  color: "#334155",

  padding: "10px 17px",

  borderRadius: "10px",

  fontWeight: "800",

  cursor: "pointer"

};


const resumenGrid = {

  display: "grid",

  gridTemplateColumns:
    "repeat(auto-fit, minmax(185px, 1fr))",

  gap: "15px",

  marginBottom: "30px"

};


const resumenCard = {

  display: "flex",

  alignItems: "center",

  gap: "13px",

  background: "#ffffff",

  border: "1px solid #e5eaf2",

  borderRadius: "15px",

  padding: "18px",

  boxShadow:
    "0 5px 18px rgba(15, 23, 42, 0.05)"

};


const resumenIcono = {

  width: "46px",

  height: "46px",

  borderRadius: "12px",

  display: "flex",

  alignItems: "center",

  justifyContent: "center",

  background: "#f1edff",

  fontSize: "22px"

};


const resumenValor = {

  fontSize: "24px",

  fontWeight: "900",

  color: "#172554"

};


const resumenTitulo = {

  color: "#64748b",

  fontSize: "12px",

  marginTop: "2px"

};


const encabezadoSeccion = {

  marginBottom: "15px"

};


const tituloSeccion = {

  margin: "0 0 4px",

  fontSize: "20px",

  color: "#1e293b"

};


const descripcionSeccion = {

  margin: 0,

  color: "#7b8799",

  fontSize: "13px"

};


const gridModulos = {

  display: "grid",

  gridTemplateColumns:
    "repeat(auto-fit, minmax(300px, 1fr))",

  gap: "16px"

};


const tarjetaModulo = {

  display: "flex",

  position: "relative",

  width: "100%",

  textAlign: "left",

  gap: "15px",

  padding: "20px",

  border: "1px solid #e1e7f0",

  borderRadius: "16px",

  background: "#ffffff",

  cursor: "pointer",

  boxShadow:
    "0 6px 20px rgba(15, 23, 42, 0.05)"

};


const iconoModulo = {

  minWidth: "52px",

  width: "52px",

  height: "52px",

  borderRadius: "14px",

  background: "#f4f0ff",

  display: "flex",

  alignItems: "center",

  justifyContent: "center",

  fontSize: "25px"

};


const contenidoModulo = {

  flex: 1

};


const tituloModulo = {

  margin: "1px 25px 7px 0",

  fontSize: "16px",

  color: "#1e293b",

  fontWeight: "900"

};


const textoModulo = {

  margin: "0 0 13px",

  color: "#64748b",

  fontSize: "13px",

  lineHeight: "1.5"

};


const indicadorModulo = {

  display: "flex",

  alignItems: "baseline",

  gap: "6px",

  fontSize: "12px",

  color: "#7c3aed"

};


const flecha = {

  position: "absolute",

  right: "16px",

  top: "18px",

  color: "#94a3b8",

  fontSize: "19px"

};


const cargandoBox = {

  padding: "35px",

  textAlign: "center",

  background: "#ffffff",

  border: "1px solid #e5eaf2",

  borderRadius: "15px",

  color: "#64748b"

};


const alertaError = {

  display: "flex",

  alignItems: "center",

  justifyContent: "space-between",

  gap: "15px",

  padding: "13px 16px",

  marginBottom: "18px",

  background: "#fff1f2",

  border: "1px solid #fecdd3",

  color: "#9f1239",

  borderRadius: "12px",

  fontSize: "13px"

};


const botonReintentar = {

  border: "none",

  background: "#9f1239",

  color: "#ffffff",

  padding: "7px 12px",

  borderRadius: "8px",

  cursor: "pointer",

  fontWeight: "700"

};


const flujoBox = {

  marginTop: "28px",

  padding: "21px",

  background: "#ffffff",

  border: "1px solid #e5eaf2",

  borderRadius: "16px"

};


const flujoTitulo = {

  margin: "0 0 18px",

  color: "#1e293b",

  fontSize: "16px"

};


const flujo = {

  display: "flex",

  alignItems: "center",

  flexWrap: "wrap",

  gap: "12px"

};


const flujoPaso = {

  display: "flex",

  alignItems: "center",

  gap: "10px",

  flex: "1 1 150px"

};


const numeroPaso = {

  minWidth: "35px",

  width: "35px",

  height: "35px",

  borderRadius: "50%",

  display: "flex",

  alignItems: "center",

  justifyContent: "center",

  background: "#7c3aed",

  color: "#ffffff",

  fontWeight: "900",

  fontSize: "13px"

};


const pasoTitulo = {

  fontSize: "13px",

  fontWeight: "900",

  color: "#334155"

};


const pasoTexto = {

  fontSize: "11px",

  color: "#8491a4",

  marginTop: "2px"

};


const flechaFlujo = {

  color: "#b5bfd0",

  fontSize: "18px"

};