// src/MainApp.jsx
import React, { useEffect, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  BrowserRouter as Router,
  Routes,
  Route,
  useParams,
  useNavigate
} from "react-router-dom";

import "./index.css";
import MainLayout from "./layouts/MainLayout";

// ==================================================
// COMPONENTES
// ==================================================
import FaceScanner from "./components/FaceScanner";
import ReportViewer from "./components/ReportViewer";
import Pacientes from "./components/Pacientes";
import RegistrarPaciente from "./components/RegistrarPaciente";
import PacienteDetalle from "./components/PacienteDetalle";
import { usePatient } from "./components/PatientContext.jsx";

// ==================================================
// VISTAS CLÍNICAS / GENERALES
// ==================================================
import LoginView from "./views/LoginView";
import RegisterPsychologist from "./views/RegisterPsychologist";
import RegisterAdmin from "./views/RegisterAdmin";
import PsychologistView from "./views/PsychologistView";
import ChangePasswordView from "./views/ChangePasswordView";
import PruebasView from "./views/PruebasView";
import Dashboard from "./views/Dashboard";
import AdminComercial from "./views/AdminComercial";
import CalendarView from "./views/CalendarView";
import ResultadosPaciente from "./views/ResultadosPaciente";
import ResponderPrueba from "./views/ResponderPrueba";
import HistorialInicialView from "./views/HistorialInicialView";
import SeguimientoView from "./views/SeguimientoView";
import ResultadosPruebasView from "./views/ResultadosPruebasView";
import SesionesView from "./views/SesionesView";
import Transferencias from "./views/Transferencias.jsx";
import PerfilProfesionalPsicologo
  from "./views/PerfilProfesionalPsicologo.jsx";

import MisCanalizacionesPsicologo
  from "./views/MisCanalizacionesPsicologo.jsx";

// ==================================================
// VISTAS PÚBLICAS MIRRORSOUL
// ==================================================
import InicioMirrorSoul
  from "./views/public/InicioMirrorSoul.jsx";

import PlanesMirrorSoul
  from "./views/public/PlanesMirrorSoul.jsx";

import RegistroPlan
  from "./views/public/RegistroPlan.jsx";

import CheckoutMirrorSoul
  from "./views/public/CheckoutMirrorSoul.jsx";

import ServiciosMirrorSoul
  from "./views/public/ServiciosMirrorSoul.jsx";

import ContactoMirrorSoul
  from "./views/public/ContactoMirrorSoul.jsx";
// ==================================================
// RH - USUARIOS
// ==================================================
import RegisterUsuarioRH from "./views/RegisterUsuarioRH";
import UsuariosRH from "./views/UsuariosRH";

// ==================================================
// RH - PROSPECTOS
// ==================================================
import RegistrarProspecto from "./views/RegistrarProspecto";
import ProspectosRH from "./views/ProspectosRH";
import DetalleProspecto from "./views/DetalleProspecto";
import DocumentosProspecto from "./views/DocumentosProspecto";
import SeguimientoProspecto from "./views/SeguimientoProspecto";
import EntrevistasProspecto from "./views/EntrevistasProspecto";
import PruebasProspecto from "./views/PruebasProspecto";
import ResponderPruebaRH from "./views/Pruebas/ResponderPruebaRH";
import ObservacionesProspecto from "./views/ObservacionesProspecto";
import ReporteIAProspecto from "./views/ReporteIAProspecto";
import ExpedienteSeleccionProspecto from "./views/ExpedienteSeleccionProspecto";
import DecisionProspecto from "./views/DecisionProspecto";

// ==================================================
// RH - EMPLEADOS
// ==================================================
import EmpleadosRH from "./views/EmpleadosRH";
import EmpleadoDetalle from "./views/EmpleadoDetalle";
import SeguimientoEmpleado from "./views/SeguimientoEmpleado";
import EvaluacionesEmpleado from "./views/EvaluacionesEmpleado";
import ResponderEvaluacionEmpleado from "./views/ResponderEvaluacionEmpleado";
import BienestarEmpleado from "./views/BienestarEmpleado";
import CanalizacionEmpleado from "./views/CanalizacionEmpleado";
import CanalizacionPublica from "./views/CanalizacionPublica";
import CitasRH from "./views/CitasRH.jsx";
// ==================================================
// RH - NOM-035
// ==================================================
import Nom035Empleado from "./views/Nom035Empleado";
import ResponderNom035 from "./views/ResponderNom035";

// ==================================================
// CAPACITACIÓN Y DESARROLLO (RH)
// ==================================================
import CapacitacionRH from "./views/CapacitacionRH";
import NecesidadesCapacitacion from "./views/NecesidadesCapacitacion";
import EvaluacionDirectivos from "./views/EvaluacionDirectivos";
import CatalogoCapacitacion from "./views/CatalogoCapacitacion";
import DinamicasCapacitacion from "./views/DinamicasCapacitacion";
import VerificarConstancia from "./views/VerificarConstancia";

// ==================================================
// EDUCATIVO
// ==================================================
import RegisterUsuarioEducativo from "./views/RegisterUsuarioEducativo";
import UsuariosEducativo from "./views/UsuariosEducativo";

// ==================================================
// INDEPENDIENTES
// ==================================================
import RegisterUsuarioIndependiente from "./views/RegisterUsuarioIndependiente";
import CheckoutIndependiente from "./views/CheckoutIndependiente";
import UsuariosIndependiente from "./views/UsuariosIndependiente";

// ==================================================
// VIDEOLLAMADAS
// ==================================================
import SalaVideollamada from "./views/SalaVideollamada.jsx";
import VideollamadaPaciente from "./views/VideollamadaPaciente.jsx";
import SalaVideollamadaRH from "./views/SalaVideollamadaRH.jsx";
import VideollamadaProspectoRH from "./views/VideollamadaProspectoRH.jsx";

// ==================================================
// SERVICIOS
// ==================================================
import {
  getToken,
  getCurrentUser
} from "./services/AuthService";

// ==================================================
// RUTA PRUEBAS DEL PACIENTE
// ==================================================

import PagoExitoso from "./views/public/PagoExitoso.jsx";
import CrearPassword from "./views/public/CrearPassword.jsx";
import RecargaIAResultado from "./views/public/RecargaIAResultado.jsx";

// ==================================================
// NAVEGACIÓN CENTRAL DEL SISTEMA
// Cambia la vista interna y después navega a /sistema.
// ==================================================

function irAVistaSistema(
  navigate,
  setView,
  vista = "dashboard"
) {
  if (
    typeof setView ===
    "function"
  ) {
    setView(
      vista
    );
  }

  navigate(
    "/sistema",
    {
      replace: true
    }
  );
}


// ==================================================
// RUTA PRUEBAS DEL PACIENTE
// ==================================================

function PruebasPacienteRoute({
  setView
}) {
  const {
    idPaciente
  } = useParams();

  const navigate =
    useNavigate();

  const user =
    getCurrentUser();

  return (
    <MainLayout
      onNavigate={() =>
        irAVistaSistema(
          navigate,
          setView,
          "dashboard"
        )
      }
    >
      <PruebasView
        idPaciente={
          Number(
            idPaciente
          )
        }
        token={
          user?.token ||
          getToken()
        }
        onBack={() =>
          navigate(
            `/paciente/${idPaciente}`
          )
        }
      />
    </MainLayout>
  );
}

// ==================================================
// PRUEBAS DE UNA SESIÓN
// ==================================================

function PruebasSesionRoute({
  setView
}) {
  const {
    idPaciente,
    idSesion
  } = useParams();

  const navigate =
    useNavigate();

  const user =
    getCurrentUser();

  return (
    <MainLayout
      onNavigate={() =>
        irAVistaSistema(
          navigate,
          setView,
          "dashboard"
        )
      }
    >
      <PruebasView
        idPaciente={
          Number(
            idPaciente
          )
        }
        idSesion={
          Number(
            idSesion
          )
        }
        token={
          user?.token ||
          getToken()
        }
        onBack={() =>
          navigate(
            `/paciente/${idPaciente}/sesiones`
          )
        }
      />
    </MainLayout>
  );
}

// ==================================================
// REPORTES IA PACIENTE
// ==================================================

function ReportesPacienteRoute({
  setView
}) {
  const {
    idPaciente
  } = useParams();

  const navigate =
    useNavigate();

  return (
    <MainLayout
      onNavigate={() =>
        irAVistaSistema(
          navigate,
          setView,
          "dashboard"
        )
      }
    >
      <div style={reportesPage}>
        <ReportViewer
          pacienteId={
            Number(
              idPaciente
            )
          }
          reporte={
            null
          }
          iaInsights={
            null
          }
        />

        <button
          style={
            backFromToolButton
          }
          onClick={() =>
            navigate(
              `/paciente/${idPaciente}`
            )
          }
        >
          ⬅️ Volver al expediente
        </button>
      </div>
    </MainLayout>
  );
}

// ==================================================
// PREANÁLISIS DE SESIÓN
// ==================================================

function PreanalisisSesionRoute({
  setView
}) {
  const {
    idPaciente,
    idSesion
  } = useParams();

  const navigate =
    useNavigate();

  return (
    <MainLayout
      onNavigate={() =>
        irAVistaSistema(
          navigate,
          setView,
          "dashboard"
        )
      }
    >
      <div style={reportesPage}>
        <ReportViewer
          pacienteId={
            Number(
              idPaciente
            )
          }
          idSesion={
            Number(
              idSesion
            )
          }
          reporte={
            null
          }
          iaInsights={
            null
          }
        />

        <button
          style={
            backFromToolButton
          }
          onClick={() =>
            navigate(
              `/paciente/${idPaciente}/sesiones`
            )
          }
        >
          ⬅️ Volver a sesiones
        </button>
      </div>
    </MainLayout>
  );
}

// ==================================================
// CITAS GENERALES
// ==================================================

function CitasRoute({
  setView
}) {
  const navigate =
    useNavigate();

  return (
    <MainLayout
      onNavigate={() =>
        irAVistaSistema(
          navigate,
          setView,
          "dashboard"
        )
      }
    >
      <CalendarView
        onBack={() =>
          irAVistaSistema(
            navigate,
            setView,
            "dashboard"
          )
        }
      />
    </MainLayout>
  );
}

// ==================================================
// VIDEOLLAMADA DEL PACIENTE
// ==================================================

function VideollamadaPacienteRoute({
  setView
}) {
  const {
    idPaciente
  } = useParams();

  const navigate =
    useNavigate();

  return (
    <MainLayout
      onNavigate={() =>
        irAVistaSistema(
          navigate,
          setView,
          "dashboard"
        )
      }
    >
      <div style={videollamadaPage}>
        <VideollamadaPaciente
          pacienteId={
            Number(
              idPaciente
            )
          }
        />

        <button
          style={
            backFromToolButton
          }
          onClick={() =>
            navigate(
              `/paciente/${idPaciente}`
            )
          }
        >
          ⬅️ Volver al expediente
        </button>
      </div>
    </MainLayout>
  );
}


// ==================================================
// RUTA EMPLEADOS RH
// UNA SOLA RUTA: /empleados
// ==================================================

function EmpleadosRHRoute({
  setView
}) {
  const navigate =
    useNavigate();

  const volverAlDashboard =
    () => {
      irAVistaSistema(
        navigate,
        setView,
        "dashboard"
      );
    };

  return (
    <MainLayout
      onNavigate={
        volverAlDashboard
      }
    >
      <EmpleadosRH
        onBack={
          volverAlDashboard
        }
      />
    </MainLayout>
  );
}



// ==================================================
// LAYOUT PARA RUTAS INTERNAS
// Todas regresan al dashboard sin usar historial.
// ==================================================

function SystemRouteLayout({
  children,
  setView
}) {
  const navigate =
    useNavigate();

  const volverAlDashboard =
    () => {
      irAVistaSistema(
        navigate,
        setView,
        "dashboard"
      );
    };

  return (
    <MainLayout
      onNavigate={
        volverAlDashboard
      }
    >
      {children}
    </MainLayout>
  );
}


// ==================================================
// LOGIN DEL SISTEMA
// ==================================================

function LoginSistemaRoute({
  setUser,
  setIsAdmin,
  setView
}) {
  const navigate =
    useNavigate();

  return (
    <LoginView
      onLoginSuccess={
        u => {
          setUser(
            u
          );

          setIsAdmin(
            u?.role === 1
          );

          irAVistaSistema(
            navigate,
            setView,
            "dashboard"
          );
        }
      }
      onBack={() =>
        navigate(
          "/",
          {
            replace: true
          }
        )
      }
    />
  );
}


// ==================================================
// EXPEDIENTE DEL PACIENTE
// Volver = Pacientes registrados.
// ==================================================

function PacienteDetalleRoute({
  setView
}) {
  const navigate =
    useNavigate();

  const volverAPacientes =
    () => {
      irAVistaSistema(
        navigate,
        setView,
        "pacientes"
      );
    };

  return (
    <PacienteDetalle
      onBack={
        volverAPacientes
      }
    />
  );
}

// ==================================================
// APP
// ==================================================

const MainApp = () => {
  const [
    view,
    setView
  ] =
    useState(
      "landing"
    );

  const [
    user,
    setUser
  ] =
    useState(
      null
    );

  const [
    isAdmin,
    setIsAdmin
  ] =
    useState(
      false
    );

  const {
    paciente
  } =
    usePatient();

  const [
    reporteFinal,
    setReporteFinal
  ] =
    useState(
      null
    );

  // ==================================================
  // USUARIO ACTUAL
  // ==================================================

  useEffect(
    () => {
      const u =
        getCurrentUser();

      if (u) {
        setUser(
          u
        );

        setIsAdmin(
          u.role === 1
        );

        setView(
          "dashboard"
        );

      } else {
        setUser(
          null
        );

        setIsAdmin(
          false
        );

        setView(
          "landing"
        );
      }
    },
    []
  );

  const resetEvaluacion =
    () =>
      setReporteFinal(
        null
      );

  // ==================================================
  // CONTENIDO LEGACY
  //
  // Prospectos, registro de prospectos y empleados
  // ya NO se cargan por view.
  // Se manejan por rutas reales.
  // ==================================================

  const LegacyContent =
    () => (
      <div className="app-container">
        <AnimatePresence mode="wait">

          {/* =================================================
              LANDING
          ================================================= */}
          {view ===
            "landing" && (

            <motion.div
              key="landing"
              initial={{
                opacity: 0
              }}
              animate={{
                opacity: 1
              }}
              exit={{
                opacity: 0
              }}
              style={
                landingContainer
              }
            >
              <div
                style={
                  glowOne
                }
              />

              <div
                style={
                  glowTwo
                }
              />

              <motion.div
                style={{
                  ...emotion,
                  top:
                    "15%",
                  left:
                    "18%"
                }}
                animate={{
                  y: [
                    0,
                    -18,
                    0
                  ],
                  rotate: [
                    -5,
                    5,
                    -5
                  ]
                }}
                transition={{
                  duration:
                    4,
                  repeat:
                    Infinity,
                  ease:
                    "easeInOut"
                }}
              >
                😊
              </motion.div>

              <motion.div
                style={{
                  ...emotion,
                  top:
                    "20%",
                  right:
                    "18%"
                }}
                animate={{
                  y: [
                    0,
                    16,
                    0
                  ],
                  rotate: [
                    5,
                    -5,
                    5
                  ]
                }}
                transition={{
                  duration:
                    4.5,
                  repeat:
                    Infinity,
                  ease:
                    "easeInOut"
                }}
              >
                😌
              </motion.div>

              <motion.div
                style={{
                  ...emotion,
                  bottom:
                    "20%",
                  left:
                    "15%"
                }}
                animate={{
                  y: [
                    0,
                    -14,
                    0
                  ],
                  rotate: [
                    4,
                    -4,
                    4
                  ]
                }}
                transition={{
                  duration:
                    5,
                  repeat:
                    Infinity,
                  ease:
                    "easeInOut"
                }}
              >
                😢
              </motion.div>

              <motion.div
                style={{
                  ...emotion,
                  bottom:
                    "18%",
                  right:
                    "16%"
                }}
                animate={{
                  y: [
                    0,
                    18,
                    0
                  ],
                  rotate: [
                    -4,
                    4,
                    -4
                  ]
                }}
                transition={{
                  duration:
                    4.8,
                  repeat:
                    Infinity,
                  ease:
                    "easeInOut"
                }}
              >
                ❤️
              </motion.div>

              <motion.div
                style={{
                  ...emotionSmall,
                  top:
                    "35%",
                  left:
                    "8%"
                }}
                animate={{
                  y: [
                    0,
                    -12,
                    0
                  ],
                  opacity: [
                    .5,
                    1,
                    .5
                  ]
                }}
                transition={{
                  duration:
                    3.5,
                  repeat:
                    Infinity
                }}
              >
                😴
              </motion.div>

              <motion.div
                style={{
                  ...emotionSmall,
                  top:
                    "40%",
                  right:
                    "8%"
                }}
                animate={{
                  y: [
                    0,
                    12,
                    0
                  ],
                  opacity: [
                    .5,
                    1,
                    .5
                  ]
                }}
                transition={{
                  duration:
                    4,
                  repeat:
                    Infinity
                }}
              >
                🤯
              </motion.div>

              <motion.div
                initial={{
                  opacity:
                    0,
                  scale:
                    .92,
                  y:
                    20
                }}
                animate={{
                  opacity:
                    1,
                  scale:
                    1,
                  y:
                    0
                }}
                transition={{
                  duration:
                    .8,
                  ease:
                    "easeOut"
                }}
                style={
                  landingCard
                }
              >
                <motion.div
                  animate={{
                    y: [
                      0,
                      -10,
                      0
                    ],
                    scale: [
                      1,
                      1.06,
                      1
                    ]
                  }}
                  transition={{
                    duration:
                      4,
                    repeat:
                      Infinity,
                    ease:
                      "easeInOut"
                  }}
                  style={
                    landingLogoContainer
                  }
                >
                  <img
                    src="/logo.png"
                    alt="MirrorSoul"
                    style={
                      landingLogo
                    }
                  />
                </motion.div>

                <h1
                  style={
                    landingTitle
                  }
                >
                  Mirror
                  <span
                    style={
                      landingTitleAccent
                    }
                  >
                    Soul
                  </span>
                </h1>

                <motion.h2
                  initial={{
                    opacity:
                      0,
                    y:
                      10
                  }}
                  animate={{
                    opacity:
                      1,
                    y:
                      0
                  }}
                  transition={{
                    delay:
                      .4
                  }}
                  style={
                    landingSlogan
                  }
                >
                  Conoce lo que sientes.
                  <br />
                  <span>
                    Comprende lo que eres.
                  </span>
                </motion.h2>

                <p
                  style={
                    landingDescription
                  }
                >
                  Una herramienta inteligente
                  para acompañar al profesional
                  en la exploración emocional,
                  evaluación y seguimiento de
                  sus pacientes.
                </p>

                <motion.button
                  onClick={() =>
                    setView(
                      "login"
                    )
                  }
                  style={
                    landingButton
                  }
                  whileHover={{
                    scale:
                      1.05,
                    boxShadow:
                      "0 12px 30px rgba(30,136,229,.40)"
                  }}
                  whileTap={{
                    scale:
                      .97
                  }}
                >
                  <span>
                    Entrar a MirrorSoul
                  </span>

                  <span
                    style={{
                      fontSize:
                        20
                    }}
                  >
                    →
                  </span>
                </motion.button>

                <div
                  style={
                    landingFooter
                  }
                >
                  <span>
                    ✦
                  </span>

                  Tecnología que acompaña
                  la salud emocional

                  <span>
                    ✦
                  </span>
                </div>
              </motion.div>
            </motion.div>
          )}

          {/* =================================================
              LOGIN
          ================================================= */}
          {view ===
            "login" && (

            <LoginView
              key="login"
              onLoginSuccess={
                u => {
                  setUser(
                    u
                  );

                  setIsAdmin(
                    u?.role ===
                    1
                  );

                  setView(
                    "dashboard"
                  );
                }
              }
              onBack={() =>
                setView(
                  "landing"
                )
              }
            />
          )}

          {/* =================================================
              DASHBOARD
          ================================================= */}
          {view ===
            "dashboard" && (

            <Dashboard
              key="dashboard"
              onNavigate={
                setView
              }
            />
          )}

        {/* =================================================
        ADMINISTRACIÓN COMERCIAL MASTER
        ================================================= */}

        {view ===
        "adminComercial" &&
        user?.role === 1 &&
        user?.tipo_admin ===
        "master" && (

        <AdminComercial
        key="adminComercial"
         onBack={() =>
        setView(
        "dashboard"
        )
      }
      />

    )}

          {/* =================================================
              PRUEBAS
          ================================================= */}
          {view ===
            "pruebas" && (

            <PruebasView
              key="pruebas"
              idPaciente={
                paciente?.id_paciente
              }
              token={
                user?.token ||
                getToken()
              }
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {/* =================================================
              FACE SCANNER
          ================================================= */}
          {view ===
            "facescanner" && (

            <FaceScanner
              key="facescanner"
              pacienteId={
                paciente?.id_paciente
              }
              pruebaId={
                1
              }
              onFinish={() =>
                setView(
                  "reporte"
                )
              }
            />
          )}

          {/* =================================================
              PSICÓLOGOS
          ================================================= */}
          {view ===
            "psychologistView" &&
            isAdmin && (

            <PsychologistView
              key="psychologistView"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {/* =================================================
              REPORTE
          ================================================= */}
          {view ===
            "reporte" && (

            <div
              key="reporte"
              style={{
                textAlign:
                  "center"
              }}
            >
              <ReportViewer
                reporte={
                  reporteFinal
                }
                pacienteId={
                  paciente?.id_paciente
                }
                iaInsights={
                  "Aquí se mostraría el análisis de la IA"
                }
              />

              <div
                style={{
                  marginTop:
                    20,
                  display:
                    "flex",
                  gap:
                    15,
                  justifyContent:
                    "center"
                }}
              >
                <button
                  onClick={() => {
                    resetEvaluacion();

                    setView(
                      "facescanner"
                    );
                  }}
                  style={{
                    ...buttonPrimary,
                    backgroundColor:
                      "#4FC3F7"
                  }}
                >
                  🔁 Reiniciar evaluación
                </button>

                <button
                  onClick={() => {
                    resetEvaluacion();

                    setView(
                      "dashboard"
                    );
                  }}
                  style={{
                    ...buttonPrimary,
                    backgroundColor:
                      "#81C784"
                  }}
                >
                  ⬅️ Volver al Dashboard
                </button>
              </div>
            </div>
          )}

          {/* =================================================
              PACIENTES
          ================================================= */}
          {view ===
            "pacientes" && (

            <Pacientes
              key="pacientes"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {view ===
            "registrarPaciente" && (

            <RegistrarPaciente
              key="registrarPaciente"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {/* =================================================
              CAMBIAR PASSWORD
          ================================================= */}
          {view ===
            "cambiarPassword" && (

            <ChangePasswordView
              key="cambiarPassword"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {/* =================================================
              CITAS
          ================================================= */}
          {view ===
            "citas" && (

            <CalendarView
              key="citas"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {/* =================================================
              RESULTADOS
          ================================================= */}
          {view ===
            "resultadosPaciente" && (

            <ResultadosPaciente
              key="resultadosPaciente"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {/* =================================================
              ADMIN
          ================================================= */}
          {view ===
            "registerPsychologist" &&
            isAdmin && (

            <RegisterPsychologist
              key="registerPsychologist"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {view ===
            "registerAdmin" &&
            user?.role ===
              1 &&
            user?.tipo_admin ===
              "master" && (

            <RegisterAdmin
              key="registerAdmin"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {/* =================================================
              RH
          ================================================= */}
          {view ===
            "registerUsuarioRH" && (

            <RegisterUsuarioRH
              key="registerUsuarioRH"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {view ===
            "usuariosRH" && (

            <UsuariosRH
              key="usuariosRH"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {view ===
            "citasRH" && (
            <CitasRH
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {/* =================================================
              EDUCATIVO
          ================================================= */}
          {view ===
            "registerUsuarioEducativo" && (

            <RegisterUsuarioEducativo
              key="registerUsuarioEducativo"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {view ===
            "usuariosEducativo" && (

            <UsuariosEducativo
              key="usuariosEducativo"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {/* =================================================
              INDEPENDIENTES
          ================================================= */}
          {view ===
            "registerUsuarioIndependiente" && (

            <RegisterUsuarioIndependiente
              key="registerUsuarioIndependiente"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}

          {view ===
            "usuariosIndependiente" && (

            <UsuariosIndependiente
              key="usuariosIndependiente"
              onBack={() =>
                setView(
                  "dashboard"
                )
              }
            />
          )}
          {/* =================================================
              RH - CAPACITACIÓN Y DESARROLLO
          ================================================= */}
          {view === "capacitacionRH" && (
            <CapacitacionRH
              key="capacitacionRH"
              onNavigate={(vista) => {
                if (
                  vista === "asignacionesCapacitacion" ||
                  vista === "resultadosCapacitacion"
                ) {
                  return;
                }
                setView(vista);
              }}
              onBack={() => setView("dashboard")}
            />
          )}

          {view === "necesidadesCapacitacion" && (
            <NecesidadesCapacitacion
              key="necesidadesCapacitacion"
              onBack={() => setView("capacitacionRH")}
            />
          )}

          {view === "evaluacionDirectivos" && (
            <EvaluacionDirectivos
              key="evaluacionDirectivos"
              onBack={() => setView("capacitacionRH")}
            />
          )}

          {view === "catalogoCapacitacion" && (
            <CatalogoCapacitacion
              key="catalogoCapacitacion"
              onBack={() => setView("capacitacionRH")}
            />
          )}

          {view === "dinamicasCapacitacion" && (
            <DinamicasCapacitacion
              key="dinamicasCapacitacion"
              onBack={() => setView("capacitacionRH")}
            />
          )}

        </AnimatePresence>
      </div>
    );

  // ==================================================
  // LEGACY SHELL
  // ==================================================

  function LegacyShell() {

    const publicView =
      view === "landing" ||
      view === "login";

    return publicView
      ? (
        <LegacyContent />
      )
      : (
        <MainLayout
          onNavigate={
            setView
          }
        >
          <LegacyContent />
        </MainLayout>
      );
  }

  // ==================================================
  // ROUTER
  // ==================================================

  return (
    <Router>
      <Routes>

        {/* =================================================
            MIRRORSOUL - SITIO PÚBLICO
        ================================================= */}

        <Route
          path="/"
          element={
            <InicioMirrorSoul />
          }
        />

        <Route
          path="/planes"
          element={
            <PlanesMirrorSoul />
          }
        />

        <Route
          path="/registro-plan"
          element={
            <RegistroPlan />
          }
        />

        <Route
          path="/checkout"
          element={
            <CheckoutMirrorSoul />
          }
        />
        
        <Route
        path="/pago-exitoso"
        element={<PagoExitoso />}
        />
        <Route 
        path="/recarga-ia-resultado" 
        element={<RecargaIAResultado/>} 
        />

        <Route
          path="/servicios"
          element={
            <ServiciosMirrorSoul />
          }
        />

        <Route
          path="/contacto"
          element={
            <ContactoMirrorSoul />
          }
        />

        {/* =================================================
            LOGIN DEL SISTEMA
        ================================================= */}

        <Route
          path="/login"
          element={
            <LoginSistemaRoute
              setUser={
                setUser
              }
              setIsAdmin={
                setIsAdmin
              }
              setView={
                setView
              }
            />
          }
        />

        {/* =================================================
            SISTEMA / DASHBOARD
        ================================================= */}

        <Route
          path="/sistema"
          element={
            <LegacyShell />
          }
        />

      <Route
       path="/mi-perfil-profesional"
       element={
      <PerfilProfesionalPsicologo />
      }
      />

      {/* =================================================
          CANALIZACIONES RECIBIDAS DEL PSICÓLOGO
      ================================================= */}

      <Route
        path="/mis-canalizaciones"
        element={
          <MisCanalizacionesPsicologo />
        }
      />

    {/* =================================================
        PRUEBAS CLÍNICAS PÚBLICAS
    ================================================= */}
        <Route
          path="/prueba/:idHabilitacion"
          element={
            <ResponderPrueba />
          }
        />

        <Route
          path="/responder-prueba/:id_habilitacion"
          element={
            <ResponderPrueba />
          }
        />

        {/* =================================================
            PRUEBAS RH PÚBLICAS
        ================================================= */}
        <Route
          path="/prueba-rh/:token"
          element={
            <ResponderPruebaRH />
          }
        />

        {/* =================================================
            EVALUACIÓN EMPLEADO PÚBLICA
        ================================================= */}
        <Route
          path="/evaluacion-empleado/:token"
          element={
            <ResponderEvaluacionEmpleado />
          }
        />

        {/* =================================================
            NOM-035 PÚBLICA
        ================================================= */}
        <Route
          path="/nom035/:token"
          element={
            <ResponderNom035 />
          }
        />
        
        {/* =================================================
            VERIFICACIÓN PÚBLICA DE CONSTANCIAS (QR)
        ================================================= */}
        <Route
          path="/verificar-constancia/:token"
          element={
            <VerificarConstancia />
          }
        />
        
        {/* =================================================
            CANALIZACION
        ================================================= */}
        
       <Route
        path="/empleado/:idEmpleado/canalizacion"
        element={<CanalizacionEmpleado />}
        />

       <Route
       path="/canalizacion/:token"
       element={
       <CanalizacionPublica />
       }
       />

        {/* =================================================
            VIDEOLLAMADAS CLÍNICAS
        ================================================= */}
        <Route
          path="/videollamada-paciente/:sala"
          element={
            <VideollamadaPaciente />
          }
        />

        <Route
          path="/SalaVideollamada/nueva/:idPaciente"
          element={
            <SalaVideollamada />
          }
        />

        <Route
          path="/SalaVideollamada/:sala"
          element={
            <SalaVideollamada />
          }
        />

        {/* =================================================
            VIDEOLLAMADAS RH
        ================================================= */}
        <Route
          path="/videollamada-rh/:sala"
          element={
            <VideollamadaProspectoRH />
          }
        />

        <Route
          path="/SalaVideollamadaRH/:sala"
          element={
            <SalaVideollamadaRH />
          }
        />

        {/* =================================================
            PACIENTES
        ================================================= */}
        <Route
          path="/paciente/:idPaciente"
          element={
            <PacienteDetalleRoute
              setView={
                setView
              }
            />
          }
        />

        <Route
          path="/paciente/:idPaciente/pruebas"
          element={
            <PruebasPacienteRoute
              setView={
                setView
              }
            />
          }
        />

        <Route
          path="/paciente/:idPaciente/sesion/:idSesion/pruebas"
          element={
            <PruebasSesionRoute
              setView={
                setView
              }
            />
          }
        />

        <Route
          path="/paciente/:idPaciente/reportes-ia"
          element={
            <ReportesPacienteRoute
              setView={
                setView
              }
            />
          }
        />

        <Route
          path="/paciente/:idPaciente/sesion/:idSesion/preanalisis"
          element={
            <PreanalisisSesionRoute
              setView={
                setView
              }
            />
          }
        />

        <Route
          path="/paciente/:idPaciente/sesion/:idSesion/cierre"
          element={
            <SeguimientoView />
          }
        />

        <Route
          path="/paciente/:idPaciente/videollamada"
          element={
            <VideollamadaPacienteRoute
              setView={
                setView
              }
            />
          }
        />

        <Route
          path="/paciente/:idPaciente/historial"
          element={
            <HistorialInicialView />
          }
        />

        <Route
          path="/paciente/:idPaciente/seguimiento"
          element={
            <SeguimientoView />
          }
        />

        <Route
          path="/paciente/:idPaciente/resultados"
          element={
            <ResultadosPruebasView />
          }
        />

        <Route
          path="/paciente/:idPaciente/sesiones"
          element={
            <SesionesView />
          }
        />

        {/* =================================================
            CITAS
        ================================================= */}
        <Route
          path="/citas"
          element={
            <CitasRoute
              setView={
                setView
              }
            />
          }
        />

        {/* =================================================
            RH - USUARIOS
        ================================================= */}
        <Route
          path="/rh/usuarios"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <UsuariosRH />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/rh/registrar-usuario"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <RegisterUsuarioRH />
            </SystemRouteLayout>
          }
        />
        
{/* =================================================
           TRANSFERENCIA
  ================================================= */}

        <Route
       path="/transferencias"
       element={<Transferencias />}
        />

        {/* =================================================
            RH - PROSPECTOS
        ================================================= */}
        <Route
          path="/prospectos"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <ProspectosRH />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/registrar-prospecto"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <RegistrarProspecto />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/prospecto/:idProspecto"
          element={
            <DetalleProspecto />
          }
        />

        <Route
          path="/prospecto/:idProspecto/seguimiento"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <SeguimientoProspecto />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/prospecto/:idProspecto/entrevistas"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <EntrevistasProspecto />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/prospecto/:idProspecto/pruebas"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <PruebasProspecto />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/prospecto/:idProspecto/documentos"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <DocumentosProspecto />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/prospecto/:idProspecto/observaciones"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <ObservacionesProspecto />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/prospecto/:idProspecto/reporte-ia"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <ReporteIAProspecto />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/prospecto/:idProspecto/expediente-seleccion"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <ExpedienteSeleccionProspecto />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/prospecto/:idProspecto/decision"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <DecisionProspecto />
            </SystemRouteLayout>
          }
        />

        {/* =================================================
            RH - EMPLEADOS
        ================================================= */}
        <Route
          path="/empleados"
          element={
            <EmpleadosRHRoute
              setView={
                setView
              }
            />
          }
        />

        <Route
          path="/empleado/:idEmpleado"
          element={
            <EmpleadoDetalle />
          }
        />

        <Route
          path="/empleado/:idEmpleado/seguimiento"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <SeguimientoEmpleado />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/empleado/:idEmpleado/evaluaciones"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <EvaluacionesEmpleado />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/empleado/:idEmpleado/bienestar"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <BienestarEmpleado />
            </SystemRouteLayout>
          }
        />

        {/* =================================================
            NOM-035
        ================================================= */}
        <Route
          path="/empleado/:idEmpleado/nom035"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <Nom035Empleado />
            </SystemRouteLayout>
          }
        />

        {/* =================================================
            EDUCATIVO
        ================================================= */}
        <Route
          path="/educativo/usuarios"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <UsuariosEducativo />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/educativo/registrar-usuario"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <RegisterUsuarioEducativo />
            </SystemRouteLayout>
          }
        />

        {/* =================================================
            INDEPENDIENTE
        ================================================= */}
        <Route
          path="/independiente/usuarios"
          element={
            <SystemRouteLayout
              setView={
                setView
              }
            >
              <UsuariosIndependiente />
            </SystemRouteLayout>
          }
        />

        <Route
          path="/independiente/registro"
          element={
            <RegisterUsuarioIndependiente />
          }
        />

        <Route
          path="/independiente/checkout"
          element={
            <CheckoutIndependiente />
          }
        />

       <Route
      path="/crear-password"
      element={<CrearPassword />}
      />

        {/* =================================================
            RESTO / SISTEMA LEGACY
        ================================================= */}
        <Route
          path="*"
          element={
            <LegacyShell />
          }
        />

      </Routes>
    </Router>
  );
};

// ==================================================
// ESTILOS
// ==================================================

const reportesPage = { maxWidth: "1100px", margin: "0 auto", padding: "30px 20px" };
const videollamadaPage = { maxWidth: "1100px", margin: "0 auto", padding: "30px 20px" };

const placeholderPage = {
  maxWidth: "850px", margin: "40px auto", padding: "40px",
  background: "#fff", borderRadius: "18px",
  boxShadow: "0 8px 24px rgba(40,80,140,.08)",
  textAlign: "center", fontFamily: "'Segoe UI',Arial,sans-serif",
  color: "#1A2B4B"
};

const backFromToolButton = {
  marginTop: 20, padding: "12px 22px", border: "none",
  borderRadius: 10, background: "linear-gradient(135deg,#64B5F6,#1976D2)",
  color: "#fff", fontWeight: 700, cursor: "pointer", fontSize: 15
};

const buttonPrimary = {
  padding: "14px 32px", borderRadius: 30,
  background: "linear-gradient(90deg,#64B5F6,#1E88E5)",
  color: "#fff", border: "none", cursor: "pointer",
  fontWeight: 600, fontSize: 18,
  boxShadow: "0 6px 14px rgba(30,136,229,.4)",
  transition: "transform .2s ease,box-shadow .2s ease"
};

const landingContainer = {
  position: "relative", minHeight: "100vh", width: "100%",
  display: "flex", alignItems: "center", justifyContent: "center",
  overflow: "hidden",
  background: "radial-gradient(circle at center,#F8FCFF 0%,#EAF4FF 45%,#DCEEFF 100%)",
  fontFamily: "'Segoe UI',sans-serif"
};

const landingCard = {
  position: "relative", zIndex: 5, width: "min(680px,90%)",
  textAlign: "center", padding: "40px 35px", borderRadius: 30,
  background: "rgba(255,255,255,.62)",
  border: "1px solid rgba(255,255,255,.8)",
  boxShadow: "0 25px 70px rgba(40,100,170,.14)",
  backdropFilter: "blur(12px)"
};

const landingLogoContainer = {
  width: 300, height: 150, margin: "0 auto 18px",
  display: "flex", alignItems: "center", justifyContent: "center",
  borderRadius: 22,
  background: "linear-gradient(145deg,rgba(255,255,255,.98),rgba(225,240,255,.90))",
  boxShadow: "0 15px 40px rgba(55,125,190,.18)",
  backdropFilter: "blur(8px)", overflow: "hidden"
};

const landingLogo = {
  width: 280, height: 135, objectFit: "contain", display: "block",
  filter: "drop-shadow(0 8px 15px rgba(40,100,160,.20))"
};

const landingTitle = {
  margin: "8px 0 0", fontSize: 48, fontWeight: 800,
  letterSpacing: "-1.5px", color: "#173B68"
};

const landingTitleAccent = { color: "#4A90E2" };

const landingSlogan = {
  margin: "18px 0 0", fontSize: 28, lineHeight: 1.3,
  fontWeight: 700, color: "#263B5A"
};

const landingDescription = {
  maxWidth: 560, margin: "18px auto 0", fontSize: 16,
  lineHeight: 1.7, color: "#526579"
};

const landingButton = {
  marginTop: 30, padding: "14px 26px", display: "inline-flex",
  alignItems: "center", justifyContent: "center", gap: 12,
  border: "none", borderRadius: 30,
  background: "linear-gradient(135deg,#64B5F6,#1976D2)",
  color: "#fff", fontSize: 16, fontWeight: 700, cursor: "pointer",
  boxShadow: "0 8px 22px rgba(30,136,229,.30)",
  transition: "all .25s ease"
};

const landingFooter = {
  marginTop: 28, display: "flex", justifyContent: "center",
  alignItems: "center", gap: 10, fontSize: 12,
  color: "#78909C", letterSpacing: ".3px"
};

const emotion = {
  position: "absolute", zIndex: 2, width: 65, height: 65,
  display: "flex", alignItems: "center", justifyContent: "center",
  borderRadius: "50%", background: "rgba(255,255,255,.65)",
  border: "1px solid rgba(255,255,255,.9)",
  boxShadow: "0 12px 30px rgba(60,120,180,.12)",
  backdropFilter: "blur(8px)", fontSize: 32
};

const emotionSmall = {
  position: "absolute", zIndex: 1, width: 48, height: 48,
  display: "flex", alignItems: "center", justifyContent: "center",
  borderRadius: "50%", background: "rgba(255,255,255,.45)",
  boxShadow: "0 8px 20px rgba(60,120,180,.10)",
  fontSize: 24
};

const glowOne = {
  position: "absolute", width: 400, height: 400, borderRadius: "50%",
  background: "rgba(100,181,246,.16)", filter: "blur(70px)",
  top: -180, left: -120
};

const glowTwo = {
  position: "absolute", width: 350, height: 350, borderRadius: "50%",
  background: "rgba(129,199,132,.12)", filter: "blur(70px)",
  bottom: -150, right: -100
};

export default MainApp;