// ============================================================
// src/views/EvaluacionDirectivos.jsx
// ============================================================
//
// MIRRORSOUL - RH
// EVALUACIÓN DE DIRECTIVOS
//
// Permite:
// - Seleccionar empleado / directivo
// - Evaluar 10 competencias
// - Calcular promedio automático
// - Detectar áreas de oportunidad
// - Guardar evaluación
// - Generar necesidades de capacitación
// - Consultar historial
//
// ============================================================

import React, {
  useEffect,
  useMemo,
  useState
} from "react";

import {
  getToken
} from "../services/AuthService";


// ============================================================
// API
// ============================================================

const API_URL =
  import.meta.env.VITE_API_URL ||
  `http://${window.location.hostname}:5000`;


// ============================================================
// COMPETENCIAS
// ============================================================

const COMPETENCIAS = [

  {
    campo:
      "liderazgo",

    nombre:
      "Liderazgo",

    descripcion:
      "Capacidad para orientar, influir y movilizar al equipo."
  },

  {
    campo:
      "comunicacion",

    nombre:
      "Comunicación",

    descripcion:
      "Claridad, escucha activa y transmisión adecuada de información."
  },

  {
    campo:
      "toma_decisiones",

    nombre:
      "Toma de decisiones",

    descripcion:
      "Capacidad para analizar escenarios y elegir acciones oportunas."
  },

  {
    campo:
      "manejo_conflictos",

    nombre:
      "Manejo de conflictos",

    descripcion:
      "Habilidad para prevenir, mediar y resolver desacuerdos."
  },

  {
    campo:
      "delegacion",

    nombre:
      "Delegación",

    descripcion:
      "Capacidad para distribuir responsabilidades y dar seguimiento."
  },

  {
    campo:
      "planeacion",

    nombre:
      "Planeación",

    descripcion:
      "Organización de objetivos, recursos, tiempos y prioridades."
  },

  {
    campo:
      "trabajo_equipo",

    nombre:
      "Trabajo en equipo",

    descripcion:
      "Colaboración, coordinación e integración con otras personas."
  },

  {
    campo:
      "gestion_personal",

    nombre:
      "Gestión del personal",

    descripcion:
      "Dirección, seguimiento y desarrollo de las personas a su cargo."
  },

  {
    campo:
      "inteligencia_emocional",

    nombre:
      "Inteligencia emocional",

    descripcion:
      "Manejo emocional propio y comprensión de las emociones del equipo."
  },

  {
    campo:
      "cumplimiento_objetivos",

    nombre:
      "Cumplimiento de objetivos",

    descripcion:
      "Orientación a resultados y seguimiento de metas."
  }

];


// ============================================================
// FECHA / FORMULARIO
// ============================================================

const fechaHoy =
  () =>
    new Date()
      .toISOString()
      .slice(
        0,
        10
      );


const formularioInicial = {

  id_empleado:
    "",

  periodo:
    "Primer semestre",

  anio:
    new Date()
      .getFullYear(),

  fecha_evaluacion:
    fechaHoy(),

  liderazgo:
    70,

  comunicacion:
    70,

  toma_decisiones:
    70,

  manejo_conflictos:
    70,

  delegacion:
    70,

  planeacion:
    70,

  trabajo_equipo:
    70,

  gestion_personal:
    70,

  inteligencia_emocional:
    70,

  cumplimiento_objetivos:
    70,

  fortalezas:
    "",

  areas_oportunidad:
    "",

  observaciones:
    ""

};


// ============================================================
// CLASIFICACIÓN
// ============================================================

function obtenerNivel(
  promedio
) {

  if (
    promedio < 50
  ) {

    return {

      clave:
        "critico",

      texto:
        "Crítico"

    };

  }


  if (
    promedio < 70
  ) {

    return {

      clave:
        "requiere_mejora",

      texto:
        "Requiere mejora"

    };

  }


  if (
    promedio < 80
  ) {

    return {

      clave:
        "adecuado",

      texto:
        "Adecuado"

    };

  }


  if (
    promedio < 90
  ) {

    return {

      clave:
        "bueno",

      texto:
        "Bueno"

    };

  }


  return {

    clave:
      "excelente",

    texto:
      "Excelente"

  };

}


// ============================================================
// COMPONENTE
// ============================================================

export default function EvaluacionDirectivos({
  onBack
}) {

  const [
    empleados,
    setEmpleados
  ] =
    useState(
      []
    );


  const [
    evaluaciones,
    setEvaluaciones
  ] =
    useState(
      []
    );


  const [
    formulario,
    setFormulario
  ] =
    useState(
      formularioInicial
    );


  const [
    cargando,
    setCargando
  ] =
    useState(
      true
    );


  const [
    guardando,
    setGuardando
  ] =
    useState(
      false
    );


  const [
    mensaje,
    setMensaje
  ] =
    useState(
      ""
    );


  const [
    error,
    setError
  ] =
    useState(
      ""
    );


  const [
    generandoId,
    setGenerandoId
  ] =
    useState(
      null
    );


  // ==========================================================
  // HEADERS
  // ==========================================================

  const headers =
    () => {

      const token =
        getToken();


      return {

        "Content-Type":
          "application/json",

        Authorization:
          `Bearer ${token}`

      };

    };


  // ==========================================================
  // CARGAR EMPLEADOS
  // ==========================================================

  const cargarEmpleados =
    async () => {

      try {

        const response =
          await fetch(
            `${API_URL}/api/empleados`,
            {

              headers:
                headers()

            }
          );


        const data =
          await response.json();


        if (
          !response.ok
        ) {

          throw new Error(
            data?.message ||
            "No fue posible cargar los empleados."
          );

        }


        const lista =
          Array.isArray(
            data
          )
            ? data
            : Array.isArray(
                data?.empleados
              )
              ? data.empleados
              : Array.isArray(
                  data?.data
                )
                ? data.data
                : [];


        setEmpleados(
          lista
        );


      } catch (
        err
      ) {

        console.error(
          "❌ Error empleados:",
          err
        );


        setError(
          err.message
        );

      }

    };


  // ==========================================================
  // CARGAR EVALUACIONES
  // ==========================================================

  const cargarEvaluaciones =
    async () => {

      try {

        const response =
          await fetch(
            `${API_URL}/api/evaluacion-directivos`,
            {

              headers:
                headers()

            }
          );


        const data =
          await response.json();


        if (
          !response.ok ||
          !data?.success
        ) {

          throw new Error(
            data?.message ||
            "No fue posible cargar las evaluaciones."
          );

        }


        setEvaluaciones(
          Array.isArray(
            data?.evaluaciones
          )
            ? data.evaluaciones
            : []
        );


      } catch (
        err
      ) {

        console.error(
          "❌ Error evaluaciones directivos:",
          err
        );


        setError(
          err.message
        );

      }

    };


  // ==========================================================
  // CARGA INICIAL
  // ==========================================================

  useEffect(
    () => {

      const cargar =
        async () => {

          try {

            setCargando(
              true
            );

            setError(
              ""
            );


            await Promise.all([

              cargarEmpleados(),

              cargarEvaluaciones()

            ]);


          } finally {

            setCargando(
              false
            );

          }

        };


      cargar();

    },
    []
  );


  // ==========================================================
  // CAMBIO CAMPO
  // ==========================================================

  const cambiarCampo =
    (
      campo,
      valor
    ) => {

      setFormulario(
        anterior => ({

          ...anterior,

          [campo]:
            valor

        })
      );

    };


  // ==========================================================
  // PROMEDIO
  // ==========================================================

  const promedio =
    useMemo(
      () => {

        const valores =
          COMPETENCIAS.map(
            item =>
              Number(
                formulario[
                  item.campo
                ] ||
                0
              )
          );


        const total =
          valores.reduce(
            (
              suma,
              valor
            ) =>
              suma +
              valor,
            0
          );


        return Number(
          (
            total /
            COMPETENCIAS.length
          ).toFixed(
            2
          )
        );

      },
      [
        formulario
      ]
    );


  const nivel =
    obtenerNivel(
      promedio
    );


  // ==========================================================
  // ÁREAS DETECTADAS
  // ==========================================================

  const areasDetectadas =
    useMemo(
      () => {

        return COMPETENCIAS
          .map(
            competencia => ({

              ...competencia,

              valor:
                Number(
                  formulario[
                    competencia.campo
                  ] ||
                  0
                )

            })
          )
          .filter(
            item =>
              item.valor <
              70
          );

      },
      [
        formulario
      ]
    );


  // ==========================================================
  // NOMBRE EMPLEADO
  // ==========================================================

  const nombreEmpleado =
    id => {

      const empleado =
        empleados.find(
          item =>
            Number(
              item.id_empleado
            ) ===
            Number(
              id
            )
        );


      return (
        empleado?.nombre ||
        empleado?.nombre_completo ||
        empleado?.nombre_empleado ||
        empleado?.prospecto_nombre ||
        empleado?.nombre_prospecto ||
        `Empleado #${id}`
      );

    };


  // ==========================================================
  // GUARDAR
  // ==========================================================

  const guardarEvaluacion =
    async e => {

      e.preventDefault();


      try {

        setGuardando(
          true
        );

        setMensaje(
          ""
        );

        setError(
          ""
        );


        if (
          !formulario
            .id_empleado
        ) {

          throw new Error(
            "Selecciona un directivo o empleado."
          );

        }


        const response =
          await fetch(
            `${API_URL}/api/evaluacion-directivos`,
            {

              method:
                "POST",

              headers:
                headers(),

              body:
                JSON.stringify({

                  ...formulario,

                  id_empleado:
                    Number(
                      formulario
                        .id_empleado
                    ),

                  anio:
                    Number(
                      formulario
                        .anio
                    )

                })

            }
          );


        const data =
          await response.json();


        if (
          !response.ok ||
          !data?.success
        ) {

          throw new Error(
            data?.message ||
            "No fue posible guardar la evaluación."
          );

        }


        const resultado =
          data?.resultado;


        setMensaje(
          `✅ Evaluación registrada. Resultado general: ${
            resultado
              ?.calificacion_general ??
            promedio
          }/100.`
        );


        setFormulario(
          formularioInicial
        );


        await cargarEvaluaciones();


      } catch (
        err
      ) {

        console.error(
          "❌ Error guardando evaluación:",
          err
        );


        setError(
          err.message ||
          "No fue posible guardar."
        );


      } finally {

        setGuardando(
          false
        );

      }

    };


  // ==========================================================
  // GENERAR NECESIDADES
  // ==========================================================

  const generarNecesidades =
    async idEvaluacion => {

      try {

        setGenerandoId(
          idEvaluacion
        );

        setMensaje(
          ""
        );

        setError(
          ""
        );


        const response =
          await fetch(
            `${API_URL}/api/evaluacion-directivos/${idEvaluacion}/generar-necesidades`,
            {

              method:
                "POST",

              headers:
                headers()

            }
          );


        const data =
          await response.json();


        if (
          !response.ok
        ) {

          throw new Error(
            data?.message ||
            "No fue posible generar las necesidades."
          );

        }


        setMensaje(
          `✅ ${data?.necesidades_generadas || 0} necesidad(es) de capacitación generadas.`
        );


        await cargarEvaluaciones();


      } catch (
        err
      ) {

        console.error(
          "❌ Error generando necesidades:",
          err
        );


        setError(
          err.message
        );


      } finally {

        setGenerandoId(
          null
        );

      }

    };


  // ==========================================================
  // RENDER
  // ==========================================================

  return (

    <div
      style={
        pagina
      }
    >

      {/* ====================================================
          ENCABEZADO
      ==================================================== */}

      <div
        style={
          encabezado
        }
      >

        <div>

          <div
            style={
              etiquetaSuperior
            }
          >
            CAPACITACIÓN Y DESARROLLO
          </div>


          <h1
            style={
              tituloPrincipal
            }
          >

            Evaluación de directivos

          </h1>


          <p
            style={
              descripcionPrincipal
            }
          >

            Evalúa competencias de liderazgo,
            comunicación, gestión y desempeño
            para detectar necesidades de desarrollo.

          </p>

        </div>


        <button
          type="button"
          style={
            botonVolver
          }
          onClick={
            onBack
          }
        >

          ← Volver

        </button>

      </div>


      {/* ====================================================
          MENSAJES
      ==================================================== */}

      {mensaje && (

        <div
          style={
            alertaExito
          }
        >
          {mensaje}
        </div>

      )}


      {error && (

        <div
          style={
            alertaError
          }
        >
          ⚠️ {error}
        </div>

      )}


      {/* ====================================================
          FORMULARIO
      ==================================================== */}

      <form
        onSubmit={
          guardarEvaluacion
        }
        style={
          tarjeta
        }
      >

        <div
          style={
            gridSuperior
          }
        >

          <Campo
            titulo="Directivo / empleado *"
          >

            <select
              style={
                input
              }
              value={
                formulario
                  .id_empleado
              }
              onChange={
                e =>
                  cambiarCampo(
                    "id_empleado",
                    e.target.value
                  )
              }
            >

              <option value="">
                Selecciona una persona
              </option>


              {empleados.map(
                empleado => (

                  <option
                    key={
                      empleado
                        .id_empleado
                    }
                    value={
                      empleado
                        .id_empleado
                    }
                  >

                    {
                      empleado.nombre ||
                      empleado.nombre_completo ||
                      empleado.nombre_empleado ||
                      empleado.prospecto_nombre ||
                      empleado.nombre_prospecto ||
                      `Empleado #${empleado.id_empleado}`
                    }

                  </option>

                )
              )}

            </select>

          </Campo>


          <Campo
            titulo="Periodo"
          >

            <select
              style={
                input
              }
              value={
                formulario.periodo
              }
              onChange={
                e =>
                  cambiarCampo(
                    "periodo",
                    e.target.value
                  )
              }
            >

              <option value="Primer semestre">
                Primer semestre
              </option>

              <option value="Segundo semestre">
                Segundo semestre
              </option>

              <option value="Anual">
                Anual
              </option>

              <option value="Extraordinario">
                Extraordinario
              </option>

            </select>

          </Campo>


          <Campo
            titulo="Año"
          >

            <input
              type="number"
              style={
                input
              }
              value={
                formulario.anio
              }
              onChange={
                e =>
                  cambiarCampo(
                    "anio",
                    e.target.value
                  )
              }
            />

          </Campo>


          <Campo
            titulo="Fecha de evaluación"
          >

            <input
              type="date"
              style={
                input
              }
              value={
                formulario
                  .fecha_evaluacion
              }
              onChange={
                e =>
                  cambiarCampo(
                    "fecha_evaluacion",
                    e.target.value
                  )
              }
            />

          </Campo>

        </div>


        {/* ==================================================
            RESULTADO GENERAL
        ================================================== */}

        <div
          style={
            resultadoGeneral
          }
        >

          <div>

            <div
              style={
                resultadoEtiqueta
              }
            >
              Resultado general
            </div>


            <div
              style={
                resultadoNumero
              }
            >
              {promedio}
              <span
                style={
                  resultadoSobre
                }
              >
                /100
              </span>
            </div>

          </div>


          <div
            style={
              nivelBox
            }
          >

            <div
              style={
                nivelTitulo
              }
            >
              Nivel
            </div>


            <strong>
              {nivel.texto}
            </strong>

          </div>


          <div
            style={
              nivelBox
            }
          >

            <div
              style={
                nivelTitulo
              }
            >
              Áreas por desarrollar
            </div>


            <strong>
              {
                areasDetectadas
                  .length
              }
            </strong>

          </div>

        </div>


        {/* ==================================================
            COMPETENCIAS
        ================================================== */}

        <h2
          style={
            tituloSeccion
          }
        >
          Competencias directivas
        </h2>


        <p
          style={
            textoAyuda
          }
        >
          Califica cada competencia
          de 0 a 100.
        </p>


        <div
          style={
            gridCompetencias
          }
        >

          {COMPETENCIAS.map(
            competencia => {

              const valor =
                Number(
                  formulario[
                    competencia.campo
                  ]
                );


              const baja =
                valor <
                70;


              return (

                <div
                  key={
                    competencia.campo
                  }
                  style={{

                    ...tarjetaCompetencia,

                    ...(baja
                      ? competenciaBaja
                      : {})

                  }}
                >

                  <div
                    style={
                      competenciaHeader
                    }
                  >

                    <div>

                      <div
                        style={
                          competenciaNombre
                        }
                      >
                        {
                          competencia.nombre
                        }
                      </div>


                      <div
                        style={
                          competenciaDescripcion
                        }
                      >
                        {
                          competencia.descripcion
                        }
                      </div>

                    </div>


                    <div
                      style={{

                        ...valorCompetencia,

                        ...(baja
                          ? valorBajo
                          : {})

                      }}
                    >
                      {valor}
                    </div>

                  </div>


                  <input
                    type="range"
                    min="0"
                    max="100"
                    step="1"
                    value={
                      valor
                    }
                    style={
                      slider
                    }
                    onChange={
                      e =>
                        cambiarCampo(
                          competencia.campo,
                          Number(
                            e.target.value
                          )
                        )
                    }
                  />


                  <div
                    style={
                      rangoTexto
                    }
                  >

                    <span>
                      0
                    </span>

                    <span>
                      50
                    </span>

                    <span>
                      100
                    </span>

                  </div>


                  {baja && (

                    <div
                      style={
                        alertaCompetencia
                      }
                    >
                      ⚠ Área de oportunidad
                    </div>

                  )}

                </div>

              );

            }
          )}

        </div>


        {/* ==================================================
            ÁREAS AUTOMÁTICAS
        ================================================== */}

        {areasDetectadas.length >
          0 && (

          <div
            style={
              areasBox
            }
          >

            <div
              style={
                areasTitulo
              }
            >
              ⚠ Competencias que requieren atención
            </div>


            <div
              style={
                chips
              }
            >

              {areasDetectadas.map(
                item => (

                  <span
                    key={
                      item.campo
                    }
                    style={
                      chip
                    }
                  >

                    {item.nombre}
                    {" "}
                    ({item.valor})

                  </span>

                )
              )}

            </div>

          </div>

        )}


        {/* ==================================================
            COMENTARIOS
        ================================================== */}

        <div
          style={
            gridTextos
          }
        >

          <Campo
            titulo="Fortalezas observadas"
          >

            <textarea
              style={
                textarea
              }
              rows="4"
              placeholder="Ej. Buena capacidad de planeación y orientación a resultados..."
              value={
                formulario
                  .fortalezas
              }
              onChange={
                e =>
                  cambiarCampo(
                    "fortalezas",
                    e.target.value
                  )
              }
            />

          </Campo>


          <Campo
            titulo="Áreas de oportunidad adicionales"
          >

            <textarea
              style={
                textarea
              }
              rows="4"
              placeholder="Puedes agregar observaciones adicionales..."
              value={
                formulario
                  .areas_oportunidad
              }
              onChange={
                e =>
                  cambiarCampo(
                    "areas_oportunidad",
                    e.target.value
                  )
              }
            />

          </Campo>

        </div>


        <Campo
          titulo="Observaciones generales"
        >

          <textarea
            style={
              textarea
            }
            rows="4"
            placeholder="Notas generales de la evaluación..."
            value={
              formulario
                .observaciones
            }
            onChange={
              e =>
                cambiarCampo(
                  "observaciones",
                  e.target.value
                )
            }
          />

        </Campo>


        {/* ==================================================
            ACCIONES
        ================================================== */}

        <div
          style={
            acciones
          }
        >

          <button
            type="button"
            style={
              botonSecundario
            }
            onClick={() =>
              setFormulario(
                formularioInicial
              )
            }
          >
            Limpiar
          </button>


          <button
            type="submit"
            style={
              botonGuardar
            }
            disabled={
              guardando
            }
          >

            {
              guardando
                ? "Guardando..."
                : "Guardar evaluación"
            }

          </button>

        </div>

      </form>


      {/* ====================================================
          HISTORIAL
      ==================================================== */}

      <div
        style={
          tarjeta
        }
      >

        <h2
          style={
            tituloSeccion
          }
        >
          Historial de evaluaciones
        </h2>


        {cargando ? (

          <div
            style={
              estadoVacio
            }
          >
            ⏳ Cargando evaluaciones...
          </div>

        ) : evaluaciones.length ===
            0 ? (

          <div
            style={
              estadoVacio
            }
          >

            <div
              style={
                vacioIcono
              }
            >
              👔
            </div>

            <strong>
              No hay evaluaciones registradas.
            </strong>

          </div>

        ) : (

          <div
            style={
              listado
            }
          >

            {evaluaciones.map(
              evaluacion => {

                const nivelEvaluacion =
                  obtenerNivel(
                    Number(
                      evaluacion
                        .calificacion_general ||
                      0
                    )
                  );


                return (

                  <div
                    key={
                      evaluacion
                        .id_evaluacion_directivo
                    }
                    style={
                      tarjetaHistorial
                    }
                  >

                    <div
                      style={
                        historialHeader
                      }
                    >

                      <div>

                        <div
                          style={
                            historialNombre
                          }
                        >
                          👤 {
                            nombreEmpleado(
                              evaluacion
                                .id_empleado
                            )
                          }
                        </div>


                        <div
                          style={
                            historialFecha
                          }
                        >

                          {
                            evaluacion.periodo
                          }
                          {" · "}
                          {
                            evaluacion.anio
                          }

                        </div>

                      </div>


                      <div
                        style={
                          scoreHistorial
                        }
                      >

                        {
                          Number(
                            evaluacion
                              .calificacion_general ||
                            0
                          )
                        }

                        <span>
                          /100
                        </span>

                      </div>

                    </div>


                    <div
                      style={
                        historialDatos
                      }
                    >

                      <Dato
                        titulo="Nivel"
                        valor={
                          nivelEvaluacion
                            .texto
                        }
                      />


                      <Dato
                        titulo="Capacitación"
                        valor={
                          Number(
                            evaluacion
                              .requiere_capacitacion
                          ) ===
                          1
                            ? "Requerida"
                            : "No requerida"
                        }
                      />


                      <Dato
                        titulo="Necesidades"
                        valor={
                          Number(
                            evaluacion
                              .necesidad_generada
                          ) ===
                          1
                            ? "Generadas"
                            : "Pendientes"
                        }
                      />

                    </div>


                    {Number(
                      evaluacion
                        .requiere_capacitacion
                    ) ===
                      1 &&
                      Number(
                        evaluacion
                          .necesidad_generada
                      ) !==
                        1 && (

                      <button
                        type="button"
                        style={
                          botonGenerar
                        }
                        disabled={
                          generandoId ===
                          evaluacion
                            .id_evaluacion_directivo
                        }
                        onClick={() =>
                          generarNecesidades(
                            evaluacion
                              .id_evaluacion_directivo
                          )
                        }
                      >

                        {
                          generandoId ===
                          evaluacion
                            .id_evaluacion_directivo
                            ? "Generando..."
                            : "🎯 Generar necesidades de capacitación"
                        }

                      </button>

                    )}


                    {Number(
                      evaluacion
                        .necesidad_generada
                    ) ===
                      1 && (

                      <div
                        style={
                          necesidadesGeneradas
                        }
                      >
                        ✅ Necesidades de capacitación generadas
                      </div>

                    )}

                  </div>

                );

              }
            )}

          </div>

        )}

      </div>

    </div>

  );

}


// ============================================================
// CAMPO
// ============================================================

function Campo({
  titulo,
  children
}) {

  return (

    <label
      style={
        campo
      }
    >

      <span
        style={
          label
        }
      >
        {titulo}
      </span>

      {children}

    </label>

  );

}


// ============================================================
// DATO
// ============================================================

function Dato({
  titulo,
  valor
}) {

  return (

    <div>

      <div
        style={
          datoTitulo
        }
      >
        {titulo}
      </div>


      <div
        style={
          datoValor
        }
      >
        {valor}
      </div>

    </div>

  );

}


// ============================================================
// ESTILOS
// ============================================================

const pagina = {

  padding:
    "30px",

  minHeight:
    "100%",

  boxSizing:
    "border-box",

  background:
    "#f5f7fb",

  color:
    "#172554"

};


const encabezado = {

  display:
    "flex",

  justifyContent:
    "space-between",

  alignItems:
    "flex-start",

  gap:
    "20px",

  marginBottom:
    "24px"

};


const etiquetaSuperior = {

  fontSize:
    "12px",

  fontWeight:
    "900",

  letterSpacing:
    "1.2px",

  color:
    "#7c3aed",

  marginBottom:
    "6px"

};


const tituloPrincipal = {

  margin:
    "0 0 7px",

  fontSize:
    "30px",

  fontWeight:
    "900",

  color:
    "#172554"

};


const descripcionPrincipal = {

  margin:
    0,

  color:
    "#64748b",

  fontSize:
    "14px",

  maxWidth:
    "700px",

  lineHeight:
    "1.6"

};


const botonVolver = {

  background:
    "#ffffff",

  border:
    "1px solid #d8deea",

  borderRadius:
    "10px",

  padding:
    "10px 18px",

  fontWeight:
    "800",

  color:
    "#334155",

  cursor:
    "pointer"

};


const tarjeta = {

  background:
    "#ffffff",

  border:
    "1px solid #e1e7f0",

  borderRadius:
    "17px",

  boxShadow:
    "0 7px 20px rgba(15,23,42,.05)",

  padding:
    "24px",

  marginBottom:
    "24px"

};


const gridSuperior = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit,minmax(210px,1fr))",

  gap:
    "15px",

  marginBottom:
    "20px"

};


const campo = {

  display:
    "flex",

  flexDirection:
    "column",

  gap:
    "7px",

  marginBottom:
    "15px"

};


const label = {

  fontSize:
    "12px",

  fontWeight:
    "800",

  color:
    "#475569"

};


const input = {

  width:
    "100%",

  boxSizing:
    "border-box",

  padding:
    "11px 12px",

  border:
    "1px solid #d9e0ea",

  borderRadius:
    "9px",

  background:
    "#ffffff",

  color:
    "#1e293b",

  outline:
    "none",

  fontSize:
    "13px"

};


const textarea = {

  ...input,

  resize:
    "vertical",

  fontFamily:
    "inherit",

  lineHeight:
    "1.5"

};


const resultadoGeneral = {

  display:
    "grid",

  gridTemplateColumns:
    "2fr 1fr 1fr",

  gap:
    "14px",

  padding:
    "18px",

  borderRadius:
    "14px",

  background:
    "#f5f3ff",

  marginBottom:
    "25px"

};


const resultadoEtiqueta = {

  color:
    "#6d28d9",

  fontSize:
    "12px",

  fontWeight:
    "800"

};


const resultadoNumero = {

  marginTop:
    "3px",

  fontSize:
    "33px",

  fontWeight:
    "900",

  color:
    "#4c1d95"

};


const resultadoSobre = {

  fontSize:
    "14px",

  color:
    "#7c6fa4",

  marginLeft:
    "3px"

};


const nivelBox = {

  background:
    "#ffffff",

  borderRadius:
    "10px",

  padding:
    "12px",

  border:
    "1px solid #e6defe"

};


const nivelTitulo = {

  color:
    "#8b7dab",

  fontSize:
    "10px",

  textTransform:
    "uppercase",

  marginBottom:
    "4px"

};


const tituloSeccion = {

  margin:
    "0 0 5px",

  color:
    "#172554",

  fontSize:
    "20px",

  fontWeight:
    "900"

};


const textoAyuda = {

  margin:
    "0 0 18px",

  color:
    "#64748b",

  fontSize:
    "13px"

};


const gridCompetencias = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit,minmax(310px,1fr))",

  gap:
    "14px",

  marginBottom:
    "20px"

};


const tarjetaCompetencia = {

  border:
    "1px solid #e2e8f0",

  borderRadius:
    "13px",

  padding:
    "16px",

  background:
    "#ffffff"

};


const competenciaBaja = {

  border:
    "1px solid #fecaca",

  background:
    "#fffafa"

};


const competenciaHeader = {

  display:
    "flex",

  justifyContent:
    "space-between",

  gap:
    "12px",

  alignItems:
    "flex-start",

  marginBottom:
    "13px"

};


const competenciaNombre = {

  color:
    "#1e293b",

  fontWeight:
    "900",

  fontSize:
    "14px"

};


const competenciaDescripcion = {

  color:
    "#64748b",

  fontSize:
    "11px",

  lineHeight:
    "1.45",

  marginTop:
    "4px",

  maxWidth:
    "390px"

};


const valorCompetencia = {

  minWidth:
    "43px",

  height:
    "35px",

  borderRadius:
    "9px",

  background:
    "#eef2ff",

  color:
    "#4338ca",

  display:
    "flex",

  alignItems:
    "center",

  justifyContent:
    "center",

  fontWeight:
    "900"

};


const valorBajo = {

  background:
    "#ffe4e6",

  color:
    "#be123c"

};


const slider = {

  width:
    "100%",

  cursor:
    "pointer"

};


const rangoTexto = {

  display:
    "flex",

  justifyContent:
    "space-between",

  color:
    "#94a3b8",

  fontSize:
    "9px",

  marginTop:
    "3px"

};


const alertaCompetencia = {

  marginTop:
    "8px",

  color:
    "#be123c",

  fontSize:
    "11px",

  fontWeight:
    "800"

};


const areasBox = {

  padding:
    "15px",

  border:
    "1px solid #fecdd3",

  borderRadius:
    "12px",

  background:
    "#fff1f2",

  marginBottom:
    "20px"

};


const areasTitulo = {

  color:
    "#9f1239",

  fontWeight:
    "900",

  fontSize:
    "13px",

  marginBottom:
    "10px"

};


const chips = {

  display:
    "flex",

  flexWrap:
    "wrap",

  gap:
    "7px"

};


const chip = {

  padding:
    "6px 9px",

  background:
    "#ffffff",

  border:
    "1px solid #fecdd3",

  color:
    "#9f1239",

  borderRadius:
    "999px",

  fontSize:
    "11px",

  fontWeight:
    "700"

};


const gridTextos = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit,minmax(300px,1fr))",

  gap:
    "16px"

};


const acciones = {

  display:
    "flex",

  justifyContent:
    "flex-end",

  gap:
    "10px",

  marginTop:
    "5px"

};


const botonGuardar = {

  border:
    "none",

  borderRadius:
    "10px",

  padding:
    "12px 20px",

  background:
    "linear-gradient(135deg,#7041dc,#935be5)",

  color:
    "#ffffff",

  fontWeight:
    "900",

  cursor:
    "pointer"

};


const botonSecundario = {

  border:
    "1px solid #d5dce7",

  borderRadius:
    "10px",

  padding:
    "12px 20px",

  background:
    "#ffffff",

  color:
    "#475569",

  fontWeight:
    "800",

  cursor:
    "pointer"

};


const alertaExito = {

  marginBottom:
    "16px",

  padding:
    "12px 15px",

  borderRadius:
    "10px",

  background:
    "#ecfdf5",

  border:
    "1px solid #a7f3d0",

  color:
    "#047857",

  fontSize:
    "13px",

  fontWeight:
    "700"

};


const alertaError = {

  marginBottom:
    "16px",

  padding:
    "12px 15px",

  borderRadius:
    "10px",

  background:
    "#fff1f2",

  border:
    "1px solid #fecdd3",

  color:
    "#be123c",

  fontSize:
    "13px",

  fontWeight:
    "700"

};


const estadoVacio = {

  minHeight:
    "150px",

  display:
    "flex",

  flexDirection:
    "column",

  alignItems:
    "center",

  justifyContent:
    "center",

  gap:
    "8px",

  color:
    "#64748b",

  background:
    "#fafbfe",

  border:
    "1px dashed #d7deea",

  borderRadius:
    "12px"

};


const vacioIcono = {

  fontSize:
    "30px"

};


const listado = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit,minmax(320px,1fr))",

  gap:
    "14px",

  marginTop:
    "18px"

};


const tarjetaHistorial = {

  border:
    "1px solid #e3e8f0",

  borderRadius:
    "14px",

  padding:
    "17px",

  background:
    "#ffffff"

};


const historialHeader = {

  display:
    "flex",

  justifyContent:
    "space-between",

  gap:
    "12px",

  alignItems:
    "flex-start"

};


const historialNombre = {

  color:
    "#172554",

  fontWeight:
    "900",

  fontSize:
    "14px"

};


const historialFecha = {

  color:
    "#64748b",

  fontSize:
    "11px",

  marginTop:
    "4px"

};


const scoreHistorial = {

  fontSize:
    "24px",

  fontWeight:
    "900",

  color:
    "#6d28d9"

};


const historialDatos = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(3,1fr)",

  gap:
    "10px",

  background:
    "#f8fafc",

  borderRadius:
    "10px",

  padding:
    "12px",

  marginTop:
    "14px"

};


const datoTitulo = {

  color:
    "#94a3b8",

  fontSize:
    "9px",

  textTransform:
    "uppercase",

  fontWeight:
    "800"

};


const datoValor = {

  color:
    "#334155",

  fontSize:
    "11px",

  fontWeight:
    "700",

  marginTop:
    "3px"

};


const botonGenerar = {

  width:
    "100%",

  marginTop:
    "13px",

  border:
    "none",

  borderRadius:
    "9px",

  padding:
    "10px",

  background:
    "#7c3aed",

  color:
    "#ffffff",

  fontWeight:
    "900",

  cursor:
    "pointer",

  fontSize:
    "12px"

};


const necesidadesGeneradas = {

  marginTop:
    "13px",

  padding:
    "9px",

  borderRadius:
    "9px",

  background:
    "#ecfdf5",

  color:
    "#047857",

  fontSize:
    "11px",

  fontWeight:
    "800",

  textAlign:
    "center"

};