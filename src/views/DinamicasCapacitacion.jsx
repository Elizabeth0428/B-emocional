// ============================================================
// src/views/DinamicasCapacitacion.jsx
// ============================================================
// MIRRORSOUL - RH
// DINÁMICAS DE CAPACITACIÓN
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
// FORMULARIO INICIAL
// ============================================================

const FORMULARIO_INICIAL = {

  nombre:
    "",

  tipo:
    "dinamica",

  categoria:
    "integracion",

  finalidad:
    "integracion",

  competencia_objetivo:
    "",

  objetivo:
    "",

  descripcion:
    "",

  materiales:
    "",

  reflexion_final:
    "",

  dirigido_a:
    "todos",

  participantes_min:
    "",

  participantes_max:
    "",

  modalidad:
    "presencial",

  duracion_minutos:
    30,

  proveedor:
    "",

  instructor:
    "",

  costo:
    0,

  genera_constancia:
    false,

  requiere_evaluacion:
    true,

  forma_parte_plan:
    true,

  requiere_evidencia:
    true,

  activo:
    true

};


// ============================================================
// OPCIONES
// ============================================================

const CATEGORIAS = [

  {
    value:
      "liderazgo",

    label:
      "Liderazgo"
  },

  {
    value:
      "comunicacion",

    label:
      "Comunicación"
  },

  {
    value:
      "trabajo_equipo",

    label:
      "Trabajo en equipo"
  },

  {
    value:
      "manejo_conflictos",

    label:
      "Manejo de conflictos"
  },

  {
    value:
      "inteligencia_emocional",

    label:
      "Inteligencia emocional"
  },

  {
    value:
      "toma_decisiones",

    label:
      "Toma de decisiones"
  },

  {
    value:
      "planeacion",

    label:
      "Planeación"
  },

  {
    value:
      "productividad",

    label:
      "Productividad"
  },

  {
    value:
      "integracion",

    label:
      "Integración"
  },

  {
    value:
      "bienestar",

    label:
      "Bienestar"
  },

  {
    value:
      "otro",

    label:
      "Otro"
  }

];


const FINALIDADES = [

  {
    value:
      "integracion",

    label:
      "Integración"
  },

  {
    value:
      "desarrollo",

    label:
      "Desarrollo"
  },

  {
    value:
      "capacitacion",

    label:
      "Capacitación"
  },

  {
    value:
      "adiestramiento",

    label:
      "Adiestramiento"
  }

];


const DIRIGIDO_A = [

  {
    value:
      "todos",

    label:
      "Todo el personal"
  },

  {
    value:
      "empleados",

    label:
      "Empleados"
  },

  {
    value:
      "supervisores",

    label:
      "Supervisores"
  },

  {
    value:
      "coordinadores",

    label:
      "Coordinadores"
  },

  {
    value:
      "gerentes",

    label:
      "Gerentes"
  },

  {
    value:
      "directivos",

    label:
      "Directivos"
  },

  {
    value:
      "otro",

    label:
      "Otro"
  }

];


const MODALIDADES = [

  {
    value:
      "presencial",

    label:
      "Presencial"
  },

  {
    value:
      "virtual",

    label:
      "Virtual"
  },

  {
    value:
      "hibrida",

    label:
      "Híbrida"
  },

  {
    value:
      "autogestiva",

    label:
      "Autogestiva"
  }

];


// ============================================================
// COMPONENTE
// ============================================================

export default function DinamicasCapacitacion({
  onBack
}) {

  const [
    dinamicas,
    setDinamicas
  ] =
    useState(
      []
    );


  const [
    formulario,
    setFormulario
  ] =
    useState(
      FORMULARIO_INICIAL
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
    busqueda,
    setBusqueda
  ] =
    useState(
      ""
    );


  const [
    filtroCategoria,
    setFiltroCategoria
  ] =
    useState(
      "todas"
    );


  const [
    seccionFormulario,
    setSeccionFormulario
  ] =
    useState(
      true
    );


  // ==========================================================
  // HEADERS
  // ==========================================================

  const obtenerHeaders =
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
  // CARGAR DINÁMICAS
  // ==========================================================

  const cargarDinamicas =
    async () => {

      try {

        setError(
          ""
        );


        const response =
          await fetch(
            `${API_URL}/api/capacitacion/catalogo?tipo=dinamica`,
            {

              headers:
                obtenerHeaders()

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
            "No fue posible cargar las dinámicas."
          );

        }


        const lista =
          Array.isArray(
            data?.catalogo
          )
            ? data.catalogo
            : Array.isArray(
                data?.capacitaciones
              )
              ? data.capacitaciones
              : [];


        setDinamicas(
          lista.filter(
            item =>
              String(
                item.tipo ||
                ""
              )
                .trim()
                .toLowerCase() ===
              "dinamica"
          )
        );


      } catch (
        err
      ) {

        console.error(
          "❌ Error cargando dinámicas:",
          err
        );


        setError(
          err.message ||
          "No fue posible cargar las dinámicas."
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


            await cargarDinamicas();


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
  // CAMBIAR CAMPO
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
  // GUARDAR
  // ==========================================================

  const guardarDinamica =
    async evento => {

      evento.preventDefault();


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
          !formulario.nombre.trim()
        ) {

          throw new Error(
            "Escribe el nombre de la dinámica."
          );

        }


        if (
          !formulario.objetivo.trim()
        ) {

          throw new Error(
            "Escribe el objetivo de la dinámica."
          );

        }


        if (
          !formulario.descripcion.trim()
        ) {

          throw new Error(
            "Escribe las instrucciones o desarrollo de la dinámica."
          );

        }


        if (
          Number(
            formulario.participantes_min
          ) >
          Number(
            formulario.participantes_max
          ) &&
          formulario.participantes_max !==
            ""
        ) {

          throw new Error(
            "El mínimo de participantes no puede ser mayor que el máximo."
          );

        }


        const payload = {

          ...formulario,

          tipo:
            "dinamica",

          duracion_minutos:
            Number(
              formulario.duracion_minutos
            ) ||
            0,

          participantes_min:
            formulario.participantes_min ===
            ""
              ? null
              : Number(
                  formulario.participantes_min
                ),

          participantes_max:
            formulario.participantes_max ===
            ""
              ? null
              : Number(
                  formulario.participantes_max
                ),

          costo:
            Number(
              formulario.costo
            ) ||
            0

        };


        const response =
          await fetch(
            `${API_URL}/api/capacitacion/catalogo`,
            {

              method:
                "POST",

              headers:
                obtenerHeaders(),

              body:
                JSON.stringify(
                  payload
                )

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
            "No fue posible guardar la dinámica."
          );

        }


        setMensaje(
          "✅ Dinámica registrada correctamente."
        );


        setFormulario(
          FORMULARIO_INICIAL
        );


        await cargarDinamicas();


      } catch (
        err
      ) {

        console.error(
          "❌ Error guardando dinámica:",
          err
        );


        setError(
          err.message ||
          "No fue posible guardar la dinámica."
        );


      } finally {

        setGuardando(
          false
        );

      }

    };


  // ==========================================================
  // FILTROS
  // ==========================================================

  const dinamicasFiltradas =
    useMemo(
      () => {

        const palabra =
          busqueda
            .trim()
            .toLowerCase();


        return dinamicas.filter(
          item => {

            const coincideCategoria =
              filtroCategoria ===
                "todas" ||
              item.categoria ===
                filtroCategoria;


            const contenido =
              [

                item.nombre,

                item.objetivo,

                item.descripcion,

                item.materiales,

                item.reflexion_final,

                item.competencia_objetivo,

                item.instructor

              ]
                .filter(
                  Boolean
                )
                .join(
                  " "
                )
                .toLowerCase();


            const coincideBusqueda =
              !palabra ||
              contenido.includes(
                palabra
              );


            return (
              coincideCategoria &&
              coincideBusqueda
            );

          }
        );

      },
      [
        dinamicas,
        busqueda,
        filtroCategoria
      ]
    );


  // ==========================================================
  // SEPARAR
  // ==========================================================

  const sugeridas =
    useMemo(
      () =>
        dinamicasFiltradas.filter(
          item =>
            item.origen_catalogo ===
              "mirrorsoul" ||
            Number(
              item.sugerida
            ) ===
              1
        ),
      [
        dinamicasFiltradas
      ]
    );


  const propias =
    useMemo(
      () =>
        dinamicasFiltradas.filter(
          item =>
            item.origen_catalogo !==
              "mirrorsoul" &&
            Number(
              item.sugerida
            ) !==
              1
        ),
      [
        dinamicasFiltradas
      ]
    );


  // ==========================================================
  // RESUMEN
  // ==========================================================

  const activas =
    dinamicas.filter(
      item =>
        Number(
          item.activo
        ) ===
          1 ||
        item.activo ===
          true
    ).length;


  const liderazgo =
    dinamicas.filter(
      item =>
        item.categoria ===
        "liderazgo"
    ).length;


  const integracion =
    dinamicas.filter(
      item =>
        item.categoria ===
        "integracion"
    ).length;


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
            Dinámicas
          </h1>


          <p
            style={
              descripcionPrincipal
            }
          >
            Utiliza dinámicas sugeridas por MirrorSoul
            o registra actividades propias para liderazgo,
            comunicación, integración, trabajo en equipo
            y desarrollo de competencias.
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
          AVISO
      ==================================================== */}

      <div
        style={
          aviso
        }
      >

        <div
          style={
            avisoIcono
          }
        >
          🧩
        </div>


        <div>

          <strong>
            Dinámicas como apoyo al proceso de capacitación
          </strong>


          <p
            style={
              avisoTexto
            }
          >
            Las dinámicas pueden utilizarse como actividades
            de desarrollo, integración o reforzamiento dentro
            de una intervención de capacitación. La empresa
            debe relacionarlas con una necesidad, objetivo,
            evidencia y evaluación cuando corresponda.
          </p>

        </div>

      </div>


      {/* ====================================================
          RESUMEN
      ==================================================== */}

      <div
        style={
          resumenGrid
        }
      >

        <TarjetaResumen
          icono="⭐"
          valor={
            dinamicas.filter(
              item =>
                item.origen_catalogo ===
                "mirrorsoul"
            ).length
          }
          texto="Sugeridas por MirrorSoul"
        />


        <TarjetaResumen
          icono="🏢"
          valor={
            dinamicas.filter(
              item =>
                item.origen_catalogo ===
                "empresa"
            ).length
          }
          texto="Creadas por mi empresa"
        />


        <TarjetaResumen
          icono="✅"
          valor={
            activas
          }
          texto="Activas"
        />


        <TarjetaResumen
          icono="👔"
          valor={
            liderazgo
          }
          texto="Liderazgo"
        />


        <TarjetaResumen
          icono="🤝"
          valor={
            integracion
          }
          texto="Integración"
        />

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
          CREAR DINÁMICA
      ==================================================== */}

      <div
        style={
          tarjeta
        }
      >

        <div
          style={
            tituloConBoton
          }
        >

          <div>

            <div
              style={
                origenEmpresa
              }
            >
              🏢 DINÁMICA PROPIA DE LA EMPRESA
            </div>


            <h2
              style={
                tituloSeccion
              }
            >
              Registrar dinámica
            </h2>


            <p
              style={
                textoSeccion
              }
            >
              Registra actividades propias para aplicarlas
              posteriormente al personal.
            </p>

          </div>


          <button
            type="button"
            style={
              botonMostrarFormulario
            }
            onClick={() =>
              setSeccionFormulario(
                anterior =>
                  !anterior
              )
            }
          >
            {
              seccionFormulario
                ? "Ocultar formulario"
                : "+ Nueva dinámica"
            }
          </button>

        </div>


        {seccionFormulario && (

          <form
            onSubmit={
              guardarDinamica
            }
          >

            {/* ==============================================
                DATOS GENERALES
            ============================================== */}

            <h3
              style={
                subtitulo
              }
            >
              Datos generales
            </h3>


            <div
              style={
                gridFormulario
              }
            >

              <Campo
                titulo="Nombre de la dinámica *"
              >

                <input
                  type="text"
                  style={
                    input
                  }
                  placeholder="Ej. Comunicación a ciegas"
                  value={
                    formulario.nombre
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "nombre",
                        e.target.value
                      )
                  }
                />

              </Campo>


              <Campo
                titulo="Categoría"
              >

                <select
                  style={
                    input
                  }
                  value={
                    formulario.categoria
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "categoria",
                        e.target.value
                      )
                  }
                >

                  {CATEGORIAS.map(
                    opcion => (

                      <option
                        key={
                          opcion.value
                        }
                        value={
                          opcion.value
                        }
                      >
                        {opcion.label}
                      </option>

                    )
                  )}

                </select>

              </Campo>


              <Campo
                titulo="Finalidad"
              >

                <select
                  style={
                    input
                  }
                  value={
                    formulario.finalidad
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "finalidad",
                        e.target.value
                      )
                  }
                >

                  {FINALIDADES.map(
                    opcion => (

                      <option
                        key={
                          opcion.value
                        }
                        value={
                          opcion.value
                        }
                      >
                        {opcion.label}
                      </option>

                    )
                  )}

                </select>

              </Campo>


              <Campo
                titulo="Competencia que trabaja"
              >

                <input
                  type="text"
                  style={
                    input
                  }
                  placeholder="Ej. Comunicación, liderazgo..."
                  value={
                    formulario.competencia_objetivo
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "competencia_objetivo",
                        e.target.value
                      )
                  }
                />

              </Campo>


              <Campo
                titulo="Dirigido a"
              >

                <select
                  style={
                    input
                  }
                  value={
                    formulario.dirigido_a
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "dirigido_a",
                        e.target.value
                      )
                  }
                >

                  {DIRIGIDO_A.map(
                    opcion => (

                      <option
                        key={
                          opcion.value
                        }
                        value={
                          opcion.value
                        }
                      >
                        {opcion.label}
                      </option>

                    )
                  )}

                </select>

              </Campo>


              <Campo
                titulo="Modalidad"
              >

                <select
                  style={
                    input
                  }
                  value={
                    formulario.modalidad
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "modalidad",
                        e.target.value
                      )
                  }
                >

                  {MODALIDADES.map(
                    opcion => (

                      <option
                        key={
                          opcion.value
                        }
                        value={
                          opcion.value
                        }
                      >
                        {opcion.label}
                      </option>

                    )
                  )}

                </select>

              </Campo>

            </div>


            {/* ==============================================
                OBJETIVO
            ============================================== */}

            <Campo
              titulo="Objetivo *"
            >

              <textarea
                style={
                  textarea
                }
                rows="4"
                placeholder="Describe qué habilidad o competencia busca desarrollar..."
                value={
                  formulario.objetivo
                }
                onChange={
                  e =>
                    cambiarCampo(
                      "objetivo",
                      e.target.value
                    )
                }
              />

            </Campo>


            {/* ==============================================
                INSTRUCCIONES
            ============================================== */}

            <Campo
              titulo="Instrucciones / desarrollo de la dinámica *"
            >

              <textarea
                style={
                  textareaGrande
                }
                rows="7"
                placeholder={`Ejemplo:

1. Dividir al personal en equipos.
2. Explicar el objetivo.
3. Entregar los materiales.
4. Dar tiempo para realizar la actividad.
5. Observar la forma de organización.
6. Cerrar con una reflexión grupal.`}
                value={
                  formulario.descripcion
                }
                onChange={
                  e =>
                    cambiarCampo(
                      "descripcion",
                      e.target.value
                    )
                }
              />

            </Campo>


            <div
              style={
                gridFormulario
              }
            >

              <Campo
                titulo="Materiales"
              >

                <textarea
                  style={
                    textarea
                  }
                  rows="4"
                  placeholder="Hojas, lápices, cinta, tarjetas..."
                  value={
                    formulario.materiales
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "materiales",
                        e.target.value
                      )
                  }
                />

              </Campo>


              <Campo
                titulo="Reflexión final"
              >

                <textarea
                  style={
                    textarea
                  }
                  rows="4"
                  placeholder="Preguntas o conclusiones para cerrar la actividad..."
                  value={
                    formulario.reflexion_final
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "reflexion_final",
                        e.target.value
                      )
                  }
                />

              </Campo>

            </div>


            <div
              style={
                separador
              }
            />


            {/* ==============================================
                APLICACIÓN
            ============================================== */}

            <h3
              style={
                subtitulo
              }
            >
              Aplicación
            </h3>


            <div
              style={
                gridFormulario
              }
            >

              <Campo
                titulo="Duración en minutos"
              >

                <input
                  type="number"
                  min="1"
                  style={
                    input
                  }
                  value={
                    formulario.duracion_minutos
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "duracion_minutos",
                        e.target.value
                      )
                  }
                />

              </Campo>


              <Campo
                titulo="Participantes mínimos"
              >

                <input
                  type="number"
                  min="1"
                  style={
                    input
                  }
                  placeholder="Opcional"
                  value={
                    formulario.participantes_min
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "participantes_min",
                        e.target.value
                      )
                  }
                />

              </Campo>


              <Campo
                titulo="Participantes máximos"
              >

                <input
                  type="number"
                  min="1"
                  style={
                    input
                  }
                  placeholder="Opcional"
                  value={
                    formulario.participantes_max
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "participantes_max",
                        e.target.value
                      )
                  }
                />

              </Campo>


              <Campo
                titulo="Facilitador / instructor"
              >

                <input
                  type="text"
                  style={
                    input
                  }
                  placeholder="Persona responsable de dirigirla"
                  value={
                    formulario.instructor
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "instructor",
                        e.target.value
                      )
                  }
                />

              </Campo>


              <Campo
                titulo="Proveedor"
              >

                <input
                  type="text"
                  style={
                    input
                  }
                  placeholder="Interno o externo"
                  value={
                    formulario.proveedor
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "proveedor",
                        e.target.value
                      )
                  }
                />

              </Campo>


              <Campo
                titulo="Costo"
              >

                <input
                  type="number"
                  min="0"
                  step="0.01"
                  style={
                    input
                  }
                  value={
                    formulario.costo
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "costo",
                        e.target.value
                      )
                  }
                />

              </Campo>

            </div>


            {/* ==============================================
                EVALUACIÓN / EVIDENCIA
            ============================================== */}

            <div
              style={
                separador
              }
            />


            <h3
              style={
                subtitulo
              }
            >
              Evaluación y seguimiento
            </h3>


            <div
              style={
                opcionesGrid
              }
            >

              <Opcion
                titulo="Forma parte del plan"
                descripcion="Incluye esta dinámica dentro de la programación de capacitación."
                checked={
                  formulario.forma_parte_plan
                }
                onChange={
                  valor =>
                    cambiarCampo(
                      "forma_parte_plan",
                      valor
                    )
                }
              />


              <Opcion
                titulo="Requiere evaluación"
                descripcion="Permite medir resultados antes o después de aplicarla."
                checked={
                  formulario.requiere_evaluacion
                }
                onChange={
                  valor =>
                    cambiarCampo(
                      "requiere_evaluacion",
                      valor
                    )
                }
              />


              <Opcion
                titulo="Requiere evidencia"
                descripcion="Permite asociar documentos, fotografías u otros comprobantes."
                checked={
                  formulario.requiere_evidencia
                }
                onChange={
                  valor =>
                    cambiarCampo(
                      "requiere_evidencia",
                      valor
                    )
                }
              />


              <Opcion
                titulo="Genera constancia"
                descripcion="Indica que la actividad contempla una constancia."
                checked={
                  formulario.genera_constancia
                }
                onChange={
                  valor =>
                    cambiarCampo(
                      "genera_constancia",
                      valor
                    )
                }
              />


              <Opcion
                titulo="Dinámica activa"
                descripcion="Estará disponible para nuevas asignaciones."
                checked={
                  formulario.activo
                }
                onChange={
                  valor =>
                    cambiarCampo(
                      "activo",
                      valor
                    )
                }
              />

            </div>


            {/* ==============================================
                ACCIONES
            ============================================== */}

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
                    FORMULARIO_INICIAL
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
                    : "Guardar dinámica"
                }
              </button>

            </div>

          </form>

        )}

      </div>


      {/* ====================================================
          FILTROS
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
          Biblioteca de dinámicas
        </h2>


        <p
          style={
            textoSeccion
          }
        >
          Busca por nombre, competencia, objetivo
          o categoría.
        </p>


        <div
          style={
            filtros
          }
        >

          <input
            type="text"
            style={
              input
            }
            placeholder="Buscar dinámica..."
            value={
              busqueda
            }
            onChange={
              e =>
                setBusqueda(
                  e.target.value
                )
            }
          />


          <select
            style={
              input
            }
            value={
              filtroCategoria
            }
            onChange={
              e =>
                setFiltroCategoria(
                  e.target.value
                )
            }
          >

            <option value="todas">
              Todas las categorías
            </option>


            {CATEGORIAS.map(
              opcion => (

                <option
                  key={
                    opcion.value
                  }
                  value={
                    opcion.value
                  }
                >
                  {opcion.label}
                </option>

              )
            )}

          </select>

        </div>

      </div>


      {/* ====================================================
          LISTADO
      ==================================================== */}

      {cargando ? (

        <div
          style={
            tarjeta
          }
        >

          <div
            style={
              estadoVacio
            }
          >
            ⏳ Cargando dinámicas...
          </div>

        </div>

      ) : (

        <>

          {/* ================================================
              MIRRORSOUL
          ================================================ */}

          <div
            style={
              tarjeta
            }
          >

            <div
              style={
                encabezadoBiblioteca
              }
            >

              <div>

                <div
                  style={
                    origenMirrorSoul
                  }
                >
                  ⭐ BIBLIOTECA MIRRORSOUL
                </div>


                <h2
                  style={
                    tituloSeccion
                  }
                >
                  Dinámicas sugeridas
                </h2>


                <p
                  style={
                    textoSeccion
                  }
                >
                  Actividades listas para utilizar como
                  apoyo en procesos de desarrollo,
                  capacitación e integración.
                </p>

              </div>


              <div
                style={
                  contadorMirrorSoul
                }
              >
                {sugeridas.length}
              </div>

            </div>


            {sugeridas.length ===
              0 ? (

              <EstadoVacio
                icono="⭐"
                titulo="No hay sugerencias que coincidan."
                texto="Prueba cambiando los filtros."
              />

            ) : (

              <div
                style={
                  dinamicasGrid
                }
              >

                {sugeridas.map(
                  item => (

                    <TarjetaDinamica
                      key={
                        item.id_capacitacion
                      }
                      item={
                        item
                      }
                      mirrorsoul
                    />

                  )
                )}

              </div>

            )}

          </div>


          {/* ================================================
              EMPRESA
          ================================================ */}

          <div
            style={
              tarjeta
            }
          >

            <div
              style={
                encabezadoBiblioteca
              }
            >

              <div>

                <div
                  style={
                    origenEmpresa
                  }
                >
                  🏢 DINÁMICAS DE LA EMPRESA
                </div>


                <h2
                  style={
                    tituloSeccion
                  }
                >
                  Creadas por mi empresa
                </h2>


                <p
                  style={
                    textoSeccion
                  }
                >
                  Actividades registradas específicamente
                  para tu organización.
                </p>

              </div>


              <div
                style={
                  contadorEmpresa
                }
              >
                {propias.length}
              </div>

            </div>


            {propias.length ===
              0 ? (

              <EstadoVacio
                icono="🏢"
                titulo="Aún no hay dinámicas propias."
                texto="Puedes registrar la primera desde el formulario superior."
              />

            ) : (

              <div
                style={
                  dinamicasGrid
                }
              >

                {propias.map(
                  item => (

                    <TarjetaDinamica
                      key={
                        item.id_capacitacion
                      }
                      item={
                        item
                      }
                    />

                  )
                )}

              </div>

            )}

          </div>

        </>

      )}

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
// OPCIÓN
// ============================================================

function Opcion({
  titulo,
  descripcion,
  checked,
  onChange
}) {

  return (

    <label
      style={
        opcionCard
      }
    >

      <input
        type="checkbox"
        checked={
          checked
        }
        onChange={
          e =>
            onChange(
              e.target.checked
            )
        }
      />


      <div
        style={
          opcionContenido
        }
      >

        <strong
          style={
            opcionTitulo
          }
        >
          {titulo}
        </strong>


        <span
          style={
            opcionDescripcion
          }
        >
          {descripcion}
        </span>

      </div>

    </label>

  );

}


// ============================================================
// RESUMEN
// ============================================================

function TarjetaResumen({
  icono,
  valor,
  texto
}) {

  return (

    <div
      style={
        tarjetaResumen
      }
    >

      <div
        style={
          iconoResumen
        }
      >
        {icono}
      </div>


      <div>

        <div
          style={
            valorResumen
          }
        >
          {valor}
        </div>


        <div
          style={
            textoResumen
          }
        >
          {texto}
        </div>

      </div>

    </div>

  );

}


// ============================================================
// ESTADO VACÍO
// ============================================================

function EstadoVacio({
  icono,
  titulo,
  texto
}) {

  return (

    <div
      style={
        estadoVacio
      }
    >

      <div
        style={
          iconoVacio
        }
      >
        {icono}
      </div>


      <strong>
        {titulo}
      </strong>


      <span>
        {texto}
      </span>

    </div>

  );

}


// ============================================================
// TARJETA DINÁMICA
// ============================================================

function TarjetaDinamica({
  item,
  mirrorsoul = false
}) {

  const activo =
    Number(
      item.activo
    ) ===
      1 ||
    item.activo ===
      true;


  const participantes =
    obtenerParticipantes(
      item
    );


  return (

    <div
      style={
        mirrorsoul
          ? tarjetaMirrorSoul
          : tarjetaDinamica
      }
    >

      <div
        style={
          tarjetaHeader
        }
      >

        <div>

          <div
            style={
              badges
            }
          >

            <span
              style={
                mirrorsoul
                  ? badgeMirrorSoul
                  : badgeEmpresa
              }
            >
              {
                mirrorsoul
                  ? "⭐ MirrorSoul"
                  : "🏢 Empresa"
              }
            </span>


            <span
              style={
                badgeCategoria
              }
            >
              {
                formatoTexto(
                  item.categoria
                )
              }
            </span>

          </div>


          <h3
            style={
              nombreDinamica
            }
          >
            🧩 {item.nombre}
          </h3>

        </div>


        <span
          style={
            activo
              ? badgeActivo
              : badgeInactivo
          }
        >
          {
            activo
              ? "Activa"
              : "Inactiva"
          }
        </span>

      </div>


      {item.objetivo && (

        <div
          style={
            objetivoBox
          }
        >

          <strong>
            Objetivo
          </strong>


          <span>
            {item.objetivo}
          </span>

        </div>

      )}


      <div
        style={
          datosGrid
        }
      >

        <Dato
          titulo="Competencia"
          valor={
            item.competencia_objetivo ||
            "-"
          }
        />


        <Dato
          titulo="Finalidad"
          valor={
            formatoTexto(
              item.finalidad
            )
          }
        />


        <Dato
          titulo="Dirigido a"
          valor={
            formatoTexto(
              item.dirigido_a
            )
          }
        />


        <Dato
          titulo="Duración"
          valor={
            `${item.duracion_minutos || 0} min`
          }
        />


        <Dato
          titulo="Participantes"
          valor={
            participantes
          }
        />


        <Dato
          titulo="Modalidad"
          valor={
            formatoTexto(
              item.modalidad
            )
          }
        />

      </div>


      {item.descripcion && (

        <details
          style={
            detalle
          }
        >

          <summary
            style={
              summary
            }
          >
            Ver instrucciones paso a paso
          </summary>


          <div
            style={
              detalleTexto
            }
          >
            {item.descripcion}
          </div>

        </details>

      )}


      {item.materiales && (

        <details
          style={
            detalle
          }
        >

          <summary
            style={
              summary
            }
          >
            Materiales necesarios
          </summary>


          <div
            style={
              detalleTexto
            }
          >
            {item.materiales}
          </div>

        </details>

      )}


      {item.reflexion_final && (

        <details
          style={
            detalle
          }
        >

          <summary
            style={
              summary
            }
          >
            Reflexión final
          </summary>


          <div
            style={
              detalleTexto
            }
          >
            {item.reflexion_final}
          </div>

        </details>

      )}


      <div
        style={
          indicadores
        }
      >

        {Number(
          item.forma_parte_plan
        ) ===
          1 && (

          <span
            style={
              indicador
            }
          >
            📋 Plan
          </span>

        )}


        {Number(
          item.requiere_evaluacion
        ) ===
          1 && (

          <span
            style={
              indicador
            }
          >
            📊 Evaluación
          </span>

        )}


        {Number(
          item.requiere_evidencia
        ) ===
          1 && (

          <span
            style={
              indicador
            }
          >
            📎 Evidencia
          </span>

        )}


        {Number(
          item.genera_constancia
        ) ===
          1 && (

          <span
            style={
              indicador
            }
          >
            📄 Constancia
          </span>

        )}

      </div>


      {mirrorsoul && (

        <div
          style={
            notaMirrorSoul
          }
        >
          Esta dinámica pertenece a la biblioteca sugerida
          por MirrorSoul. Puedes utilizarla en una asignación,
          pero el contenido original no se modifica.
        </div>

      )}

    </div>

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
// PARTICIPANTES
// ============================================================

function obtenerParticipantes(
  item
) {

  const minimo =
    Number(
      item.participantes_min
    );


  const maximo =
    Number(
      item.participantes_max
    );


  if (
    minimo &&
    maximo
  ) {

    return `${minimo} - ${maximo}`;

  }


  if (
    minimo
  ) {

    return `Desde ${minimo}`;

  }


  if (
    maximo
  ) {

    return `Hasta ${maximo}`;

  }


  return "-";

}


// ============================================================
// FORMATO
// ============================================================

function formatoTexto(
  valor
) {

  if (
    !valor
  ) {

    return "-";

  }


  const textoFormateado =
    String(
      valor
    )
      .replaceAll(
        "_",
        " "
      );


  return (
    textoFormateado
      .charAt(0)
      .toUpperCase() +
    textoFormateado
      .slice(1)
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

  background:
    "#f5f7fb",

  color:
    "#172554",

  boxSizing:
    "border-box"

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
    "22px"

};


const etiquetaSuperior = {

  color:
    "#6d28d9",

  fontSize:
    "12px",

  fontWeight:
    "900",

  letterSpacing:
    "1.2px",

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

  lineHeight:
    "1.6",

  maxWidth:
    "760px"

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

  color:
    "#334155",

  fontWeight:
    "800",

  cursor:
    "pointer"

};


const aviso = {

  display:
    "flex",

  gap:
    "14px",

  padding:
    "16px",

  marginBottom:
    "22px",

  border:
    "1px solid #ddd6fe",

  background:
    "#f5f3ff",

  borderRadius:
    "14px",

  color:
    "#4c1d95"

};


const avisoIcono = {

  fontSize:
    "24px"

};


const avisoTexto = {

  margin:
    "5px 0 0",

  color:
    "#6d28d9",

  fontSize:
    "12px",

  lineHeight:
    "1.6"

};


const resumenGrid = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit,minmax(170px,1fr))",

  gap:
    "13px",

  marginBottom:
    "22px"

};


const tarjetaResumen = {

  display:
    "flex",

  alignItems:
    "center",

  gap:
    "12px",

  padding:
    "16px",

  background:
    "#ffffff",

  border:
    "1px solid #e2e8f0",

  borderRadius:
    "14px",

  boxShadow:
    "0 5px 15px rgba(15,23,42,.05)"

};


const iconoResumen = {

  width:
    "43px",

  height:
    "43px",

  borderRadius:
    "11px",

  background:
    "#f3f0ff",

  display:
    "flex",

  justifyContent:
    "center",

  alignItems:
    "center",

  fontSize:
    "20px"

};


const valorResumen = {

  color:
    "#172554",

  fontSize:
    "21px",

  fontWeight:
    "900"

};


const textoResumen = {

  color:
    "#64748b",

  fontSize:
    "11px",

  marginTop:
    "2px"

};


const tarjeta = {

  padding:
    "24px",

  marginBottom:
    "22px",

  background:
    "#ffffff",

  border:
    "1px solid #e2e8f0",

  borderRadius:
    "17px",

  boxShadow:
    "0 6px 18px rgba(15,23,42,.05)"

};


const tituloConBoton = {

  display:
    "flex",

  justifyContent:
    "space-between",

  alignItems:
    "flex-start",

  gap:
    "15px",

  marginBottom:
    "17px"

};


const tituloSeccion = {

  margin:
    "3px 0 5px",

  color:
    "#172554",

  fontSize:
    "20px",

  fontWeight:
    "900"

};


const textoSeccion = {

  margin:
    0,

  color:
    "#64748b",

  fontSize:
    "12px",

  lineHeight:
    "1.6"

};


const subtitulo = {

  margin:
    "7px 0 15px",

  color:
    "#334155",

  fontSize:
    "15px",

  fontWeight:
    "900"

};


const origenEmpresa = {

  color:
    "#0369a1",

  fontSize:
    "10px",

  fontWeight:
    "900",

  letterSpacing:
    ".8px"

};


const origenMirrorSoul = {

  color:
    "#7c3aed",

  fontSize:
    "10px",

  fontWeight:
    "900",

  letterSpacing:
    ".8px"

};


const botonMostrarFormulario = {

  background:
    "#f5f3ff",

  color:
    "#6d28d9",

  border:
    "1px solid #ddd6fe",

  borderRadius:
    "10px",

  padding:
    "10px 14px",

  fontWeight:
    "800",

  cursor:
    "pointer"

};


const gridFormulario = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit,minmax(220px,1fr))",

  gap:
    "14px"

};


const campo = {

  display:
    "flex",

  flexDirection:
    "column",

  gap:
    "7px",

  marginBottom:
    "14px"

};


const label = {

  color:
    "#475569",

  fontSize:
    "12px",

  fontWeight:
    "800"

};


const input = {

  width:
    "100%",

  boxSizing:
    "border-box",

  padding:
    "11px 12px",

  border:
    "1px solid #d8e0ea",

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


const textareaGrande = {

  ...textarea,

  minHeight:
    "150px"

};


const separador = {

  height:
    "1px",

  margin:
    "10px 0 20px",

  background:
    "#edf0f5"

};


const opcionesGrid = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit,minmax(230px,1fr))",

  gap:
    "11px",

  marginBottom:
    "20px"

};


const opcionCard = {

  display:
    "flex",

  alignItems:
    "flex-start",

  gap:
    "10px",

  padding:
    "14px",

  border:
    "1px solid #e2e8f0",

  background:
    "#fafbfe",

  borderRadius:
    "11px",

  cursor:
    "pointer"

};


const opcionContenido = {

  display:
    "flex",

  flexDirection:
    "column",

  gap:
    "3px"

};


const opcionTitulo = {

  color:
    "#334155",

  fontSize:
    "12px"

};


const opcionDescripcion = {

  color:
    "#64748b",

  fontSize:
    "10px",

  lineHeight:
    "1.5"

};


const acciones = {

  display:
    "flex",

  justifyContent:
    "flex-end",

  gap:
    "10px",

  marginTop:
    "6px"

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


const filtros = {

  display:
    "grid",

  gridTemplateColumns:
    "2fr 1fr",

  gap:
    "10px",

  marginTop:
    "17px"

};


const encabezadoBiblioteca = {

  display:
    "flex",

  justifyContent:
    "space-between",

  alignItems:
    "flex-start",

  gap:
    "15px",

  marginBottom:
    "18px"

};


const contadorMirrorSoul = {

  minWidth:
    "44px",

  height:
    "44px",

  display:
    "flex",

  alignItems:
    "center",

  justifyContent:
    "center",

  borderRadius:
    "12px",

  background:
    "#f3e8ff",

  color:
    "#7e22ce",

  fontWeight:
    "900",

  fontSize:
    "17px"

};


const contadorEmpresa = {

  ...contadorMirrorSoul,

  background:
    "#e0f2fe",

  color:
    "#0369a1"

};


const dinamicasGrid = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit,minmax(330px,1fr))",

  gap:
    "14px"

};


const tarjetaDinamica = {

  padding:
    "18px",

  border:
    "1px solid #e2e8f0",

  borderRadius:
    "14px",

  background:
    "#ffffff",

  boxShadow:
    "0 4px 12px rgba(15,23,42,.04)"

};


const tarjetaMirrorSoul = {

  ...tarjetaDinamica,

  border:
    "1px solid #ddd6fe",

  background:
    "linear-gradient(180deg,#ffffff 0%,#fdfcff 100%)"

};


const tarjetaHeader = {

  display:
    "flex",

  justifyContent:
    "space-between",

  alignItems:
    "flex-start",

  gap:
    "10px"

};


const badges = {

  display:
    "flex",

  flexWrap:
    "wrap",

  gap:
    "5px",

  marginBottom:
    "7px"

};


const badgeMirrorSoul = {

  padding:
    "4px 8px",

  borderRadius:
    "999px",

  background:
    "#f3e8ff",

  color:
    "#7e22ce",

  fontSize:
    "9px",

  fontWeight:
    "900"

};


const badgeEmpresa = {

  ...badgeMirrorSoul,

  background:
    "#e0f2fe",

  color:
    "#0369a1"

};


const badgeCategoria = {

  ...badgeMirrorSoul,

  background:
    "#f1f5f9",

  color:
    "#475569"

};


const badgeActivo = {

  padding:
    "5px 8px",

  borderRadius:
    "8px",

  background:
    "#ecfdf5",

  color:
    "#047857",

  fontSize:
    "9px",

  fontWeight:
    "900"

};


const badgeInactivo = {

  ...badgeActivo,

  background:
    "#f1f5f9",

  color:
    "#64748b"

};


const nombreDinamica = {

  margin:
    0,

  color:
    "#172554",

  fontSize:
    "17px",

  lineHeight:
    "1.4"

};


const objetivoBox = {

  display:
    "flex",

  flexDirection:
    "column",

  gap:
    "5px",

  margin:
    "14px 0",

  padding:
    "11px",

  borderRadius:
    "9px",

  background:
    "#f8fafc",

  color:
    "#475569",

  fontSize:
    "11px",

  lineHeight:
    "1.55"

};


const datosGrid = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(2,1fr)",

  gap:
    "11px",

  padding:
    "12px",

  background:
    "#f8fafc",

  borderRadius:
    "10px"

};


const datoTitulo = {

  color:
    "#94a3b8",

  fontSize:
    "9px",

  textTransform:
    "uppercase",

  fontWeight:
    "900"

};


const datoValor = {

  marginTop:
    "3px",

  color:
    "#334155",

  fontSize:
    "11px",

  fontWeight:
    "700"

};


const detalle = {

  marginTop:
    "9px",

  border:
    "1px solid #e2e8f0",

  borderRadius:
    "9px",

  overflow:
    "hidden"

};


const summary = {

  padding:
    "9px 10px",

  cursor:
    "pointer",

  color:
    "#6d28d9",

  background:
    "#faf8ff",

  fontWeight:
    "800",

  fontSize:
    "10px"

};


const detalleTexto = {

  padding:
    "11px",

  color:
    "#475569",

  fontSize:
    "11px",

  lineHeight:
    "1.6",

  whiteSpace:
    "pre-line"

};


const indicadores = {

  display:
    "flex",

  flexWrap:
    "wrap",

  gap:
    "6px",

  marginTop:
    "12px"

};


const indicador = {

  padding:
    "5px 8px",

  borderRadius:
    "8px",

  background:
    "#eef2ff",

  color:
    "#4338ca",

  fontSize:
    "9px",

  fontWeight:
    "800"

};


const notaMirrorSoul = {

  marginTop:
    "12px",

  padding:
    "9px 10px",

  borderRadius:
    "9px",

  background:
    "#faf5ff",

  color:
    "#7e22ce",

  fontSize:
    "9px",

  lineHeight:
    "1.5"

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
    "7px",

  color:
    "#64748b",

  border:
    "1px dashed #d7deea",

  borderRadius:
    "12px",

  background:
    "#fafbfe",

  textAlign:
    "center"

};


const iconoVacio = {

  fontSize:
    "30px"

};