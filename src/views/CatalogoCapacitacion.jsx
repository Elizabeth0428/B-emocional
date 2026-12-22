// ============================================================
// src/views/CatalogoCapacitacion.jsx
// ============================================================
// MIRRORSOUL - RH
// CURSOS Y TALLERES DE CAPACITACIÓN
// Las dinámicas se manejan en DinamicasCapacitacion.jsx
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
    "curso",

  categoria:
    "liderazgo",

  finalidad:
    "capacitacion",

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
    60,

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
      "servicio_cliente",

    label:
      "Servicio al cliente"
  },

  {
    value:
      "seguridad",

    label:
      "Seguridad"
  },

  {
    value:
      "cumplimiento",

    label:
      "Cumplimiento"
  },

  {
    value:
      "tecnica",

    label:
      "Capacitación técnica"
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


const TIPOS = [

  {
    value:
      "curso",

    label:
      "Curso"
  },

  {
    value:
      "taller",

    label:
      "Taller"
  },

  {
    value:
      "coaching",

    label:
      "Coaching"
  },

  {
    value:
      "mentoria",

    label:
      "Mentoría"
  },

  {
    value:
      "certificacion",

    label:
      "Certificación"
  },

  {
    value:
      "conferencia",

    label:
      "Conferencia"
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
      "capacitacion",

    label:
      "Capacitación"
  },

  {
    value:
      "adiestramiento",

    label:
      "Adiestramiento"
  },

  {
    value:
      "desarrollo",

    label:
      "Desarrollo"
  },

  {
    value:
      "integracion",

    label:
      "Integración"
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

export default function CatalogoCapacitacion({
  onBack
}) {

  const [
    catalogo,
    setCatalogo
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
    filtroTipo,
    setFiltroTipo
  ] =
    useState(
      "todos"
    );


  const [
    filtroCategoria,
    setFiltroCategoria
  ] =
    useState(
      "todas"
    );


  const formularioRef = React.useRef(null);
  const [cursoAbierto, setCursoAbierto] = useState(null);
  const [cursoProgramar, setCursoProgramar] = useState(null);
  const abrirProgramacion = item => { setCursoAbierto(null); setCursoProgramar(item); };

  const [
    seccionFormulario,
    setSeccionFormulario
  ] =
    useState(
      false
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
  // CARGAR CATÁLOGO
  // ==========================================================

  const cargarCatalogo =
    async () => {

      try {

        setError(
          ""
        );


        const response =
          await fetch(
            `${API_URL}/api/capacitacion/catalogo`,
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
            "No fue posible cargar el catálogo."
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


        // Las dinámicas tienen su propia pantalla.

        const sinDinamicas =
          lista.filter(
            item =>
              String(
                item.tipo ||
                ""
              )
                .trim()
                .toLowerCase() !==
              "dinamica"
          );


        setCatalogo(
          sinDinamicas
        );


      } catch (
        err
      ) {

        console.error(
          "❌ Error cargando catálogo:",
          err
        );


        setError(
          err.message ||
          "No fue posible cargar el catálogo."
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


            await cargarCatalogo();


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


  const usarPlantilla = item => {
    const copia = { ...FORMULARIO_INICIAL };
    Object.keys(copia).forEach(campo => {
      if (item[campo] == null) return;
      copia[campo] = typeof copia[campo] === "boolean"
        ? Number(item[campo]) === 1 : item[campo];
    });
    copia.proveedor = "";
    copia.instructor = "";
    copia.costo = 0;
    setFormulario(copia);
    setCursoAbierto(null);
    setSeccionFormulario(true);
    requestAnimationFrame(() => formularioRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
  };

  // ==========================================================
  // GUARDAR
  // ==========================================================

  const guardarCapacitacion =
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
            "Escribe el nombre del curso o taller."
          );

        }


        if (
          !formulario.objetivo.trim()
        ) {

          throw new Error(
            "Escribe el objetivo de la capacitación."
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
            "No fue posible guardar la capacitación."
          );

        }


        setMensaje(
          "✅ Capacitación registrada correctamente."
        );


        setFormulario(
          FORMULARIO_INICIAL
        );


        await cargarCatalogo();


      } catch (
        err
      ) {

        console.error(
          "❌ Error guardando capacitación:",
          err
        );


        setError(
          err.message ||
          "No fue posible guardar la capacitación."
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

  const catalogoFiltrado =
    useMemo(
      () => {

        const palabra =
          busqueda
            .trim()
            .toLowerCase();


        return catalogo.filter(
          item => {

            const coincideTipo =
              filtroTipo ===
                "todos" ||
              item.tipo ===
                filtroTipo;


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

                item.competencia_objetivo,

                item.proveedor,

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
              coincideTipo &&
              coincideCategoria &&
              coincideBusqueda
            );

          }
        );

      },
      [
        catalogo,
        busqueda,
        filtroTipo,
        filtroCategoria
      ]
    );


  // ==========================================================
  // SEPARAR MIRRORSOUL / EMPRESA
  // ==========================================================

  const sugeridas =
    useMemo(
      () =>
        catalogoFiltrado.filter(
          item =>
            item.origen_catalogo ===
              "mirrorsoul" ||
            Number(
              item.sugerida
            ) ===
              1
        ),
      [
        catalogoFiltrado
      ]
    );


  const propias =
    useMemo(
      () =>
        catalogoFiltrado.filter(
          item =>
            item.origen_catalogo !==
              "mirrorsoul" &&
            Number(
              item.sugerida
            ) !==
              1
        ),
      [
        catalogoFiltrado
      ]
    );


  // ==========================================================
  // RESUMEN
  // ==========================================================

  const cursos =
    catalogo.filter(
      item =>
        item.tipo ===
        "curso"
    ).length;


  const talleres =
    catalogo.filter(
      item =>
        item.tipo ===
        "taller"
    ).length;


  const activas =
    catalogo.filter(
      item =>
        Number(
          item.activo
        ) ===
          1 ||
        item.activo ===
          true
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
            Cursos y talleres
          </h1>


          <p
            style={
              descripcionPrincipal
            }
          >
            Consulta la biblioteca sugerida por MirrorSoul
            o registra los cursos, talleres y programas
            propios de tu empresa.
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
          avisoNormativo
        }
      >

        <div
          style={
            avisoIcono
          }
        >
          📚
        </div>


        <div>

          <strong>
            Biblioteca de apoyo para capacitación
          </strong>


          <p
            style={
              avisoTexto
            }
          >
            Las actividades sugeridas por MirrorSoul
            pueden utilizarse como apoyo para integrar
            el plan de capacitación de la empresa.
            La empresa debe definir sus necesidades,
            puestos, periodos, responsables, evidencias
            y evaluaciones de acuerdo con su operación
            y obligaciones aplicables.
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
            catalogo.filter(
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
            catalogo.filter(
              item =>
                item.origen_catalogo ===
                "empresa"
            ).length
          }
          texto="Creadas por mi empresa"
        />


        <TarjetaResumen
          icono="📘"
          valor={
            cursos
          }
          texto="Cursos"
        />


        <TarjetaResumen
          icono="🛠️"
          valor={
            talleres
          }
          texto="Talleres"
        />


        <TarjetaResumen
          icono="✅"
          valor={
            activas
          }
          texto="Activas"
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
          FORMULARIO EMPRESA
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
              🏢 CONTENIDO PROPIO DE LA EMPRESA
            </div>


            <h2
              style={
                tituloSeccion
              }
            >
              Registrar curso o taller
            </h2>


            <p
              style={
                textoSeccion
              }
            >
              Además de las recomendaciones de MirrorSoul,
              puedes registrar programas diseñados por
              tu propia empresa o por proveedores externos.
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
                : "+ Nueva capacitación"
            }
          </button>

        </div>


        {seccionFormulario && (

          <form
            ref={formularioRef}
            onSubmit={
              guardarCapacitacion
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
                titulo="Nombre de la capacitación *"
              >

                <input
                  type="text"
                  style={
                    input
                  }
                  placeholder="Ej. Liderazgo para supervisores"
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
                titulo="Tipo"
              >

                <select
                  style={
                    input
                  }
                  value={
                    formulario.tipo
                  }
                  onChange={
                    e =>
                      cambiarCampo(
                        "tipo",
                        e.target.value
                      )
                  }
                >

                  {TIPOS.map(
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
                titulo="Competencia que desarrolla"
              >

                <input
                  type="text"
                  style={
                    input
                  }
                  placeholder="Ej. Liderazgo, comunicación..."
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
                placeholder="Describe qué conocimientos, habilidades o competencias se espera desarrollar..."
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


            <Campo
              titulo="Contenido / descripción"
            >

              <textarea
                style={
                  textareaGrande
                }
                rows="6"
                placeholder={`Ejemplo:

1. Conceptos principales.
2. Casos prácticos.
3. Ejercicios.
4. Aplicación al puesto.
5. Evaluación final.`}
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
                  placeholder="Presentación, manuales, hojas de trabajo..."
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
                titulo="Cierre / reflexión final"
              >

                <textarea
                  style={
                    textarea
                  }
                  rows="4"
                  placeholder="Conclusiones o reflexión para comprobar la aplicación del aprendizaje..."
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
                PROGRAMACIÓN
            ============================================== */}

            <h3
              style={
                subtitulo
              }
            >
              Programación y aplicación
            </h3>


            <div
              style={
                gridFormulario
              }
            >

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
                titulo="Proveedor"
              >

                <input
                  type="text"
                  style={
                    input
                  }
                  placeholder="Interno o proveedor externo"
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
                titulo="Instructor / facilitador"
              >

                <input
                  type="text"
                  style={
                    input
                  }
                  placeholder="Nombre del instructor"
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
                CONTROL Y EVIDENCIAS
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
                descripcion="Incluye esta capacitación dentro de la programación formal de la empresa."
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
                descripcion="Permite medir conocimientos o competencias antes y después."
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
                descripcion="Se solicitarán documentos, fotografías, listas u otros comprobantes."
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
                descripcion="Indica que el proceso contempla una constancia al concluir."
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
                titulo="Capacitación activa"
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
                    : "Guardar capacitación"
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
          Catálogo disponible
        </h2>


        <p
          style={
            textoSeccion
          }
        >
          Busca una actividad por nombre, objetivo,
          competencia, tipo o categoría.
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
            placeholder="Buscar curso o taller..."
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
              filtroTipo
            }
            onChange={
              e =>
                setFiltroTipo(
                  e.target.value
                )
            }
          >

            <option value="todos">
              Todos los tipos
            </option>


            {TIPOS.map(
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
          RESULTADOS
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
            ⏳ Cargando catálogo...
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
                  Sugeridas por MirrorSoul
                </h2>


                <p
                  style={
                    textoSeccion
                  }
                >
                  Cursos y talleres de referencia que
                  pueden incorporarse al plan de capacitación
                  cuando correspondan a las necesidades
                  detectadas.
                </p>

              </div>


              <div
                style={
                  contadorBiblioteca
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
                  catalogoGrid
                }
              >

                {sugeridas.map(
                  item => (

                    <TarjetaCapacitacion
                      key={
                        item.id_capacitacion
                      }
                      item={
                        item
                      }
                      mirrorsoul
                      onAbrir={setCursoAbierto}
                      onProgramar={abrirProgramacion}
                      onPlantilla={usarPlantilla}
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
                  🏢 CATÁLOGO DE LA EMPRESA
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
                  Cursos, talleres y programas registrados
                  específicamente para tu organización.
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
                titulo="Aún no hay capacitaciones propias."
                texto="Puedes registrar la primera desde el formulario superior."
              />

            ) : (

              <div
                style={
                  catalogoGrid
                }
              >

                {propias.map(
                  item => (

                    <TarjetaCapacitacion
                      key={
                        item.id_capacitacion
                      }
                      item={
                        item
                      }
                      onAbrir={setCursoAbierto}
                      onProgramar={abrirProgramacion}
                    />

                  )
                )}

              </div>

            )}

          </div>

        </>

      )}

      {cursoProgramar && <ProgramarCurso key={cursoProgramar.id_capacitacion} curso={cursoProgramar} headers={obtenerHeaders} onCerrar={() => setCursoProgramar(null)} onGuardado={data => { setCursoProgramar(null); setMensaje(`Capacitación programada correctamente. Participantes: ${data.total_participantes}`); setError(""); }} />}
      {cursoAbierto && (
        <div role="presentation" onClick={() => setCursoAbierto(null)} style={{position:"fixed", inset:0, zIndex:9999, background:"rgba(15,23,42,.65)", display:"flex", alignItems:"center", justifyContent:"center", padding:16}}>
          <section role="dialog" aria-modal="true" aria-label="Contenido de capacitación" onClick={e => e.stopPropagation()} style={{...tarjeta, width:"min(900px, 100%)", maxHeight:"90vh", overflowY:"auto", margin:0, boxSizing:"border-box"}}>
            <div style={tituloConBoton}>
              <h2 style={tituloSeccion}>{cursoAbierto.nombre}</h2>
              <button type="button" style={botonVolver} onClick={() => setCursoAbierto(null)}>Cerrar ×</button>
            </div>
            <div style={datosGrid}>
              <Dato titulo="Duración" valor={`${cursoAbierto.duracion_minutos || 0} min`} />
              <Dato titulo="Modalidad" valor={formatoTexto(cursoAbierto.modalidad)} />
              <Dato titulo="Dirigido a" valor={formatoTexto(cursoAbierto.dirigido_a)} />
              <Dato titulo="Competencia" valor={cursoAbierto.competencia_objetivo || "-"} />
              <Dato titulo="Instructor" valor={cursoAbierto.instructor || "Por definir"} />
              <Dato titulo="Proveedor" valor={cursoAbierto.proveedor || "Por definir"} />
            </div>
            {[["Objetivo", cursoAbierto.objetivo], ["Temario y contenido", cursoAbierto.descripcion], ["Materiales", cursoAbierto.materiales], ["Cierre y reflexión final", cursoAbierto.reflexion_final], ["Evaluación", Number(cursoAbierto.requiere_evaluacion) === 1 ? "Requerida. La empresa debe definir el instrumento de evaluación." : "No requerida"], ["Evidencia", Number(cursoAbierto.requiere_evidencia) === 1 ? "Requerida. La empresa debe definir los comprobantes." : "No requerida"]].map(([titulo, valor]) => (
              <section key={titulo} style={{marginTop:20}}>
                <h3 style={subtitulo}>{titulo}</h3>
                <div style={{...detalleTexto, whiteSpace:"pre-wrap", overflowWrap:"anywhere"}}>{valor || "No registrado"}</div>
              </section>
            ))}
            <p style={textoSeccion}>El contenido disponible se consulta aquí. Los materiales enumerados no son archivos descargables salvo que se incorporen posteriormente.</p>
            <div style={acciones}>
              {(cursoAbierto.origen_catalogo === "mirrorsoul" || Number(cursoAbierto.sugerida) === 1) && <button type="button" style={botonGuardar} onClick={() => usarPlantilla(cursoAbierto)}>Usar como plantilla</button>}
              {Number(cursoAbierto.activo) === 1 && <button type="button" style={botonProgramar} onClick={() => abrirProgramacion(cursoAbierto)}>Programar capacitación</button>}
              <button type="button" style={botonSecundario} onClick={() => setCursoAbierto(null)}>Volver al catálogo</button>
            </div>
          </section>
        </div>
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
// TARJETA RESUMEN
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
// TARJETA CAPACITACIÓN
// ============================================================

function TarjetaCapacitacion({
  item,
  mirrorsoul = false,
  onAbrir,
  onPlantilla,
  onProgramar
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
          : tarjetaCapacitacion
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
                badgeTipo
              }
            >
              {
                formatoTexto(
                  item.tipo
                )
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
              nombreCapacitacion
            }
          >
            {item.nombre}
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
          titulo="Finalidad"
          valor={
            formatoTexto(
              item.finalidad
            )
          }
        />


        <Dato
          titulo="Competencia"
          valor={
            item.competencia_objetivo ||
            "-"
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
          titulo="Modalidad"
          valor={
            formatoTexto(
              item.modalidad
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
            Ver contenido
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
            Materiales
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
            Cierre / reflexión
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


      <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 14 }}>
        <button type="button" style={botonGuardar} onClick={() => onAbrir(item)}>Ver curso completo</button>
        {mirrorsoul && <button type="button" style={botonSecundario} onClick={() => onPlantilla(item)}>Usar como plantilla</button>}
        {activo && <button type="button" style={botonProgramar} onClick={() => onProgramar(item)}>Programar capacitación</button>}
      </div>

      {mirrorsoul && (

        <div
          style={
            notaMirrorSoul
          }
        >
          Esta actividad es una sugerencia de la biblioteca
          MirrorSoul. La empresa puede utilizarla al asignar
          capacitación, pero el contenido original no se modifica.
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


const avisoNormativo = {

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
    "repeat(auto-fit,minmax(175px,1fr))",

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
    "140px"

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
    "2fr 1fr 1fr",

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


const contadorBiblioteca = {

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

  ...contadorBiblioteca,

  background:
    "#e0f2fe",

  color:
    "#0369a1"

};


const catalogoGrid = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit,minmax(330px,1fr))",

  gap:
    "14px"

};


const tarjetaCapacitacion = {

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

  ...tarjetaCapacitacion,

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


const badgeTipo = {

  ...badgeMirrorSoul,

  background:
    "#eef2ff",

  color:
    "#4338ca"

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


const nombreCapacitacion = {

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

// ============================================================
// PROGRAMACIÓN DE CAPACITACIÓN
// ============================================================
const botonProgramar = { ...botonGuardar, background: "#166534", color: "#fff" };

function ProgramarCurso({ curso, headers, onCerrar, onGuardado }) {
  const [datos, setDatos] = useState({
    nombre_grupo: "", motivo: "", fecha_programada: "", fecha_fin_programada: "",
    hora_inicio: "", hora_fin: "", instructor: curso.instructor || "",
    proveedor: curso.proveedor || "", modalidad: curso.modalidad || "presencial",
    lugar: "", enlace_virtual: "", cupo_maximo: curso.participantes_max ?? "",
    costo: curso.costo ?? 0, observaciones: "",
    ...Object.fromEntries(["requiere_evaluacion", "requiere_evidencia", "forma_parte_plan", "genera_constancia"].map(k => [k, Number(curso[k]) === 1]))
  });
  const [empleados, setEmpleados] = useState([]);
  const [seleccion, setSeleccion] = useState([]);
  const [busqueda, setBusqueda] = useState("");
  const [cargando, setCargando] = useState(true);
  const [errorCarga, setErrorCarga] = useState("");
  const [error, setError] = useState("");
  const [guardando, setGuardando] = useState(false);
  const cambiar = (k,v) => setDatos(a => ({...a,[k]:v}));
  useEffect(() => {
    const abort = new AbortController();
    (async () => {
      try {
        const r = await fetch(`${API_URL}/api/empleados`, {headers: headers(), signal: abort.signal});
        const d = await r.json();
        if (!r.ok || d?.success === false) throw new Error(d?.message || "No se pudieron cargar los empleados.");
        const lista = Array.isArray(d) ? d : d.empleados ?? d.data?.empleados ?? d.data;
        if (!Array.isArray(lista)) throw new Error("Formato de empleados no reconocido.");
        setEmpleados(lista.filter(e => Number(e.id_empleado) > 0));
      } catch(e) { if (!abort.signal.aborted) setErrorCarga(e.message); }
      finally { if (!abort.signal.aborted) setCargando(false); }
    })();
    return () => abort.abort();
  }, []);
  const visibles = empleados.filter(e => `${e.nombre || ""} ${e.apellidos || ""} ${e.puesto || ""}`.toLowerCase().includes(busqueda.toLowerCase()));
  const alternar = id => setSeleccion(a => a.includes(id) ? a.filter(x => x !== id) : [...a,id]);
  const guardar = async e => {
    e.preventDefault();
    if (guardando) return;
    setError("");
    if (!seleccion.length) return setError("Selecciona al menos un empleado.");
    if (datos.cupo_maximo !== "" && seleccion.length > Number(datos.cupo_maximo)) return setError("El grupo supera el cupo máximo.");
    const fin = datos.fecha_fin_programada || datos.fecha_programada;
    if (fin < datos.fecha_programada || (fin === datos.fecha_programada && datos.hora_inicio && datos.hora_fin && datos.hora_fin <= datos.hora_inicio)) return setError("Revisa las fechas y horarios.");
    setGuardando(true);
    try {
      const r = await fetch(`${API_URL}/api/capacitacion/programaciones`, {method:"POST",headers:headers(),body:JSON.stringify({...datos,id_capacitacion:curso.id_capacitacion,empleados:seleccion,fecha_fin_programada:fin,cupo_maximo:datos.cupo_maximo === "" ? null : Number(datos.cupo_maximo),costo:Number(datos.costo || 0)})});
      const d = await r.json();
      if (!r.ok || !d.success) throw new Error(d.message || "No se pudo programar la capacitación.");
      onGuardado(d);
    } catch(e) { setError(e.message); } finally { setGuardando(false); }
  };
  const campos = [["nombre_grupo","Nombre del grupo","text",200],["fecha_programada","Fecha de inicio *","date"],["hora_inicio","Hora de inicio","time"],["fecha_fin_programada","Fecha de término","date"],["hora_fin","Hora de término","time"],["instructor","Instructor","text",200],["proveedor","Proveedor","text",200],["lugar","Lugar","text",255],["enlace_virtual","Enlace virtual","url",500],["cupo_maximo","Cupo máximo","number"],["costo","Costo","number"]];
  return <div style={{position:"fixed",inset:0,zIndex:10000,background:"rgba(15,23,42,.65)",display:"flex",alignItems:"center",justifyContent:"center",padding:16}}>
    <section role="dialog" aria-modal="true" aria-label="Programar capacitación" style={{...tarjeta,width:"min(900px,100%)",maxHeight:"90vh",overflowY:"auto",margin:0,boxSizing:"border-box"}}>
      <div style={tituloConBoton}><div><h2 style={tituloSeccion}>Programar capacitación</h2><p style={textoSeccion}>{curso.nombre}</p></div><button type="button" style={botonVolver} disabled={guardando} onClick={onCerrar}>Cerrar ×</button></div>
      <form onSubmit={guardar}>
        <fieldset disabled={guardando} style={{border:0,padding:0,margin:0,minWidth:0}}>
          <h3 style={subtitulo}>Participantes ({seleccion.length})</h3>
          <input style={input} placeholder="Buscar empleado por nombre o puesto" value={busqueda} onChange={e=>setBusqueda(e.target.value)} />
          {cargando && <p>Cargando empleados...</p>}
          {errorCarga && <p style={alertaError}>{errorCarga}</p>}
          {!cargando && !errorCarga && <div style={{maxHeight:220,overflowY:"auto",marginTop:10}}>
            {visibles.length === 0 && <p>No hay empleados que coincidan.</p>}
            {visibles.map(e => <label key={e.id_empleado} style={{display:"flex",gap:10,padding:8,borderBottom:"1px solid #e2e8f0"}}><input type="checkbox" checked={seleccion.includes(Number(e.id_empleado))} onChange={()=>alternar(Number(e.id_empleado))}/><span>{e.nombre || `Empleado ${e.id_empleado}`} {e.apellidos || ""} {e.puesto ? `— ${e.puesto}` : ""}</span></label>)}
          </div>}
          <button type="button" style={botonSecundario} onClick={()=>setSeleccion([])}>Limpiar selección</button>
          <h3 style={subtitulo}>Datos de programación</h3>
          <div style={gridFormulario}>
            {campos.map(([k,tipoLabel,tipo,max]) => <Campo key={k} titulo={tipoLabel}><input style={input} type={tipo} required={k==="fecha_programada"} maxLength={max} min={k==="cupo_maximo"?1:k==="costo"?0:undefined} step={k==="costo"?"0.01":k==="cupo_maximo"?1:undefined} value={datos[k]} onChange={e=>cambiar(k,e.target.value)}/></Campo>)}
            <Campo titulo="Modalidad"><select style={input} value={datos.modalidad} onChange={e=>cambiar("modalidad",e.target.value)}>{MODALIDADES.map(m=><option key={m.value} value={m.value}>{m.label}</option>)}</select></Campo>
          </div>
          <Campo titulo="Motivo"><textarea style={textarea} value={datos.motivo} onChange={e=>cambiar("motivo",e.target.value)}/></Campo>
          <Campo titulo="Observaciones"><textarea style={textarea} value={datos.observaciones} onChange={e=>cambiar("observaciones",e.target.value)}/></Campo>
          <h3 style={subtitulo}>Evaluación y seguimiento</h3>
          <div style={opcionesGrid}>{[["requiere_evaluacion","Requiere evaluación"],["requiere_evidencia","Requiere evidencia"],["forma_parte_plan","Forma parte del plan"],["genera_constancia","Genera constancia"]].map(([k,t])=><Opcion key={k} titulo={t} descripcion="" checked={datos[k]} onChange={v=>cambiar(k,v)}/>)}</div>
        </fieldset>
        {error && <p role="alert" style={alertaError}>{error}</p>}
        <div style={acciones}><button type="button" style={botonSecundario} disabled={guardando} onClick={onCerrar}>Cancelar</button><button type="submit" style={botonProgramar} disabled={guardando || cargando || !!errorCarga || !seleccion.length}>{guardando?"Guardando...":"Guardar programación"}</button></div>
      </form>
    </section>
  </div>;
}
