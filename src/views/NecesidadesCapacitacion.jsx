// ============================================================
// src/views/NecesidadesCapacitacion.jsx
// ============================================================
//
// MIRRORSOUL - RH
// DETECCIÓN DE NECESIDADES DE CAPACITACIÓN
//
// Permite:
// - Seleccionar empleado / directivo
// - Registrar necesidad
// - Definir brecha y prioridad
// - Recomendar intervención
// - Consultar necesidades registradas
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
// VALORES INICIALES
// ============================================================

const obtenerFechaHoy =
  () =>
    new Date()
      .toISOString()
      .slice(
        0,
        10
      );


const obtenerAnioActual =
  () =>
    new Date()
      .getFullYear();


const formularioInicial = {

  id_empleado:
    "",

  periodo:
    "Primer semestre",

  anio:
    obtenerAnioActual(),

  tipo_personal:
    "empleado",

  origen:
    "observacion",

  area_necesidad:
    "",

  competencia:
    "",

  descripcion:
    "",

  nivel_actual:
    "no_evaluado",

  nivel_requerido:
    "intermedio",

  brecha:
    "media",

  prioridad:
    "media",

  tipo_intervencion:
    "curso",

  recomendacion:
    "",

  fecha_deteccion:
    obtenerFechaHoy(),

  fecha_objetivo:
    "",

  observaciones:
    ""

};


// ============================================================
// COMPONENTE
// ============================================================

export default function NecesidadesCapacitacion({
  onBack
}) {

  // ==========================================================
  // ESTADOS
  // ==========================================================

  const [
    empleados,
    setEmpleados
  ] =
    useState(
      []
    );


  const [
    necesidades,
    setNecesidades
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
    filtroEstado,
    setFiltroEstado
  ] =
    useState(
      "todos"
    );


  const [
    filtroPrioridad,
    setFiltroPrioridad
  ] =
    useState(
      "todas"
    );


  const [
    busqueda,
    setBusqueda
  ] =
    useState(
      ""
    );


  // ==========================================================
  // TOKEN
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
                obtenerHeaders()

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
          "❌ Error cargando empleados:",
          err
        );


        setError(
          err.message ||
          "No fue posible cargar los empleados."
        );

      }

    };


  // ==========================================================
  // CARGAR NECESIDADES
  // ==========================================================

  const cargarNecesidades =
    async () => {

      try {

        const response =
          await fetch(
            `${API_URL}/api/capacitacion/necesidades`,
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
            "No fue posible cargar las necesidades."
          );

        }


        setNecesidades(
          Array.isArray(
            data?.necesidades
          )
            ? data.necesidades
            : []
        );


      } catch (
        err
      ) {

        console.error(
          "❌ Error cargando necesidades:",
          err
        );


        setError(
          err.message ||
          "No fue posible cargar las necesidades."
        );

      }

    };


  // ==========================================================
  // CARGA INICIAL
  // ==========================================================

  const cargarTodo =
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

          cargarNecesidades()

        ]);


      } finally {

        setCargando(
          false
        );

      }

    };


  useEffect(
    () => {

      cargarTodo();

    },
    []
  );


  // ==========================================================
  // CAMBIAR FORMULARIO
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
  // NOMBRE EMPLEADO
  // ==========================================================

  const obtenerNombreEmpleado =
    idEmpleado => {

      const empleado =
        empleados.find(
          item =>
            Number(
              item.id_empleado
            ) ===
            Number(
              idEmpleado
            )
        );


      if (
        !empleado
      ) {

        return `Empleado #${idEmpleado}`;

      }


      return (
        empleado.nombre ||
        empleado.nombre_completo ||
        empleado.nombre_empleado ||
        empleado.prospecto_nombre ||
        empleado.nombre_prospecto ||
        `Empleado #${idEmpleado}`
      );

    };


  // ==========================================================
  // GUARDAR NECESIDAD
  // ==========================================================

  const guardarNecesidad =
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
          !formulario.id_empleado
        ) {

          throw new Error(
            "Selecciona un empleado."
          );

        }


        if (
          !formulario.area_necesidad
            .trim()
        ) {

          throw new Error(
            "Escribe el área de necesidad."
          );

        }


        if (
          !formulario.descripcion
            .trim()
        ) {

          throw new Error(
            "Describe la necesidad detectada."
          );

        }


        const response =
          await fetch(
            `${API_URL}/api/capacitacion/necesidades`,
            {

              method:
                "POST",

              headers:
                obtenerHeaders(),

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
            "No fue posible registrar la necesidad."
          );

        }


        setMensaje(
          "✅ Necesidad de capacitación registrada correctamente."
        );


        setFormulario(
          formularioInicial
        );


        await cargarNecesidades();


      } catch (
        err
      ) {

        console.error(
          "❌ Error guardando necesidad:",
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
  // FILTROS
  // ==========================================================

  const necesidadesFiltradas =
    useMemo(
      () => {

        return necesidades
          .filter(
            necesidad => {

              const coincideEstado =
                filtroEstado ===
                  "todos" ||
                necesidad.estado ===
                  filtroEstado;


              const coincidePrioridad =
                filtroPrioridad ===
                  "todas" ||
                necesidad.prioridad ===
                  filtroPrioridad;


              const textoBusqueda =
                busqueda
                  .trim()
                  .toLowerCase();


              if (
                !textoBusqueda
              ) {

                return (
                  coincideEstado &&
                  coincidePrioridad
                );

              }


              const contenido =
                [

                  necesidad
                    .area_necesidad,

                  necesidad
                    .competencia,

                  necesidad
                    .descripcion,

                  obtenerNombreEmpleado(
                    necesidad
                      .id_empleado
                  )

                ]
                  .filter(
                    Boolean
                  )
                  .join(
                    " "
                  )
                  .toLowerCase();


              return (
                coincideEstado &&
                coincidePrioridad &&
                contenido.includes(
                  textoBusqueda
                )
              );

            }
          );

      },
      [
        necesidades,
        empleados,
        filtroEstado,
        filtroPrioridad,
        busqueda
      ]
    );


  // ==========================================================
  // RESUMEN
  // ==========================================================

  const totalPendientes =
    necesidades.filter(
      item =>
        [
          "detectada",
          "programada",
          "en_proceso"
        ].includes(
          item.estado
        )
    ).length;


  const totalPrioritarias =
    necesidades.filter(
      item =>
        [
          "alta",
          "urgente"
        ].includes(
          item.prioridad
        ) &&
        item.estado !==
          "atendida"
    ).length;


  const totalAtendidas =
    necesidades.filter(
      item =>
        item.estado ===
        "atendida"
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

            Detección de necesidades

          </h1>


          <p
            style={
              descripcionPrincipal
            }
          >

            Identifica brechas de conocimiento,
            habilidades y competencias para
            definir acciones de capacitación.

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
          RESUMEN
      ==================================================== */}

      <div
        style={
          resumenGrid
        }
      >

        <TarjetaResumen
          icono="🎯"
          valor={
            necesidades.length
          }
          texto="Necesidades detectadas"
        />


        <TarjetaResumen
          icono="⏳"
          valor={
            totalPendientes
          }
          texto="Pendientes"
        />


        <TarjetaResumen
          icono="🚨"
          valor={
            totalPrioritarias
          }
          texto="Prioridad alta"
        />


        <TarjetaResumen
          icono="✅"
          valor={
            totalAtendidas
          }
          texto="Atendidas"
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
          FORMULARIO
      ==================================================== */}

      <form
        onSubmit={
          guardarNecesidad
        }
        style={
          tarjetaFormulario
        }
      >

        <div
          style={
            encabezadoFormulario
          }
        >

          <div>

            <h2
              style={
                tituloSeccion
              }
            >
              Registrar nueva necesidad
            </h2>


            <p
              style={
                textoSeccion
              }
            >
              Completa la información
              del empleado y la brecha
              detectada.
            </p>

          </div>

        </div>


        {/* ==================================================
            EMPLEADO
        ================================================== */}

        <div
          style={
            gridFormulario
          }
        >

          <Campo
            titulo="Empleado / directivo *"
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
                      empleado.id_empleado
                    }
                    value={
                      empleado.id_empleado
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
            titulo="Nivel del personal"
          >

            <select
              style={
                input
              }
              value={
                formulario
                  .tipo_personal
              }
              onChange={
                e =>
                  cambiarCampo(
                    "tipo_personal",
                    e.target.value
                  )
              }
            >

              <option value="empleado">
                Empleado
              </option>

              <option value="supervisor">
                Supervisor
              </option>

              <option value="coordinador">
                Coordinador
              </option>

              <option value="gerente">
                Gerente
              </option>

              <option value="directivo">
                Directivo
              </option>

              <option value="otro">
                Otro
              </option>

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
                formulario
                  .periodo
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
              min="2020"
              max="2100"
              value={
                formulario
                  .anio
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

        </div>


        {/* ==================================================
            ORIGEN
        ================================================== */}

        <div
          style={
            separador
          }
        />


        <h3
          style={
            subtituloFormulario
          }
        >
          Origen de la necesidad
        </h3>


        <div
          style={
            gridFormulario
          }
        >

          <Campo
            titulo="Origen"
          >

            <select
              style={
                input
              }
              value={
                formulario
                  .origen
              }
              onChange={
                e =>
                  cambiarCampo(
                    "origen",
                    e.target.value
                  )
              }
            >

              <option value="evaluacion_desempeno">
                Evaluación de desempeño
              </option>

              <option value="evaluacion_directiva">
                Evaluación directiva
              </option>

              <option value="entrevista">
                Entrevista
              </option>

              <option value="observacion">
                Observación
              </option>

              <option value="incidencia">
                Incidencia
              </option>

              <option value="resultado_prueba">
                Resultado de prueba
              </option>

              <option value="solicitud_empleado">
                Solicitud del empleado
              </option>

              <option value="solicitud_jefe">
                Solicitud del jefe
              </option>

              <option value="objetivo_empresa">
                Objetivo de la empresa
              </option>

              <option value="otro">
                Otro
              </option>

            </select>

          </Campo>


          <Campo
            titulo="Fecha de detección"
          >

            <input
              type="date"
              style={
                input
              }
              value={
                formulario
                  .fecha_deteccion
              }
              onChange={
                e =>
                  cambiarCampo(
                    "fecha_deteccion",
                    e.target.value
                  )
              }
            />

          </Campo>

        </div>


        {/* ==================================================
            NECESIDAD
        ================================================== */}

        <div
          style={
            gridFormulario
          }
        >

          <Campo
            titulo="Área de necesidad *"
          >

            <input
              type="text"
              style={
                input
              }
              placeholder="Ej. Liderazgo, comunicación, productividad..."
              value={
                formulario
                  .area_necesidad
              }
              onChange={
                e =>
                  cambiarCampo(
                    "area_necesidad",
                    e.target.value
                  )
              }
            />

          </Campo>


          <Campo
            titulo="Competencia"
          >

            <input
              type="text"
              style={
                input
              }
              placeholder="Ej. Manejo de conflictos"
              value={
                formulario
                  .competencia
              }
              onChange={
                e =>
                  cambiarCampo(
                    "competencia",
                    e.target.value
                  )
              }
            />

          </Campo>

        </div>


        <Campo
          titulo="Descripción de la necesidad *"
        >

          <textarea
            style={
              textarea
            }
            rows="4"
            placeholder="Describe qué situación se detectó, qué necesita mejorar y por qué..."
            value={
              formulario
                .descripcion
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


        {/* ==================================================
            NIVEL / BRECHA
        ================================================== */}

        <div
          style={
            separador
          }
        />


        <h3
          style={
            subtituloFormulario
          }
        >
          Evaluación de la brecha
        </h3>


        <div
          style={
            gridFormulario
          }
        >

          <Campo
            titulo="Nivel actual"
          >

            <select
              style={
                input
              }
              value={
                formulario
                  .nivel_actual
              }
              onChange={
                e =>
                  cambiarCampo(
                    "nivel_actual",
                    e.target.value
                  )
              }
            >

              <option value="no_evaluado">
                No evaluado
              </option>

              <option value="bajo">
                Bajo
              </option>

              <option value="medio">
                Medio
              </option>

              <option value="alto">
                Alto
              </option>

            </select>

          </Campo>


          <Campo
            titulo="Nivel requerido"
          >

            <select
              style={
                input
              }
              value={
                formulario
                  .nivel_requerido
              }
              onChange={
                e =>
                  cambiarCampo(
                    "nivel_requerido",
                    e.target.value
                  )
              }
            >

              <option value="basico">
                Básico
              </option>

              <option value="intermedio">
                Intermedio
              </option>

              <option value="avanzado">
                Avanzado
              </option>

            </select>

          </Campo>


          <Campo
            titulo="Brecha"
          >

            <select
              style={
                input
              }
              value={
                formulario
                  .brecha
              }
              onChange={
                e =>
                  cambiarCampo(
                    "brecha",
                    e.target.value
                  )
              }
            >

              <option value="baja">
                Baja
              </option>

              <option value="media">
                Media
              </option>

              <option value="alta">
                Alta
              </option>

              <option value="critica">
                Crítica
              </option>

            </select>

          </Campo>


          <Campo
            titulo="Prioridad"
          >

            <select
              style={
                input
              }
              value={
                formulario
                  .prioridad
              }
              onChange={
                e =>
                  cambiarCampo(
                    "prioridad",
                    e.target.value
                  )
              }
            >

              <option value="baja">
                Baja
              </option>

              <option value="media">
                Media
              </option>

              <option value="alta">
                Alta
              </option>

              <option value="urgente">
                Urgente
              </option>

            </select>

          </Campo>

        </div>


        {/* ==================================================
            INTERVENCIÓN
        ================================================== */}

        <div
          style={
            separador
          }
        />


        <h3
          style={
            subtituloFormulario
          }
        >
          Acción recomendada
        </h3>


        <div
          style={
            gridFormulario
          }
        >

          <Campo
            titulo="Tipo de intervención"
          >

            <select
              style={
                input
              }
              value={
                formulario
                  .tipo_intervencion
              }
              onChange={
                e =>
                  cambiarCampo(
                    "tipo_intervencion",
                    e.target.value
                  )
              }
            >

              <option value="curso">
                Curso
              </option>

              <option value="taller">
                Taller
              </option>

              <option value="dinamica">
                Dinámica
              </option>

              <option value="coaching">
                Coaching
              </option>

              <option value="mentoria">
                Mentoría
              </option>

              <option value="certificacion">
                Certificación
              </option>

              <option value="lectura">
                Lectura
              </option>

              <option value="practica">
                Práctica
              </option>

              <option value="otro">
                Otro
              </option>

            </select>

          </Campo>


          <Campo
            titulo="Fecha objetivo"
          >

            <input
              type="date"
              style={
                input
              }
              value={
                formulario
                  .fecha_objetivo
              }
              onChange={
                e =>
                  cambiarCampo(
                    "fecha_objetivo",
                    e.target.value
                  )
              }
            />

          </Campo>

        </div>


        <Campo
          titulo="Recomendación"
        >

          <textarea
            style={
              textarea
            }
            rows="3"
            placeholder="Ej. Taller de liderazgo y manejo de conflictos..."
            value={
              formulario
                .recomendacion
            }
            onChange={
              e =>
                cambiarCampo(
                  "recomendacion",
                  e.target.value
                )
            }
          />

        </Campo>


        <Campo
          titulo="Observaciones"
        >

          <textarea
            style={
              textarea
            }
            rows="3"
            placeholder="Información adicional..."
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


        <div
          style={
            accionesFormulario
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
                : "Guardar necesidad"
            }

          </button>

        </div>

      </form>


      {/* ====================================================
          LISTADO
      ==================================================== */}

      <div
        style={
          tarjetaListado
        }
      >

        <div
          style={
            encabezadoListado
          }
        >

          <div>

            <h2
              style={
                tituloSeccion
              }
            >
              Necesidades registradas
            </h2>


            <p
              style={
                textoSeccion
              }
            >
              Consulta las brechas detectadas
              y su estado de atención.
            </p>

          </div>

        </div>


        {/* ==================================================
            FILTROS
        ================================================== */}

        <div
          style={
            filtros
          }
        >

          <input
            style={
              inputBusqueda
            }
            type="text"
            placeholder="Buscar empleado, área o competencia..."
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
              inputFiltro
            }
            value={
              filtroEstado
            }
            onChange={
              e =>
                setFiltroEstado(
                  e.target.value
                )
            }
          >

            <option value="todos">
              Todos los estados
            </option>

            <option value="detectada">
              Detectada
            </option>

            <option value="programada">
              Programada
            </option>

            <option value="en_proceso">
              En proceso
            </option>

            <option value="atendida">
              Atendida
            </option>

            <option value="cancelada">
              Cancelada
            </option>

          </select>


          <select
            style={
              inputFiltro
            }
            value={
              filtroPrioridad
            }
            onChange={
              e =>
                setFiltroPrioridad(
                  e.target.value
                )
            }
          >

            <option value="todas">
              Todas las prioridades
            </option>

            <option value="urgente">
              Urgente
            </option>

            <option value="alta">
              Alta
            </option>

            <option value="media">
              Media
            </option>

            <option value="baja">
              Baja
            </option>

          </select>

        </div>


        {/* ==================================================
            CONTENIDO
        ================================================== */}

        {cargando ? (

          <div
            style={
              estadoVacio
            }
          >

            ⏳ Cargando información...

          </div>

        ) : necesidadesFiltradas.length ===
            0 ? (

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
              🎯
            </div>

            <strong>
              No hay necesidades registradas.
            </strong>

            <span>
              Cuando registres una aparecerá aquí.
            </span>

          </div>

        ) : (

          <div
            style={
              listaNecesidades
            }
          >

            {necesidadesFiltradas.map(
              necesidad => (

                <TarjetaNecesidad
                  key={
                    necesidad.id_necesidad
                  }
                  necesidad={
                    necesidad
                  }
                  nombreEmpleado={
                    obtenerNombreEmpleado(
                      necesidad
                        .id_empleado
                    )
                  }
                />

              )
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
// TARJETA NECESIDAD
// ============================================================

function TarjetaNecesidad({
  necesidad,
  nombreEmpleado
}) {

  const prioridad =
    necesidad.prioridad ||
    "media";


  const estado =
    necesidad.estado ||
    "detectada";


  const coloresPrioridad = {

    baja: {
      fondo:
        "#ecfdf5",
      texto:
        "#047857"
    },

    media: {
      fondo:
        "#fff7ed",
      texto:
        "#c2410c"
    },

    alta: {
      fondo:
        "#fff1f2",
      texto:
        "#be123c"
    },

    urgente: {
      fondo:
        "#450a0a",
      texto:
        "#ffffff"
    }

  };


  const color =
    coloresPrioridad[
      prioridad
    ] ||
    coloresPrioridad.media;


  return (

    <div
      style={
        tarjetaNecesidad
      }
    >

      <div
        style={
          necesidadEncabezado
        }
      >

        <div>

          <div
            style={
              nombreEmpleadoStyle
            }
          >

            👤 {nombreEmpleado}

          </div>


          <h3
            style={
              necesidadTitulo
            }
          >

            {
              necesidad
                .area_necesidad
            }

          </h3>


          {necesidad.competencia && (

            <div
              style={
                competenciaTexto
              }
            >

              {
                necesidad
                  .competencia
              }

            </div>

          )}

        </div>


        <span
          style={{

            ...badge,

            background:
              color.fondo,

            color:
              color.texto

          }}
        >

          {
            prioridad
              .toUpperCase()
          }

        </span>

      </div>


      <p
        style={
          descripcionNecesidad
        }
      >

        {
          necesidad
            .descripcion
        }

      </p>


      <div
        style={
          datosNecesidad
        }
      >

        <Dato
          titulo="Personal"
          valor={
            necesidad
              .tipo_personal
          }
        />


        <Dato
          titulo="Brecha"
          valor={
            necesidad
              .brecha
          }
        />


        <Dato
          titulo="Intervención"
          valor={
            necesidad
              .tipo_intervencion ||
            "Sin definir"
          }
        />


        <Dato
          titulo="Estado"
          valor={
            estado
          }
        />

      </div>


      {necesidad.recomendacion && (

        <div
          style={
            recomendacionBox
          }
        >

          <strong>
            Recomendación:
          </strong>

          <span>
            {
              necesidad
                .recomendacion
            }
          </span>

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

        {
          String(
            valor ||
            "-"
          )
            .replaceAll(
              "_",
              " "
            )
        }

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

  lineHeight:
    "1.6",

  maxWidth:
    "680px"

};


const botonVolver = {

  background:
    "#ffffff",

  border:
    "1px solid #d8deea",

  borderRadius:
    "11px",

  padding:
    "10px 18px",

  fontWeight:
    "800",

  color:
    "#334155",

  cursor:
    "pointer"

};


const resumenGrid = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit, minmax(180px, 1fr))",

  gap:
    "14px",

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
    "17px",

  background:
    "#ffffff",

  border:
    "1px solid #e3e8f0",

  borderRadius:
    "14px",

  boxShadow:
    "0 5px 15px rgba(15,23,42,.05)"

};


const iconoResumen = {

  width:
    "44px",

  height:
    "44px",

  borderRadius:
    "12px",

  background:
    "#f2edff",

  display:
    "flex",

  alignItems:
    "center",

  justifyContent:
    "center",

  fontSize:
    "21px"

};


const valorResumen = {

  fontSize:
    "22px",

  fontWeight:
    "900",

  color:
    "#172554"

};


const textoResumen = {

  marginTop:
    "2px",

  color:
    "#64748b",

  fontSize:
    "12px"

};


const tarjetaFormulario = {

  padding:
    "24px",

  background:
    "#ffffff",

  border:
    "1px solid #e1e7f0",

  borderRadius:
    "17px",

  boxShadow:
    "0 7px 20px rgba(15,23,42,.05)",

  marginBottom:
    "25px"

};


const encabezadoFormulario = {

  display:
    "flex",

  justifyContent:
    "space-between",

  alignItems:
    "center",

  marginBottom:
    "20px"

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


const textoSeccion = {

  margin:
    0,

  color:
    "#64748b",

  fontSize:
    "13px"

};


const subtituloFormulario = {

  margin:
    "5px 0 15px",

  color:
    "#334155",

  fontSize:
    "15px",

  fontWeight:
    "900"

};


const gridFormulario = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit, minmax(230px, 1fr))",

  gap:
    "16px",

  marginBottom:
    "16px"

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


const separador = {

  height:
    "1px",

  background:
    "#edf0f5",

  margin:
    "8px 0 20px"

};


const accionesFormulario = {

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


const tarjetaListado = {

  padding:
    "24px",

  background:
    "#ffffff",

  border:
    "1px solid #e1e7f0",

  borderRadius:
    "17px",

  boxShadow:
    "0 7px 20px rgba(15,23,42,.05)"

};


const encabezadoListado = {

  marginBottom:
    "18px"

};


const filtros = {

  display:
    "grid",

  gridTemplateColumns:
    "minmax(250px, 2fr) repeat(2, minmax(170px, 1fr))",

  gap:
    "10px",

  marginBottom:
    "20px"

};


const inputBusqueda = {

  ...input

};


const inputFiltro = {

  ...input

};


const estadoVacio = {

  minHeight:
    "160px",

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

  textAlign:
    "center",

  border:
    "1px dashed #d7deea",

  borderRadius:
    "12px",

  background:
    "#fafbfe"

};


const iconoVacio = {

  fontSize:
    "31px"

};


const listaNecesidades = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(auto-fit, minmax(320px, 1fr))",

  gap:
    "14px"

};


const tarjetaNecesidad = {

  border:
    "1px solid #e3e8f0",

  borderRadius:
    "14px",

  padding:
    "18px",

  background:
    "#ffffff",

  boxShadow:
    "0 4px 12px rgba(15,23,42,.04)"

};


const necesidadEncabezado = {

  display:
    "flex",

  justifyContent:
    "space-between",

  gap:
    "12px",

  alignItems:
    "flex-start"

};


const nombreEmpleadoStyle = {

  color:
    "#7c3aed",

  fontSize:
    "12px",

  fontWeight:
    "800",

  marginBottom:
    "5px"

};


const necesidadTitulo = {

  margin:
    0,

  color:
    "#172554",

  fontSize:
    "17px"

};


const competenciaTexto = {

  marginTop:
    "4px",

  color:
    "#64748b",

  fontSize:
    "12px"

};


const badge = {

  padding:
    "6px 8px",

  borderRadius:
    "7px",

  fontSize:
    "10px",

  fontWeight:
    "900",

  whiteSpace:
    "nowrap"

};


const descripcionNecesidad = {

  color:
    "#64748b",

  fontSize:
    "13px",

  lineHeight:
    "1.55",

  margin:
    "14px 0"

};


const datosNecesidad = {

  display:
    "grid",

  gridTemplateColumns:
    "repeat(2, minmax(0, 1fr))",

  gap:
    "12px",

  padding:
    "13px",

  borderRadius:
    "10px",

  background:
    "#f8fafc"

};


const datoTitulo = {

  color:
    "#94a3b8",

  fontSize:
    "10px",

  textTransform:
    "uppercase",

  fontWeight:
    "800"

};


const datoValor = {

  color:
    "#334155",

  fontSize:
    "12px",

  fontWeight:
    "700",

  marginTop:
    "3px",

  textTransform:
    "capitalize"

};


const recomendacionBox = {

  marginTop:
    "13px",

  display:
    "flex",

  flexDirection:
    "column",

  gap:
    "4px",

  padding:
    "11px",

  background:
    "#f5f3ff",

  color:
    "#5b21b6",

  borderRadius:
    "9px",

  fontSize:
    "12px",

  lineHeight:
    "1.45"

};