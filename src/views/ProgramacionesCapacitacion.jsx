// ============================================================
// src/views/ProgramacionesCapacitacion.jsx
// ============================================================
// MIRRORSOUL - RH
// GESTIÓN DE CAPACITACIONES PROGRAMADAS
// ============================================================

import React, {
  useEffect,
  useMemo,
  useState
} from "react";

import { getToken } from "../services/AuthService";

// ============================================================
// API
// ============================================================

const API_URL =
  import.meta.env.VITE_API_URL ||
  `http://${window.location.hostname}:5000`;

const ENDPOINT =
  `${API_URL}/api/capacitacion/programaciones`;

// ============================================================
// ESTADOS
// ============================================================

const ESTADOS = {
  programada: {
    nombre: "Programada",
    color: "#2563eb",
    fondo: "#dbeafe"
  },

  en_curso: {
    nombre: "En curso",
    color: "#b45309",
    fondo: "#fef3c7"
  },

  completada: {
    nombre: "Completada",
    color: "#15803d",
    fondo: "#dcfce7"
  },

  cancelada: {
    nombre: "Cancelada",
    color: "#b91c1c",
    fondo: "#fee2e2"
  }
};

// ============================================================
// FUNCIONES AUXILIARES
// ============================================================

function obtenerHeaders() {
  return {
    "Content-Type": "application/json",
    Authorization: `Bearer ${getToken()}`
  };
}

async function solicitar(url, opciones = {}) {
  const response = await fetch(url, {
    ...opciones,
    headers: {
      ...obtenerHeaders(),
      ...opciones.headers
    }
  });

  const data = await response.json();

  if (!response.ok || !data.success) {
    throw new Error(
      data.message ||
      "No fue posible realizar la operación."
    );
  }

  return data;
}

function formatearFecha(fecha) {
  if (!fecha) return "Sin definir";

  const partes = String(fecha)
    .slice(0, 10)
    .split("-");

  if (partes.length !== 3) {
    return fecha;
  }

  return `${partes[2]}/${partes[1]}/${partes[0]}`;
}

function formatearHora(hora) {
  if (!hora) return "--:--";

  return String(hora).slice(0, 5);
}

function formatearMoneda(valor) {
  return Number(valor || 0).toLocaleString(
    "es-MX",
    {
      style: "currency",
      currency: "MXN"
    }
  );
}

function formatearTexto(valor) {
  if (!valor) return "Sin registrar";

  const texto = String(valor)
    .replace(/_/g, " ");

  return (
    texto.charAt(0).toUpperCase() +
    texto.slice(1)
  );
}

function estaActivo(valor) {
  return (
    valor === true ||
    Number(valor) === 1
  );
}

// ============================================================
// COMPONENTE PRINCIPAL
// ============================================================

export default function ProgramacionesCapacitacion({
  onBack
}) {

  // ==========================================================
  // ESTADOS DEL COMPONENTE
  // ==========================================================

  const [programaciones, setProgramaciones] =
    useState([]);

  const [cargando, setCargando] =
    useState(true);

  const [guardando, setGuardando] =
    useState(false);

  const [error, setError] =
    useState("");

  const [mensaje, setMensaje] =
    useState("");

  const [busqueda, setBusqueda] =
    useState("");

  const [filtroEstado, setFiltroEstado] =
    useState("todos");

  const [filtroModalidad, setFiltroModalidad] =
    useState("todos");

  const [detalle, setDetalle] =
    useState(null);

  const [cargandoDetalle, setCargandoDetalle] =
    useState(false);

  const [confirmacion, setConfirmacion] =
    useState(null);

  // ==========================================================
  // CARGAR PROGRAMACIONES
  // ==========================================================

  const cargarProgramaciones = async () => {

    try {

      setCargando(true);
      setError("");

      const data = await solicitar(ENDPOINT);

      setProgramaciones(
        Array.isArray(data.programaciones)
          ? data.programaciones
          : []
      );

    } catch (error) {

      setError(error.message);

    } finally {

      setCargando(false);

    }
  };

  useEffect(() => {

    cargarProgramaciones();

  }, []);

  // ==========================================================
  // RESUMEN
  // ==========================================================

  const resumen = useMemo(() => {

    return {
      total: programaciones.length,

      programadas: programaciones.filter(
        p => p.estado === "programada"
      ).length,

      enCurso: programaciones.filter(
        p => p.estado === "en_curso"
      ).length,

      completadas: programaciones.filter(
        p => p.estado === "completada"
      ).length,

      canceladas: programaciones.filter(
        p => p.estado === "cancelada"
      ).length
    };

  }, [programaciones]);

  // ==========================================================
  // FILTRAR PROGRAMACIONES
  // ==========================================================

  const programacionesFiltradas = useMemo(() => {

    const texto =
      busqueda.trim().toLowerCase();

    return programaciones.filter(p => {

      const contenido = [
        p.capacitacion,
        p.nombre_grupo,
        p.instructor,
        p.proveedor,
        p.lugar,
        p.motivo
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();

      const coincideBusqueda =
        !texto || contenido.includes(texto);

      const coincideEstado =
        filtroEstado === "todos" ||
        p.estado === filtroEstado;

      const coincideModalidad =
        filtroModalidad === "todos" ||
        p.modalidad === filtroModalidad;

      return (
        coincideBusqueda &&
        coincideEstado &&
        coincideModalidad
      );

    });

  }, [
    programaciones,
    busqueda,
    filtroEstado,
    filtroModalidad
  ]);

  // ==========================================================
  // VER DETALLE
  // ==========================================================

  const abrirDetalle = async (id) => {

    try {

      setCargandoDetalle(true);
      setError("");
      setDetalle(null);

      const data = await solicitar(
        `${ENDPOINT}/${id}`
      );

      setDetalle({
        programacion: data.programacion,
        capacitacion: data.capacitacion,
        participantes:
          data.participantes || []
      });

    } catch (error) {

      setError(error.message);

    } finally {

      setCargandoDetalle(false);

    }
  };

  // ==========================================================
  // SOLICITAR CAMBIO DE ESTADO
  // ==========================================================

  const solicitarCambioEstado = (
    programacion,
    nuevoEstado
  ) => {

    setConfirmacion({
      programacion,
      nuevoEstado
    });

  };

  // ==========================================================
  // ACTUALIZAR ESTADO
  // ==========================================================

  const actualizarEstado = async () => {

    if (!confirmacion || guardando) return;

    const {
      programacion,
      nuevoEstado
    } = confirmacion;

    try {

      setGuardando(true);
      setError("");
      setMensaje("");

      const data = await solicitar(
        `${ENDPOINT}/${programacion.id_programacion}/estado`,
        {
          method: "PUT",

          body: JSON.stringify({
            estado: nuevoEstado
          })
        }
      );

      setMensaje(
        data.message ||
        "Estado actualizado correctamente."
      );

      setConfirmacion(null);

      await cargarProgramaciones();

      if (
        detalle?.programacion?.id_programacion ===
        programacion.id_programacion
      ) {

        await abrirDetalle(
          programacion.id_programacion
        );

      }

    } catch (error) {

      setError(error.message);
      setConfirmacion(null);

    } finally {

      setGuardando(false);

    }
  };

  // ==========================================================
  // BOTONES SEGÚN ESTADO
  // ==========================================================

  const renderizarAcciones = (
    programacion,
    mostrarDetalle = true
  ) => (

    <div className="pc-acciones">

      {mostrarDetalle && (

        <button
          className="pc-btn pc-btn-azul"
          disabled={cargandoDetalle || guardando}
          onClick={() =>
            abrirDetalle(
              programacion.id_programacion
            )
          }
        >
          {programacion.estado === "completada" ? "Ver resultados" : "Ver detalle"}
        </button>

      )}

      {programacion.estado === "programada" && (

        <button
          className="pc-btn pc-btn-verde"
          disabled={guardando}
          onClick={() =>
            solicitarCambioEstado(
              programacion,
              "en_curso"
            )
          }
        >
          Iniciar
        </button>

      )}

      {programacion.estado === "en_curso" && (

        <button
          className="pc-btn pc-btn-verde"
          disabled={guardando}
          onClick={() =>
            solicitarCambioEstado(
              programacion,
              "completada"
            )
          }
        >
          Finalizar
        </button>

      )}

      {[
        "programada",
        "en_curso"
      ].includes(programacion.estado) && (

        <button
          className="pc-btn pc-btn-rojo"
          disabled={guardando}
          onClick={() =>
            solicitarCambioEstado(
              programacion,
              "cancelada"
            )
          }
        >
          Cancelar
        </button>

      )}

    </div>

  );

  // ==========================================================
  // VISTA PRINCIPAL
  // ==========================================================

  return (

    <div className="pc-contenedor">

      <style>{estilos}</style>

      {/* ===================================================
          ENCABEZADO
      =================================================== */}

      <div className="pc-encabezado">

        <div>

          <span className="pc-etiqueta">
            MIRRORSOUL · RECURSOS HUMANOS
          </span>

          <h1>
            Capacitaciones programadas
          </h1>

          <p>
            Administra los cursos, talleres,
            participantes y actividades de
            capacitación de tu organización.
          </p>

        </div>

        <button
          className="pc-btn pc-btn-secundario"
          onClick={onBack}
        >
          ← Regresar
        </button>

      </div>

      {/* ===================================================
          MENSAJES
      =================================================== */}

      {error && (

        <div className="pc-alerta pc-alerta-error">

          <span>{error}</span>

          <button
            onClick={() => setError("")}
          >
            ×
          </button>

        </div>

      )}

      {mensaje && (

        <div className="pc-alerta pc-alerta-exito">

          <span>{mensaje}</span>

          <button
            onClick={() => setMensaje("")}
          >
            ×
          </button>

        </div>

      )}

      {/* ===================================================
          TARJETAS DE RESUMEN
      =================================================== */}

      <div className="pc-resumen">

        <TarjetaResumen
          titulo="Total"
          cantidad={resumen.total}
          descripcion="Capacitaciones registradas"
          color="#7c3aed"
          seleccionado={filtroEstado === "todos"}
          onClick={() => setFiltroEstado("todos")}
        />

        <TarjetaResumen
          titulo="Programadas"
          cantidad={resumen.programadas}
          descripcion="Pendientes de iniciar"
          color="#2563eb"
          seleccionado={
            filtroEstado === "programada"
          }
          onClick={() =>
            setFiltroEstado("programada")
          }
        />

        <TarjetaResumen
          titulo="En curso"
          cantidad={resumen.enCurso}
          descripcion="Actualmente en ejecución"
          color="#d97706"
          seleccionado={
            filtroEstado === "en_curso"
          }
          onClick={() =>
            setFiltroEstado("en_curso")
          }
        />

        <TarjetaResumen
          titulo="Completadas"
          cantidad={resumen.completadas}
          descripcion="Capacitaciones finalizadas"
          color="#16a34a"
          seleccionado={
            filtroEstado === "completada"
          }
          onClick={() =>
            setFiltroEstado("completada")
          }
        />

        <TarjetaResumen
          titulo="Canceladas"
          cantidad={resumen.canceladas}
          descripcion="Capacitaciones canceladas"
          color="#dc2626"
          seleccionado={
            filtroEstado === "cancelada"
          }
          onClick={() =>
            setFiltroEstado("cancelada")
          }
        />

      </div>

      {/* ===================================================
          FILTROS
      =================================================== */}

      <div className="pc-panel">

        <div className="pc-panel-titulo">

          <div>

            <h2>
              Programación de capacitaciones
            </h2>

            <p>
              Consulta y administra las
              capacitaciones registradas.
            </p>

          </div>

          <button
            className="pc-btn pc-btn-secundario"
            onClick={cargarProgramaciones}
            disabled={cargando || guardando}
          >
            {cargando
              ? "Actualizando..."
              : "Actualizar"}
          </button>

        </div>

        <div className="pc-filtros">

          <div className="pc-campo">

            <label>
              Buscar capacitación
            </label>

            <input
              type="text"
              placeholder="Curso, grupo o instructor..."
              value={busqueda}
              onChange={e =>
                setBusqueda(e.target.value)
              }
            />

          </div>

          <div className="pc-campo">

            <label>Estado</label>

            <select
              value={filtroEstado}
              onChange={e =>
                setFiltroEstado(e.target.value)
              }
            >

              <option value="todos">
                Todos los estados
              </option>

              <option value="programada">
                Programadas
              </option>

              <option value="en_curso">
                En curso
              </option>

              <option value="completada">
                Completadas
              </option>

              <option value="cancelada">
                Canceladas
              </option>

            </select>

          </div>

          <div className="pc-campo">

            <label>Modalidad</label>

            <select
              value={filtroModalidad}
              onChange={e =>
                setFiltroModalidad(e.target.value)
              }
            >

              <option value="todos">
                Todas las modalidades
              </option>

              <option value="presencial">
                Presencial
              </option>

              <option value="virtual">
                Virtual
              </option>

              <option value="hibrida">
                Híbrida
              </option>

              <option value="autogestiva">
                Autogestiva
              </option>

            </select>

          </div>

          <button
            className="pc-btn pc-btn-secundario"
            onClick={() => {

              setBusqueda("");
              setFiltroEstado("todos");
              setFiltroModalidad("todos");

            }}
          >
            Limpiar filtros
          </button>

        </div>

        <div className="pc-resultados">

          {programacionesFiltradas.length}
          {" "}
          capacitaciones encontradas

        </div>

        {/* =================================================
            TABLA
        ================================================= */}

        {cargando ? (

          <div className="pc-vacio">
            Cargando capacitaciones...
          </div>

        ) : programacionesFiltradas.length === 0 ? (

          <div className="pc-vacio">

            <h3>
              No hay capacitaciones para mostrar
            </h3>

            <p>
              Puedes programar nuevos cursos
              desde el catálogo de capacitaciones.
            </p>

          </div>

        ) : (

          <div className="pc-tabla-scroll">

            <table className="pc-tabla">

              <thead>

                <tr>
                  <th>Capacitación</th>
                  <th>Grupo</th>
                  <th>Fecha de inicio</th>
                  <th>Fecha de término</th>
                  <th>Instructor</th>
                  <th>Modalidad</th>
                  <th>Participantes</th>
                  <th>Requisitos</th>
                  <th>Estado</th>
                  <th>Acciones</th>
                </tr>

              </thead>

              <tbody>

                {programacionesFiltradas.map(p => (

                  <tr key={p.id_programacion}>

                    <td>

                      <strong>
                        {p.capacitacion}
                      </strong>

                      <small>
                        {formatearTexto(p.tipo)}
                      </small>

                    </td>

                    <td>
                      {p.nombre_grupo || "Sin grupo"}
                    </td>

                    <td>

                      {formatearFecha(
                        p.fecha_programada
                      )}

                      <small>
                        {formatearHora(
                          p.hora_inicio
                        )}
                      </small>

                    </td>

                    <td>

                      {formatearFecha(
                        p.fecha_fin_programada
                      )}

                      <small>
                        {formatearHora(
                          p.hora_fin
                        )}
                      </small>

                    </td>

                    <td>
                      {p.instructor || "Sin asignar"}
                    </td>

                    <td>
                      {formatearTexto(p.modalidad)}
                    </td>

                    <td>

                      <strong>
                        {p.total_participantes || 0}
                      </strong>

                      {p.cupo_maximo
                        ? ` / ${p.cupo_maximo}`
                        : ""}

                    </td>

                    <td>

                      <div className="pc-requisitos">

                        {estaActivo(
                          p.requiere_evaluacion
                        ) && (

                          <span>Evaluación</span>

                        )}

                        {estaActivo(
                          p.requiere_evidencia
                        ) && (

                          <span>Evidencia</span>

                        )}

                        {estaActivo(
                          p.genera_constancia
                        ) && (

                          <span>Constancia</span>

                        )}

                        {!estaActivo(
                          p.requiere_evaluacion
                        ) &&
                        !estaActivo(
                          p.requiere_evidencia
                        ) &&
                        !estaActivo(
                          p.genera_constancia
                        ) && (

                          <small>
                            Sin requisitos
                          </small>

                        )}

                      </div>

                    </td>

                    <td>

                      <EstadoBadge
                        estado={p.estado}
                      />

                    </td>

                    <td>

                      {renderizarAcciones(p)}

                    </td>

                  </tr>

                ))}

              </tbody>

            </table>

          </div>

        )}

      </div>

      {/* ===================================================
          CARGANDO DETALLE
      =================================================== */}

      {cargandoDetalle && (

        <div className="pc-modal-fondo">

          <div className="pc-modal pc-modal-pequeno">

            <h3>
              Cargando información...
            </h3>

          </div>

        </div>

      )}

      {/* ===================================================
          MODAL DETALLE
      =================================================== */}

      {detalle && !cargandoDetalle && (

        <div className="pc-modal-fondo">

          <div
            className="pc-modal"
            role="dialog"
            aria-modal="true"
            aria-label="Detalle de capacitación"
          >

            <div className="pc-modal-encabezado">

              <div>

                <span className="pc-etiqueta">
                  {detalle.programacion.estado === "completada" ? "RESUMEN DE CAPACITACIÓN" : "DETALLE DE CAPACITACIÓN"}
                </span>

                <h2>
                  {detalle.capacitacion?.nombre ||
                    "Capacitación"}
                </h2>

                <p>
                  {detalle.programacion.nombre_grupo ||
                    "Sin grupo"}
                </p>

              </div>

              <button
                className="pc-cerrar"
                disabled={guardando}
                onClick={() => setDetalle(null)}
                aria-label="Cerrar detalle"
              >
                ×
              </button>

            </div>

            <div className="pc-modal-contenido">

              <EstadoBadge
                estado={
                  detalle.programacion.estado
                }
              />

              {error && (

                <div className="pc-alerta pc-alerta-error">
                  {error}
                </div>

              )}

              {["completada", "cancelada"].includes(detalle.programacion.estado) ? (
                <ResumenCerrado detalle={detalle} />
              ) : <>
              {/* INFORMACIÓN GENERAL */}

              <h3 className="pc-subtitulo">
                Información general
              </h3>

              <div className="pc-datos-grid">

                <Dato
                  titulo="Grupo"
                  valor={
                    detalle.programacion.nombre_grupo
                  }
                />

                <Dato
                  titulo="Motivo"
                  valor={
                    detalle.programacion.motivo
                  }
                />

                <Dato
                  titulo="Instructor"
                  valor={
                    detalle.programacion.instructor
                  }
                />

                <Dato
                  titulo="Proveedor"
                  valor={
                    detalle.programacion.proveedor
                  }
                />

                <Dato
                  titulo="Fecha de inicio"
                  valor={formatearFecha(
                    detalle.programacion.fecha_programada
                  )}
                />

                <Dato
                  titulo="Hora de inicio"
                  valor={formatearHora(
                    detalle.programacion.hora_inicio
                  )}
                />

                <Dato
                  titulo="Fecha de término"
                  valor={formatearFecha(
                    detalle.programacion.fecha_fin_programada
                  )}
                />

                <Dato
                  titulo="Hora de término"
                  valor={formatearHora(
                    detalle.programacion.hora_fin
                  )}
                />

                <Dato
                  titulo="Modalidad"
                  valor={formatearTexto(
                    detalle.programacion.modalidad
                  )}
                />

                <Dato
                  titulo="Lugar"
                  valor={
                    detalle.programacion.lugar
                  }
                />

                <Dato
                  titulo="Costo registrado"
                  valor={formatearMoneda(
                    detalle.programacion.costo
                  )}
                />

                <Dato
                  titulo="Participantes"
                  valor={
                    `${detalle.participantes.length}` +
                    (
                      detalle.programacion.cupo_maximo
                        ? ` / ${detalle.programacion.cupo_maximo}`
                        : ""
                    )
                  }
                />

                <Dato
                  titulo="Enlace virtual"
                  valor={
                    detalle.programacion.enlace_virtual
                  }
                />

                <Dato
                  titulo="Observaciones"
                  valor={
                    detalle.programacion.observaciones
                  }
                />

              </div>

              {/* CONTENIDO DEL CURSO */}

              <h3 className="pc-subtitulo">
                Contenido de la capacitación
              </h3>

              <div className="pc-datos-grid">

                <Dato
                  titulo="Objetivo"
                  valor={
                    detalle.capacitacion?.objetivo
                  }
                />

                <Dato
                  titulo="Competencia"
                  valor={
                    detalle.capacitacion?.competencia_objetivo
                  }
                />

                <Dato
                  titulo="Descripción"
                  valor={
                    detalle.capacitacion?.descripcion
                  }
                />

                <Dato
                  titulo="Materiales"
                  valor={
                    detalle.capacitacion?.materiales
                  }
                />

                <Dato
                  titulo="Reflexión final"
                  valor={
                    detalle.capacitacion?.reflexion_final
                  }
                />

              </div>

              {/* REQUISITOS */}

              <h3 className="pc-subtitulo">
                Requisitos de cumplimiento
              </h3>

              <div className="pc-datos-grid">

                <Requisito
                  titulo="Requiere evaluación"
                  activo={
                    detalle.programacion.requiere_evaluacion
                  }
                />

                <Requisito
                  titulo="Requiere evidencia"
                  activo={
                    detalle.programacion.requiere_evidencia
                  }
                />

                <Requisito
                  titulo="Genera constancia"
                  activo={
                    detalle.programacion.genera_constancia
                  }
                />

                <Requisito
                  titulo="Forma parte del plan"
                  activo={
                    detalle.programacion.forma_parte_plan
                  }
                />

              </div>

              {/* PARTICIPANTES */}

              <h3 className="pc-subtitulo">

                Participantes asignados
                {" "}
                ({detalle.participantes.length})

              </h3>

              <div className="pc-tabla-scroll">

                <table className="pc-tabla">

                  <thead>

                    <tr>
                      <th>Empleado</th>
                      <th>Estado</th>
                      <th>Asistencia</th>
                      <th>Resultado</th>
                      <th>Calificación</th>
                      <th>Constancia</th>
                    </tr>

                  </thead>

                  <tbody>

                    {detalle.participantes.length === 0 && (

                      <tr>

                        <td colSpan={6}>
                          No hay participantes asignados.
                        </td>

                      </tr>

                    )}

                    {detalle.participantes.map(p => (

                      <tr key={p.id_asignacion}>

                        <td>

                          <strong>
                            {p.empleado ||
                              `Empleado ${p.id_empleado}`}
                          </strong>

                        </td>

                        <td>
                          {formatearTexto(p.estado)}
                        </td>

                        <td>
                          {formatearTexto(p.asistencia)}
                        </td>

                        <td>
                          {formatearTexto(p.resultado)}
                        </td>

                        <td>
                          {p.calificacion ??
                            "Pendiente"}
                        </td>

                        <td>
                          Consultar evidencias
                        </td>

                      </tr>

                    ))}

                  </tbody>

                </table>

              </div>

              <ControlAsistencia
                key={`${detalle.programacion.id_programacion}-${detalle.participantes.map(p=>p.estado).join("-")}`}
                programacion={detalle.programacion}
                bloqueado={guardando || !!confirmacion}
              />
              <ResultadosParticipantes detalle={detalle} bloqueado={guardando || !!confirmacion}
                onOcupado={setGuardando}
                onResultado={(id, cambios) => setDetalle(prev => prev ? {...prev, participantes:prev.participantes.map(p=>p.id_asignacion===id?{...p,...cambios}:p)} : prev)}/>
              </>}


            </div>

            <div className="pc-modal-pie">

              {renderizarAcciones(
                detalle.programacion,
                false
              )}

              <button
                className="pc-btn pc-btn-secundario"
                disabled={guardando}
                onClick={() => setDetalle(null)}
              >
                Cerrar
              </button>

            </div>

          </div>

        </div>

      )}

      {/* ===================================================
          MODAL CONFIRMACIÓN
      =================================================== */}

      {confirmacion && (

        <div className="pc-modal-fondo pc-confirmacion">

          <div
            className="pc-modal pc-modal-pequeno"
            role="dialog"
            aria-modal="true"
            aria-label="Confirmar cambio de estado"
          >

            <h2>

              {confirmacion.nuevoEstado === "en_curso"
                ? "Iniciar capacitación"
                : confirmacion.nuevoEstado === "completada"
                  ? "Finalizar capacitación"
                  : "Cancelar capacitación"}

            </h2>

            <p>

              {confirmacion.nuevoEstado === "en_curso"
                ? "La capacitación y sus participantes pasarán a estar en curso."
                : confirmacion.nuevoEstado === "completada"
                  ? "Para finalizar, todos los participantes deben tener registrado su resultado individual."
                  : "La capacitación será cancelada junto con las asignaciones pendientes o en curso. Esta acción no se puede revertir desde esta pantalla."}

            </p>

            <div className="pc-dato">

              <strong>

                {confirmacion.programacion.capacitacion ||
                  detalle?.capacitacion?.nombre ||
                  confirmacion.programacion.nombre_grupo}

              </strong>

            </div>

            <div className="pc-modal-pie">

              <button
                className="pc-btn pc-btn-secundario"
                disabled={guardando}
                onClick={() =>
                  setConfirmacion(null)
                }
              >
                Regresar
              </button>

              <button
                className={
                  confirmacion.nuevoEstado === "cancelada"
                    ? "pc-btn pc-btn-rojo"
                    : "pc-btn pc-btn-verde"
                }
                disabled={guardando}
                onClick={actualizarEstado}
              >
                {guardando
                  ? "Guardando..."
                  : "Confirmar"}
              </button>

            </div>

          </div>

        </div>

      )}

    </div>

  );
}

// ============================================================
// COMPONENTES AUXILIARES
// ============================================================

function TarjetaResumen({
  titulo,
  cantidad,
  descripcion,
  color,
  seleccionado,
  onClick
}) {

  return (

    <button
      type="button"
      className="pc-tarjeta"
      onClick={onClick}
      aria-pressed={seleccionado}
      style={{
        borderTopColor: color,
        outline: seleccionado
          ? `2px solid ${color}`
          : "none"
      }}
    >

      <span className="pc-tarjeta-titulo">
        {titulo}
      </span>

      <strong
        className="pc-tarjeta-numero"
        style={{ color }}
      >
        {cantidad}
      </strong>

      <span className="pc-tarjeta-descripcion">
        {descripcion}
      </span>

    </button>

  );
}

function EstadoBadge({ estado }) {

  const configuracion =
    ESTADOS[estado] || {
      nombre: formatearTexto(estado),
      color: "#475569",
      fondo: "#e2e8f0"
    };

  return (

    <span
      className="pc-estado"
      style={{
        color: configuracion.color,
        background: configuracion.fondo
      }}
    >
      {configuracion.nombre}
    </span>

  );
}

function Dato({ titulo, valor }) {

  return (

    <div className="pc-dato">

      <span>{titulo}</span>

      <strong>
        {valor ?? "Sin registrar"}
      </strong>

    </div>

  );
}

function Requisito({ titulo, activo }) {

  const requerido = estaActivo(activo);

  return (

    <div className="pc-dato">

      <span>{titulo}</span>

      <strong
        style={{
          color: requerido
            ? "var(--pc-verde)"
            : "var(--pc-secundario)"
        }}
      >
        {requerido ? "Sí" : "No"}
      </strong>

    </div>

  );
}

// ============================================================
// ESTILOS
// ============================================================


// ============================================================
// CONTROL DE ASISTENCIA POR JORNADA
// ============================================================
const OPCIONES_ASISTENCIA = {
  pendiente: "Pendiente", asistio: "Asistió", no_asistio: "No asistió",
  justificada: "Justificada", parcial: "Asistencia parcial"
};

function ControlAsistencia({ programacion, bloqueado }) {
  const inicio = String(programacion.fecha_programada || "").slice(0, 10);
  const fin = String(programacion.fecha_fin_programada || inicio).slice(0, 10);
  const [fecha, setFecha] = useState(inicio);
  const [datos, setDatos] = useState(null);
  const [cambios, setCambios] = useState({});
  const [ocupado, setOcupado] = useState(false);
  const [error, setError] = useState("");
  const [mensaje, setMensaje] = useState("");
  const id = programacion.id_programacion;
  const url = `${ENDPOINT}/${id}/asistencias`;
  const editable = programacion.estado === "en_curso" && !bloqueado && !ocupado && !!datos;
  useEffect(() => {
    let vigente = true;
    setDatos(null);
    setCambios({});
    setError("");
    solicitar(url).then(d => { if (vigente) setDatos(d); })
      .catch(e => { if (vigente) setError(e.message); });
    return () => { vigente = false; };
  }, [url]);
  const participantes = datos?.participantes || [];
  const fila = p => {
    const registro = (p.asistencias || []).find(a => a.fecha_asistencia === fecha);
    return cambios[p.id_asignacion] || {
      id_asignacion: p.id_asignacion, fecha_asistencia: fecha,
      asistencia: registro?.asistencia || "pendiente",
      hora_entrada: registro?.hora_entrada?.slice(0, 5) || "",
      hora_salida: registro?.hora_salida?.slice(0, 5) || "",
      observaciones: registro?.observaciones || ""
    };
  };
  const modificar = (p, campo, valor) => {
    const nuevo = { ...fila(p), [campo]: valor };
    if (!["asistio", "parcial"].includes(nuevo.asistencia)) {
      nuevo.hora_entrada = ""; nuevo.hora_salida = "";
    }
    setCambios(prev => ({ ...prev, [p.id_asignacion]: nuevo }));
    setMensaje("");
  };
  const guardar = async (registros, forzarGrupal = false) => {
    if (!editable || !registros.length || !fecha || fecha < inicio || fecha > fin) return;
    setOcupado(true); setError(""); setMensaje("");
    try {
      const grupal = forzarGrupal || registros.length > 1;
      const respuesta = await solicitar(grupal ? `${url}/grupal` : `${API_URL}/api/capacitacion/asistencias`, {
        method: "POST", body: JSON.stringify(grupal ? { asistencias: registros } : registros[0])
      });
      setCambios(prev => { const siguiente = {...prev}; registros.forEach(r => delete siguiente[r.id_asignacion]); return siguiente; });
      setMensaje(respuesta.message || "Asistencia guardada.");
      try { setDatos(await solicitar(url)); }
      catch (e) { setDatos(null); setError("Se guardó la asistencia, pero no se pudo actualizar la consulta. Cierra y vuelve a abrir el detalle."); }
    } catch (e) { setError(e.message); }
    finally { setOcupado(false); }
  };
  return <section className="pc-asistencia">
    <h3 className="pc-subtitulo">Control de asistencia por jornada</h3>
    <p>Selecciona una fecha en la que realmente se impartió la capacitación.</p>
    {programacion.estado !== "en_curso" && <div className="pc-nota">{programacion.estado === "programada" ? "Inicia la capacitación para registrar asistencia." : "Consulta de asistencia: capacitación cerrada."}</div>}
    {error && <div className="pc-alerta pc-alerta-error">{error}</div>}
    {mensaje && <div className="pc-alerta pc-alerta-exito">{mensaje}</div>}
    <div className="pc-asistencia-barra">
      <div className="pc-campo"><label htmlFor="pc-fecha-asistencia">Fecha de jornada</label>
        <input id="pc-fecha-asistencia" type="date" min={inicio} max={fin} value={fecha} disabled={ocupado || bloqueado} onChange={e => {
          if (Object.keys(cambios).length && !window.confirm("¿Descartar los cambios sin guardar?")) return;
          setFecha(e.target.value); setCambios({}); setMensaje("");
        }}/></div>
      <button className="pc-btn pc-btn-secundario" disabled={!editable || !fecha || !participantes.some(p=>p.estado === "en_curso")} onClick={() => {
        const nuevos = {...cambios}; participantes.filter(p=>p.estado === "en_curso").forEach(p => { nuevos[p.id_asignacion] = {...fila(p), asistencia:"asistio"}; }); setCambios(nuevos); setMensaje("");
      }}>Marcar todos como asistentes</button>
      <button className="pc-btn pc-btn-verde" disabled={!editable || !fecha || !Object.keys(cambios).length} onClick={() => guardar(Object.values(cambios), true)}>{ocupado ? "Guardando..." : "Guardar cambios"}</button>
    </div>
    {!datos && !error && <p>Cargando asistencias...</p>}
    {datos && <><div className="pc-nota">{Object.entries(OPCIONES_ASISTENCIA).map(([k,v]) => `${v}: ${participantes.filter(p=>fila(p).asistencia===k).length}`).join(" · ")}</div>
    <div className="pc-tabla-scroll"><table className="pc-tabla"><thead><tr><th>Empleado</th><th>Asistencia</th><th>Entrada</th><th>Salida</th><th>Observaciones</th><th>Acción</th></tr></thead><tbody>
    {participantes.map(p => {
      const r = fila(p); const deshabilitado = !editable || !fecha || p.estado !== "en_curso";
      const sinHorario = deshabilitado || !["asistio","parcial"].includes(r.asistencia);
      return <tr key={p.id_asignacion}><td>{p.empleado || `Empleado ${p.id_empleado}`}</td>
      <td><select aria-label="Asistencia" value={r.asistencia} disabled={deshabilitado} onChange={e=>modificar(p,"asistencia",e.target.value)}>{Object.entries(OPCIONES_ASISTENCIA).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></td>
      <td><input aria-label="Entrada" type="time" value={r.hora_entrada} disabled={sinHorario} onChange={e=>modificar(p,"hora_entrada",e.target.value)}/></td>
      <td><input aria-label="Salida" type="time" value={r.hora_salida} disabled={sinHorario} onChange={e=>modificar(p,"hora_salida",e.target.value)}/></td>
      <td><input aria-label="Observaciones" value={r.observaciones} disabled={deshabilitado} onChange={e=>modificar(p,"observaciones",e.target.value)}/></td>
      <td><button className="pc-btn pc-btn-azul" disabled={deshabilitado || !cambios[p.id_asignacion]} onClick={()=>guardar([r])}>Guardar</button></td></tr>;
    })}
    {!participantes.length && <tr><td colSpan={6}>No hay participantes.</td></tr>}
    </tbody></table></div></>}
    <p className="pc-nota">La asistencia diaria no modifica todavía el resultado general del empleado. Guarda los cambios antes de cerrar el detalle.</p>
  </section>;
}

const COMPETENCIAS = { liderazgo:'Liderazgo', comunicacion:'Comunicación', trabajo_equipo:'Trabajo en equipo', manejo_conflictos:'Manejo de conflictos', toma_decisiones:'Toma de decisiones', planeacion:'Planeación', productividad:'Productividad', inteligencia_emocional:'Inteligencia emocional', cumplimiento_objetivos:'Cumplimiento de objetivos' };
const fechaLocal = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`; };
function ResultadosParticipantes({detalle,bloqueado,onResultado,onOcupado}) {
  const [id,setId] = useState(String(detalle.participantes[0]?.id_asignacion || ''));
  const p = detalle.participantes.find(x=>String(x.id_asignacion)===id);
  return <section><h3 className="pc-subtitulo">Evaluaciones y resultados individuales</h3>
    <div className="pc-campo"><label>Participante</label><select value={id} disabled={bloqueado} onChange={e=>setId(e.target.value)}>{detalle.participantes.map(x=><option key={x.id_asignacion} value={x.id_asignacion}>{x.empleado || `Empleado ${x.id_empleado}`}</option>)}</select></div>
    {p && <FichaResultado key={id} p={p} programa={detalle.programacion} bloqueado={bloqueado} onResultado={onResultado} onOcupado={onOcupado}/>}
  </section>;
}
function FichaResultado({p,programa,bloqueado,onResultado,onOcupado}) {
  const base = `${API_URL}/api/capacitacion`;
  const url = `${base}/asignaciones/${p.id_asignacion}`;
  const [datos,setDatos] = useState(null), [error,setError] = useState(''), [mensaje,setMensaje] = useState(''), [ocupado,setOcupado] = useState(false);
  const [form,setForm] = useState({momento:'despues',fecha_evaluacion:fechaLocal(),fortalezas:'',areas_oportunidad:'',observaciones:''});
  const [resultado,setResultado] = useState({estado:'completada',asistencia:'',calificacion:'',observaciones:''});
  const cargar = async () => { const [a,b] = await Promise.all([solicitar(`${url}/evaluaciones`),solicitar(`${url}/evidencias`)]); return {evaluaciones:a.evaluaciones||[],evidencias:b.evidencias||[]}; };
  useEffect(()=>{let activo=true; cargar().then(d=>{if(activo)setDatos(d);}).catch(e=>{if(activo)setError(e.message);});return()=>{activo=false;};},[url]);
  const editable = !!datos && !ocupado && !bloqueado && programa.estado==='en_curso' && p.estado==='en_curso';
  const inicial = !!datos && !ocupado && !bloqueado && programa.estado==='programada' && ['asignada','programada'].includes(p.estado);
  const puedeEvaluar = editable || (inicial && form.momento==='antes');
  const notas = Object.keys(COMPETENCIAS).map(k=>form[k]).filter(v=>v!==undefined&&v!=='');
  const promedio = notas.length ? notas.reduce((s,v)=>s+Number(v),0)/notas.length : null;
  const final = [...(datos?.evaluaciones||[])].reverse().find(e=>e.momento==='despues'&&e.calificacion_general!=null);
  const nota = final?.calificacion_general ?? resultado.calificacion;
  const cambiar = (k,v)=>setForm(f=>({...f,[k]:v}));
  const cambiarResultado = (k,v)=>setResultado(f=>({...f,[k]:v}));
  const ejecutar = async fn => {setOcupado(true);onOcupado(true);setError('');setMensaje('');try{await fn();}catch(e){setError(e.message);}finally{setOcupado(false);onOcupado(false);}};
  const guardarEvaluacion = e => {e.preventDefault();if(!puedeEvaluar||!notas.length)return; ejecutar(async()=>{const r=await solicitar(`${base}/evaluaciones`,{method:'POST',body:JSON.stringify({...form,id_asignacion:p.id_asignacion,id_empleado:p.id_empleado})});setMensaje(r.message||'Evaluación registrada.');setForm(f=>({momento:f.momento,fecha_evaluacion:f.fecha_evaluacion,fortalezas:'',areas_oportunidad:'',observaciones:''}));try{setDatos(await cargar());}catch(e){setDatos(null);setError('Evaluación guardada. Reabre el detalle para actualizar la consulta.');}});};
  const guardarResultado = e => {e.preventDefault();if(!editable)return;if(nota!==''&&(!Number.isFinite(Number(nota))||Number(nota)<0||Number(nota)>10)){setError('La calificación debe estar entre 0 y 10. Revisa la evaluación anterior.');return;}if(!window.confirm('¿Guardar el resultado definitivo? Se cerrará la asignación individual.'))return; ejecutar(async()=>{const r=await solicitar(`${url}/resultado`,{method:'PUT',body:JSON.stringify({...resultado,calificacion:nota===''?null:Number(nota)})});setMensaje(r.message);onResultado(p.id_asignacion,{...resultado,calificacion:r.calificacion,resultado:r.resultado,estado:r.estado});});};
  return <div className="pc-resultados-ficha">
    {error&&<div className="pc-alerta pc-alerta-error">{error}</div>}{mensaje&&<div className="pc-alerta pc-alerta-exito">{mensaje}</div>}
    {!datos&&!error&&<p>Cargando evaluaciones y evidencias...</p>}
    <h4>Historial de evaluaciones</h4>
    <div className="pc-tabla-scroll"><table className="pc-tabla"><thead><tr><th>Momento</th><th>Fecha</th><th>Calificación</th><th>Observaciones</th></tr></thead><tbody>{(datos?.evaluaciones||[]).map(e=><tr key={e.id_evaluacion}><td>{formatearTexto(e.momento)}</td><td>{formatearFecha(e.fecha_evaluacion)}</td><td>{e.calificacion_general??'Sin nota'}</td><td>{e.observaciones||'—'}</td></tr>)}{datos&&!datos.evaluaciones.length&&<tr><td colSpan={4}>Sin evaluaciones registradas.</td></tr>}</tbody></table></div>
    <form onSubmit={guardarEvaluacion}><h4>Registrar evaluación</h4><div className="pc-datos-grid">
      <div className="pc-campo"><label>Momento</label><select value={form.momento} disabled={!editable&&!inicial} onChange={e=>cambiar('momento',e.target.value)}><option value="antes">Antes</option><option value="despues">Después</option><option value="seguimiento">Seguimiento</option></select></div>
      <div className="pc-campo"><label>Fecha de evaluación</label><input type="date" required value={form.fecha_evaluacion} disabled={!puedeEvaluar} onChange={e=>cambiar('fecha_evaluacion',e.target.value)}/></div>
      {Object.entries(COMPETENCIAS).map(([k,v])=><div className="pc-campo" key={k}><label>{v} (0–10)</label><input type="number" min="0" max="10" step="0.01" placeholder="No evaluada" value={form[k]??''} disabled={!puedeEvaluar} onChange={e=>cambiar(k,e.target.value)}/></div>)}
      {['fortalezas','areas_oportunidad','observaciones'].map(k=><div className="pc-campo" key={k}><label>{formatearTexto(k)}</label><textarea value={form[k]} disabled={!puedeEvaluar} onChange={e=>cambiar(k,e.target.value)}/></div>)}
    </div><p>Promedio de competencias capturadas: <strong>{promedio===null?'Pendiente':promedio.toFixed(2)}</strong></p><button className="pc-btn pc-btn-azul" disabled={!puedeEvaluar||!notas.length}>Guardar evaluación</button></form>
    <EvidenciasParticipante evidencias={datos?.evidencias || []} editable={editable} bloqueado={ocupado || bloqueado || !datos} url={url} base={base} ejecutar={ejecutar} actualizar={async()=>{try{setDatos(await cargar());}catch(e){setDatos(null);throw new Error('Operación realizada. Reabre el detalle para actualizar la consulta.');}}} informar={setMensaje}/>
    <form onSubmit={guardarResultado}><h4>Resultado individual</h4><p>Estado actual: {formatearTexto(p.estado)} · Calificación registrada: {p.calificacion??'Pendiente'}</p><div className="pc-datos-grid">
      <div className="pc-campo"><label>Estado final</label><select disabled={!editable} value={resultado.estado} onChange={e=>cambiarResultado('estado',e.target.value)}><option value="completada">Completada</option><option value="no_completada">No completada</option></select></div>
      <div className="pc-campo"><label>Asistencia general</label><select required disabled={!editable} value={resultado.asistencia} onChange={e=>cambiarResultado('asistencia',e.target.value)}><option value="">Seleccionar</option><option value="asistio">Asistió</option><option value="no_asistio">No asistió</option><option value="justificada">Justificada</option></select></div>
      <div className="pc-campo"><label>Calificación final (0–10)</label><input type="number" min="0" max="10" step="0.01" value={nota} disabled={!editable||!!final} onChange={e=>cambiarResultado('calificacion',e.target.value)}/></div>
      <div className="pc-campo"><label>Observaciones del cierre</label><textarea required={resultado.estado==='no_completada'} disabled={!editable} value={resultado.observaciones} onChange={e=>cambiarResultado('observaciones',e.target.value)}/></div>
    </div><p>Resultado estimado: {nota===''?'Pendiente':(!Number.isFinite(Number(nota))||Number(nota)<0||Number(nota)>10)?'Calificación fuera de escala; revisar evaluación anterior':Number(nota)>=9?'Excelente':Number(nota)>=8?'Bueno':Number(nota)>=7?'Satisfactorio':'No satisfactorio'}</p>
    {resultado.estado==='completada'&&estaActivo(programa.requiere_evidencia)&&datos&&!datos.evidencias.some(e=>!['constancia','certificado'].includes(e.tipo))&&<p className="pc-nota">Falta una evidencia obligatoria para completar al participante.</p>}
    <button className="pc-btn pc-btn-verde" disabled={!editable}>Guardar resultado individual</button></form>
  </div>;
}

function EvidenciasParticipante({evidencias, editable, bloqueado, url, base, ejecutar, actualizar, informar}) {
  const inicial = () => ({tipo:'documento', titulo:'', descripcion:'', fecha_evidencia:fechaLocal()});
  const [form,setForm] = useState(inicial);
  const [archivo,setArchivo] = useState(null);
  const [version,setVersion] = useState(0);
  const cambiar = (k,v) => setForm(f=>({...f,[k]:v}));
  const tipos = {documento:'Documento', fotografia:'Fotografía', lista_asistencia:'Lista de asistencia', evaluacion:'Evaluación', certificado:'Certificado', constancia:'Constancia', otro:'Otro'};
  const subir = e => {
    e.preventDefault();
    if(!editable || !archivo) return;
    ejecutar(async()=>{
      if(archivo.size > 10*1024*1024 || !archivo.size) throw new Error('El archivo debe tener contenido y pesar como máximo 10 MB.');
      if(!/\.(pdf|jpe?g|png|docx?|xlsx?)$/i.test(archivo.name)) throw new Error('Formato no permitido.');
      const body = new FormData();
      Object.entries(form).forEach(([k,v])=>body.append(k,v));
      body.append('archivo',archivo);
      const response = await fetch(`${url}/evidencias`,{method:'POST',headers:{Authorization:`Bearer ${getToken()}`},body});
      const data = await response.json();
      if(!response.ok || !data.success) throw new Error(data.message || 'No fue posible subir la evidencia.');
      setForm(inicial());setArchivo(null);setVersion(v=>v+1);
      informar(data.message || 'Evidencia registrada.');await actualizar();
    });
  };
  const descargar = ev => ejecutar(async()=>{
    const response = await fetch(`${base}/evidencias/${ev.id_evidencia}/descargar`,{headers:{Authorization:`Bearer ${getToken()}`}});
    if(!response.ok){const d=await response.json().catch(()=>({}));throw new Error(d.message || 'No fue posible descargar el archivo.');}
    const blob=await response.blob();const enlace=URL.createObjectURL(blob);
    const a=document.createElement('a');a.href=enlace;a.download=ev.nombre_original || 'evidencia';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(enlace),30000);
  });
  const eliminar = ev => {
    if(!editable || !window.confirm(`¿Eliminar definitivamente ${ev.titulo || ev.nombre_original}?`))return;
    ejecutar(async()=>{const r=await solicitar(`${base}/evidencias/${ev.id_evidencia}`,{method:'DELETE'});informar(r.message || 'Evidencia eliminada.');await actualizar();});
  };
  return <section className="pc-evidencias">
    <h4>Evidencias de capacitación</h4>
    <form onSubmit={subir}>
      <div className="pc-datos-grid">
        <div className="pc-campo"><label>Tipo de evidencia<select value={form.tipo} disabled={!editable} onChange={e=>cambiar('tipo',e.target.value)}>{Object.entries(tipos).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></label></div>
        <div className="pc-campo"><label>Fecha de evidencia<input type="date" value={form.fecha_evidencia} disabled={!editable} onChange={e=>cambiar('fecha_evidencia',e.target.value)}/></label></div>
        <div className="pc-campo"><label>Título<input required maxLength={200} value={form.titulo} disabled={!editable} onChange={e=>cambiar('titulo',e.target.value)}/></label></div>
        <div className="pc-campo"><label>Descripción<textarea maxLength={5000} value={form.descripcion} disabled={!editable} onChange={e=>cambiar('descripcion',e.target.value)}/></label></div>
      </div>
      <div className="pc-campo pc-evidencia-archivo"><label>Seleccionar archivo<input key={version} type="file" required accept=".pdf,.jpg,.jpeg,.png,.doc,.docx,.xls,.xlsx" disabled={!editable} onChange={e=>setArchivo(e.target.files?.[0] || null)}/></label><small>PDF, Word, Excel e imágenes. Máximo 10 MB por archivo.</small>{archivo&&<small>{archivo.name} · {(archivo.size/1024).toFixed(2)} KB</small>}</div>
      <button className="pc-btn pc-btn-verde" disabled={!editable || !archivo || !form.titulo.trim()}>Guardar evidencia</button>
    </form>
    <h4>Evidencias registradas ({evidencias.length})</h4>
    {!evidencias.length&&<p>Sin evidencias registradas.</p>}
    {evidencias.length>0&&<div className="pc-tabla-scroll"><table className="pc-tabla"><thead><tr><th>Tipo y título</th><th>Archivo</th><th>Fecha</th><th>Tamaño</th><th>Acciones</th></tr></thead><tbody>{evidencias.map(ev=><tr key={ev.id_evidencia}><td><strong>{ev.titulo || tipos[ev.tipo]}</strong><small>{tipos[ev.tipo] || ev.tipo}</small><small>{ev.descripcion}</small></td><td>{ev.nombre_original}</td><td>{formatearFecha(ev.fecha_evidencia)}</td><td>{ev.tamano_bytes==null?'Sin registro':`${(Number(ev.tamano_bytes)/1024).toFixed(2)} KB`}</td><td><div className="pc-acciones"><button type="button" className="pc-btn pc-btn-azul" disabled={bloqueado || !ev.id_registro_almacenamiento} onClick={()=>descargar(ev)}>Descargar</button><button type="button" className="pc-btn pc-btn-rojo" disabled={!editable || !ev.id_registro_almacenamiento} onClick={()=>eliminar(ev)}>Eliminar</button></div></td></tr>)}</tbody></table></div>}
    <p className="pc-nota">{editable?'Los archivos se contabilizan en el almacenamiento contratado.':'La carga y eliminación requieren una asignación en curso.'} Las constancias se emiten desde el resumen de la capacitación finalizada.</p>
  </section>;
}


// Constancia emitida por asignación: consulta, generación y descarga privada.
// ============================================================
// CONSTANCIAS DE CAPACITACIÓN
// GENERACIÓN, DESCARGA, ESTADO Y REVOCACIÓN
// ============================================================

function ConstanciaParticipante({ idAsignacion }) {

  const url =
    `${API_URL}/api/capacitacion/asignaciones/${idAsignacion}/constancia`;

  // ==========================================================
  // ESTADOS
  // ==========================================================

  const [datos, setDatos] = useState(null);

  const [estadoConstancia, setEstadoConstancia] =
    useState(null);

  const [error, setError] = useState("");

  const [errorEstado, setErrorEstado] = useState("");

  const [mensaje, setMensaje] = useState("");

  const [ocupado, setOcupado] = useState(false);

  const [revision, setRevision] = useState(0);

  const [mostrarRevocacion, setMostrarRevocacion] =
    useState(false);

  const [motivo, setMotivo] = useState("");

  const [confirmar, setConfirmar] = useState(false);

  const [errorRevocacion, setErrorRevocacion] =
    useState("");

  // ==========================================================
  // CONSULTAR CONSTANCIA
  // ==========================================================

  useEffect(() => {

    let vigente = true;

    setDatos(null);
    setEstadoConstancia(null);
    setError("");
    setErrorEstado("");

    const cargar = async () => {

      try {

        const respuesta = await solicitar(url);

        if (!vigente) return;

        setDatos(respuesta);

        if (respuesta.existe) {

          try {

            const estado = await solicitar(
              `${url}/estado`
            );

            if (vigente) {

              setEstadoConstancia(
                estado.constancia
              );

            }

          } catch (e) {

            if (vigente) {

              setErrorEstado(e.message);

            }

          }

        }

      } catch (e) {

        if (vigente) {

          setError(e.message);

        }

      }

    };

    cargar();

    return () => {

      vigente = false;

    };

  }, [url, revision]);

  // ==========================================================
  // GENERAR CONSTANCIA
  // ==========================================================

  const generar = async () => {

    if (
      ocupado ||
      !datos?.puede_generar ||
      datos.existe
    ) return;

    setOcupado(true);
    setError("");
    setErrorEstado("");
    setMensaje("");

    try {

      const respuesta = await solicitar(url, {

        method: "POST"

      });

      setDatos({

        existe: true,

        puede_generar: false,

        constancia: respuesta.constancia

      });

      setMensaje(
        "Constancia generada correctamente."
      );

      try {

        const estado = await solicitar(
          `${url}/estado`
        );

        setEstadoConstancia(
          estado.constancia
        );

      } catch (e) {

        setErrorEstado(e.message);

      }

    } catch (e) {

      setError(e.message);

    } finally {

      setOcupado(false);

    }

  };

  // ==========================================================
  // DESCARGAR CONSTANCIA
  // ==========================================================

  const descargar = async () => {

    if (ocupado || !datos?.existe) return;

    setOcupado(true);
    setError("");

    try {

      const respuesta = await fetch(

        `${url}/descargar`,

        {

          headers: {

            Authorization: `Bearer ${getToken()}`

          }

        }

      );

      if (!respuesta.ok) {

        const data = await respuesta.json()
          .catch(() => ({}));

        throw new Error(

          data.message ||
          "No fue posible descargar la constancia."

        );

      }

      if (

        !respuesta.headers
          .get("content-type")
          ?.includes("application/pdf")

      ) {

        throw new Error(
          "El servidor no devolvió un PDF."
        );

      }

      const archivo = await respuesta.blob();

      const enlace = URL.createObjectURL(archivo);

      const a = document.createElement("a");

      a.href = enlace;

      a.download =
        `Constancia-${datos.constancia.folio}.pdf`;

      document.body.appendChild(a);

      a.click();

      a.remove();

      setTimeout(

        () => URL.revokeObjectURL(enlace),

        30000

      );

    } catch (e) {

      setError(e.message);

    } finally {

      setOcupado(false);

    }

  };

  // ==========================================================
  // ABRIR VENTANA DE REVOCACIÓN
  // ==========================================================

  const abrirRevocacion = () => {

    if (

      ocupado ||

      !estadoConstancia?.puede_revocar ||

      estadoConstancia.estado_verificacion !== "vigente"

    ) return;

    setMotivo("");

    setConfirmar(false);

    setErrorRevocacion("");

    setMostrarRevocacion(true);

  };

  // ==========================================================
  // CERRAR VENTANA DE REVOCACIÓN
  // ==========================================================

  const cerrarRevocacion = () => {

    if (ocupado) return;

    setMostrarRevocacion(false);

    setMotivo("");

    setConfirmar(false);

    setErrorRevocacion("");

  };

  // ==========================================================
  // REVOCAR CONSTANCIA
  // ==========================================================

  const revocar = async () => {

    if (

      ocupado ||

      !estadoConstancia?.puede_revocar ||

      estadoConstancia.estado_verificacion !== "vigente"

    ) return;

    const motivoLimpio = motivo.trim();

    if (motivoLimpio.length < 10) {

      setErrorRevocacion(

        "El motivo debe contener al menos 10 caracteres."

      );

      return;

    }

    if (motivoLimpio.length > 250) {

      setErrorRevocacion(

        "El motivo no puede superar los 250 caracteres."

      );

      return;

    }

    if (!confirmar) {

      setErrorRevocacion(

        "Debes confirmar la revocación."

      );

      return;

    }

    setOcupado(true);

    setErrorRevocacion("");

    setError("");

    setMensaje("");

    try {

      const respuesta = await solicitar(

        `${url}/revocar`,

        {

          method: "PUT",

          body: JSON.stringify({

            motivo: motivoLimpio,

            confirmar: true

          })

        }

      );

      // Actualizar el estado sin eliminar el documento.

      setEstadoConstancia(

        respuesta.constancia

      );

      setDatos(prev => ({

        ...prev,

        puede_generar: false,

        constancia: {

          ...prev.constancia,

          estado_verificacion: "revocada",

          fecha_revocacion:

            respuesta.constancia.fecha_revocacion

        }

      }));

      setMensaje(

        respuesta.message ||

        "La constancia fue revocada correctamente."

      );

      setMostrarRevocacion(false);

      setMotivo("");

      setConfirmar(false);

    } catch (e) {

      setErrorRevocacion(e.message);

    } finally {

      setOcupado(false);

    }

  };

  // ==========================================================
  // ESTADO ACTUAL
  // ==========================================================

  const estadoActual =

    estadoConstancia?.estado_verificacion ||

    datos?.constancia?.estado_verificacion ||

    null;

  const esRevocada =

    estadoActual === "revocada";

  const esVigente =

    estadoActual === "vigente";

  const puedeRevocar =

    esVigente &&

    estadoConstancia?.puede_revocar === true;

  // ==========================================================
  // VISTA
  // ==========================================================

  return (

    <div className="pc-constancia">

      {/* CARGANDO */}

      {!datos && !error && (

        <small>

          Consultando constancia...

        </small>

      )}

      {/* MENSAJES DE ERROR */}

      {error && (

        <>

          <small role="alert">

            {error}

          </small>

          <button

            type="button"

            className="pc-btn pc-btn-secundario"

            disabled={ocupado}

            onClick={() =>
              setRevision(v => v + 1)
            }

          >

            Consultar nuevamente

          </button>

        </>

      )}

      {/* ERROR DE CONSULTA DEL ESTADO */}

      {errorEstado && (

        <>

          <small role="alert">

            No fue posible consultar los permisos
            y detalles de revocación: {errorEstado}

          </small>

          <button

            type="button"

            className="pc-btn pc-btn-secundario"

            disabled={ocupado}

            onClick={() =>
              setRevision(v => v + 1)
            }

          >

            Actualizar estado

          </button>

        </>

      )}

      {/* MENSAJE DE ÉXITO */}

      {mensaje && (

        <div

          role="status"

          style={{

            background: "#dcfce7",

            color: "#166534",

            padding: "10px",

            borderRadius: "8px",

            fontSize: "13px",

            whiteSpace: "normal"

          }}

        >

          {mensaje}

        </div>

      )}

      {/* CONSTANCIA EXISTENTE */}

      {datos?.existe ? (

        <>

          {/* ESTADO DE VERIFICACIÓN */}

          <span

            style={{

              display: "inline-flex",

              alignItems: "center",

              padding: "6px 12px",

              borderRadius: "20px",

              fontSize: "13px",

              fontWeight: 700,

              background: esRevocada

                ? "#fee2e2"

                : esVigente

                  ? "#dcfce7"

                  : "#e2e8f0",

              color: esRevocada

                ? "#b91c1c"

                : esVigente

                  ? "#15803d"

                  : "#475569"

            }}

          >

            {esRevocada

              ? "● Revocada"

              : esVigente

                ? "● Vigente"

                : "Estado sin confirmar"}

          </span>

          <small>

            Emitida: {

              formatearFecha(
                datos.constancia.fecha_emision
              )

            }

          </small>

          <small>

            Folio: {datos.constancia.folio}

          </small>

          {/* INFORMACIÓN DE REVOCACIÓN */}

          {esRevocada && (

            <div

              style={{

                background: "#fee2e2",

                color: "#991b1b",

                border: "1px solid #fecaca",

                borderRadius: "8px",

                padding: "12px",

                whiteSpace: "normal",

                width: "100%",

                boxSizing: "border-box"

              }}

            >

              <strong>

                Constancia sin vigencia

              </strong>

              <p style={{ margin: "8px 0" }}>

                Fecha de revocación: {

                  formatearFecha(

                    estadoConstancia?.fecha_revocacion ||

                    datos.constancia.fecha_revocacion

                  )

                }

              </p>

              {estadoConstancia?.motivo_revocacion && (

                <p style={{ margin: "8px 0" }}>

                  <strong>Motivo:</strong>

                  {" "}

                  {estadoConstancia.motivo_revocacion}

                </p>

              )}

              <small>

                El documento original se conserva
                únicamente como registro histórico.

              </small>

            </div>

          )}

          {/* DESCARGAR PDF */}

          <button

            type="button"

            className="pc-btn pc-btn-azul"

            disabled={ocupado}

            onClick={descargar}

          >

            {ocupado

              ? "Procesando..."

              : esRevocada

                ? "Descargar PDF histórico"

                : "Descargar constancia PDF"}

          </button>

          {/* ACTUALIZAR ESTADO */}

          <button

            type="button"

            className="pc-btn pc-btn-secundario"

            disabled={ocupado}

            onClick={() =>
              setRevision(v => v + 1)
            }

          >

            Actualizar estado

          </button>

          {/* REVOCAR CONSTANCIA */}

          {puedeRevocar && (

            <button

              type="button"

              className="pc-btn pc-btn-rojo"

              disabled={ocupado}

              onClick={abrirRevocacion}

            >

              Revocar constancia

            </button>

          )}

        </>

      ) : datos?.puede_generar ? (

        <button

          type="button"

          className="pc-btn pc-btn-verde"

          disabled={ocupado}

          onClick={generar}

        >

          {ocupado

            ? "Generando..."

            : "Generar constancia"}

        </button>

      ) : datos ? (

        <small>

          {datos.motivo || "No disponible"}

        </small>

      ) : null}

      {/* =====================================================
          VENTANA DE CONFIRMACIÓN DE REVOCACIÓN
      ===================================================== */}

      {mostrarRevocacion && (

        <div

          className="pc-modal-fondo pc-confirmacion"

          style={{ zIndex: 99999 }}

        >

          <div

            className="pc-modal pc-modal-pequeno"

            role="dialog"

            aria-modal="true"

            aria-label="Revocar constancia"

            style={{

              width: "min(580px, 94vw)",

              whiteSpace: "normal",

              textAlign: "left"

            }}

          >

            {/* ENCABEZADO */}

            <div className="pc-modal-encabezado">

              <div>

                <span className="pc-etiqueta">

                  MIRRORSOUL · CONTROL DOCUMENTAL

                </span>

                <h2 style={{ color: "#dc2626" }}>

                  Revocar constancia

                </h2>

              </div>

              <button

                type="button"

                className="pc-cerrar"

                disabled={ocupado}

                onClick={cerrarRevocacion}

                aria-label="Cerrar revocación"

              >

                ×

              </button>

            </div>

            {/* INFORMACIÓN */}

            <div className="pc-modal-contenido">

              <div

                style={{

                  background: "#fef3c7",

                  color: "#92400e",

                  border: "1px solid #fcd34d",

                  borderRadius: "10px",

                  padding: "15px",

                  marginBottom: "18px",

                  lineHeight: 1.6

                }}

              >

                <strong>

                  Esta acción es definitiva.

                </strong>

                <p style={{ marginBottom: 0 }}>

                  La constancia perderá su vigencia.
                  El PDF y su folio se conservarán.
                  Si tiene código QR, la consulta
                  pública mostrará que fue revocada.

                </p>

              </div>

              <div className="pc-datos-grid">

                <Dato

                  titulo="Participante"

                  valor={
                    estadoConstancia?.participante
                  }

                />

                <Dato

                  titulo="Capacitación"

                  valor={
                    estadoConstancia?.capacitacion
                  }

                />

                <Dato

                  titulo="Folio"

                  valor={
                    datos?.constancia?.folio
                  }

                />

                <Dato

                  titulo="Estado actual"

                  valor="Vigente"

                />

              </div>

              {/* ERROR */}

              {errorRevocacion && (

                <div

                  className="pc-alerta pc-alerta-error"

                  role="alert"

                >

                  {errorRevocacion}

                </div>

              )}

              {/* MOTIVO */}

              <div

                className="pc-campo"

                style={{ marginTop: "20px" }}

              >

                <label

                  htmlFor={`motivo-revocacion-${idAsignacion}`}

                >

                  Motivo de revocación *

                </label>

                <textarea

                  id={`motivo-revocacion-${idAsignacion}`}

                  rows={4}

                  maxLength={250}

                  disabled={ocupado}

                  placeholder="Describe por qué se revoca esta constancia..."

                  value={motivo}

                  onChange={e => {

                    setMotivo(e.target.value);

                    setErrorRevocacion("");

                  }}

                  style={{

                    width: "100%",

                    resize: "vertical",

                    boxSizing: "border-box"

                  }}

                />

                <small

                  style={{ textAlign: "right" }}

                >

                  {motivo.length}/250 caracteres

                </small>

                <small>

                  Mínimo 10 caracteres.
                  El motivo es de uso interno y
                  no se mostrará en la página pública.

                </small>

              </div>

              {/* CONFIRMACIÓN */}

              <label

                style={{

                  display: "flex",

                  alignItems: "flex-start",

                  gap: "10px",

                  marginTop: "20px",

                  padding: "14px",

                  border: "1px solid #94a3b8",

                  borderRadius: "8px",

                  cursor: ocupado
                    ? "default"
                    : "pointer",

                  lineHeight: 1.5

                }}

              >

                <input

                  type="checkbox"

                  checked={confirmar}

                  disabled={ocupado}

                  onChange={e =>

                    setConfirmar(e.target.checked)

                  }

                  style={{

                    width: "18px",

                    height: "18px",

                    flexShrink: 0,

                    accentColor: "#dc2626"

                  }}

                />

                <span>

                  Confirmo que deseo revocar
                  definitivamente esta constancia.

                </span>

              </label>

            </div>

            {/* BOTONES */}

            <div className="pc-modal-pie">

              <button

                type="button"

                className="pc-btn pc-btn-secundario"

                disabled={ocupado}

                onClick={cerrarRevocacion}

              >

                Cancelar

              </button>

              <button

                type="button"

                className="pc-btn pc-btn-rojo"

                disabled={

                  ocupado ||

                  !confirmar ||

                  motivo.trim().length < 10 ||

                  motivo.trim().length > 250 ||

                  !puedeRevocar

                }

                onClick={revocar}

              >

                {ocupado

                  ? "Revocando..."

                  : "Confirmar revocación"}

              </button>

            </div>

          </div>

        </div>

      )}

    </div>

  );

}

// Vista de consulta: permite emitir y descargar constancias sin editar resultados.
function ResumenCerrado({detalle}) {
  const {programacion:p, capacitacion:c, participantes:personas} = detalle;
  const [id,setId] = useState(String(personas[0]?.id_asignacion || ''));
  const [datos,setDatos] = useState({});
  const [error,setError] = useState('');
  const [ocupado,setOcupado] = useState(false);
  const [cargando,setCargando] = useState(true);
  const persona = personas.find(x=>String(x.id_asignacion)===id);
  const base = `${API_URL}/api/capacitacion`;
  useEffect(()=>{
    let vigente=true;
    setDatos({});setError('');setCargando(true);
    if(!id){setCargando(false);return;}
    const url=`${base}/asignaciones/${id}`;
    Promise.allSettled(['asistencias','evaluaciones','evidencias'].map(k=>solicitar(`${url}/${k}`))).then(r=>{
      if(!vigente)return;
      const d={}; ['asistencias','evaluaciones','evidencias'].forEach((k,i)=>{d[k]=r[i].status==='fulfilled'?(r[i].value[k]||[]):null;});
      setDatos(d);setCargando(false);
    });
    return ()=>{vigente=false;};
  },[id,base]);
  const notas=personas.filter(x=>x.calificacion!=null && x.calificacion!=='' && Number.isFinite(Number(x.calificacion)) && Number(x.calificacion)>=0 && Number(x.calificacion)<=10).map(x=>Number(x.calificacion));
  const descargar=async ev=>{
    setOcupado(true);setError('');
    try{
      const r=await fetch(`${base}/evidencias/${ev.id_evidencia}/descargar`,{headers:{Authorization:`Bearer ${getToken()}`}});
      if(!r.ok){const d=await r.json().catch(()=>({}));throw new Error(d.message||'No fue posible descargar la evidencia.');}
      const enlace=URL.createObjectURL(await r.blob());const a=document.createElement('a');a.href=enlace;a.download=ev.nombre_original||'evidencia';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(enlace),30000);
    }catch(e){setError(e.message);}finally{setOcupado(false);}
  };
  const tabla=(encabezados,filas)=> <div className="pc-tabla-scroll"><table className="pc-tabla"><thead><tr>{encabezados.map(h=><th key={h}>{h}</th>)}</tr></thead><tbody>{filas}</tbody></table></div>;
  const contenido=(k,render)=>cargando?<p>Cargando historial...</p>:datos[k]===null?<p role="alert">No fue posible consultar esta sección. Cierra y vuelve a abrir el detalle.</p>:!datos[k]?.length?<p>Sin registros.</p>:render(datos[k]);
  return <section className="pc-cierre">
    <h3 className="pc-subtitulo">Resumen de resultados</h3>
    <div className="pc-datos-grid">
      <Dato titulo="Instructor" valor={p.instructor}/><Dato titulo="Proveedor" valor={p.proveedor}/><Dato titulo="Modalidad" valor={formatearTexto(p.modalidad)}/><Dato titulo="Periodo programado" valor={`${formatearFecha(p.fecha_programada)} – ${formatearFecha(p.fecha_fin_programada)}`}/>
      <Dato titulo="Participantes" valor={personas.length}/><Dato titulo="Completaron" valor={personas.filter(x=>x.estado==='completada').length}/><Dato titulo="No completaron" valor={personas.filter(x=>x.estado==='no_completada').length}/><Dato titulo="Cancelados" valor={personas.filter(x=>x.estado==='cancelada').length}/><Dato titulo="Promedio de notas válidas (0–10)" valor={notas.length?(notas.reduce((a,b)=>a+b,0)/notas.length).toFixed(2):'Sin calificaciones'}/>
    </div>
    <h3 className="pc-subtitulo">Resultados individuales</h3>
    {tabla(['Empleado','Estado','Asistencia','Resultado','Calificación','Constancia','Consulta'],personas.map(x=><tr key={x.id_asignacion}><td>{x.empleado||`Empleado ${x.id_empleado}`}</td><td>{formatearTexto(x.estado)}</td><td>{OPCIONES_ASISTENCIA[x.asistencia]||formatearTexto(x.asistencia)}</td><td>{formatearTexto(x.resultado)}</td><td>{x.calificacion??'Sin nota'}</td><td><ConstanciaParticipante idAsignacion={x.id_asignacion}/></td><td><button className="pc-btn pc-btn-azul" disabled={ocupado} onClick={()=>setId(String(x.id_asignacion))}>Ver historial</button></td></tr>))}
    {persona && <><h3 className="pc-subtitulo">Historial del participante</h3><div className="pc-campo"><label>Empleado</label><select value={id} disabled={ocupado} onChange={e=>setId(e.target.value)}>{personas.map(x=><option key={x.id_asignacion} value={x.id_asignacion}>{x.empleado||`Empleado ${x.id_empleado}`}</option>)}</select></div>
    {error&&<div className="pc-alerta pc-alerta-error">{error}</div>}
    <details className="pc-historial"><summary>Asistencia por jornada</summary>{contenido('asistencias',rows=>tabla(['Fecha','Asistencia','Entrada','Salida','Observaciones'],rows.map(a=><tr key={a.id_asistencia}><td>{formatearFecha(a.fecha_asistencia)}</td><td>{OPCIONES_ASISTENCIA[a.asistencia]}</td><td>{formatearHora(a.hora_entrada)}</td><td>{formatearHora(a.hora_salida)}</td><td>{a.observaciones||'—'}</td></tr>)))}</details>
    <details className="pc-historial"><summary>Evaluaciones y competencias</summary>{contenido('evaluaciones',rows=>rows.map(e=><div className="pc-dato" key={e.id_evaluacion}><strong>{formatearTexto(e.momento)} · {formatearFecha(e.fecha_evaluacion)} · {e.calificacion_general??'Sin nota'}</strong><div className="pc-datos-grid">{Object.entries(COMPETENCIAS).filter(([k])=>e[k]!=null).map(([k,v])=><Dato key={k} titulo={v} valor={e[k]}/>)}<Dato titulo="Fortalezas" valor={e.fortalezas}/><Dato titulo="Áreas de oportunidad" valor={e.areas_oportunidad}/><Dato titulo="Observaciones" valor={e.observaciones}/></div></div>))}</details>
    <details className="pc-historial" open><summary>Evidencias y documentos</summary>{contenido('evidencias',rows=>tabla(['Título','Tipo','Archivo','Fecha','Descarga'],rows.map(e=><tr key={e.id_evidencia}><td>{e.titulo||'Sin título'}</td><td>{formatearTexto(e.tipo)}</td><td>{e.nombre_original}</td><td>{formatearFecha(e.fecha_evidencia)}</td><td><button className="pc-btn pc-btn-azul" disabled={ocupado||!e.id_registro_almacenamiento} onClick={()=>descargar(e)}>Descargar archivo</button></td></tr>)))}</details>
    {estaActivo(p.genera_constancia)&&p.estado==='completada'&&<div className="pc-nota">Genera o descarga la constancia desde la tabla de resultados individuales. Las evidencias adjuntas se consultan por separado.</div>}
    </>}
    <details className="pc-historial"><summary>Información y contenido del curso</summary><div className="pc-datos-grid"><Dato titulo="Motivo" valor={p.motivo}/><Dato titulo="Lugar" valor={p.lugar}/><Dato titulo="Costo" valor={formatearMoneda(p.costo)}/><Dato titulo="Objetivo" valor={c?.objetivo}/><Dato titulo="Competencia" valor={c?.competencia_objetivo}/><Dato titulo="Descripción" valor={c?.descripcion}/><Dato titulo="Materiales" valor={c?.materiales}/><Dato titulo="Reflexión final" valor={c?.reflexion_final}/><Dato titulo="Observaciones" valor={p.observaciones}/></div></details>
  </section>;
}

const estilos = `
.pc-constancia { display:flex; flex-direction:column; align-items:flex-start; gap:6px; min-width:190px; }
.pc-constancia small { white-space:normal; overflow-wrap:anywhere; }
.pc-historial { margin:14px 0; padding:16px; border:1px solid var(--pc-borde); border-radius:10px; background:var(--pc-panel); }
.pc-historial summary { cursor:pointer; font-weight:700; padding:4px 0; }
.pc-historial[open] summary { margin-bottom:14px; }
.pc-historial .pc-dato { margin-bottom:8px; }
.pc-evidencia-archivo { margin:16px 0; padding:14px; border:1px dashed var(--pc-borde); border-radius:10px; }
.pc-evidencias label input, .pc-evidencias label select, .pc-evidencias label textarea { margin-top:8px; }
.pc-evidencias td { overflow-wrap:anywhere; }
.pc-resultados-ficha { margin-top:16px; }
.pc-resultados-ficha form { margin:20px 0; padding:16px; border:1px solid var(--pc-borde); border-radius:10px; }
.pc-resultados-ficha textarea { width:100%; min-height:80px; padding:10px; border:1px solid var(--pc-borde); border-radius:8px; background:var(--pc-suave); color:var(--pc-texto); font:inherit; }

.pc-asistencia-barra { display:flex; flex-wrap:wrap; align-items:flex-end; gap:12px; margin:16px 0; }
.pc-asistencia input, .pc-asistencia select { padding:9px; border:1px solid var(--pc-borde); border-radius:8px; background:var(--pc-suave); color:var(--pc-texto); font:inherit; }
.pc-asistencia .pc-tabla input { max-width:190px; }
.pc-asistencia .pc-nota { margin-bottom:12px; }
.pc-contenedor {
  --pc-fondo: #f1f5f9;
  --pc-panel: #ffffff;
  --pc-texto: #172033;
  --pc-secundario: #64748b;
  --pc-borde: #dce3ed;
  --pc-suave: #f8fafc;
  --pc-verde: #15803d;

  box-sizing: border-box;
  width: 100%;
  min-height: 100vh;
  padding: 28px;
  background: var(--pc-fondo);
  color: var(--pc-texto);
  font-family: Arial, Helvetica, sans-serif;
}

.pc-contenedor * {
  box-sizing: border-box;
}

/* ==========================================================
   MODO OSCURO
========================================================== */

.dark .pc-contenedor,
.dark-mode .pc-contenedor,
[data-theme="dark"] .pc-contenedor,
.pc-contenedor[data-theme="dark"] {

  --pc-fondo: #0f172a;
  --pc-panel: #172033;
  --pc-texto: #f1f5f9;
  --pc-secundario: #a5b4c8;
  --pc-borde: #334155;
  --pc-suave: #1e293b;
  --pc-verde: #4ade80;
}

/* ==========================================================
   ENCABEZADO
========================================================== */

.pc-encabezado {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 20px;
  margin-bottom: 28px;
}

.pc-etiqueta {
  color: #8b5cf6;
  font-size: 12px;
  font-weight: 800;
  letter-spacing: 1px;
}

.pc-encabezado h1 {
  font-size: 30px;
  margin: 10px 0;
  color: var(--pc-texto);
}

.pc-encabezado p,
.pc-panel-titulo p,
.pc-modal-encabezado p {
  color: var(--pc-secundario);
  font-size: 15px;
  line-height: 1.6;
  margin: 6px 0;
}

/* ==========================================================
   RESUMEN
========================================================== */

.pc-resumen {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 18px;
  margin-bottom: 28px;
}

.pc-tarjeta {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 12px;
  padding: 22px;
  background: var(--pc-panel);
  color: var(--pc-texto);
  border: 1px solid var(--pc-borde);
  border-top: 4px solid;
  border-radius: 14px;
  text-align: left;
  cursor: pointer;
  font-family: inherit;
  transition: transform .2s;
}

.pc-tarjeta:hover {
  transform: translateY(-3px);
}

.pc-tarjeta-titulo {
  font-size: 16px;
  font-weight: 700;
}

.pc-tarjeta-numero {
  font-size: 34px;
  font-weight: 800;
}

.pc-tarjeta-descripcion {
  color: var(--pc-secundario);
  font-size: 13px;
  line-height: 1.5;
}

/* ==========================================================
   PANEL
========================================================== */

.pc-panel {
  background: var(--pc-panel);
  border: 1px solid var(--pc-borde);
  border-radius: 16px;
  padding: 24px;
}

.pc-panel-titulo {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 15px;
  margin-bottom: 24px;
}

.pc-panel-titulo h2 {
  font-size: 22px;
  margin: 0;
}

/* ==========================================================
   FILTROS
========================================================== */

.pc-filtros {
  display: grid;
  grid-template-columns:
    minmax(220px, 2fr)
    minmax(160px, 1fr)
    minmax(160px, 1fr)
    auto;
  align-items: end;
  gap: 16px;
  margin-bottom: 20px;
}

.pc-campo {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.pc-campo label {
  font-size: 14px;
  font-weight: 700;
}

.pc-campo input,
.pc-campo select {
  width: 100%;
  min-height: 44px;
  padding: 10px 12px;
  border: 1px solid var(--pc-borde);
  border-radius: 9px;
  background: var(--pc-suave);
  color: var(--pc-texto);
  font-size: 14px;
  font-family: inherit;
}

.pc-campo input:focus,
.pc-campo select:focus {
  outline: 2px solid #8b5cf6;
}

.pc-resultados {
  font-size: 13px;
  color: var(--pc-secundario);
  margin-bottom: 14px;
}

/* ==========================================================
   TABLA
========================================================== */

.pc-tabla-scroll {
  width: 100%;
  overflow-x: auto;
  border: 1px solid var(--pc-borde);
  border-radius: 10px;
}

.pc-tabla {
  width: 100%;
  border-collapse: collapse;
  min-width: 850px;
  font-size: 14px;
}

.pc-panel .pc-tabla {
  min-width: 1450px;
}

.pc-tabla th {
  padding: 16px;
  background: var(--pc-suave);
  color: var(--pc-texto);
  font-weight: 700;
  text-align: left;
  white-space: nowrap;
}

.pc-tabla td {
  padding: 16px;
  border-top: 1px solid var(--pc-borde);
  vertical-align: middle;
  line-height: 1.5;
}

.pc-tabla tbody tr:hover {
  background: var(--pc-suave);
}

.pc-tabla small {
  display: block;
  margin-top: 5px;
  color: var(--pc-secundario);
  font-size: 12px;
}

.pc-requisitos {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.pc-requisitos span {
  color: #7c3aed;
  background: #ede9fe;
  padding: 4px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 700;
  width: fit-content;
}

.pc-estado {
  display: inline-block;
  padding: 7px 12px;
  border-radius: 20px;
  font-size: 12px;
  font-weight: 800;
  white-space: nowrap;
}

/* ==========================================================
   BOTONES
========================================================== */

.pc-acciones {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.pc-btn {
  border: 0;
  border-radius: 8px;
  padding: 11px 16px;
  font-size: 13px;
  font-weight: 700;
  cursor: pointer;
  font-family: inherit;
  white-space: nowrap;
  transition: opacity .2s;
}

.pc-btn:hover {
  opacity: .85;
}

.pc-btn:disabled {
  opacity: .5;
  cursor: not-allowed;
}

.pc-btn-azul {
  background: #2563eb;
  color: white;
}

.pc-btn-verde {
  background: #15803d;
  color: white;
}

.pc-btn-rojo {
  background: #dc2626;
  color: white;
}

.pc-btn-secundario {
  background: var(--pc-suave);
  border: 1px solid var(--pc-borde);
  color: var(--pc-texto);
}

/* ==========================================================
   MENSAJES
========================================================== */

.pc-alerta {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 16px;
  border-radius: 10px;
  margin-bottom: 20px;
  font-size: 14px;
  line-height: 1.5;
}

.pc-alerta-error {
  background: #fee2e2;
  color: #991b1b;
  border: 1px solid #fecaca;
}

.pc-alerta-exito {
  background: #dcfce7;
  color: #166534;
  border: 1px solid #bbf7d0;
}

.pc-alerta button {
  background: transparent;
  color: inherit;
  border: 0;
  font-size: 22px;
  cursor: pointer;
}

.pc-vacio {
  padding: 60px 20px;
  text-align: center;
  color: var(--pc-secundario);
}

.pc-vacio h3 {
  color: var(--pc-texto);
}

/* ==========================================================
   MODALES
========================================================== */

.pc-modal-fondo {
  position: fixed;
  inset: 0;
  background: rgba(2, 6, 23, .72);
  backdrop-filter: blur(4px);
  display: flex;
  justify-content: center;
  align-items: center;
  padding: 24px;
  z-index: 9990;
}

.pc-modal {
  background: var(--pc-panel);
  color: var(--pc-texto);
  border: 1px solid var(--pc-borde);
  border-radius: 18px;
  width: 1100px;
  max-width: 100%;
  max-height: 92vh;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  box-shadow: 0 20px 60px rgba(0,0,0,.3);
}

.pc-modal-pequeno {
  width: 500px;
  padding: 26px;
  overflow-y: auto;
}

.pc-modal-pequeno h2 {
  margin-top: 0;
  font-size: 23px;
}

.pc-modal-pequeno p {
  color: var(--pc-secundario);
  line-height: 1.7;
}

.pc-modal-encabezado {
  padding: 24px;
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 15px;
  border-bottom: 1px solid var(--pc-borde);
}

.pc-modal-encabezado h2 {
  margin: 10px 0;
  font-size: 25px;
}

.pc-modal-contenido {
  padding: 24px;
  overflow-y: auto;
}

.pc-modal-pie {
  padding: 20px 24px;
  border-top: 1px solid var(--pc-borde);
  display: flex;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 12px;
}

.pc-modal-pequeno .pc-modal-pie {
  padding: 20px 0 0;
  margin-top: 20px;
}

.pc-cerrar {
  width: 36px;
  height: 36px;
  flex-shrink: 0;
  background: var(--pc-suave);
  color: var(--pc-texto);
  border: 1px solid var(--pc-borde);
  border-radius: 50%;
  font-size: 24px;
  cursor: pointer;
}

.pc-confirmacion {
  z-index: 9999;
}

/* ==========================================================
   DETALLE
========================================================== */

.pc-subtitulo {
  font-size: 18px;
  margin: 28px 0 16px;
}

.pc-datos-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.pc-dato {
  display: flex;
  flex-direction: column;
  gap: 8px;
  background: var(--pc-suave);
  border: 1px solid var(--pc-borde);
  border-radius: 10px;
  padding: 16px;
  min-width: 0;
}

.pc-dato span {
  font-size: 13px;
  color: var(--pc-secundario);
}

.pc-dato strong {
  font-size: 14px;
  line-height: 1.6;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.pc-nota {
  margin-top: 20px;
  padding: 16px;
  border-radius: 10px;
  background: var(--pc-suave);
  border: 1px solid var(--pc-borde);
  color: var(--pc-secundario);
  font-size: 13px;
  line-height: 1.6;
}

/* ==========================================================
   RESPONSIVE
========================================================== */

@media (max-width: 1250px) {

  .pc-resumen {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }

  .pc-filtros {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

}

@media (max-width: 800px) {

  .pc-contenedor {
    padding: 16px;
  }

  .pc-encabezado,
  .pc-panel-titulo {
    flex-direction: column;
    align-items: flex-start;
  }

  .pc-encabezado h1 {
    font-size: 25px;
  }

  .pc-resumen,
  .pc-datos-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .pc-panel {
    padding: 16px;
  }

  .pc-modal-fondo {
    padding: 12px;
  }

}

@media (max-width: 480px) {

  .pc-resumen,
  .pc-filtros,
  .pc-datos-grid {
    grid-template-columns: 1fr;
  }

  .pc-modal-contenido,
  .pc-modal-encabezado,
  .pc-modal-pie {
    padding: 16px;
  }

  .pc-tarjeta {
    padding: 18px;
  }

}

`;