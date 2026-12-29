
import React, {
  useEffect,
  useRef,
  useState
} from "react";
import { createPortal } from "react-dom";

import {
  getToken
} from "../services/AuthService";

const API_URL =
  import.meta.env.VITE_API_URL ||
  `http://${window.location.hostname}:5000`;

// ==================================================
// PETICIONES AL BACKEND
// ==================================================

async function solicitar(ruta, opciones = {}) {

  const token = getToken();

  if (!token) {
    throw new Error(
      "No se encontró una sesión válida."
    );
  }

  const response = await fetch(
    `${API_URL}/api/almacenamiento${ruta}`,
    {
      ...opciones,

      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        ...opciones.headers
      }
    }
  );

  const data = await response.json();

  if (!response.ok || data?.ok === false) {
    throw new Error(
      data?.message ||
      data?.mensaje ||
      "No fue posible completar la solicitud."
    );
  }

  return data;
}

// ==================================================
// FORMATOS
// ==================================================

const numero = valor =>
  new Intl.NumberFormat("es-MX", {
    maximumFractionDigits: 2
  }).format(Number(valor || 0));

const moneda = valor =>
  new Intl.NumberFormat("es-MX", {
    style: "currency",
    currency: "MXN"
  }).format(Number(valor || 0));

const capacidad = valor => {

  const mb = Number(valor || 0);

  return mb >= 1024
    ? `${numero(mb / 1024)} GB`
    : `${numero(mb)} MB`;

};

const fecha = valor => {

  if (!valor) return "Sin fecha";

  const texto = String(valor).slice(0, 10);
  const partes = texto.split("-");

  if (partes.length !== 3) return texto;

  return `${partes[2]}/${partes[1]}/${partes[0]}`;

};

// ==================================================
// COMPONENTE AUXILIAR PARA FILAS
// ==================================================

function FilaDato({
  etiqueta,
  valor,
  color
}) {

  return (
    <div style={fila}>

      <span>{etiqueta}</span>

      <strong style={{
        color: color || "inherit",
        textAlign: "right"
      }}>
        {valor}
      </strong>

    </div>
  );

}

// ==================================================
// COMPONENTE PRINCIPAL
// ==================================================

export default function AlmacenamientoAdicional({

  almacenamientoInicial = null,
  onActualizar = null

}) {

  const [resumen, setResumen] =
    useState(null);

  const [permisos, setPermisos] =
    useState(null);

  const [ventana, setVentana] =
    useState(null);

  const [paquetes, setPaquetes] =
    useState([]);

  const [ampliaciones, setAmpliaciones] =
    useState([]);

  const [seleccion, setSeleccion] =
    useState(null);

  const [cargando, setCargando] =
    useState(false);

  const [actualizando, setActualizando] =
    useState(false);

  const [procesando, setProcesando] =
    useState(false);

  const [error, setError] =
    useState("");

  const [mensaje, setMensaje] =
    useState("");

  const [errorResumen, setErrorResumen] =
    useState("");

  const [mostrarDetalles, setMostrarDetalles] = useState(false);
  const [mostrarVencimientos, setMostrarVencimientos] = useState(false);

  const operacionEnCurso = useRef(false);

  const almacenamiento =
    resumen || almacenamientoInicial;

  const proximosVencimientos =
    Array.isArray(
      almacenamiento?.proximos_vencimientos
    )
      ? almacenamiento.proximos_vencimientos
      : [];

  // ==================================================
  // CARGAR RESUMEN
  // ==================================================

  const cargarResumen = async () => {

    setActualizando(true);
    setErrorResumen("");

    try {

      const data = await solicitar("/resumen");

      setResumen(data.almacenamiento);
      setPermisos(data.permisos || {});

      if (typeof onActualizar === "function") {
        onActualizar(data.almacenamiento);
      }

      return true;

    } catch (err) {

      setErrorResumen(err.message);

      return false;

    } finally {

      setActualizando(false);

    }

  };

  // ==================================================
  // CARGAR AMPLIACIONES
  // ==================================================

  const cargarAmpliaciones = async () => {

    const data = await solicitar(
      "/ampliaciones"
    );

    setAmpliaciones(
      Array.isArray(data.ampliaciones)
        ? data.ampliaciones
        : []
    );

  };

  // ==================================================
  // CARGA INICIAL
  // ==================================================

  useEffect(() => {

    cargarResumen();

    const parametros =
      new URLSearchParams(
        window.location.search
      );

    if (
      parametros.get("almacenamiento") ===
      "retorno"
    ) {

      setMensaje(
        "Regresaste de Mercado Pago. " +
        "El almacenamiento se actualizará " +
        "cuando se confirme el pago."
      );

    }

  }, []);

  // ==================================================
  // BLOQUEAR DESPLAZAMIENTO DEL DASHBOARD
  // ==================================================

  useEffect(() => {

    if (!ventana) return;

    const overflowAnterior =
      document.body.style.overflow;

    document.body.style.overflow = "hidden";

    return () => {

      document.body.style.overflow =
        overflowAnterior;

    };

  }, [ventana]);

  // ==================================================
  // ABRIR COMPRA
  // ==================================================

  const abrirCompra = async () => {

    if (!permisos?.puede_contratar) return;

    setVentana("comprar");
    setSeleccion(null);
    setPaquetes([]);
    setError("");
    setMensaje("");
    setCargando(true);

    try {

      const data = await solicitar(
        "/paquetes"
      );

      setPaquetes(
        Array.isArray(data.paquetes)
          ? data.paquetes
          : []
      );

    } catch (err) {

      setError(err.message);

    } finally {

      setCargando(false);

    }

  };

  // ==================================================
  // ABRIR ADMINISTRACIÓN
  // ==================================================

  const abrirAdministracion = async () => {

    if (!permisos?.puede_administrar) return;

    setVentana("administrar");
    setAmpliaciones([]);
    setError("");
    setMensaje("");
    setCargando(true);

    try {

      await cargarAmpliaciones();

    } catch (err) {

      setError(err.message);

    } finally {

      setCargando(false);

    }

  };

  // ==================================================
  // CONTRATAR ALMACENAMIENTO
  // ==================================================

  const comprarAlmacenamiento = async () => {

    if (
      !seleccion ||
      !permisos?.puede_contratar ||
      operacionEnCurso.current
    ) return;

    operacionEnCurso.current = true;

    setProcesando(true);
    setError("");

    let redirigiendo = false;

    try {

      const data = await solicitar(
        "/comprar",
        {
          method: "POST",

          body: JSON.stringify({
            paquete: seleccion.codigo
          })
        }
      );

      const enlace =
        data?.mercado_pago?.init_point ||
        data?.mercado_pago?.checkout_url ||
        data?.init_point ||
        data?.checkout_url;

      if (!enlace) {

        throw new Error(
          "Mercado Pago no devolvió el enlace de contratación."
        );

      }

      const url = new URL(enlace);

      const host =
        url.hostname.toLowerCase();

      const dominioValido = [
        "mercadopago.com",
        "mercadopago.com.mx",
        "mercadopago.com.ar"
      ].some(
        dominio =>
          host === dominio ||
          host.endsWith(`.${dominio}`)
      );

      if (
        url.protocol !== "https:" ||
        !dominioValido
      ) {

        throw new Error(
          "El enlace de contratación no es válido."
        );

      }

      setMensaje(
        "Redirigiendo a Mercado Pago..."
      );

      // El frontend no acredita almacenamiento.
      // El backend debe confirmar el pago.

      window.location.assign(url.href);

      redirigiendo = true;

    } catch (err) {

      setError(err.message);

    } finally {

      if (!redirigiendo) {

        operacionEnCurso.current = false;
        setProcesando(false);

      }

    }

  };

  // ==================================================
  // CANCELAR RENOVACIÓN
  // ==================================================

  const cancelarRenovacion = async ampliacion => {

    if (
      !permisos?.puede_administrar ||
      operacionEnCurso.current
    ) return;

    const estado =
      ampliacion.estado_actual ||
      ampliacion.estado;

    const confirmar = window.confirm(

      `¿Deseas cancelar la renovación automática ` +
      `del paquete de ${
        capacidad(ampliacion.almacenamiento_mb)
      }?\n\n` +

      `Precio mensual: ${
        moneda(ampliacion.precio_mensual)
      } MXN.\n\n` +

      (
        estado === "pendiente"
          ? "Esta contratación todavía no suma capacidad.\n\n"
          : `Conservarás el almacenamiento pagado hasta el ${
              fecha(ampliacion.fecha_vencimiento)
            }.\n\n`
      ) +

      "No se realizarán nuevas renovaciones automáticas.\n\n" +

      "Tus archivos no serán eliminados."

    );

    if (!confirmar) return;

    operacionEnCurso.current = true;

    setProcesando(true);
    setError("");
    setMensaje("");

    try {

      await solicitar(

        `/ampliaciones/${encodeURIComponent(
          ampliacion.id_ampliacion
        )}/cancelar`,

        {
          method: "POST"
        }

      );

      if (estado === "activa") {

        setMensaje(

          `La renovación automática del paquete de ${
            capacidad(ampliacion.almacenamiento_mb)
          } fue cancelada correctamente. ` +

          `Conservarás tu capacidad hasta el ${
            fecha(ampliacion.fecha_vencimiento)
          }.`

        );

      } else {

        setMensaje(
          "La solicitud de cancelación fue procesada."
        );

      }

      const resultados =
        await Promise.allSettled([
          cargarResumen(),
          cargarAmpliaciones()
        ]);

      const actualizacionIncompleta =
        resultados.some(
          resultado =>
            resultado.status === "rejected" ||
            resultado.value === false
        );

      if (actualizacionIncompleta) {

        setError(
          "La cancelación fue procesada, pero no " +
          "se pudieron actualizar todos los datos. " +
          "Cierra la ventana y actualiza el almacenamiento."
        );

      }

    } catch (err) {

      setError(err.message);

    } finally {

      operacionEnCurso.current = false;
      setProcesando(false);

    }

  };

  // ==================================================
  // CERRAR VENTANA
  // ==================================================

  const cerrarVentana = () => {

    if (procesando || cargando) return;

    setVentana(null);
    setSeleccion(null);
    setError("");

  };

  // ==================================================
  // ESTADOS DE AMPLIACIÓN
  // ==================================================

  const estados = {

    activa: {
      texto: "Activa",
      color: "#4ade80"
    },

    pendiente: {
      texto: "Pendiente de pago",
      color: "#fbbf24"
    },

    vencida: {
      texto: "Vencida",
      color: "#fb923c"
    },

    cancelada: {
      texto: "Cancelada",
      color: "#f87171"
    }

  };

  // ==================================================
  // RENDER
  // ==================================================

  return (

    <div style={contenedor}>

      {/* ==========================================
          RESUMEN DE ALMACENAMIENTO
      ========================================== */}

      {almacenamiento && (

        <>

          <div style={resumenBox}>

            <FilaDato
              etiqueta="Incluido en el plan"
              valor={capacidad(
                almacenamiento.base_mb
              )}
            />

            <FilaDato
              etiqueta="Almacenamiento adicional"
              valor={`+ ${capacidad(
                almacenamiento.adicional_mb
              )}`}
              color="#3b82f6"
            />

            <div style={separador} />

            <FilaDato
              etiqueta="Capacidad total"
              valor={capacidad(
                almacenamiento.limite_mb
              )}
            />

            <FilaDato
              etiqueta="Disponible"
              valor={capacidad(
                almacenamiento.disponible_mb
              )}
              color="#16a34a"
            />

            <FilaDato
              etiqueta="Ampliaciones activas"
              valor={numero(
                almacenamiento.ampliaciones_activas
              )}
            />

            {permisos?.puede_administrar && (

              <>

                <div style={separador} />

                <FilaDato
                  etiqueta="Renovación mensual estimada"
                  valor={
                    almacenamiento.costo_mensual_renovacion_mxn == null
                      ? "No disponible"
                      : `${moneda(
                          almacenamiento.costo_mensual_renovacion_mxn
                        )} MXN`
                  }
                  color="#16a34a"
                />

                <button type="button" style={botonDesplegable}
                  aria-expanded={mostrarDetalles}
                  onClick={() => setMostrarDetalles(v => !v)}>
                  {mostrarDetalles ? "Ocultar detalles ▲" : "Ver detalles de almacenamiento ▼"}
                </button>
                <div style={panelDesplegable(mostrarDetalles)} inert={!mostrarDetalles ? true : undefined}>
                  <div style={contenidoDesplegable}>
                <FilaDato
                  etiqueta="Con renovación automática"
                  valor={
                    almacenamiento.ampliaciones_con_renovacion == null
                      ? "No disponible"
                      : numero(
                          almacenamiento.ampliaciones_con_renovacion
                        )
                  }
                  color="#16a34a"
                />

                <FilaDato
                  etiqueta="Sin renovación automática"
                  valor={
                    almacenamiento.ampliaciones_sin_renovacion == null
                      ? "No disponible"
                      : numero(
                          almacenamiento.ampliaciones_sin_renovacion
                        )
                  }
                  color="#d97706"
                />

                <div style={separador} />

                <FilaDato
                  etiqueta="Costo de paquetes vigentes"
                  valor={`${moneda(
                    almacenamiento.costo_adicional_mensual_mxn
                  )} MXN`}
                />

                <div style={notaResumen}>

                  La renovación mensual estimada
                  considera únicamente los paquetes
                  vigentes con renovación automática.

                </div>

                  </div>
                </div>

              </>

            )}

          </div>

          {/* ======================================
              AVISO DE PRÓXIMOS VENCIMIENTOS
          ====================================== */}

          {Number(
            almacenamiento.capacidad_por_vencer_mb || 0
          ) > 0 && (

            <div style={advertenciaResumen}>

              <button type="button" style={botonDesplegable}
                aria-expanded={mostrarVencimientos}
                onClick={() => setMostrarVencimientos(v => !v)}>
                <span style={{textAlign: "left"}}>
                  <strong>⚠ Almacenamiento sin renovación</strong><br />
                  {capacidad(almacenamiento.capacidad_por_vencer_mb)} por vencer
                  {proximosVencimientos.length === 1 && ` · ${fecha(proximosVencimientos[0].fecha_vencimiento)}`}
                </span>
                <span aria-hidden="true">{mostrarVencimientos ? "▲" : "▼"}</span>
              </button>
              <div style={panelDesplegable(mostrarVencimientos)} inert={!mostrarVencimientos ? true : undefined}>
                <div style={contenidoDesplegable}>
              {proximosVencimientos.map(item => (

                <div
                  key={item.id_ampliacion}
                  style={vencimientoFila}
                >

                  <strong>
                    {capacidad(
                      item.almacenamiento_mb
                    )}
                  </strong>

                  <span>

                    Hasta el{" "}

                    {fecha(
                      item.fecha_vencimiento
                    )}

                  </span>

                </div>

              ))}

              <div style={separador} />

              <div style={{
                fontSize: 12,
                marginBottom: 4
              }}>

                Capacidad restante estimada

              </div>

              <strong style={{
                fontSize: 19
              }}>

                {capacidad(
                  almacenamiento.capacidad_restante_estimada_mb
                )}

              </strong>

              <div style={{
                fontSize: 12,
                marginTop: 6,
                lineHeight: 1.5
              }}>

                Si tu plan continúa activo y las
                demás ampliaciones se renuevan
                correctamente.

              </div>

              {Number(
                almacenamiento.usado_bytes || 0
              ) >
                Number(
                  almacenamiento.capacidad_restante_estimada_mb || 0
                ) * 1024 * 1024 && (

                  <div style={{
                    marginTop: 10,
                    fontWeight: 700
                  }}>

                    Tu almacenamiento utilizado
                    supera la capacidad restante
                    estimada. Considera ampliar
                    tu capacidad o liberar espacio.

                  </div>

              )}

              <div style={{
                fontSize: 12,
                marginTop: 8
              }}>

                El vencimiento de una ampliación
                no elimina automáticamente tus archivos.

              </div>
                </div>
              </div>

            </div>

          )}

          {/* ======================================
              CAPACIDAD EXCEDIDA
          ====================================== */}

          {Number(
            almacenamiento.excedido_bytes || 0
          ) > 0 && (

            <div style={advertenciaResumen}>

              <strong>
                Capacidad excedida
              </strong>

              <div style={{ marginTop: 6 }}>

                Has excedido tu capacidad de
                almacenamiento por{" "}

                <strong>
                  {capacidad(
                    almacenamiento.excedido_bytes /
                    (1024 * 1024)
                  )}
                </strong>.

              </div>

              <div style={{ marginTop: 6 }}>

                Amplía tu capacidad o libera
                espacio para continuar cargando
                archivos.

              </div>

            </div>

          )}

        </>

      )}

      {/* ==========================================
          BOTONES PRINCIPALES
      ========================================== */}

      {permisos?.puede_contratar && (

        <button
          type="button"
          style={botonComprar}
          onClick={abrirCompra}
          disabled={actualizando}
        >

          ＋ Comprar almacenamiento

        </button>

      )}

      {permisos?.puede_administrar && (

        <button
          type="button"
          style={botonSecundario}
          onClick={abrirAdministracion}
          disabled={actualizando}
        >

          Administrar ampliaciones

        </button>

      )}

      <button
        type="button"
        style={botonActualizar}
        onClick={cargarResumen}
        disabled={actualizando}
      >

        {actualizando
          ? "Actualizando..."
          : "↻ Actualizar almacenamiento"}

      </button>

      {errorResumen && (

        <div style={errorBox} role="alert">

          {errorResumen}

        </div>

      )}

      {mensaje && !ventana && (

        <div style={mensajeBox} role="status">

          {mensaje}

        </div>

      )}

      {/* ==========================================
          VENTANA DE COMPRA
      ========================================== */}

      {ventana === "comprar" && createPortal(

        <div style={overlay}>

          <div
            style={modal}
            role="dialog"
            aria-modal="true"
            aria-label="Comprar almacenamiento"
          >

            {/* ENCABEZADO FIJO */}

            <div style={modalHeader}>

              <div>

                <h2 style={modalTitulo}>

                  Amplía tu almacenamiento

                </h2>

                <p style={modalSubtitulo}>

                  Selecciona la capacidad adicional
                  que necesitas.

                </p>

              </div>

              <button
                type="button"
                style={botonCerrar}
                disabled={procesando || cargando}
                onClick={cerrarVentana}
                aria-label="Cerrar"
              >

                ×

              </button>

            </div>

            {/* CONTENIDO CON DESPLAZAMIENTO */}

            <div style={modalContenido}>

              <div style={informacion}>

                El almacenamiento adicional se suma
                al de tu plan y se comparte entre
                los usuarios de tu organización.

              </div>

              {almacenamiento && (

                <div style={totalBox}>

                  <FilaDato
                    etiqueta="Capacidad actual"
                    valor={capacidad(
                      almacenamiento.limite_mb
                    )}
                  />

                  <FilaDato
                    etiqueta="Almacenamiento disponible"
                    valor={capacidad(
                      almacenamiento.disponible_mb
                    )}
                    color="#4ade80"
                  />

                </div>

              )}

              {cargando ? (

                <p>Cargando paquetes...</p>

              ) : paquetes.length === 0 ? (

                <div style={informacion}>

                  No hay paquetes disponibles.

                </div>

              ) : (

                <div style={listaPaquetes}>

                  {paquetes.map(paquete => {

                    const activo =
                      seleccion?.codigo ===
                      paquete.codigo;

                    return (

                      <button
                        type="button"
                        key={paquete.codigo}
                        disabled={procesando}
                        aria-pressed={activo}
                        onClick={() =>
                          setSeleccion(paquete)
                        }
                        style={{
                          ...tarjetaPaquete,

                          borderColor: activo
                            ? "#60a5fa"
                            : "#334155",

                          background: activo
                            ? "#172e50"
                            : "#1e293b"
                        }}
                      >

                        <div style={paqueteIzquierda}>

                          <span style={radioPaquete}>

                            {activo ? "●" : "○"}

                          </span>

                          <div>

                            <strong style={paqueteCapacidad}>

                              {capacidad(
                                paquete.almacenamiento_mb
                              )}

                            </strong>

                            <div style={textoPequeno}>

                              Almacenamiento adicional

                            </div>

                          </div>

                        </div>

                        <div style={precioPaquete}>

                          <strong>

                            {moneda(
                              paquete.precio_mensual
                            )}

                          </strong>

                          <div style={textoPequeno}>

                            MXN / mes

                          </div>

                        </div>

                      </button>

                    );

                  })}

                </div>

              )}

              {/* RESUMEN DEL PAQUETE SELECCIONADO */}

              {seleccion && (

                <div style={totalBox}>

                  <strong style={{
                    fontSize: 16,
                    marginBottom: 4
                  }}>

                    Resumen de contratación

                  </strong>

                  <FilaDato
                    etiqueta="Paquete seleccionado"
                    valor={capacidad(
                      seleccion.almacenamiento_mb
                    )}
                  />

                  {almacenamiento && (

                    <FilaDato
                      etiqueta="Nueva capacidad total"
                      valor={capacidad(
                        Number(
                          almacenamiento.limite_mb || 0
                        ) +
                        Number(
                          seleccion.almacenamiento_mb || 0
                        )
                      )}
                      color="#60a5fa"
                    />

                  )}

                  <div style={separador} />

                  <FilaDato
                    etiqueta="Costo mensual del nuevo paquete"
                    valor={`${moneda(
                      seleccion.precio_mensual
                    )} MXN`}
                    color="#4ade80"
                  />

                  {almacenamiento?.costo_mensual_renovacion_mxn != null && (

                    <FilaDato
                      etiqueta="Nueva renovación mensual estimada"
                      valor={`${moneda(
                        Number(
                          almacenamiento.costo_mensual_renovacion_mxn
                        ) +
                        Number(
                          seleccion.precio_mensual || 0
                        )
                      )} MXN`}
                    />

                  )}

                  <div style={textoPequeno}>

                    Los importes corresponden al
                    almacenamiento adicional y no
                    incluyen el precio de tu membresía.

                  </div>

                </div>

              )}

              <div style={informacion}>

                <strong>
                  Renovación mensual automática
                </strong>

                <p style={{
                  margin: "8px 0"
                }}>

                  La contratación tiene renovación
                  mensual automática. Puedes cancelar
                  las futuras renovaciones desde
                  Administrar ampliaciones.

                </p>

                <p style={{ margin: 0 }}>

                  La capacidad se activará únicamente
                  cuando Mercado Pago confirme
                  el pago correspondiente.

                </p>

              </div>

              {error && (

                <div style={errorBoxModal} role="alert">

                  {error}

                </div>

              )}

              {mensaje && (

                <div style={mensajeBoxModal} role="status">

                  {mensaje}

                </div>

              )}

            </div>

            {/* PIE FIJO */}

            <div style={modalFooter}>

              <button
                type="button"
                disabled={
                  !seleccion ||
                  cargando ||
                  procesando
                }
                onClick={comprarAlmacenamiento}
                style={{
                  ...botonMercadoPago,

                  opacity:
                    !seleccion ||
                    cargando ||
                    procesando
                      ? 0.5
                      : 1
                }}
              >

                {procesando
                  ? "Preparando contratación..."
                  : "Continuar con Mercado Pago"}

              </button>

              <button
                type="button"
                style={botonSecundarioModal}
                disabled={procesando || cargando}
                onClick={cerrarVentana}
              >

                Cerrar

              </button>

            </div>

          </div>

        </div>,
        document.body
      )}

      {/* ==========================================
          VENTANA DE ADMINISTRACIÓN
      ========================================== */}

      {ventana === "administrar" && createPortal(

        <div style={overlay}>

          <div
            style={modal}
            role="dialog"
            aria-modal="true"
            aria-label="Administrar ampliaciones"
          >

            {/* ENCABEZADO FIJO */}

            <div style={modalHeader}>

              <div>

                <h2 style={modalTitulo}>

                  Administrar ampliaciones

                </h2>

                <p style={modalSubtitulo}>

                  Consulta tus contrataciones,
                  vigencias y renovaciones.

                </p>

              </div>

              <button
                type="button"
                style={botonCerrar}
                disabled={procesando || cargando}
                onClick={cerrarVentana}
                aria-label="Cerrar"
              >

                ×

              </button>

            </div>

            {/* CONTENIDO CON DESPLAZAMIENTO */}

            <div style={modalContenido}>

              {error && (

                <div style={errorBoxModal} role="alert">

                  {error}

                </div>

              )}

              {mensaje && (

                <div style={mensajeBoxModal} role="status">

                  {mensaje}

                </div>

              )}

              {/* RESUMEN DE AMPLIACIONES */}

              {almacenamiento && (

                <div style={totalBox}>

                  <strong style={{
                    fontSize: 16,
                    marginBottom: 4
                  }}>

                    Resumen de tus ampliaciones

                  </strong>

                  <FilaDato
                    etiqueta="Almacenamiento adicional vigente"
                    valor={capacidad(
                      almacenamiento.adicional_mb
                    )}
                    color="#60a5fa"
                  />

                  <FilaDato
                    etiqueta="Ampliaciones activas"
                    valor={numero(
                      almacenamiento.ampliaciones_activas
                    )}
                  />

                  <FilaDato
                    etiqueta="Con renovación automática"
                    valor={
                      almacenamiento.ampliaciones_con_renovacion == null
                        ? "No disponible"
                        : numero(
                            almacenamiento.ampliaciones_con_renovacion
                          )
                    }
                    color="#4ade80"
                  />

                  <FilaDato
                    etiqueta="Sin renovación automática"
                    valor={
                      almacenamiento.ampliaciones_sin_renovacion == null
                        ? "No disponible"
                        : numero(
                            almacenamiento.ampliaciones_sin_renovacion
                          )
                    }
                    color="#fbbf24"
                  />

                  <div style={separador} />

                  <FilaDato
                    etiqueta="Costo de paquetes vigentes"
                    valor={`${moneda(
                      almacenamiento.costo_adicional_mensual_mxn
                    )} MXN`}
                  />

                  <FilaDato
                    etiqueta="Renovación mensual estimada"
                    valor={
                      almacenamiento.costo_mensual_renovacion_mxn == null
                        ? "No disponible"
                        : `${moneda(
                            almacenamiento.costo_mensual_renovacion_mxn
                          )} MXN`
                    }
                    color="#4ade80"
                  />

                </div>

              )}

              {/* HISTORIAL */}

              <h3 style={tituloHistorial}>

                Historial de ampliaciones

              </h3>

              {cargando ? (

                <p>Cargando ampliaciones...</p>

              ) : ampliaciones.length === 0 ? (

                <div style={informacion}>

                  Todavía no tienes ampliaciones
                  de almacenamiento registradas.

                </div>

              ) : (

                ampliaciones.map(ampliacion => {

                  const estado =
                    ampliacion.estado_actual ||
                    ampliacion.estado;

                  const renovacionActiva =
                    Number(
                      ampliacion.renovacion_automatica
                    ) === 1;

                  const activaSinRenovacion =
                    estado === "activa" &&
                    !renovacionActiva;

                  const configuracion =
                    activaSinRenovacion

                      ? {
                          texto: "Activa sin renovación",
                          color: "#fbbf24"
                        }

                      : estados[estado] || {
                          texto: estado,
                          color: "#94a3b8"
                        };

                  const puedeCancelar =

                    ampliacion.origen === "compra" &&

                    ampliacion.proveedor_pago ===
                      "mercadopago" &&

                    Boolean(
                      ampliacion.referencia_suscripcion
                    ) &&

                    !ampliacion.fecha_cancelacion &&

                    (
                      renovacionActiva ||
                      estado === "pendiente"
                    );

                  return (

                    <div
                      key={ampliacion.id_ampliacion}
                      style={tarjetaAmpliacion}
                    >

                      <div style={fila}>

                        <strong style={{
                          fontSize: 24
                        }}>

                          {capacidad(
                            ampliacion.almacenamiento_mb
                          )}

                        </strong>

                        <span style={{
                          ...estadoBadge,
                          color: configuracion.color
                        }}>

                          {configuracion.texto}

                        </span>

                      </div>

                      <div style={separador} />

                      <FilaDato
                        etiqueta="Origen"
                        valor={
                          ampliacion.origen === "compra"
                            ? "Contratación"
                            : ampliacion.origen === "cortesia"
                              ? "Cortesía"
                              : "Ajuste administrativo"
                        }
                      />

                      <FilaDato
                        etiqueta="Precio mensual"
                        valor={`${moneda(
                          ampliacion.precio_mensual
                        )} MXN`}
                      />

                      <FilaDato
                        etiqueta="Fecha de inicio"
                        valor={fecha(
                          ampliacion.fecha_inicio
                        )}
                      />

                      <FilaDato
                        etiqueta="Vencimiento"
                        valor={fecha(
                          ampliacion.fecha_vencimiento
                        )}
                      />

                      <FilaDato
                        etiqueta="Renovación automática"
                        valor={
                          renovacionActiva
                            ? "Activada"
                            : "Desactivada"
                        }
                        color={
                          renovacionActiva
                            ? "#4ade80"
                            : "#94a3b8"
                        }
                      />

                      {renovacionActiva && (

                        <FilaDato
                          etiqueta="Próxima renovación"
                          valor={fecha(
                            ampliacion.proxima_renovacion
                          )}
                        />

                      )}

                      {ampliacion.fecha_cancelacion && (

                        <FilaDato
                          etiqueta={
                            ampliacion.origen === "compra" &&
                            estado === "activa"

                              ? "Renovación cancelada el"

                              : "Fecha de cancelación"
                          }
                          valor={fecha(
                            ampliacion.fecha_cancelacion
                          )}
                        />

                      )}

                      {/* PENDIENTE DE PAGO */}

                      {estado === "pendiente" && (

                        <div style={advertencia}>

                          Esta ampliación todavía
                          no suma capacidad a tu plan.

                        </div>

                      )}

                      {/* ACTIVA SIN RENOVACIÓN */}

                      {activaSinRenovacion && (

                        <div style={advertencia}>

                          <strong>

                            {ampliacion.fecha_cancelacion &&
                            ampliacion.origen === "compra"

                              ? "Renovación cancelada"

                              : "Sin renovación automática"}

                          </strong>

                          <div style={{
                            marginTop: 6
                          }}>

                            Conservarás los{" "}

                            <strong>

                              {capacidad(
                                ampliacion.almacenamiento_mb
                              )}

                            </strong>

                            {" "}hasta el{" "}

                            <strong>

                              {fecha(
                                ampliacion.fecha_vencimiento
                              )}

                            </strong>.

                          </div>

                          <div style={{
                            marginTop: 6
                          }}>

                            Al finalizar su vigencia,
                            esta ampliación dejará de
                            sumar capacidad a tu plan,
                            salvo que se extienda su vigencia.

                          </div>

                          <div style={{
                            marginTop: 6,
                            fontSize: 12
                          }}>

                            Tus archivos no serán
                            eliminados automáticamente.

                          </div>

                        </div>

                      )}

                      {/* AMPLIACIÓN VENCIDA */}

                      {estado === "vencida" && (

                        <div style={informacion}>

                          Esta ampliación terminó
                          su vigencia y ya no suma
                          capacidad a tu plan.

                        </div>

                      )}

                      {/* AMPLIACIÓN CANCELADA */}

                      {estado === "cancelada" && (

                        <div style={informacion}>

                          Esta ampliación se conserva
                          únicamente como parte de
                          tu historial.

                        </div>

                      )}

                      {/* BOTÓN CANCELAR RENOVACIÓN */}

                      {puedeCancelar && (

                        <button
                          type="button"
                          style={{
                            ...botonCancelar,
                            opacity: procesando ? 0.5 : 1
                          }}
                          disabled={procesando}
                          onClick={() =>
                            cancelarRenovacion(ampliacion)
                          }
                        >

                          {procesando

                            ? "Procesando..."

                            : estado === "pendiente"

                              ? "Cancelar contratación"

                              : "Cancelar renovación"}

                        </button>

                      )}

                    </div>

                  );

                })

              )}

            </div>

            {/* PIE FIJO */}

            <div style={modalFooter}>

              <button
                type="button"
                style={botonSecundarioModal}
                disabled={cargando || procesando}
                onClick={cerrarVentana}
              >

                Cerrar

              </button>

            </div>

          </div>

        </div>,
        document.body
      )}

    </div>

  );

}

// ==================================================
// ESTILOS GENERALES
// ==================================================

const contenedor = {

  display: "flex",
  flexDirection: "column",
  gap: 10,
  marginTop: 16,
  minWidth: 0

};

const resumenBox = {

  display: "flex",
  flexDirection: "column",
  gap: 12,
  padding: 14,
  borderRadius: 12,
  background: "rgba(148,163,184,0.08)",
  border: "1px solid rgba(148,163,184,0.18)"

};

const fila = {

  display: "flex",
  justifyContent: "space-between",
  alignItems: "center",
  flexWrap: "wrap",
  gap: 8,
  fontSize: 13,
  lineHeight: 1.5

};

const separador = {

  height: 1,
  background: "rgba(148,163,184,0.2)",
  margin: "4px 0",
  flexShrink: 0

};

const notaResumen = {

  fontSize: 11,
  opacity: 0.75,
  lineHeight: 1.5

};

const vencimientoFila = {

  display: "flex",
  justifyContent: "space-between",
  alignItems: "center",
  flexWrap: "wrap",
  gap: 8,
  padding: "9px 0",
  borderBottom:
    "1px solid rgba(245,158,11,0.18)"

};

// ==================================================
// BOTONES PRINCIPALES
// ==================================================

const botonComprar = {

  width: "100%",
  padding: "12px 14px",
  border: "none",
  borderRadius: 10,
  background:
    "linear-gradient(135deg,#2563eb,#1d4ed8)",
  color: "#ffffff",
  fontSize: 14,
  fontWeight: 700,
  cursor: "pointer"

};

const botonSecundario = {

  width: "100%",
  padding: "11px 14px",
  border: "1px solid rgba(148,163,184,0.4)",
  borderRadius: 10,
  background: "transparent",
  color: "inherit",
  fontSize: 13,
  fontWeight: 600,
  cursor: "pointer"

};

const botonActualizar = {

  background: "transparent",
  border: "none",
  color: "inherit",
  opacity: 0.8,
  fontSize: 12,
  padding: 5,
  cursor: "pointer"

};

// ==================================================
// VENTANAS MODALES
// ==================================================

const overlay = {

  position: "fixed",
  inset: 0,
  zIndex: 2147483647,
  isolation: "isolate",
  background: "rgba(2,6,23,0.82)",
  backdropFilter: "blur(5px)",
  display: "flex",
  justifyContent: "center",
  alignItems: "center",
  padding: 16,
  boxSizing: "border-box",
  overflow: "hidden",
  overscrollBehavior: "contain"

};

const modal = {

  width: "100%",
  maxWidth: 600,
  maxHeight: "90vh",
  minHeight: 0,
  overflow: "hidden",
  boxSizing: "border-box",
  background: "#0f172a",
  color: "#f1f5f9",
  border: "1px solid #334155",
  borderRadius: 20,
  boxShadow:
    "0 25px 80px rgba(0,0,0,0.5)",
  display: "flex",
  flexDirection: "column",
  colorScheme: "dark"

};

const modalHeader = {

  display: "flex",
  alignItems: "flex-start",
  justifyContent: "space-between",
  gap: 12,
  padding: "22px 24px",
  background: "#0f172a",
  borderBottom: "1px solid #334155",
  flexShrink: 0

};

const modalContenido = {

  display: "flex",
  flexDirection: "column",
  gap: 16,
  padding: 24,
  minHeight: 0,
  overflowY: "auto",
  overscrollBehavior: "contain",
  scrollbarWidth: "thin",
  scrollbarColor: "#475569 #0f172a"

};

const modalFooter = {

  display: "flex",
  flexDirection: "column",
  gap: 10,
  padding: "16px 24px",
  background: "#0f172a",
  borderTop: "1px solid #334155",
  flexShrink: 0

};

const modalTitulo = {

  margin: 0,
  fontSize: 23,
  fontWeight: 700,
  color: "#f8fafc",
  lineHeight: 1.3

};

const modalSubtitulo = {

  color: "#94a3b8",
  fontSize: 14,
  margin: "8px 0 0",
  lineHeight: 1.5

};

const botonCerrar = {

  background: "#1e293b",
  color: "#e2e8f0",
  border: "1px solid #334155",
  borderRadius: 9,
  width: 36,
  height: 36,
  flexShrink: 0,
  fontSize: 24,
  cursor: "pointer",
  display: "flex",
  justifyContent: "center",
  alignItems: "center"

};

const botonSecundarioModal = {

  width: "100%",
  padding: "11px 14px",
  border: "1px solid #475569",
  borderRadius: 10,
  background: "#1e293b",
  color: "#f1f5f9",
  fontSize: 13,
  fontWeight: 600,
  cursor: "pointer"

};

// ==================================================
// INFORMACIÓN Y PAQUETES
// ==================================================

const informacion = {

  padding: 12,
  borderRadius: 10,
  background: "rgba(59,130,246,0.08)",
  border: "1px solid rgba(59,130,246,0.2)",
  color: "#bfdbfe",
  fontSize: 13,
  lineHeight: 1.6,
  flexShrink: 0

};

const listaPaquetes = {

  display: "flex",
  flexDirection: "column",
  gap: 10,
  flexShrink: 0

};

const tarjetaPaquete = {

  width: "100%",
  display: "flex",
  justifyContent: "space-between",
  alignItems: "center",
  flexWrap: "wrap",
  gap: 12,
  padding: 15,
  border: "1px solid #334155",
  borderRadius: 12,
  color: "#f1f5f9",
  cursor: "pointer",
  textAlign: "left",
  boxSizing: "border-box"

};

const paqueteIzquierda = {

  display: "flex",
  alignItems: "center",
  gap: 12

};

const radioPaquete = {

  color: "#60a5fa",
  fontSize: 22

};

const paqueteCapacidad = {

  fontSize: 22,
  fontWeight: 700

};

const textoPequeno = {

  color: "#94a3b8",
  fontSize: 12,
  marginTop: 4,
  lineHeight: 1.5

};

const precioPaquete = {

  textAlign: "right",
  fontSize: 18,
  flexShrink: 0

};

const totalBox = {

  display: "flex",
  flexDirection: "column",
  gap: 12,
  padding: 15,
  background: "#1e293b",
  border: "1px solid #334155",
  borderRadius: 12,
  fontSize: 14,
  flexShrink: 0

};

const botonMercadoPago = {

  width: "100%",
  padding: 14,
  background: "#007eaf",
  color: "#ffffff",
  border: "none",
  borderRadius: 10,
  fontSize: 15,
  fontWeight: 700,
  cursor: "pointer"

};

// ==================================================
// HISTORIAL DE AMPLIACIONES
// ==================================================

const tituloHistorial = {

  margin: "4px 0 0",
  fontSize: 17,
  fontWeight: 700,
  color: "#f1f5f9",
  flexShrink: 0

};

const tarjetaAmpliacion = {

  display: "flex",
  flexDirection: "column",
  gap: 12,
  padding: 16,
  background: "#1e293b",
  border: "1px solid #334155",
  borderRadius: 12,
  flexShrink: 0

};

const estadoBadge = {

  padding: "5px 10px",
  background: "rgba(148,163,184,0.1)",
  borderRadius: 20,
  fontSize: 12,
  fontWeight: 700,
  textAlign: "center"

};

const botonCancelar = {

  width: "100%",
  padding: 12,
  border: "1px solid #ef4444",
  borderRadius: 9,
  background: "rgba(239,68,68,0.08)",
  color: "#fca5a5",
  fontSize: 13,
  fontWeight: 600,
  cursor: "pointer"

};

// ==================================================
// ALERTAS Y MENSAJES
// ==================================================

const advertenciaResumen = {

  padding: 13,
  background: "rgba(245,158,11,0.09)",
  border: "1px solid rgba(245,158,11,0.35)",
  color: "inherit",
  borderRadius: 10,
  fontSize: 13,
  lineHeight: 1.6,
  borderLeft: "4px solid #d97706"

};

const advertencia = {

  padding: 12,
  background: "rgba(245,158,11,0.1)",
  border: "1px solid rgba(245,158,11,0.35)",
  color: "#fbbf24",
  borderRadius: 10,
  fontSize: 13,
  lineHeight: 1.6

};

const errorBox = {

  padding: 12,
  background: "rgba(239,68,68,0.1)",
  border: "1px solid rgba(239,68,68,0.35)",
  borderLeft: "4px solid #dc2626",
  color: "inherit",
  borderRadius: 10,
  fontSize: 13,
  lineHeight: 1.5

};

const mensajeBox = {

  padding: 12,
  background: "rgba(34,197,94,0.08)",
  border: "1px solid rgba(34,197,94,0.25)",
  borderLeft: "4px solid #16a34a",
  color: "inherit",
  borderRadius: 10,
  fontSize: 13,
  lineHeight: 1.5

};

const errorBoxModal = {

  ...errorBox,
  color: "#fca5a5",
  flexShrink: 0

};

const mensajeBoxModal = {

  ...mensajeBox,
  color: "#4ade80",
  flexShrink: 0

};

const botonDesplegable = {
  display: "flex", alignItems: "center", justifyContent: "space-between",
  gap: 8, width: "100%", border: 0, background: "transparent",
  color: "inherit", font: "inherit", cursor: "pointer", padding: "6px 0"
};
const panelDesplegable = abierto => ({
  display: "grid", gridTemplateRows: abierto ? "1fr" : "0fr",
  transition: "grid-template-rows 220ms ease", visibility: abierto ? "visible" : "hidden"
});
const contenidoDesplegable = {
  minHeight: 0, overflow: "hidden", display: "flex", flexDirection: "column", gap: 8
};
