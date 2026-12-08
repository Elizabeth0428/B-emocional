import React, {
  useEffect,
  useMemo,
  useState
} from "react";

import axios from "axios";

import {
  useParams
} from "react-router-dom";


const API_URL =
  import.meta.env.VITE_API_URL ||
  `${import.meta.env.VITE_API_URL || window.location.origin}`;


// ==================================================
// COMPONENTE
// ==================================================

const ResponderEvaluacionEmpleado = () => {

  const { token } =
    useParams();


  const [evaluacion, setEvaluacion] =
    useState(null);

  const [respuestas, setRespuestas] =
    useState({});

  const [cargando, setCargando] =
    useState(true);

  const [guardando, setGuardando] =
    useState(false);

  const [finalizando, setFinalizando] =
    useState(false);

  const [completada, setCompletada] =
    useState(false);

  const [resultado, setResultado] =
    useState(null);

  const [error, setError] =
    useState("");

  const [mensaje, setMensaje] =
    useState("");


  // ==================================================
  // PREGUNTAS
  // ==================================================

  const preguntas =
    useMemo(
      () => {

        return Array.isArray(
          evaluacion?.preguntas
        )
          ? evaluacion.preguntas
          : [];

      },
      [evaluacion]
    );


  // ==================================================
  // IDENTIFICAR ASQ
  // ==================================================

  const esASQ =
    useMemo(
      () => {

        const idPrueba =
          Number(
            evaluacion?.prueba
              ?.id_prueba_rh
          );

        const nombre =
          String(
            evaluacion?.prueba
              ?.nombre ||
            ""
          )
            .trim()
            .toLowerCase();

        const version =
          String(
            evaluacion?.prueba
              ?.version ||
            ""
          )
            .trim()
            .toLowerCase();

        return (
          idPrueba === 8 ||
          nombre.includes("asq") ||
          version === "asq-nimh"
        );

      },
      [evaluacion]
    );


  // ==================================================
  // BUSCAR PREGUNTA POR CÓDIGO
  // ==================================================

  const obtenerPreguntaCodigo =
    codigo =>
      preguntas.find(
        pregunta =>
          String(
            pregunta?.codigo ||
            ""
          ).trim() === codigo
      ) || null;


  // ==================================================
  // SABER SI LA RESPUESTA SELECCIONADA ES "SÍ"
  // ==================================================

  const respuestaEsSi =
    pregunta => {

      if (!pregunta) {
        return false;
      }


      const respuesta =
        respuestas[
          pregunta.id_pregunta_rh
        ];


      if (
        !respuesta?.id_opcion_rh
      ) {
        return false;
      }


      const opcion =
        Array.isArray(
          pregunta.opciones
        )
          ? pregunta.opciones.find(
              item =>
                Number(
                  item.id_opcion_rh
                ) ===
                Number(
                  respuesta.id_opcion_rh
                )
            )
          : null;


      if (!opcion) {
        return false;
      }


      return (
        Number(
          opcion.valor
        ) === 1 ||
        String(
          opcion.texto_opcion ||
          ""
        )
          .trim()
          .toLowerCase() === "sí" ||
        String(
          opcion.texto_opcion ||
          ""
        )
          .trim()
          .toLowerCase() === "si"
      );

    };


  // ==================================================
  // ASQ: PREGUNTAS 1-4
  // ==================================================

  const preguntasASQIniciales =
    useMemo(
      () => {

        if (!esASQ) {
          return [];
        }


        return preguntas.filter(
          pregunta =>
            [
              "asq_01",
              "asq_02",
              "asq_03",
              "asq_04"
            ].includes(
              String(
                pregunta?.codigo ||
                ""
              ).trim()
            )
        );

      },
      [
        preguntas,
        esASQ
      ]
    );


  // ==================================================
  // ASQ: ¿ALGUNA 1-4 ES SÍ?
  // ==================================================

  const asqTienePositiva =
    esASQ &&
    preguntasASQIniciales.some(
      pregunta =>
        respuestaEsSi(
          pregunta
        )
    );


  // ==================================================
  // ASQ: PREGUNTA 4
  // ==================================================

  const preguntaASQ4 =
    esASQ
      ? obtenerPreguntaCodigo(
          "asq_04"
        )
      : null;


  const asqPregunta4EsSi =
    esASQ &&
    respuestaEsSi(
      preguntaASQ4
    );


  // ==================================================
  // PREGUNTAS VISIBLES
  //
  // NORMAL: TODAS.
  //
  // ASQ:
  // 1-4 SIEMPRE.
  // 5 SOLO SI ALGUNA 1-4 = SÍ.
  // ==================================================

  const preguntasVisibles =
    useMemo(
      () => {

        if (!esASQ) {
          return preguntas;
        }


        return preguntas.filter(
          pregunta => {

            const codigo =
              String(
                pregunta?.codigo ||
                ""
              ).trim();


            if (
              codigo ===
              "asq_05"
            ) {
              return asqTienePositiva;
            }


            return true;

          }
        );

      },
      [
        preguntas,
        esASQ,
        asqTienePositiva
      ]
    );


  // ==================================================
  // SI P5 DEJA DE SER NECESARIA, BORRARLA
  // ==================================================

  useEffect(
    () => {

      if (
        !esASQ ||
        asqTienePositiva
      ) {
        return;
      }


      const pregunta5 =
        obtenerPreguntaCodigo(
          "asq_05"
        );


      if (!pregunta5) {
        return;
      }


      setRespuestas(
        prev => {

          if (
            !prev[
              pregunta5.id_pregunta_rh
            ]
          ) {
            return prev;
          }


          const copia = {
            ...prev
          };


          delete copia[
            pregunta5.id_pregunta_rh
          ];


          return copia;

        }
      );

    },
    [
      esASQ,
      asqTienePositiva,
      preguntas
    ]
  );


  // ==================================================
  // SI P4 CAMBIA A NO, LIMPIAR CÓMO / CUÁNDO
  // ==================================================

  useEffect(
    () => {

      if (
        !esASQ ||
        !preguntaASQ4 ||
        asqPregunta4EsSi
      ) {
        return;
      }


      setRespuestas(
        prev => {

          const actual =
            prev[
              preguntaASQ4
                .id_pregunta_rh
            ];


          if (
            !actual ||
            (
              !actual.detalle_como &&
              !actual.detalle_cuando
            )
          ) {
            return prev;
          }


          return {
            ...prev,

            [
              preguntaASQ4
                .id_pregunta_rh
            ]: {
              ...actual,
              detalle_como: "",
              detalle_cuando: ""
            }
          };

        }
      );

    },
    [
      esASQ,
      preguntaASQ4,
      asqPregunta4EsSi
    ]
  );


  // ==================================================
  // CARGAR EVALUACIÓN
  // ==================================================

  useEffect(
    () => {

      const cargarEvaluacion =
        async () => {

          try {

            setCargando(true);
            setError("");
            setMensaje("");


            const respuesta =
              await axios.get(
                `${API_URL}/api/empleados/evaluacion-publica/${token}`
              );


            console.log(
              "🧠 Evaluación pública recibida:",
              respuesta.data
            );


            const evaluacionRecibida =
              respuesta.data
                ?.evaluacion ||
              null;


            if (
              !evaluacionRecibida
            ) {

              throw new Error(
                "La API no devolvió una evaluación válida."
              );

            }


            console.log(
              "📋 Preguntas recibidas:",
              evaluacionRecibida
                ?.preguntas
            );


            setEvaluacion(
              evaluacionRecibida
            );


          } catch (err) {

            console.error(
              "❌ Error cargando evaluación pública:",
              err.response?.data ||
              err
            );


            setEvaluacion(null);


            setError(
              err.response
                ?.data
                ?.message ||
              err.message ||
              "No fue posible abrir la evaluación."
            );


          } finally {

            setCargando(false);

          }

        };


      if (token) {

        cargarEvaluacion();

      } else {

        setCargando(false);

        setError(
          "El enlace de evaluación no es válido."
        );

      }

    },
    [token]
  );


  // ==================================================
  // SELECCIONAR OPCIÓN
  // ==================================================

  const seleccionarOpcion =
    (
      pregunta,
      idOpcion
    ) => {

      if (!pregunta) {
        return;
      }


      const idPregunta =
        pregunta
          .id_pregunta_rh;


      setRespuestas(
        prev => {

          const anterior =
            prev[
              idPregunta
            ] || {};


          return {
            ...prev,

            [idPregunta]: {
              ...anterior,

              id_pregunta_rh:
                idPregunta,

              id_opcion_rh:
                idOpcion
            }
          };

        }
      );


      setError("");
      setMensaje("");

    };


  // ==================================================
  // RESPUESTA ABIERTA
  // ==================================================

  const escribirRespuesta =
    (
      idPregunta,
      texto
    ) => {

      setRespuestas(
        prev => ({
          ...prev,

          [idPregunta]: {
            ...(
              prev[idPregunta] ||
              {}
            ),

            id_pregunta_rh:
              idPregunta,

            respuesta:
              texto
          }
        })
      );


      setError("");
      setMensaje("");

    };


  // ==================================================
  // ASQ: DETALLE CÓMO / CUÁNDO
  // ==================================================

  const escribirDetalleASQ =
    (
      campo,
      valor
    ) => {

      if (
        !preguntaASQ4
      ) {
        return;
      }


      const idPregunta =
        preguntaASQ4
          .id_pregunta_rh;


      setRespuestas(
        prev => ({
          ...prev,

          [idPregunta]: {
            ...(
              prev[idPregunta] ||
              {}
            ),

            id_pregunta_rh:
              idPregunta,

            [campo]:
              valor
          }
        })
      );


      setError("");
      setMensaje("");

    };


  // ==================================================
  // SABER SI UNA PREGUNTA ESTÁ RESPONDIDA
  // ==================================================

  const preguntaRespondida =
    pregunta => {

      const respuesta =
        respuestas[
          pregunta.id_pregunta_rh
        ];


      if (!respuesta) {
        return false;
      }


      if (
        pregunta.tipo_respuesta ===
        "abierta"
      ) {

        return Boolean(
          String(
            respuesta.respuesta ||
            ""
          ).trim()
        );

      }


      if (
        pregunta.tipo_respuesta ===
          "opcion" ||
        pregunta.tipo_respuesta ===
          "escala"
      ) {

        return Boolean(
          respuesta.id_opcion_rh
        );

      }


      return false;

    };


  // ==================================================
  // LISTA DE RESPUESTAS A ENVIAR
  //
  // SOLO LAS PREGUNTAS VISIBLES.
  // EVITA ENVIAR P5 OCULTA DEL ASQ.
  // ==================================================

  const obtenerListaRespuestas =
    () => {

      const idsVisibles =
        new Set(
          preguntasVisibles.map(
            pregunta =>
              Number(
                pregunta
                  .id_pregunta_rh
              )
          )
        );


      return Object.values(
        respuestas
      ).filter(
        respuesta =>
          idsVisibles.has(
            Number(
              respuesta
                ?.id_pregunta_rh
            )
          )
      );

    };


  // ==================================================
  // VALIDAR EVALUACIÓN
  // ==================================================

  const validarCompleta =
    () => {

      if (
        preguntasVisibles.length ===
        0
      ) {

        setError(
          "Esta evaluación no contiene preguntas disponibles."
        );

        return false;

      }


      // ================================================
      // TODAS LAS PREGUNTAS VISIBLES
      // ================================================

      for (
        const pregunta
        of preguntasVisibles
      ) {

        if (
          !preguntaRespondida(
            pregunta
          )
        ) {

          setError(
            "Debes responder todas las preguntas mostradas antes de finalizar."
          );

          return false;

        }

      }


      // ================================================
      // ASQ P4 = SÍ
      // EXIGE CÓMO Y CUÁNDO
      // ================================================

      if (
        esASQ &&
        asqPregunta4EsSi
      ) {

        const respuesta4 =
          respuestas[
            preguntaASQ4
              ?.id_pregunta_rh
          ];


        const detalleComo =
          String(
            respuesta4
              ?.detalle_como ||
            ""
          ).trim();


        const detalleCuando =
          String(
            respuesta4
              ?.detalle_cuando ||
            ""
          ).trim();


        if (
          !detalleComo
        ) {

          setError(
            "En la pregunta 4 debes indicar cómo ocurrió."
          );

          return false;

        }


        if (
          !detalleCuando
        ) {

          setError(
            "En la pregunta 4 debes indicar cuándo ocurrió."
          );

          return false;

        }

      }


      return true;

    };


  // ==================================================
  // GUARDAR RESPUESTAS
  // ==================================================

  const guardarRespuestas =
    async (
      mostrarMensaje = true
    ) => {

      const lista =
        obtenerListaRespuestas();


      if (!lista.length) {

        setError(
          "Debes responder al menos una pregunta."
        );

        return false;

      }


      try {

        setGuardando(true);
        setError("");


        await axios.post(
          `${API_URL}/api/empleados/evaluacion-publica/${token}/respuestas`,
          {
            respuestas:
              lista
          }
        );


        if (
          mostrarMensaje
        ) {

          setMensaje(
            "Tus respuestas fueron guardadas correctamente."
          );

        }


        return true;


      } catch (err) {

        console.error(
          "❌ Error guardando respuestas:",
          err.response?.data ||
          err
        );


        setError(
          err.response
            ?.data
            ?.message ||
          "No fue posible guardar las respuestas."
        );


        return false;


      } finally {

        setGuardando(false);

      }

    };


  // ==================================================
  // FINALIZAR
  // ==================================================

  const finalizarEvaluacion =
    async () => {

      setError("");
      setMensaje("");


      if (
        !validarCompleta()
      ) {

        return;

      }


      const confirmar =
        window.confirm(
          "¿Deseas finalizar la evaluación? Después de finalizar ya no podrás modificar tus respuestas."
        );


      if (!confirmar) {
        return;
      }


      try {

        setFinalizando(true);
        setError("");
        setMensaje("");


        // ==============================================
        // GUARDAR PRIMERO
        // ==============================================

        const guardado =
          await guardarRespuestas(
            false
          );


        if (!guardado) {
          return;
        }


        // ==============================================
        // FINALIZAR
        // ==============================================

        const respuesta =
          await axios.post(
            `${API_URL}/api/empleados/evaluacion-publica/${token}/finalizar`
          );


        console.log(
          "✅ Evaluación finalizada:",
          respuesta.data
        );


        setResultado(
          respuesta.data
            ?.resultado ||
          null
        );


        setCompletada(
          true
        );


      } catch (err) {

        console.error(
          "❌ Error finalizando evaluación:",
          err.response?.data ||
          err
        );


        setError(
          err.response
            ?.data
            ?.message ||
          err.response
            ?.data
            ?.error ||
          "No fue posible finalizar la evaluación."
        );


      } finally {

        setFinalizando(false);

      }

    };


  // ==================================================
  // PROGRESO
  // ==================================================

  const respondidas =
    preguntasVisibles.filter(
      pregunta =>
        preguntaRespondida(
          pregunta
        )
    ).length;


  const totalVisible =
    preguntasVisibles.length;


  const porcentaje =
    totalVisible
      ? Math.round(
          (
            respondidas /
            totalVisible
          ) * 100
        )
      : 0;


  // ==================================================
  // CARGANDO
  // ==================================================

  if (cargando) {

    return (
      <div style={styles.page}>
        <div style={styles.centerCard}>

          <div style={styles.logo}>
            🧠
          </div>

          <h2>
            MirrorSoul
          </h2>

          <p style={styles.muted}>
            Cargando evaluación...
          </p>

        </div>
      </div>
    );

  }


  // ==================================================
  // ERROR SIN EVALUACIÓN
  // ==================================================

  if (
    error &&
    !evaluacion
  ) {

    return (
      <div style={styles.page}>
        <div style={styles.centerCard}>

          <div style={styles.bigIcon}>
            ⚠️
          </div>

          <h2>
            No fue posible abrir la evaluación
          </h2>

          <p style={styles.muted}>
            {error}
          </p>

        </div>
      </div>
    );

  }


  // ==================================================
  // COMPLETADA
  // ==================================================

  if (completada) {

    return (
      <div style={styles.page}>
        <div style={styles.centerCard}>

          <div style={styles.bigIcon}>
            ✅
          </div>

          <h1>
            Evaluación completada
          </h1>

          <p style={styles.muted}>
            Tus respuestas fueron registradas
            correctamente.
          </p>

          <div style={styles.completeBox}>

            <strong>
              {
                evaluacion?.prueba?.nombre ||
                "Evaluación RH"
              }
            </strong>

            <p style={styles.completeText}>
              Recursos Humanos podrá consultar
              los resultados de esta evaluación
              dentro de tu expediente laboral.
            </p>

          </div>

          {
            resultado?.puntaje_total !==
              undefined && (

              <div style={styles.processedBox}>

                <strong>
                  Evaluación procesada
                </strong>

                <p style={styles.processedText}>
                  La evaluación fue registrada
                  correctamente en MirrorSoul.
                </p>

              </div>

            )
          }

          <p style={styles.smallText}>
            Ya puedes cerrar esta ventana.
          </p>

        </div>
      </div>
    );

  }


  // ==================================================
  // INSTRUCCIONES
  // ==================================================

  const version =
    String(
      evaluacion?.prueba
        ?.version ||
      ""
    )
      .trim()
      .toLowerCase();


  // ==================================================
  // VISTA PRINCIPAL
  // ==================================================

  return (

    <div style={styles.page}>

      <div style={styles.container}>


        {/* ==========================================
            ENCABEZADO
        ========================================== */}

        <div style={styles.headerCard}>

          <div style={styles.brand}>
            🧠 MirrorSoul
          </div>


          <h1 style={styles.title}>
            {
              evaluacion?.prueba?.nombre ||
              "Evaluación"
            }
          </h1>


          {
            evaluacion?.prueba
              ?.descripcion && (

              <p style={styles.description}>
                {
                  evaluacion
                    .prueba
                    .descripcion
                }
              </p>

            )
          }


          <div style={styles.infoGrid}>

            <InfoBox
              label="Empleado"
              value={
                evaluacion
                  ?.empleado
                  ?.nombre ||
                "No disponible"
              }
            />

            <InfoBox
              label="ID MirrorSoul"
              value={
                evaluacion
                  ?.empleado
                  ?.id_mirror ||
                "No disponible"
              }
            />

            <InfoBox
              label="Puesto"
              value={
                evaluacion
                  ?.empleado
                  ?.puesto ||
                "No especificado"
              }
            />

            <InfoBox
              label="Departamento"
              value={
                evaluacion
                  ?.empleado
                  ?.departamento ||
                "No especificado"
              }
            />

          </div>


          {
            evaluacion?.motivo && (

              <div style={styles.reasonBox}>

                <span style={styles.infoLabel}>
                  Motivo de la evaluación
                </span>

                <p style={styles.reasonText}>
                  {evaluacion.motivo}
                </p>

              </div>

            )
          }


          <div style={styles.instructions}>

            <strong>
              Instrucciones
            </strong>


            {
              esASQ
                ? (
                  <>
                    <p style={styles.instructionsText}>
                      Lee cada pregunta con atención
                      y responde Sí o No de acuerdo
                      con tu situación.
                    </p>

                    <p style={styles.instructionsText}>
                      Algunas preguntas adicionales
                      pueden aparecer dependiendo de
                      tus respuestas.
                    </p>
                  </>
                )

                : version ===
                  "gad-7"
                  ? (
                    <>
                      <p style={styles.instructionsText}>
                        Durante las últimas 2 semanas,
                        ¿con qué frecuencia ha sentido
                        molestias por los siguientes
                        problemas?
                      </p>

                      <p style={styles.instructionsText}>
                        Selecciona una respuesta en cada
                        pregunta y evita dejar reactivos
                        sin contestar.
                      </p>
                    </>
                  )

                  : (
                    <p style={styles.instructionsText}>
                      Lee cada pregunta con atención y
                      selecciona la respuesta que mejor
                      represente tu situación. Responde
                      de forma sincera y evita dejar
                      preguntas sin contestar.
                    </p>
                  )
            }

          </div>

        </div>


        {/* ==========================================
            PROGRESO
        ========================================== */}

        <div style={styles.progressCard}>

          <div style={styles.progressTop}>

            <strong>
              Progreso
            </strong>

            <span>
              {respondidas} de{" "}
              {totalVisible}
            </span>

          </div>


          <div style={styles.progressTrack}>

            <div
              style={{
                ...styles.progressBar,
                width:
                  `${porcentaje}%`
              }}
            />

          </div>


          <div style={styles.progressPercent}>
            {porcentaje}% completado
          </div>

        </div>


        {/* ==========================================
            MENSAJES
        ========================================== */}

        {
          mensaje && (
            <div style={styles.success}>
              ✅ {mensaje}
            </div>
          )
        }


        {
          error && (
            <div style={styles.error}>
              ❌ {error}
            </div>
          )
        }


        {/* ==========================================
            SIN PREGUNTAS
        ========================================== */}

        {
          preguntasVisibles.length ===
          0
            ? (

              <div style={styles.questionCard}>

                <div style={styles.bigIcon}>
                  📋
                </div>

                <h3>
                  Esta evaluación no contiene
                  preguntas disponibles.
                </h3>

              </div>

            )

            : (

              preguntasVisibles.map(
                (
                  pregunta,
                  indice
                ) => {

                  const respuestaActual =
                    respuestas[
                      pregunta
                        .id_pregunta_rh
                    ];


                  const codigo =
                    String(
                      pregunta?.codigo ||
                      ""
                    ).trim();


                  return (

                    <div
                      key={
                        pregunta
                          .id_pregunta_rh
                      }
                      style={
                        codigo === "asq_05"
                          ? {
                              ...styles.questionCard,
                              ...styles.questionAlert
                            }
                          : styles.questionCard
                      }
                    >

                      <div style={styles.questionNumber}>

                        Pregunta{" "}
                        {indice + 1}
                        {" "}de{" "}
                        {totalVisible}

                      </div>


                      {
                        codigo ===
                          "asq_05" && (

                          <div style={styles.alertLabel}>
                            Pregunta de seguridad
                          </div>

                        )
                      }


                      <h3 style={styles.questionText}>
                        {
                          pregunta
                            .texto_pregunta
                        }
                      </h3>


                      {/* ==============================
                          OPCIÓN / ESCALA
                      ============================== */}

                      {
                        (
                          pregunta
                            .tipo_respuesta ===
                            "opcion" ||

                          pregunta
                            .tipo_respuesta ===
                            "escala"
                        ) && (

                          <div style={styles.options}>

                            {
                              Array.isArray(
                                pregunta.opciones
                              ) &&

                              pregunta.opciones.map(
                                opcion => {

                                  const seleccionada =
                                    Number(
                                      respuestaActual
                                        ?.id_opcion_rh
                                    ) ===
                                    Number(
                                      opcion
                                        .id_opcion_rh
                                    );


                                  return (

                                    <label
                                      key={
                                        opcion
                                          .id_opcion_rh
                                      }
                                      style={{
                                        ...styles.option,

                                        ...(seleccionada
                                          ? styles.optionSelected
                                          : {})
                                      }}
                                    >

                                      <input
                                        type="radio"

                                        name={
                                          `pregunta-${pregunta.id_pregunta_rh}`
                                        }

                                        checked={
                                          seleccionada
                                        }

                                        onChange={
                                          () =>
                                            seleccionarOpcion(
                                              pregunta,
                                              opcion.id_opcion_rh
                                            )
                                        }
                                      />


                                      <span>
                                        {
                                          opcion
                                            .texto_opcion
                                        }
                                      </span>

                                    </label>

                                  );

                                }
                              )
                            }

                          </div>

                        )
                      }


                      {/* ==============================
                          RESPUESTA ABIERTA
                      ============================== */}

                      {
                        pregunta
                          .tipo_respuesta ===
                          "abierta" && (

                          <textarea
                            style={styles.textarea}

                            rows={5}

                            placeholder="Escribe tu respuesta..."

                            value={
                              respuestaActual
                                ?.respuesta ||
                              ""
                            }

                            onChange={
                              e =>
                                escribirRespuesta(
                                  pregunta.id_pregunta_rh,
                                  e.target.value
                                )
                            }
                          />

                        )
                      }


                      {/* ==============================
                          ASQ P4 = SÍ
                          CÓMO / CUÁNDO
                      ============================== */}

                      {
                        esASQ &&
                        codigo ===
                          "asq_04" &&
                        asqPregunta4EsSi && (

                          <div style={styles.asqDetails}>

                            <div style={styles.asqNotice}>

                              Como respondiste
                              <strong>
                                {" "}Sí
                              </strong>
                              , completa la siguiente
                              información.

                            </div>


                            <label style={styles.fieldLabel}>

                              ¿Cómo?

                              <textarea
                                style={styles.textarea}
                                rows={3}
                                placeholder="Describe brevemente..."

                                value={
                                  respuestaActual
                                    ?.detalle_como ||
                                  ""
                                }

                                onChange={
                                  e =>
                                    escribirDetalleASQ(
                                      "detalle_como",
                                      e.target.value
                                    )
                                }
                              />

                            </label>


                            <label style={styles.fieldLabel}>

                              ¿Cuándo?

                              <input
                                type="text"

                                style={styles.input}

                                placeholder="Ej. hace 2 años, en 2024..."

                                value={
                                  respuestaActual
                                    ?.detalle_cuando ||
                                  ""
                                }

                                onChange={
                                  e =>
                                    escribirDetalleASQ(
                                      "detalle_cuando",
                                      e.target.value
                                    )
                                }
                              />

                            </label>

                          </div>

                        )
                      }

                    </div>

                  );

                }
              )

            )
        }


        {/* ==========================================
            ACCIONES
        ========================================== */}

        {
          preguntasVisibles.length >
            0 && (

            <div style={styles.actionsCard}>

              <div style={styles.actionsInfo}>

                <strong>
                  {respondidas}/{totalVisible}
                </strong>

                <span>
                  preguntas respondidas
                </span>

              </div>


              <div style={styles.actions}>

                <button
                  type="button"

                  style={styles.saveButton}

                  disabled={
                    guardando ||
                    finalizando
                  }

                  onClick={
                    () =>
                      guardarRespuestas(
                        true
                      )
                  }
                >

                  {
                    guardando
                      ? "Guardando..."
                      : "💾 Guardar respuestas"
                  }

                </button>


                <button
                  type="button"

                  style={styles.finishButton}

                  disabled={
                    guardando ||
                    finalizando
                  }

                  onClick={
                    finalizarEvaluacion
                  }
                >

                  {
                    finalizando
                      ? "Finalizando..."
                      : "✅ Finalizar evaluación"
                  }

                </button>

              </div>

            </div>

          )
        }


        {/* ==========================================
            AVISO
        ========================================== */}

        <div style={styles.footerNotice}>

          <strong>
            Privacidad y uso
          </strong>

          <p style={styles.footerText}>
            Esta evaluación forma parte del
            seguimiento laboral y preventivo.
            Los resultados serán consultados por
            el área autorizada de Recursos
            Humanos y no representan por sí solos
            un diagnóstico clínico.
          </p>

        </div>

      </div>

    </div>

  );

};


// ==================================================
// COMPONENTE INFO
// ==================================================

const InfoBox = ({
  label,
  value
}) => (

  <div style={styles.infoBox}>

    <span style={styles.infoLabel}>
      {label}
    </span>

    <strong>
      {value}
    </strong>

  </div>

);


// ==================================================
// ESTILOS COMPACTADOS
// ==================================================

const styles = {

  page: {
    minHeight: "100vh",
    background: "#f5f7fa",
    padding: "30px 18px"
  },

  container: {
    maxWidth: "850px",
    margin: "0 auto"
  },

  centerCard: {
    maxWidth: "620px",
    margin: "60px auto",
    background: "#fff",
    borderRadius: "18px",
    padding: "35px",
    textAlign: "center",
    boxShadow: "0 5px 22px rgba(0,0,0,.06)"
  },

  logo: {
    fontSize: "42px"
  },

  bigIcon: {
    fontSize: "50px",
    marginBottom: "8px"
  },

  muted: {
    color: "#667085",
    lineHeight: 1.5
  },

  headerCard: {
    background: "#fff",
    borderRadius: "18px",
    padding: "28px",
    marginBottom: "18px",
    textAlign: "center",
    boxShadow: "0 4px 20px rgba(0,0,0,.05)"
  },

  brand: {
    fontSize: "20px",
    fontWeight: "800",
    marginBottom: "14px"
  },

  title: {
    margin: "0 0 9px"
  },

  description: {
    color: "#667085",
    lineHeight: 1.55,
    maxWidth: "650px",
    margin: "0 auto"
  },

  infoGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit,minmax(150px,1fr))",
    gap: "11px",
    marginTop: "24px"
  },

  infoBox: {
    background: "#f8fafc",
    borderRadius: "10px",
    padding: "13px",
    display: "flex",
    flexDirection: "column",
    gap: "5px"
  },

  infoLabel: {
    color: "#667085",
    fontSize: "12px"
  },

  reasonBox: {
    background: "#f8fafc",
    borderRadius: "10px",
    padding: "13px",
    marginTop: "14px"
  },

  reasonText: {
    margin: "5px 0 0",
    color: "#344054"
  },

  instructions: {
    marginTop: "20px",
    padding: "15px",
    borderRadius: "10px",
    background: "#eff6ff",
    color: "#1e3a8a",
    textAlign: "left"
  },

  instructionsText: {
    margin: "6px 0 0",
    lineHeight: 1.5
  },

  progressCard: {
    background: "#fff",
    borderRadius: "14px",
    padding: "17px",
    marginBottom: "18px",
    boxShadow: "0 3px 14px rgba(0,0,0,.04)"
  },

  progressTop: {
    display: "flex",
    justifyContent: "space-between",
    marginBottom: "9px"
  },

  progressTrack: {
    height: "10px",
    background: "#e4e7ec",
    borderRadius: "20px",
    overflow: "hidden"
  },

  progressBar: {
    height: "100%",
    background: "#2563eb",
    transition: "width .25s ease"
  },

  progressPercent: {
    marginTop: "7px",
    color: "#667085",
    fontSize: "12px",
    textAlign: "right"
  },

  success: {
    background: "#ecfdf3",
    border: "1px solid #abefc6",
    padding: "13px",
    borderRadius: "10px",
    marginBottom: "16px"
  },

  error: {
    background: "#fef3f2",
    border: "1px solid #fecdca",
    color: "#b42318",
    padding: "13px",
    borderRadius: "10px",
    marginBottom: "16px"
  },

  questionCard: {
    background: "#fff",
    borderRadius: "15px",
    padding: "23px",
    marginBottom: "15px",
    boxShadow: "0 3px 14px rgba(0,0,0,.04)"
  },

  questionAlert: {
    border: "1px solid #fda29b",
    background: "#fffafa"
  },

  alertLabel: {
    display: "inline-block",
    marginBottom: "10px",
    padding: "5px 9px",
    borderRadius: "20px",
    background: "#fee4e2",
    color: "#b42318",
    fontSize: "12px",
    fontWeight: "800"
  },

  questionNumber: {
    color: "#667085",
    fontSize: "13px",
    fontWeight: "700",
    marginBottom: "8px"
  },

  questionText: {
    margin: 0,
    lineHeight: 1.5
  },

  options: {
    display: "flex",
    flexDirection: "column",
    gap: "10px",
    marginTop: "18px"
  },

  option: {
    display: "flex",
    alignItems: "center",
    gap: "12px",
    border: "1px solid #e4e7ec",
    borderRadius: "10px",
    padding: "13px",
    cursor: "pointer",
    transition: "all .15s ease"
  },

  optionSelected: {
    background: "#eff6ff",
    border: "2px solid #2563eb"
  },

  textarea: {
    width: "100%",
    boxSizing: "border-box",
    border: "1px solid #d0d5dd",
    borderRadius: "10px",
    padding: "12px",
    marginTop: "8px",
    resize: "vertical",
    fontFamily: "inherit",
    fontSize: "15px"
  },

  input: {
    width: "100%",
    boxSizing: "border-box",
    border: "1px solid #d0d5dd",
    borderRadius: "10px",
    padding: "12px",
    marginTop: "8px",
    fontFamily: "inherit",
    fontSize: "15px"
  },

  asqDetails: {
    marginTop: "20px",
    padding: "16px",
    background: "#fffaeb",
    border: "1px solid #fedf89",
    borderRadius: "12px"
  },

  asqNotice: {
    color: "#7a2e0e",
    lineHeight: 1.5,
    marginBottom: "15px"
  },

  fieldLabel: {
    display: "block",
    color: "#344054",
    fontWeight: "700",
    marginTop: "12px"
  },

  actionsCard: {
    background: "#fff",
    borderRadius: "15px",
    padding: "18px",
    marginTop: "18px",
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    flexWrap: "wrap",
    gap: "15px",
    boxShadow: "0 3px 14px rgba(0,0,0,.05)"
  },

  actionsInfo: {
    display: "flex",
    flexDirection: "column",
    gap: "3px",
    color: "#667085"
  },

  actions: {
    display: "flex",
    flexWrap: "wrap",
    gap: "10px"
  },

  saveButton: {
    border: "1px solid #d0d5dd",
    background: "#fff",
    borderRadius: "10px",
    padding: "11px 16px",
    cursor: "pointer",
    fontWeight: "700"
  },

  finishButton: {
    border: "none",
    background: "#2563eb",
    color: "#fff",
    borderRadius: "10px",
    padding: "11px 16px",
    cursor: "pointer",
    fontWeight: "700"
  },

  completeBox: {
    marginTop: "24px",
    padding: "18px",
    background: "#f8fafc",
    borderRadius: "12px"
  },

  completeText: {
    color: "#667085",
    marginBottom: 0,
    lineHeight: 1.5
  },

  processedBox: {
    marginTop: "15px",
    background: "#ecfdf3",
    border: "1px solid #abefc6",
    borderRadius: "10px",
    padding: "14px"
  },

  processedText: {
    marginBottom: 0
  },

  smallText: {
    color: "#667085",
    fontSize: "14px",
    marginTop: "20px"
  },

  footerNotice: {
    marginTop: "18px",
    padding: "15px",
    borderRadius: "10px",
    background: "#fff",
    color: "#475467",
    boxShadow: "0 3px 14px rgba(0,0,0,.04)"
  },

  footerText: {
    margin: "6px 0 0",
    fontSize: "13px",
    lineHeight: 1.5
  }

};


export default ResponderEvaluacionEmpleado;