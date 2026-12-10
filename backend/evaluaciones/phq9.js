// backend/evaluaciones/phq9.js

// ==================================================
// PHQ-9
// Patient Health Questionnaire - 9
//
// Evalúa síntomas relacionados con depresión
// durante las últimas dos semanas.
//
// IMPORTANTE:
// - Es una herramienta de tamizaje.
// - NO establece diagnóstico por sí sola.
// - Puntaje total: 0 a 27.
// - El reactivo 9 requiere atención especial
//   cuando su valor es mayor que 0.
// ==================================================

const normalizar =
  valor =>
    String(
      valor || ""
    )
      .trim()
      .toLowerCase();


// ==================================================
// IDENTIFICAR PHQ-9
// ==================================================

export const coincidePHQ9 =
  habilitacion => {

    const idPrueba =
      Number(
        habilitacion
          ?.id_prueba_rh
      );

    const nombre =
      normalizar(
        habilitacion
          ?.prueba_nombre
      );

    const version =
      normalizar(
        habilitacion
          ?.version
      );

    return (
      idPrueba === 7 ||
      nombre.includes(
        "phq-9"
      ) ||
      nombre.includes(
        "phq9"
      ) ||
      version.includes(
        "phq-9"
      ) ||
      version.includes(
        "phq9"
      )
    );
  };


// ==================================================
// CLASIFICACIÓN POR PUNTAJE
// ==================================================

const obtenerClasificacion =
  puntaje => {

    if (
      puntaje <= 4
    ) {
      return {
        codigo:
          "minimo",

        etiqueta:
          "Síntomas mínimos"
      };
    }

    if (
      puntaje <= 9
    ) {
      return {
        codigo:
          "leve",

        etiqueta:
          "Síntomas leves"
      };
    }

    if (
      puntaje <= 14
    ) {
      return {
        codigo:
          "moderado",

        etiqueta:
          "Síntomas moderados"
      };
    }

    if (
      puntaje <= 19
    ) {
      return {
        codigo:
          "moderadamente_grave",

        etiqueta:
          "Síntomas moderadamente graves"
      };
    }

    return {
      codigo:
        "grave",

      etiqueta:
        "Síntomas graves"
    };
  };


// ==================================================
// CALCULAR PHQ-9
// ==================================================

export const calcularPHQ9 =
  async ({
    idHabilitacion,
    connection
  }) => {

    if (
      !idHabilitacion
    ) {
      throw new Error(
        "PHQ-9: falta idHabilitacion."
      );
    }

    if (
      !connection
    ) {
      throw new Error(
        "PHQ-9: falta conexión de base de datos."
      );
    }


    // ==================================================
    // OBTENER RESPUESTAS
    // ==================================================

    const [filas] =
      await connection.query(
        `
          SELECT

            p.id_pregunta_rh,

            p.codigo,

            p.texto_pregunta,

            p.orden,

            r.valor_respuesta

          FROM respuestas_prueba_empleado r

          INNER JOIN preguntas_prueba_rh p
            ON p.id_pregunta_rh =
               r.id_pregunta_rh

          WHERE
            r.id_habilitacion = ?

            AND p.activo = 1

          ORDER BY
            p.orden ASC,
            p.id_pregunta_rh ASC
        `,
        [
          idHabilitacion
        ]
      );


    // ==================================================
    // VALIDAR 9 RESPUESTAS
    // ==================================================

    if (
      filas.length !== 9
    ) {
      throw new Error(
        `PHQ-9 requiere exactamente 9 respuestas. Se encontraron ${filas.length}.`
      );
    }


    // ==================================================
    // VALIDAR CÓDIGOS ESPERADOS
    // ==================================================

    const codigosEsperados = [
      "phq_01",
      "phq_02",
      "phq_03",
      "phq_04",
      "phq_05",
      "phq_06",
      "phq_07",
      "phq_08",
      "phq_09"
    ];


    const respuestas =
      {};


    for (
      const fila
      of filas
    ) {

      const codigo =
        normalizar(
          fila.codigo
        );

      if (
        !codigosEsperados
          .includes(
            codigo
          )
      ) {
        throw new Error(
          `PHQ-9 recibió un código de pregunta inválido: ${fila.codigo || "sin código"}.`
        );
      }


      const valor =
        Number(
          fila.valor_respuesta
        );


      if (
        !Number.isFinite(
          valor
        ) ||
        valor < 0 ||
        valor > 3
      ) {
        throw new Error(
          `PHQ-9: la respuesta ${codigo} debe tener un valor entre 0 y 3.`
        );
      }


      respuestas[
        codigo
      ] =
        valor;
    }


    // ==================================================
    // VERIFICAR QUE ESTÉN LOS 9 REACTIVOS
    // ==================================================

    for (
      const codigo
      of codigosEsperados
    ) {

      if (
        respuestas[
          codigo
        ] ===
        undefined
      ) {
        throw new Error(
          `PHQ-9: falta la respuesta ${codigo}.`
        );
      }
    }


    // ==================================================
    // PUNTAJE TOTAL
    // ==================================================

    const puntajeTotal =
      codigosEsperados
        .reduce(
          (
            suma,
            codigo
          ) =>
            suma +
            Number(
              respuestas[
                codigo
              ] || 0
            ),
          0
        );


    if (
      puntajeTotal < 0 ||
      puntajeTotal > 27
    ) {
      throw new Error(
        `PHQ-9 produjo un puntaje fuera del rango esperado: ${puntajeTotal}.`
      );
    }


    // ==================================================
    // CLASIFICACIÓN
    // ==================================================

    const clasificacion =
      obtenerClasificacion(
        puntajeTotal
      );


    // ==================================================
    // REACTIVO 9
    //
    // Cualquier valor > 0 merece revisión específica.
    // No se diagnostica riesgo suicida automáticamente.
    // ==================================================

    const valorReactivo9 =
      Number(
        respuestas
          .phq_09 ||
        0
      );


    const reactivo9Positivo =
      valorReactivo9 >
      0;


    let frecuenciaReactivo9 =
      "Para nada";


    if (
      valorReactivo9 === 1
    ) {
      frecuenciaReactivo9 =
        "Varios días";
    }

    if (
      valorReactivo9 === 2
    ) {
      frecuenciaReactivo9 =
        "Más de la mitad de los días";
    }

    if (
      valorReactivo9 === 3
    ) {
      frecuenciaReactivo9 =
        "Casi todos los días";
    }


    // ==================================================
    // RESULTADO TEXTO
    // ==================================================

    const resultadoTexto = [
      `PHQ-9: ${puntajeTotal}/27.`,
      `Clasificación: ${clasificacion.etiqueta}.`,
      reactivo9Positivo
        ? `Reactivo 9 positivo (${frecuenciaReactivo9}). Requiere revisión específica de seguridad por personal capacitado.`
        : "Reactivo 9 sin respuesta positiva."
    ].join(
      " "
    );


    // ==================================================
    // INTERPRETACIÓN TÉCNICA
    // ==================================================

    let interpretacion =
      `El puntaje total del PHQ-9 es ${puntajeTotal} de 27, correspondiente a ${clasificacion.etiqueta.toLowerCase()}. `;

    interpretacion +=
      "El PHQ-9 es una herramienta de tamizaje y este resultado no constituye por sí solo un diagnóstico clínico.";


    if (
      reactivo9Positivo
    ) {
      interpretacion +=
        " Se registró una respuesta positiva en el reactivo 9, por lo que se requiere una valoración específica de seguridad.";
    }


    // ==================================================
    // INTERPRETACIÓN LABORAL
    // ==================================================

    let interpretacionLaboral =
      "El resultado puede utilizarse como indicador preventivo dentro del seguimiento de bienestar del empleado. Recursos Humanos no debe utilizar este resultado de manera aislada para tomar decisiones laborales.";


    if (
      reactivo9Positivo
    ) {
      interpretacionLaboral +=
        " Debido a la respuesta positiva en el reactivo 9, debe priorizarse el protocolo interno de atención, seguridad y canalización correspondiente.";
    }


    // ==================================================
    // DIMENSIONES / METADATOS
    // ==================================================

    const dimensiones = {

      instrumento:
        "PHQ-9",

      rango_total: {
        minimo:
          0,

        maximo:
          27
      },

      puntaje_total:
        puntajeTotal,

      severidad: {
        codigo:
          clasificacion.codigo,

        etiqueta:
          clasificacion.etiqueta
      },

      reactivo_9: {
        valor:
          valorReactivo9,

        frecuencia:
          frecuenciaReactivo9,

        positivo:
          reactivo9Positivo,

        requiere_revision_seguridad:
          reactivo9Positivo
      }
    };


    // ==================================================
    // RESPUESTA AL MOTOR
    // ==================================================

    return {

      puntajeTotal,

      resultadoTexto,

      interpretacion,

      interpretacionLaboral,

      dimensiones,

      metadata: {

        instrumento:
          "PHQ-9",

        puntaje_maximo:
          27,

        clasificacion:
          clasificacion.codigo,

        reactivo_9_positivo:
          reactivo9Positivo,

        requiere_revision_seguridad:
          reactivo9Positivo
      }
    };
  };


// ==================================================
// EXPORTACIÓN DEL MOTOR
// ==================================================

const phq9 = {

  codigo:
    "phq9",

  nombre:
    "PHQ-9 Estado de ánimo",

  coincide:
    coincidePHQ9,

  calcular:
    calcularPHQ9
};


export default phq9;