// ============================================================
// backend/controllers/evaluacionDirectivosController.js
// ============================================================
//
// MIRRORSOUL - RH
// EVALUACIÓN DE DIRECTIVOS
//
// Maneja:
// - Registrar evaluación
// - Calcular promedio
// - Clasificar resultado
// - Detectar competencias bajas
// - Generar necesidades de capacitación
// - Listar evaluaciones
//
// ============================================================

import pool from "../config/database.js";


// ============================================================
// UTILIDADES
// ============================================================

function texto(
  valor
) {

  return valor === undefined ||
    valor === null
      ? ""
      : String(
          valor
        ).trim();

}


function numero(
  valor,
  valorDefault = null
) {

  if (
    valor === undefined ||
    valor === null ||
    valor === ""
  ) {

    return valorDefault;

  }


  const n =
    Number(
      valor
    );


  return Number.isFinite(
    n
  )
    ? n
    : valorDefault;

}


// ============================================================
// CONTEXTO USUARIO
// ============================================================

async function obtenerContextoUsuario(
  idUsuario
) {

  const [rows] =
    await pool.query(
      `
        SELECT

          id_usuario,
          nombre,
          rol,
          area,
          tipo_admin,
          id_admin_padre,
          id_organizacion

        FROM usuarios

        WHERE
          id_usuario = ?

        LIMIT 1
      `,
      [
        Number(
          idUsuario
        )
      ]
    );


  if (
    !rows.length
  ) {

    return null;

  }


  const usuario =
    rows[0];


  const esMaster =
    String(
      usuario.tipo_admin ||
      ""
    )
      .trim()
      .toLowerCase() ===
    "master";


  const idAdminPadre =
    esMaster

      ? null

      : Number(
          usuario.id_admin_padre ||
          usuario.id_usuario
        );


  return {

    ...usuario,

    esMaster,

    idAdminPadre

  };

}


// ============================================================
// VALIDAR USUARIO
// ============================================================

async function validarUsuario(
  req,
  res
) {

  const idUsuario =
    Number(
      req.user?.id_usuario
    ) ||
    null;


  if (
    !idUsuario
  ) {

    res
      .status(
        401
      )
      .json({

        success:
          false,

        message:
          "No se pudo identificar al usuario."

      });


    return null;

  }


  const contexto =
    await obtenerContextoUsuario(
      idUsuario
    );


  if (
    !contexto
  ) {

    res
      .status(
        404
      )
      .json({

        success:
          false,

        message:
          "Usuario no encontrado."

      });


    return null;

  }


  return contexto;

}


// ============================================================
// VALIDAR EMPLEADO
// ============================================================

async function obtenerEmpleado(
  idEmpleado,
  contexto
) {

  let sql =
    `
      SELECT
        *

      FROM empleados

      WHERE
        id_empleado = ?
    `;


  const params = [
    Number(
      idEmpleado
    )
  ];


  if (
    !contexto.esMaster &&
    contexto.idAdminPadre
  ) {

    sql +=
      `
        AND id_admin_padre = ?
      `;


    params.push(
      contexto.idAdminPadre
    );

  }


  sql +=
    `
      LIMIT 1
    `;


  const [rows] =
    await pool.query(
      sql,
      params
    );


  return rows.length
    ? rows[0]
    : null;

}


// ============================================================
// CLASIFICAR RESULTADO GENERAL
// ============================================================

function clasificarResultado(
  promedio
) {

  const valor =
    Number(
      promedio ||
      0
    );


  if (
    valor < 50
  ) {

    return "critico";

  }


  if (
    valor < 70
  ) {

    return "requiere_mejora";

  }


  if (
    valor < 80
  ) {

    return "adecuado";

  }


  if (
    valor < 90
  ) {

    return "bueno";

  }


  return "excelente";

}


// ============================================================
// COMPETENCIAS
// ============================================================

const COMPETENCIAS = [

  {
    campo:
      "liderazgo",

    nombre:
      "Liderazgo"
  },

  {
    campo:
      "comunicacion",

    nombre:
      "Comunicación"
  },

  {
    campo:
      "toma_decisiones",

    nombre:
      "Toma de decisiones"
  },

  {
    campo:
      "manejo_conflictos",

    nombre:
      "Manejo de conflictos"
  },

  {
    campo:
      "delegacion",

    nombre:
      "Delegación"
  },

  {
    campo:
      "planeacion",

    nombre:
      "Planeación"
  },

  {
    campo:
      "trabajo_equipo",

    nombre:
      "Trabajo en equipo"
  },

  {
    campo:
      "gestion_personal",

    nombre:
      "Gestión del personal"
  },

  {
    campo:
      "inteligencia_emocional",

    nombre:
      "Inteligencia emocional"
  },

  {
    campo:
      "cumplimiento_objetivos",

    nombre:
      "Cumplimiento de objetivos"
  }

];


// ============================================================
// DETECTAR ÁREAS DE OPORTUNIDAD
//
// Menor a 70:
// genera área de oportunidad.
//
// Menor a 50:
// se considera crítica.
// ============================================================

function detectarAreas(
  datos
) {

  const areas =
    [];


  for (
    const competencia of
    COMPETENCIAS
  ) {

    const valor =
      numero(
        datos[
          competencia.campo
        ]
      );


    if (
      valor ===
      null
    ) {

      continue;

    }


    if (
      valor < 70
    ) {

      areas.push({

        campo:
          competencia.campo,

        nombre:
          competencia.nombre,

        calificacion:
          valor,

        prioridad:
          valor < 50
            ? "urgente"
            : valor < 60
              ? "alta"
              : "media",

        brecha:
          valor < 50
            ? "critica"
            : valor < 60
              ? "alta"
              : "media"

      });

    }

  }


  return areas;

}


// ============================================================
// CALCULAR PROMEDIO
// ============================================================

function calcularPromedio(
  datos
) {

  const valores =
    COMPETENCIAS
      .map(
        competencia =>
          numero(
            datos[
              competencia.campo
            ]
          )
      )
      .filter(
        valor =>
          valor !==
          null
      );


  if (
    !valores.length
  ) {

    return null;

  }


  return Number(
    (
      valores.reduce(
        (
          suma,
          valor
        ) =>
          suma +
          valor,
        0
      ) /
      valores.length
    ).toFixed(
      2
    )
  );

}


// ============================================================
// LISTAR EVALUACIONES
//
// GET /api/evaluacion-directivos
// ============================================================

export async function listarEvaluacionesDirectivos(
  req,
  res
) {

  try {

    const contexto =
      await validarUsuario(
        req,
        res
      );


    if (
      !contexto
    ) {

      return;

    }


    const {

      id_empleado,

      anio,

      estado

    } =
      req.query;


    let sql =
      `
        SELECT

          ed.*,

          u.nombre
            AS evaluador

        FROM evaluaciones_directivos ed

        LEFT JOIN usuarios u
          ON u.id_usuario =
             ed.id_usuario_evaluador

        INNER JOIN empleados e
          ON e.id_empleado =
             ed.id_empleado

        WHERE
          1 = 1
      `;


    const params =
      [];


    if (
      !contexto.esMaster &&
      contexto.idAdminPadre
    ) {

      sql +=
        `
          AND ed.id_admin_padre = ?
        `;


      params.push(
        contexto.idAdminPadre
      );

    }


    if (
      id_empleado
    ) {

      sql +=
        `
          AND ed.id_empleado = ?
        `;


      params.push(
        Number(
          id_empleado
        )
      );

    }


    if (
      anio
    ) {

      sql +=
        `
          AND ed.anio = ?
        `;


      params.push(
        Number(
          anio
        )
      );

    }


    if (
      estado
    ) {

      sql +=
        `
          AND ed.estado = ?
        `;


      params.push(
        texto(
          estado
        )
      );

    }


    sql +=
      `
        ORDER BY

          ed.fecha_evaluacion DESC,

          ed.id_evaluacion_directivo DESC
      `;


    const [rows] =
      await pool.query(
        sql,
        params
      );


    return res.json({

      success:
        true,

      total:
        rows.length,

      evaluaciones:
        rows

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error listando evaluaciones directivas:",
      error
    );


    return res
      .status(
        500
      )
      .json({

        success:
          false,

        message:
          "Error al consultar las evaluaciones directivas."

      });

  }

}


// ============================================================
// OBTENER UNA EVALUACIÓN
//
// GET /api/evaluacion-directivos/:id
// ============================================================

export async function obtenerEvaluacionDirectivo(
  req,
  res
) {

  try {

    const contexto =
      await validarUsuario(
        req,
        res
      );


    if (
      !contexto
    ) {

      return;

    }


    const idEvaluacion =
      Number(
        req.params.id
      );


    let sql =
      `
        SELECT

          ed.*,

          u.nombre
            AS evaluador

        FROM evaluaciones_directivos ed

        LEFT JOIN usuarios u
          ON u.id_usuario =
             ed.id_usuario_evaluador

        WHERE
          ed.id_evaluacion_directivo = ?
      `;


    const params = [
      idEvaluacion
    ];


    if (
      !contexto.esMaster &&
      contexto.idAdminPadre
    ) {

      sql +=
        `
          AND ed.id_admin_padre = ?
        `;


      params.push(
        contexto.idAdminPadre
      );

    }


    sql +=
      `
        LIMIT 1
      `;


    const [rows] =
      await pool.query(
        sql,
        params
      );


    if (
      !rows.length
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "Evaluación no encontrada."

        });

    }


    const evaluacion =
      rows[0];


    const areas =
      detectarAreas(
        evaluacion
      );


    return res.json({

      success:
        true,

      evaluacion,

      areas_oportunidad:
        areas

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error consultando evaluación directiva:",
      error
    );


    return res
      .status(
        500
      )
      .json({

        success:
          false,

        message:
          "Error al consultar la evaluación."

      });

  }

}


// ============================================================
// CREAR EVALUACIÓN
//
// POST /api/evaluacion-directivos
// ============================================================

export async function crearEvaluacionDirectivo(
  req,
  res
) {

  try {

    const contexto =
      await validarUsuario(
        req,
        res
      );


    if (
      !contexto
    ) {

      return;

    }


    const {

      id_empleado,

      periodo,

      anio,

      fecha_evaluacion,

      liderazgo,

      comunicacion,

      toma_decisiones,

      manejo_conflictos,

      delegacion,

      planeacion,

      trabajo_equipo,

      gestion_personal,

      inteligencia_emocional,

      cumplimiento_objetivos,

      fortalezas,

      areas_oportunidad,

      observaciones

    } =
      req.body ||
      {};


    if (
      !id_empleado
    ) {

      return res
        .status(
          400
        )
        .json({

          success:
            false,

          message:
            "Debes seleccionar un directivo."

        });

    }


    const empleado =
      await obtenerEmpleado(
        id_empleado,
        contexto
      );


    if (
      !empleado
    ) {

      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "Empleado no encontrado o fuera de tu alcance."

        });

    }


    // ========================================================
    // VALIDAR CALIFICACIONES
    // ========================================================

    const datosCompetencias = {

      liderazgo,

      comunicacion,

      toma_decisiones,

      manejo_conflictos,

      delegacion,

      planeacion,

      trabajo_equipo,

      gestion_personal,

      inteligencia_emocional,

      cumplimiento_objetivos

    };


    for (
      const competencia of
      COMPETENCIAS
    ) {

      const valor =
        numero(
          datosCompetencias[
            competencia.campo
          ]
        );


      if (
        valor ===
        null ||
        valor < 0 ||
        valor > 100
      ) {

        return res
          .status(
            400
          )
          .json({

            success:
              false,

            message:
              `La calificación de ${competencia.nombre} debe estar entre 0 y 100.`

          });

      }

    }


    // ========================================================
    // PROMEDIO
    // ========================================================

    const promedio =
      calcularPromedio(
        datosCompetencias
      );


    const nivelResultado =
      clasificarResultado(
        promedio
      );


    const areasDetectadas =
      detectarAreas(
        datosCompetencias
      );


    const requiereCapacitacion =
      areasDetectadas.length >
      0;


    const idAdminPadre =
      Number(
        empleado.id_admin_padre ||
        contexto.idAdminPadre ||
        contexto.id_usuario
      ) ||
      null;


    // ========================================================
    // INSERT
    // ========================================================

    const [resultado] =
      await pool.query(
        `
          INSERT INTO evaluaciones_directivos
          (
            id_empleado,

            id_usuario_evaluador,

            id_admin_padre,

            periodo,

            anio,

            fecha_evaluacion,

            liderazgo,

            comunicacion,

            toma_decisiones,

            manejo_conflictos,

            delegacion,

            planeacion,

            trabajo_equipo,

            gestion_personal,

            inteligencia_emocional,

            cumplimiento_objetivos,

            calificacion_general,

            nivel_resultado,

            fortalezas,

            areas_oportunidad,

            observaciones,

            requiere_capacitacion,

            necesidad_generada,

            estado
          )
          VALUES
          (
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            0,
            'finalizada'
          )
        `,
        [

          Number(
            id_empleado
          ),

          contexto.id_usuario,

          idAdminPadre,

          texto(
            periodo
          ) ||
          "Primer semestre",

          Number(
            anio ||
            new Date()
              .getFullYear()
          ),

          fecha_evaluacion ||
          new Date()
            .toISOString()
            .slice(
              0,
              10
            ),

          numero(
            liderazgo
          ),

          numero(
            comunicacion
          ),

          numero(
            toma_decisiones
          ),

          numero(
            manejo_conflictos
          ),

          numero(
            delegacion
          ),

          numero(
            planeacion
          ),

          numero(
            trabajo_equipo
          ),

          numero(
            gestion_personal
          ),

          numero(
            inteligencia_emocional
          ),

          numero(
            cumplimiento_objetivos
          ),

          promedio,

          nivelResultado,

          texto(
            fortalezas
          ) ||
          null,

          texto(
            areas_oportunidad
          ) ||
          areasDetectadas
            .map(
              item =>
                item.nombre
            )
            .join(
              ", "
            ) ||
          null,

          texto(
            observaciones
          ) ||
          null,

          requiereCapacitacion
            ? 1
            : 0

        ]
      );


    return res
      .status(
        201
      )
      .json({

        success:
          true,

        message:
          "Evaluación directiva registrada correctamente.",

        id_evaluacion_directivo:
          resultado.insertId,

        resultado: {

          calificacion_general:
            promedio,

          nivel:
            nivelResultado,

          requiere_capacitacion:
            requiereCapacitacion,

          areas_oportunidad:
            areasDetectadas

        }

      });


  } catch (
    error
  ) {

    console.error(
      "❌ Error registrando evaluación directiva:",
      error
    );


    return res
      .status(
        500
      )
      .json({

        success:
          false,

        message:
          "Error al registrar la evaluación directiva."

      });

  }

}


// ============================================================
// GENERAR NECESIDADES DESDE EVALUACIÓN
//
// POST
// /api/evaluacion-directivos/:id/generar-necesidades
//
// Crea una necesidad por cada competencia < 70.
// ============================================================

export async function generarNecesidadesEvaluacion(
  req,
  res
) {

  const connection =
    await pool.getConnection();


  try {

    const contexto =
      await validarUsuario(
        req,
        res
      );


    if (
      !contexto
    ) {

      connection.release();

      return;

    }


    const idEvaluacion =
      Number(
        req.params.id
      );


    await connection.beginTransaction();


    // ========================================================
    // BUSCAR EVALUACIÓN
    // ========================================================

    let sql =
      `
        SELECT
          *

        FROM evaluaciones_directivos

        WHERE
          id_evaluacion_directivo = ?
      `;


    const params = [
      idEvaluacion
    ];


    if (
      !contexto.esMaster &&
      contexto.idAdminPadre
    ) {

      sql +=
        `
          AND id_admin_padre = ?
        `;


      params.push(
        contexto.idAdminPadre
      );

    }


    sql +=
      `
        LIMIT 1
      `;


    const [rows] =
      await connection.query(
        sql,
        params
      );


    if (
      !rows.length
    ) {

      await connection.rollback();


      return res
        .status(
          404
        )
        .json({

          success:
            false,

          message:
            "Evaluación no encontrada."

        });

    }


    const evaluacion =
      rows[0];


    if (
      Number(
        evaluacion
          .necesidad_generada ||
        0
      ) ===
      1
    ) {

      await connection.rollback();


      return res
        .status(
          409
        )
        .json({

          success:
            false,

          message:
            "Las necesidades de esta evaluación ya fueron generadas."

        });

    }


    const areas =
      detectarAreas(
        evaluacion
      );


    if (
      !areas.length
    ) {

      await connection.rollback();


      return res.json({

        success:
          true,

        message:
          "La evaluación no presenta competencias por debajo de 70.",

        necesidades_generadas:
          0

      });

    }


    // ========================================================
    // CREAR NECESIDADES
    // ========================================================

    const idsGenerados =
      [];


    for (
      const area of
      areas
    ) {

      const [resultado] =
        await connection.query(
          `
            INSERT INTO capacitacion_necesidades
            (
              id_empleado,

              id_usuario_registro,

              id_admin_padre,

              periodo,

              anio,

              tipo_personal,

              origen,

              area_necesidad,

              competencia,

              descripcion,

              nivel_actual,

              nivel_requerido,

              brecha,

              prioridad,

              tipo_intervencion,

              recomendacion,

              fecha_deteccion,

              estado,

              observaciones
            )
            VALUES
            (
              ?,
              ?,
              ?,
              ?,
              ?,
              'directivo',
              'evaluacion_directiva',
              ?,
              ?,
              ?,
              ?,
              'avanzado',
              ?,
              ?,
              ?,
              ?,
              ?,
              'detectada',
              ?
            )
          `,
          [

            evaluacion
              .id_empleado,

            contexto
              .id_usuario,

            evaluacion
              .id_admin_padre,

            evaluacion
              .periodo,

            evaluacion
              .anio,

            area.nombre,

            area.nombre,

            `En la evaluación directiva obtuvo ${area.calificacion}/100 en ${area.nombre}. Se recomienda desarrollar esta competencia.`,

            area.calificacion <
            50
              ? "bajo"
              : "medio",

            area.brecha,

            area.prioridad,

            area.nombre ===
            "Manejo de conflictos" ||
            area.nombre ===
            "Trabajo en equipo" ||
            area.nombre ===
            "Comunicación"

              ? "taller"

              : "curso",

            `Fortalecer ${area.nombre} mediante una intervención de capacitación adecuada.`,

            evaluacion
              .fecha_evaluacion,

            `Necesidad generada automáticamente desde la evaluación directiva #${idEvaluacion}.`

          ]
        );


      idsGenerados.push(
        resultado.insertId
      );

    }


    // ========================================================
    // MARCAR EVALUACIÓN
    // ========================================================

    await connection.query(
      `
        UPDATE evaluaciones_directivos

        SET

          necesidad_generada = 1,

          id_necesidad_generada = ?

        WHERE
          id_evaluacion_directivo = ?
      `,
      [

        idsGenerados[0] ||
        null,

        idEvaluacion

      ]
    );


    await connection.commit();


    return res.json({

      success:
        true,

      message:
        "Necesidades de capacitación generadas correctamente.",

      necesidades_generadas:
        idsGenerados.length,

      ids_necesidades:
        idsGenerados

    });


  } catch (
    error
  ) {

    await connection.rollback();


    console.error(
      "❌ Error generando necesidades desde evaluación:",
      error
    );


    return res
      .status(
        500
      )
      .json({

        success:
          false,

        message:
          "Error al generar las necesidades de capacitación."

      });


  } finally {

    connection.release();

  }

}