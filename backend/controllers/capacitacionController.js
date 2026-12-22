// ============================================================
// backend/controllers/capacitacionController.js
// ============================================================
//
// MIRRORSOUL - RH
// CAPACITACIÓN Y DESARROLLO
//
// Maneja:
//
// - Detección de necesidades
// - Catálogo de cursos / talleres / dinámicas
// - Biblioteca sugerida MirrorSoul
// - Contenido creado por la empresa
// - Asignaciones
// - Evaluaciones antes / después
// - Seguimiento
//
// ============================================================

import pool from "../config/database.js";


// ============================================================
// UTILIDADES
// ============================================================

function texto(valor) {

  return valor === undefined ||
    valor === null
      ? ""
      : String(valor).trim();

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
    Number(valor);


  return Number.isFinite(n)
    ? n
    : valorDefault;

}


// ============================================================
// OBTENER CONTEXTO DEL USUARIO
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
        Number(idUsuario)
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
    ) || null;


  if (
    !idUsuario
  ) {

    res
      .status(401)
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
      .status(404)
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
    Number(idEmpleado)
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
// ============================================================
// NECESIDADES DE CAPACITACIÓN
// ============================================================
// ============================================================


// ============================================================
// LISTAR NECESIDADES
//
// GET /api/capacitacion/necesidades
// ============================================================

export async function listarNecesidades(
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
      estado,
      prioridad

    } =
      req.query;


    let sql =
      `
        SELECT

          n.*,

          e.id_empleado,

          u.nombre
            AS usuario_registro

        FROM capacitacion_necesidades n

        INNER JOIN empleados e
          ON e.id_empleado =
             n.id_empleado

        LEFT JOIN usuarios u
          ON u.id_usuario =
             n.id_usuario_registro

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
          AND n.id_admin_padre = ?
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
          AND n.id_empleado = ?
        `;


      params.push(
        Number(id_empleado)
      );

    }


    if (
      anio
    ) {

      sql +=
        `
          AND n.anio = ?
        `;


      params.push(
        Number(anio)
      );

    }


    if (
      estado
    ) {

      sql +=
        `
          AND n.estado = ?
        `;


      params.push(
        texto(estado)
      );

    }


    if (
      prioridad
    ) {

      sql +=
        `
          AND n.prioridad = ?
        `;


      params.push(
        texto(prioridad)
      );

    }


    sql +=
      `
        ORDER BY

          CASE n.prioridad

            WHEN 'urgente'
              THEN 1

            WHEN 'alta'
              THEN 2

            WHEN 'media'
              THEN 3

            ELSE 4

          END,

          n.fecha_deteccion DESC,

          n.id_necesidad DESC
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

      necesidades:
        rows

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error listando necesidades de capacitación:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al consultar las necesidades de capacitación."

      });

  }

}


// ============================================================
// OBTENER NECESIDAD
//
// GET /api/capacitacion/necesidades/:id
// ============================================================

export async function obtenerNecesidad(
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


    const idNecesidad =
      Number(
        req.params.id
      );


    let sql =
      `
        SELECT

          n.*,

          u.nombre
            AS usuario_registro

        FROM capacitacion_necesidades n

        LEFT JOIN usuarios u
          ON u.id_usuario =
             n.id_usuario_registro

        WHERE
          n.id_necesidad = ?
      `;


    const params = [
      idNecesidad
    ];


    if (
      !contexto.esMaster &&
      contexto.idAdminPadre
    ) {

      sql +=
        `
          AND n.id_admin_padre = ?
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
        .status(404)
        .json({

          success:
            false,

          message:
            "Necesidad de capacitación no encontrada."

        });

    }


    return res.json({

      success:
        true,

      necesidad:
        rows[0]

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error consultando necesidad:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al consultar la necesidad."

      });

  }

}


// ============================================================
// CREAR NECESIDAD
//
// POST /api/capacitacion/necesidades
// ============================================================

export async function crearNecesidad(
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
      fecha_objetivo,
      observaciones

    } =
      req.body ||
      {};


    if (
      !id_empleado
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "Debes seleccionar un empleado."

        });

    }


    if (
      !texto(
        area_necesidad
      )
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "El área de necesidad es obligatoria."

        });

    }


    if (
      !texto(
        descripcion
      )
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "La descripción de la necesidad es obligatoria."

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
        .status(404)
        .json({

          success:
            false,

          message:
            "Empleado no encontrado o fuera de tu alcance."

        });

    }


    const idAdminPadre =
      Number(
        empleado.id_admin_padre ||
        contexto.idAdminPadre ||
        contexto.id_usuario
      ) || null;


    const [resultado] =
      await pool.query(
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
            fecha_objetivo,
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
            'detectada',
            ?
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
          null,

          Number(
            anio ||
            new Date()
              .getFullYear()
          ),

          texto(
            tipo_personal
          ) ||
          "empleado",

          texto(
            origen
          ) ||
          "observacion",

          texto(
            area_necesidad
          ),

          texto(
            competencia
          ) ||
          null,

          texto(
            descripcion
          ),

          texto(
            nivel_actual
          ) ||
          "no_evaluado",

          texto(
            nivel_requerido
          ) ||
          null,

          texto(
            brecha
          ) ||
          "media",

          texto(
            prioridad
          ) ||
          "media",

          texto(
            tipo_intervencion
          ) ||
          null,

          texto(
            recomendacion
          ) ||
          null,

          fecha_deteccion ||
          new Date()
            .toISOString()
            .slice(
              0,
              10
            ),

          fecha_objetivo ||
          null,

          texto(
            observaciones
          ) ||
          null

        ]
      );


    return res
      .status(201)
      .json({

        success:
          true,

        message:
          "Necesidad de capacitación registrada correctamente.",

        id_necesidad:
          resultado.insertId

      });


  } catch (
    error
  ) {

    console.error(
      "❌ Error creando necesidad de capacitación:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al registrar la necesidad de capacitación."

      });

  }

}


// ============================================================
// ACTUALIZAR NECESIDAD
//
// PUT /api/capacitacion/necesidades/:id
// ============================================================

export async function actualizarNecesidad(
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


    const idNecesidad =
      Number(
        req.params.id
      );


    const {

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
      fecha_objetivo,
      estado,
      observaciones

    } =
      req.body ||
      {};


    let sql =
      `
        UPDATE capacitacion_necesidades

        SET

          periodo = ?,
          anio = ?,
          tipo_personal = ?,
          origen = ?,
          area_necesidad = ?,
          competencia = ?,
          descripcion = ?,
          nivel_actual = ?,
          nivel_requerido = ?,
          brecha = ?,
          prioridad = ?,
          tipo_intervencion = ?,
          recomendacion = ?,
          fecha_deteccion = ?,
          fecha_objetivo = ?,
          estado = ?,
          observaciones = ?

        WHERE
          id_necesidad = ?
      `;


    const params = [

      texto(
        periodo
      ) ||
      null,

      Number(
        anio ||
        new Date()
          .getFullYear()
      ),

      texto(
        tipo_personal
      ) ||
      "empleado",

      texto(
        origen
      ) ||
      "observacion",

      texto(
        area_necesidad
      ),

      texto(
        competencia
      ) ||
      null,

      texto(
        descripcion
      ),

      texto(
        nivel_actual
      ) ||
      "no_evaluado",

      texto(
        nivel_requerido
      ) ||
      null,

      texto(
        brecha
      ) ||
      "media",

      texto(
        prioridad
      ) ||
      "media",

      texto(
        tipo_intervencion
      ) ||
      null,

      texto(
        recomendacion
      ) ||
      null,

      fecha_deteccion ||
      new Date()
        .toISOString()
        .slice(
          0,
          10
        ),

      fecha_objetivo ||
      null,

      texto(
        estado
      ) ||
      "detectada",

      texto(
        observaciones
      ) ||
      null,

      idNecesidad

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


    const [resultado] =
      await pool.query(
        sql,
        params
      );


    if (
      resultado.affectedRows ===
      0
    ) {

      return res
        .status(404)
        .json({

          success:
            false,

          message:
            "Necesidad no encontrada."

        });

    }


    return res.json({

      success:
        true,

      message:
        "Necesidad actualizada correctamente."

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error actualizando necesidad:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al actualizar la necesidad."

      });

  }

}


// ============================================================
// ============================================================
// CATÁLOGO
// ============================================================
// ============================================================


// ============================================================
// LISTAR CAPACITACIONES / DINÁMICAS
//
// GET /api/capacitacion/catalogo
//
// Incluye:
//
// - Biblioteca global MirrorSoul
// - Contenido propio de la empresa
// ============================================================

export async function listarCatalogo(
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

      tipo,
      categoria,
      dirigido_a,
      activo,
      origen_catalogo

    } =
      req.query;


    let sql =
      `
        SELECT

          c.*,

          u.nombre
            AS usuario_registro

        FROM capacitacion_catalogo c

        LEFT JOIN usuarios u
          ON u.id_usuario =
             c.id_usuario_registro

        WHERE
          (
            c.origen_catalogo = 'mirrorsoul'
      `;


    const params =
      [];


    // ========================================================
    // MASTER
    // ========================================================

    if (
      contexto.esMaster
    ) {

      sql +=
        `
            OR c.origen_catalogo = 'empresa'
          )
        `;

    }


    // ========================================================
    // ADMIN / RH / INDEPENDIENTE
    // ========================================================

    else {

      sql +=
        `
            OR
            (
              c.origen_catalogo = 'empresa'

              AND c.id_admin_padre = ?
            )
          )
        `;


      params.push(
        contexto.idAdminPadre ||
        contexto.id_usuario
      );

    }


    // ========================================================
    // FILTROS
    // ========================================================

    if (
      tipo
    ) {

      sql +=
        `
          AND c.tipo = ?
        `;


      params.push(
        texto(
          tipo
        )
      );

    }


    if (
      categoria
    ) {

      sql +=
        `
          AND c.categoria = ?
        `;


      params.push(
        texto(
          categoria
        )
      );

    }


    if (
      dirigido_a
    ) {

      sql +=
        `
          AND c.dirigido_a = ?
        `;


      params.push(
        texto(
          dirigido_a
        )
      );

    }


    if (
      activo !==
        undefined &&
      activo !==
        ""
    ) {

      sql +=
        `
          AND c.activo = ?
        `;


      params.push(
        Number(
          activo
        )
          ? 1
          : 0
      );

    }


    if (
      origen_catalogo
    ) {

      sql +=
        `
          AND c.origen_catalogo = ?
        `;


      params.push(
        texto(
          origen_catalogo
        )
      );

    }


    sql +=
      `
        ORDER BY

          CASE

            WHEN c.origen_catalogo =
                 'mirrorsoul'

              THEN 0

            ELSE 1

          END ASC,

          c.sugerida DESC,

          COALESCE(
            c.orden_sugerido,
            999999
          ) ASC,

          c.activo DESC,

          c.tipo ASC,

          c.nombre ASC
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

      catalogo:
        rows,

      capacitaciones:
        rows

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error listando catálogo de capacitación:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al consultar el catálogo."

      });

  }

}


// ============================================================
// CREAR CAPACITACIÓN / DINÁMICA
//
// POST /api/capacitacion/catalogo
//
// Todo lo creado desde RH:
// origen_catalogo = empresa
// sugerida = 0
// ============================================================

export async function crearCapacitacionCatalogo(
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

      nombre,
      tipo,
      categoria,

      finalidad,
      competencia_objetivo,

      objetivo,
      descripcion,

      materiales,
      reflexion_final,

      dirigido_a,

      participantes_min,
      participantes_max,

      modalidad,
      duracion_minutos,

      proveedor,
      instructor,
      costo,

      genera_constancia,
      requiere_evaluacion,

      forma_parte_plan,
      requiere_evidencia,

      activo

    } =
      req.body ||
      {};


    // ========================================================
    // VALIDACIONES
    // ========================================================

    if (
      !texto(
        nombre
      )
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "El nombre de la capacitación es obligatorio."

        });

    }


    if (
      !texto(
        tipo
      )
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "Debes seleccionar el tipo de capacitación."

        });

    }


    if (
      !texto(
        objetivo
      )
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "El objetivo es obligatorio."

        });

    }


    const idAdminPadre =
      Number(
        contexto.idAdminPadre ||
        contexto.id_usuario
      ) || null;


    // ========================================================
    // INSERT
    // ========================================================

    const [resultado] =
      await pool.query(
        `
          INSERT INTO capacitacion_catalogo
          (
            id_admin_padre,
            id_usuario_registro,

            origen_catalogo,

            nombre,
            tipo,
            categoria,

            finalidad,
            competencia_objetivo,

            objetivo,
            descripcion,

            materiales,
            reflexion_final,

            dirigido_a,

            participantes_min,
            participantes_max,

            modalidad,
            duracion_minutos,

            proveedor,
            instructor,
            costo,

            genera_constancia,
            requiere_evaluacion,

            forma_parte_plan,
            requiere_evidencia,

            sugerida,
            orden_sugerido,

            activo
          )
          VALUES
          (
            ?,
            ?,

            'empresa',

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
            NULL,

            ?
          )
        `,
        [

          idAdminPadre,

          contexto.id_usuario,

          texto(
            nombre
          ),

          texto(
            tipo
          ),

          texto(
            categoria
          ) ||
          "otro",

          texto(
            finalidad
          ) ||
          "capacitacion",

          texto(
            competencia_objetivo
          ) ||
          null,

          texto(
            objetivo
          ),

          texto(
            descripcion
          ) ||
          null,

          texto(
            materiales
          ) ||
          null,

          texto(
            reflexion_final
          ) ||
          null,

          texto(
            dirigido_a
          ) ||
          "todos",

          numero(
            participantes_min
          ),

          numero(
            participantes_max
          ),

          texto(
            modalidad
          ) ||
          "presencial",

          numero(
            duracion_minutos
          ),

          texto(
            proveedor
          ) ||
          null,

          texto(
            instructor
          ) ||
          null,

          numero(
            costo,
            0
          ),

          genera_constancia
            ? 1
            : 0,

          requiere_evaluacion ===
            false
              ? 0
              : 1,

          forma_parte_plan ===
            false
              ? 0
              : 1,

          requiere_evidencia ===
            false
              ? 0
              : 1,

          activo ===
            false
              ? 0
              : 1

        ]
      );


    return res
      .status(201)
      .json({

        success:
          true,

        message:
          texto(
            tipo
          ) ===
          "dinamica"

            ? "Dinámica registrada correctamente."

            : "Capacitación registrada correctamente.",

        id_capacitacion:
          resultado.insertId,

        origen_catalogo:
          "empresa"

      });


  } catch (
    error
  ) {

    console.error(
      "❌ Error creando capacitación:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al registrar la capacitación."

      });

  }

}


// ============================================================
// ACTUALIZAR CATÁLOGO
//
// PUT /api/capacitacion/catalogo/:id
//
// Las sugerencias de MirrorSoul NO pueden
// modificarse desde las empresas.
// ============================================================

export async function actualizarCapacitacionCatalogo(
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


    const idCapacitacion =
      Number(
        req.params.id
      );


    if (
      !idCapacitacion
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "Capacitación no válida."

        });

    }


    // ========================================================
    // CONSULTAR REGISTRO
    // ========================================================

    const [existentes] =
      await pool.query(
        `
          SELECT
            *

          FROM capacitacion_catalogo

          WHERE
            id_capacitacion = ?

          LIMIT 1
        `,
        [
          idCapacitacion
        ]
      );


    if (
      !existentes.length
    ) {

      return res
        .status(404)
        .json({

          success:
            false,

          message:
            "Capacitación no encontrada."

        });

    }


    const actual =
      existentes[0];


    // ========================================================
    // PROTEGER BIBLIOTECA MIRRORSOUL
    // ========================================================

    if (
      actual.origen_catalogo ===
      "mirrorsoul"
    ) {

      return res
        .status(403)
        .json({

          success:
            false,

          message:
            "Las actividades sugeridas por MirrorSoul no pueden modificarse. Puedes utilizarlas o crear una actividad propia basada en ellas."

        });

    }


    // ========================================================
    // VALIDAR PROPIEDAD
    // ========================================================

    const idAdminPadre =
      Number(
        contexto.idAdminPadre ||
        contexto.id_usuario
      ) || null;


    if (
      !contexto.esMaster &&
      Number(
        actual.id_admin_padre
      ) !==
      Number(
        idAdminPadre
      )
    ) {

      return res
        .status(403)
        .json({

          success:
            false,

          message:
            "No tienes permiso para modificar esta capacitación."

        });

    }


    const datos =
      req.body ||
      {};


    const [resultado] =
      await pool.query(
        `
          UPDATE capacitacion_catalogo

          SET

            nombre = ?,
            tipo = ?,
            categoria = ?,

            finalidad = ?,
            competencia_objetivo = ?,

            objetivo = ?,
            descripcion = ?,

            materiales = ?,
            reflexion_final = ?,

            dirigido_a = ?,

            participantes_min = ?,
            participantes_max = ?,

            modalidad = ?,
            duracion_minutos = ?,

            proveedor = ?,
            instructor = ?,
            costo = ?,

            genera_constancia = ?,
            requiere_evaluacion = ?,

            forma_parte_plan = ?,
            requiere_evidencia = ?,

            activo = ?

          WHERE
            id_capacitacion = ?
        `,
        [

          texto(
            datos.nombre ??
            actual.nombre
          ),

          texto(
            datos.tipo ??
            actual.tipo
          ),

          texto(
            datos.categoria ??
            actual.categoria
          ) ||
          "otro",

          texto(
            datos.finalidad ??
            actual.finalidad
          ) ||
          "capacitacion",

          texto(
            datos.competencia_objetivo ??
            actual.competencia_objetivo
          ) ||
          null,

          texto(
            datos.objetivo ??
            actual.objetivo
          ),

          texto(
            datos.descripcion ??
            actual.descripcion
          ) ||
          null,

          texto(
            datos.materiales ??
            actual.materiales
          ) ||
          null,

          texto(
            datos.reflexion_final ??
            actual.reflexion_final
          ) ||
          null,

          texto(
            datos.dirigido_a ??
            actual.dirigido_a
          ) ||
          "todos",

          numero(
            datos.participantes_min,
            actual.participantes_min
          ),

          numero(
            datos.participantes_max,
            actual.participantes_max
          ),

          texto(
            datos.modalidad ??
            actual.modalidad
          ) ||
          "presencial",

          numero(
            datos.duracion_minutos,
            actual.duracion_minutos
          ),

          texto(
            datos.proveedor ??
            actual.proveedor
          ) ||
          null,

          texto(
            datos.instructor ??
            actual.instructor
          ) ||
          null,

          numero(
            datos.costo,
            actual.costo
          ),

          datos.genera_constancia ===
            undefined

            ? Number(
                actual.genera_constancia
              )

            : datos.genera_constancia
              ? 1
              : 0,

          datos.requiere_evaluacion ===
            undefined

            ? Number(
                actual.requiere_evaluacion
              )

            : datos.requiere_evaluacion
              ? 1
              : 0,

          datos.forma_parte_plan ===
            undefined

            ? Number(
                actual.forma_parte_plan
              )

            : datos.forma_parte_plan
              ? 1
              : 0,

          datos.requiere_evidencia ===
            undefined

            ? Number(
                actual.requiere_evidencia
              )

            : datos.requiere_evidencia
              ? 1
              : 0,

          datos.activo ===
            undefined

            ? Number(
                actual.activo
              )

            : datos.activo
              ? 1
              : 0,

          idCapacitacion

        ]
      );


    if (
      resultado.affectedRows ===
      0
    ) {

      return res
        .status(404)
        .json({

          success:
            false,

          message:
            "Capacitación no encontrada."

        });

    }


    return res.json({

      success:
        true,

      message:
        "Capacitación actualizada correctamente."

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error actualizando capacitación:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al actualizar la capacitación."

      });

  }

}


// ============================================================
// ============================================================
// ASIGNACIONES
// ============================================================
// ============================================================


// ============================================================
// CREAR ASIGNACIÓN
//
// POST /api/capacitacion/asignaciones
// ============================================================

export async function crearAsignacion(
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
      id_capacitacion,
      id_necesidad,
      fecha_programada,
      observaciones

    } =
      req.body ||
      {};


    if (
      !id_empleado ||
      !id_capacitacion
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "Empleado y capacitación son obligatorios."

        });

    }


    // ========================================================
    // VALIDAR EMPLEADO
    // ========================================================

    const empleado =
      await obtenerEmpleado(
        id_empleado,
        contexto
      );


    if (
      !empleado
    ) {

      return res
        .status(404)
        .json({

          success:
            false,

          message:
            "Empleado no encontrado."

        });

    }


    // ========================================================
    // VALIDAR CAPACITACIÓN
    //
    // Puede utilizar:
    // - MirrorSoul
    // - Empresa propia
    // ========================================================

    let sqlCapacitacion =
      `
        SELECT
          *

        FROM capacitacion_catalogo

        WHERE
          id_capacitacion = ?

          AND activo = 1
      `;


    const paramsCapacitacion = [
      Number(
        id_capacitacion
      )
    ];


    if (
      !contexto.esMaster
    ) {

      sqlCapacitacion +=
        `
          AND
          (
            origen_catalogo = 'mirrorsoul'

            OR
            (
              origen_catalogo = 'empresa'

              AND id_admin_padre = ?
            )
          )
        `;


      paramsCapacitacion.push(
        contexto.idAdminPadre ||
        contexto.id_usuario
      );

    }


    sqlCapacitacion +=
      `
        LIMIT 1
      `;


    const [capacitaciones] =
      await pool.query(
        sqlCapacitacion,
        paramsCapacitacion
      );


    if (
      !capacitaciones.length
    ) {

      return res
        .status(404)
        .json({

          success:
            false,

          message:
            "Capacitación no encontrada o fuera de tu alcance."

        });

    }


    // ========================================================
    // VALIDAR NECESIDAD SI VIENE
    // ========================================================

    if (
      id_necesidad
    ) {

      let sqlNecesidad =
        `
          SELECT
            id_necesidad

          FROM capacitacion_necesidades

          WHERE
            id_necesidad = ?

            AND id_empleado = ?
        `;


      const paramsNecesidad = [

        Number(
          id_necesidad
        ),

        Number(
          id_empleado
        )

      ];


      if (
        !contexto.esMaster &&
        contexto.idAdminPadre
      ) {

        sqlNecesidad +=
          `
            AND id_admin_padre = ?
          `;


        paramsNecesidad.push(
          contexto.idAdminPadre
        );

      }


      sqlNecesidad +=
        `
          LIMIT 1
        `;


      const [necesidades] =
        await pool.query(
          sqlNecesidad,
          paramsNecesidad
        );


      if (
        !necesidades.length
      ) {

        return res
          .status(404)
          .json({

            success:
              false,

            message:
              "La necesidad seleccionada no corresponde al empleado o está fuera de tu alcance."

          });

      }

    }


    const fechaHoy =
      new Date()
        .toISOString()
        .slice(
          0,
          10
        );


    const [resultado] =
      await pool.query(
        `
          INSERT INTO capacitacion_asignaciones
          (
            id_empleado,
            id_capacitacion,
            id_necesidad,
            id_usuario_asigna,
            fecha_asignacion,
            fecha_programada,
            estado,
            asistencia,
            resultado,
            observaciones
          )
          VALUES
          (
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            'asignada',
            'pendiente',
            'pendiente',
            ?
          )
        `,
        [

          Number(
            id_empleado
          ),

          Number(
            id_capacitacion
          ),

          id_necesidad
            ? Number(
                id_necesidad
              )
            : null,

          contexto.id_usuario,

          fechaHoy,

          fecha_programada ||
          null,

          texto(
            observaciones
          ) ||
          null

        ]
      );


    // ========================================================
    // MARCAR NECESIDAD COMO PROGRAMADA
    // ========================================================

    if (
      id_necesidad
    ) {

      let sqlActualizarNecesidad =
        `
          UPDATE capacitacion_necesidades

          SET
            estado = 'programada'

          WHERE
            id_necesidad = ?
        `;


      const paramsActualizarNecesidad = [
        Number(
          id_necesidad
        )
      ];


      if (
        !contexto.esMaster &&
        contexto.idAdminPadre
      ) {

        sqlActualizarNecesidad +=
          `
            AND id_admin_padre = ?
          `;


        paramsActualizarNecesidad.push(
          contexto.idAdminPadre
        );

      }


      await pool.query(
        sqlActualizarNecesidad,
        paramsActualizarNecesidad
      );

    }


    return res
      .status(201)
      .json({

        success:
          true,

        message:
          "Capacitación asignada correctamente.",

        id_asignacion:
          resultado.insertId

      });


  } catch (
    error
  ) {

    console.error(
      "❌ Error asignando capacitación:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al asignar la capacitación."

      });

  }

}


// ============================================================
// LISTAR ASIGNACIONES
//
// GET /api/capacitacion/asignaciones
// ============================================================

export async function listarAsignaciones(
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
      estado

    } =
      req.query;


    let sql =
      `
        SELECT

          a.*,

          e.nombre
            AS empleado,

          c.nombre
            AS capacitacion,

          c.tipo,

          c.categoria,

          c.finalidad,

          c.competencia_objetivo,

          c.modalidad,

          c.duracion_minutos,

          c.genera_constancia,

          c.requiere_evaluacion,

          c.requiere_evidencia,

          c.origen_catalogo,

          n.area_necesidad,

          n.competencia,

          n.prioridad

        FROM capacitacion_asignaciones a

        INNER JOIN capacitacion_catalogo c
          ON c.id_capacitacion =
             a.id_capacitacion

        LEFT JOIN capacitacion_necesidades n
          ON n.id_necesidad =
             a.id_necesidad

        INNER JOIN empleados e
          ON e.id_empleado =
             a.id_empleado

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
          AND e.id_admin_padre = ?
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
          AND a.id_empleado = ?
        `;


      params.push(
        Number(
          id_empleado
        )
      );

    }


    if (
      estado
    ) {

      sql +=
        `
          AND a.estado = ?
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

          a.fecha_asignacion DESC,

          a.id_asignacion DESC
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

      asignaciones:
        rows

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error listando asignaciones:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al consultar las asignaciones."

      });

  }

}


// ============================================================
// ACTUALIZAR ASIGNACIÓN
//
// PUT /api/capacitacion/asignaciones/:id
// ============================================================

export async function actualizarAsignacion(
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


    const idAsignacion =
      Number(
        req.params.id
      );


    if (
      !idAsignacion
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "Asignación no válida."

        });

    }


    // ========================================================
    // VERIFICAR ALCANCE
    // ========================================================

    let sqlBuscar =
      `
        SELECT

          a.id_asignacion,

          a.id_necesidad

        FROM capacitacion_asignaciones a

        INNER JOIN empleados e
          ON e.id_empleado =
             a.id_empleado

        WHERE
          a.id_asignacion = ?
      `;


    const paramsBuscar = [
      idAsignacion
    ];


    if (
      !contexto.esMaster &&
      contexto.idAdminPadre
    ) {

      sqlBuscar +=
        `
          AND e.id_admin_padre = ?
        `;


      paramsBuscar.push(
        contexto.idAdminPadre
      );

    }


    sqlBuscar +=
      `
        LIMIT 1
      `;


    const [asignaciones] =
      await pool.query(
        sqlBuscar,
        paramsBuscar
      );


    if (
      !asignaciones.length
    ) {

      return res
        .status(404)
        .json({

          success:
            false,

          message:
            "Asignación no encontrada."

        });

    }


    const actual =
      asignaciones[0];


    const {

      fecha_programada,
      fecha_inicio,
      fecha_finalizacion,
      estado,
      asistencia,
      calificacion,
      resultado,
      observaciones

    } =
      req.body ||
      {};


    // Validar la escala de calificación de capacitación (0 a 10).
    if (calificacion !== undefined && calificacion !== null && calificacion !== "" &&
        (!["number", "string"].includes(typeof calificacion) || String(calificacion).trim() === "" ||
         !Number.isFinite(Number(calificacion)) || Number(calificacion) < 0 || Number(calificacion) > 10)) {
      return res.status(400).json({ success: false, message: "Calificación fuera de rango (0 a 10)." });
    }

    const [update] =
      await pool.query(
        `
          UPDATE capacitacion_asignaciones

          SET

            fecha_programada = ?,

            fecha_inicio = ?,

            fecha_finalizacion = ?,

            estado = ?,

            asistencia = ?,

            calificacion = ?,

            resultado = ?,

            observaciones = ?

          WHERE
            id_asignacion = ?
        `,
        [

          fecha_programada ||
          null,

          fecha_inicio ||
          null,

          fecha_finalizacion ||
          null,

          texto(
            estado
          ) ||
          "asignada",

          texto(
            asistencia
          ) ||
          "pendiente",

          numero(
            calificacion
          ),

          texto(
            resultado
          ) ||
          "pendiente",

          texto(
            observaciones
          ) ||
          null,

          idAsignacion

        ]
      );


    if (
      update.affectedRows ===
      0
    ) {

      return res
        .status(404)
        .json({

          success:
            false,

          message:
            "Asignación no encontrada."

        });

    }


    // ========================================================
    // SI SE COMPLETÓ:
    // MARCAR NECESIDAD COMO ATENDIDA
    // ========================================================

    if (
      texto(
        estado
      ) ===
      "completada"
    ) {

      const idNecesidad =
        Number(
          actual.id_necesidad ||
          0
        );


      if (
        idNecesidad
      ) {

        let sqlNecesidad =
          `
            UPDATE capacitacion_necesidades

            SET
              estado = 'atendida'

            WHERE
              id_necesidad = ?
          `;


        const paramsNecesidad = [
          idNecesidad
        ];


        if (
          !contexto.esMaster &&
          contexto.idAdminPadre
        ) {

          sqlNecesidad +=
            `
              AND id_admin_padre = ?
            `;


          paramsNecesidad.push(
            contexto.idAdminPadre
          );

        }


        await pool.query(
          sqlNecesidad,
          paramsNecesidad
        );

      }

    }


    return res.json({

      success:
        true,

      message:
        "Asignación actualizada correctamente."

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error actualizando asignación:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al actualizar la asignación."

      });

  }

}


// ============================================================
// ============================================================
// EVALUACIONES
// ============================================================
// ============================================================


// ============================================================
// REGISTRAR EVALUACIÓN
//
// POST /api/capacitacion/evaluaciones
//
// momento:
//
// - antes
// - despues
// - seguimiento
// ============================================================

export async function crearEvaluacion(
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

      id_asignacion,

      id_empleado,

      momento,

      fecha_evaluacion,

      liderazgo,

      comunicacion,

      trabajo_equipo,

      manejo_conflictos,

      toma_decisiones,

      planeacion,

      productividad,

      inteligencia_emocional,

      cumplimiento_objetivos,

      fortalezas,

      areas_oportunidad,

      observaciones

    } =
      req.body ||
      {};


    if (
      !id_asignacion ||
      !id_empleado
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "Asignación y empleado son obligatorios."

        });

    }


    if (
      ![
        "antes",
        "despues",
        "seguimiento"
      ].includes(
        texto(
          momento
        )
      )
    ) {

      return res
        .status(400)
        .json({

          success:
            false,

          message:
            "El momento de evaluación no es válido."

        });

    }


    // ========================================================
    // VALIDAR ASIGNACIÓN Y EMPLEADO
    // ========================================================

    let sqlAsignacion =
      `
        SELECT
          a.id_asignacion

        FROM capacitacion_asignaciones a

        INNER JOIN empleados e
          ON e.id_empleado =
             a.id_empleado

        WHERE
          a.id_asignacion = ?

          AND a.id_empleado = ?
      `;


    const paramsAsignacion = [

      Number(
        id_asignacion
      ),

      Number(
        id_empleado
      )

    ];


    if (
      !contexto.esMaster &&
      contexto.idAdminPadre
    ) {

      sqlAsignacion +=
        `
          AND e.id_admin_padre = ?
        `;


      paramsAsignacion.push(
        contexto.idAdminPadre
      );

    }


    sqlAsignacion +=
      `
        LIMIT 1
      `;


    const [asignaciones] =
      await pool.query(
        sqlAsignacion,
        paramsAsignacion
      );


    if (
      !asignaciones.length
    ) {

      return res
        .status(404)
        .json({

          success:
            false,

          message:
            "La asignación no corresponde al empleado o está fuera de tu alcance."

        });

    }


    // ========================================================
    // CALCULAR PROMEDIO
    // ========================================================

    const campos = [liderazgo, comunicacion, trabajo_equipo, manejo_conflictos, toma_decisiones, planeacion, productividad, inteligencia_emocional, cumplimiento_objetivos];
    const capturados = campos.filter(v => v !== null && v !== undefined && v !== "");
    if (!capturados.length || capturados.some(v => !["number", "string"].includes(typeof v) || String(v).trim() === "" || !Number.isFinite(Number(v)) || Number(v) < 0 || Number(v) > 10)) {
      return res.status(400).json({success:false,message:"Registra al menos una competencia con calificación de 0 a 10."});
    }
    if (fecha_evaluacion && !fechaProgramacionValida(fecha_evaluacion)) return res.status(400).json({success:false,message:"Fecha de evaluación no válida."});

    const valores = [

      liderazgo,

      comunicacion,

      trabajo_equipo,

      manejo_conflictos,

      toma_decisiones,

      planeacion,

      productividad,

      inteligencia_emocional,

      cumplimiento_objetivos

    ]
      .map(
        valor =>
          numero(
            valor
          )
      )
      .filter(
        valor =>
          valor !==
          null
      );


    const calificacionGeneral =
      valores.length

        ? Number(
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
          )

        : null;


    const [resultado] =
      await pool.query(
        `
          INSERT INTO capacitacion_evaluaciones
          (
            id_asignacion,

            id_empleado,

            id_usuario_evaluador,

            momento,

            fecha_evaluacion,

            liderazgo,

            comunicacion,

            trabajo_equipo,

            manejo_conflictos,

            toma_decisiones,

            planeacion,

            productividad,

            inteligencia_emocional,

            cumplimiento_objetivos,

            calificacion_general,

            fortalezas,

            areas_oportunidad,

            observaciones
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
            ?
          )
        `,
        [

          Number(
            id_asignacion
          ),

          Number(
            id_empleado
          ),

          contexto.id_usuario,

          texto(
            momento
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
            trabajo_equipo
          ),

          numero(
            manejo_conflictos
          ),

          numero(
            toma_decisiones
          ),

          numero(
            planeacion
          ),

          numero(
            productividad
          ),

          numero(
            inteligencia_emocional
          ),

          numero(
            cumplimiento_objetivos
          ),

          calificacionGeneral,

          texto(
            fortalezas
          ) ||
          null,

          texto(
            areas_oportunidad
          ) ||
          null,

          texto(
            observaciones
          ) ||
          null

        ]
      );


    return res
      .status(201)
      .json({

        success:
          true,

        message:
          "Evaluación registrada correctamente.",

        id_evaluacion:
          resultado.insertId,

        calificacion_general:
          calificacionGeneral

      });


  } catch (
    error
  ) {

    console.error(
      "❌ Error registrando evaluación:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al registrar la evaluación."

      });

  }

}


// ============================================================
// LISTAR EVALUACIONES DE UNA ASIGNACIÓN
//
// GET /api/capacitacion/asignaciones/:id/evaluaciones
// ============================================================

export async function listarEvaluacionesAsignacion(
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


    const idAsignacion =
      Number(
        req.params.id
      );


    // ========================================================
    // VALIDAR QUE LA ASIGNACIÓN ESTÉ DENTRO DEL ALCANCE
    // ========================================================

    let sqlAsignacion =
      `
        SELECT
          a.id_asignacion

        FROM capacitacion_asignaciones a

        INNER JOIN empleados e
          ON e.id_empleado =
             a.id_empleado

        WHERE
          a.id_asignacion = ?
      `;


    const paramsAsignacion = [
      idAsignacion
    ];


    if (
      !contexto.esMaster &&
      contexto.idAdminPadre
    ) {

      sqlAsignacion +=
        `
          AND e.id_admin_padre = ?
        `;


      paramsAsignacion.push(
        contexto.idAdminPadre
      );

    }


    sqlAsignacion +=
      `
        LIMIT 1
      `;


    const [asignaciones] =
      await pool.query(
        sqlAsignacion,
        paramsAsignacion
      );


    if (
      !asignaciones.length
    ) {

      return res
        .status(404)
        .json({

          success:
            false,

          message:
            "Asignación no encontrada."

        });

    }


    const [rows] =
      await pool.query(
        `
          SELECT

            ev.*,

            u.nombre
              AS evaluador

          FROM capacitacion_evaluaciones ev

          LEFT JOIN usuarios u
            ON u.id_usuario =
               ev.id_usuario_evaluador

          WHERE
            ev.id_asignacion = ?

          ORDER BY

            ev.fecha_evaluacion ASC,

            ev.id_evaluacion ASC
        `,
        [
          idAsignacion
        ]
      );


    // ========================================================
    // COMPARACIÓN ANTES / DESPUÉS
    // ========================================================

    const antes =
      rows.find(
        item =>
          item.momento ===
          "antes"
      );


    const despues =
      rows.find(
        item =>
          item.momento ===
          "despues"
      );


    let mejora =
      null;


    if (
      antes?.calificacion_general !==
        null &&
      despues?.calificacion_general !==
        null &&
      antes?.calificacion_general !==
        undefined &&
      despues?.calificacion_general !==
        undefined
    ) {

      mejora =
        Number(
          (
            Number(
              despues
                .calificacion_general
            ) -
            Number(
              antes
                .calificacion_general
            )
          ).toFixed(
            2
          )
        );

    }


    return res.json({

      success:
        true,

      evaluaciones:
        rows,

      comparacion: {

        antes:
          antes
            ? Number(
                antes
                  .calificacion_general
              )
            : null,

        despues:
          despues
            ? Number(
                despues
                  .calificacion_general
              )
            : null,

        mejora

      }

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error consultando evaluaciones:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al consultar las evaluaciones."

      });

  }

}


// ============================================================
// ============================================================
// RESUMEN DEL MÓDULO
// ============================================================
// ============================================================
//
// GET /api/capacitacion/resumen
//
// Devuelve:
//
// - Necesidades totales
// - Necesidades pendientes
// - Necesidades prioritarias
// - Asignaciones activas
// - Capacitaciones completadas
// - Cursos/talleres disponibles
// - Dinámicas disponibles
//
// ============================================================

export async function obtenerResumenCapacitacion(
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


    const idAdminPadre =
      contexto.idAdminPadre;


    let filtroNecesidad =
      "";


    let filtroEmpleado =
      "";


    const paramsNecesidad =
      [];


    const paramsEmpleado =
      [];


    if (
      !contexto.esMaster &&
      idAdminPadre
    ) {

      filtroNecesidad =
        `
          AND id_admin_padre = ?
        `;


      paramsNecesidad.push(
        idAdminPadre
      );


      filtroEmpleado =
        `
          AND e.id_admin_padre = ?
        `;


      paramsEmpleado.push(
        idAdminPadre
      );

    }


    // ========================================================
    // NECESIDADES
    // ========================================================

    const [necesidades] =
      await pool.query(
        `
          SELECT

            COUNT(*)
              AS total,

            SUM(
              CASE

                WHEN estado IN (
                  'detectada',
                  'programada',
                  'en_proceso'
                )

                THEN 1

                ELSE 0

              END
            )
              AS pendientes,

            SUM(
              CASE

                WHEN prioridad IN (
                  'alta',
                  'urgente'
                )

                AND estado <>
                    'atendida'

                THEN 1

                ELSE 0

              END
            )
              AS prioritarias

          FROM capacitacion_necesidades

          WHERE
            1 = 1

            ${filtroNecesidad}
        `,
        paramsNecesidad
      );


    // ========================================================
    // ASIGNACIONES
    // ========================================================

    const [asignaciones] =
      await pool.query(
        `
          SELECT

            COUNT(*)
              AS total,

            SUM(
              CASE

                WHEN a.estado IN (
                  'asignada',
                  'programada',
                  'en_curso'
                )

                THEN 1

                ELSE 0

              END
            )
              AS activas,

            SUM(
              CASE

                WHEN a.estado =
                     'completada'

                THEN 1

                ELSE 0

              END
            )
              AS completadas

          FROM capacitacion_asignaciones a

          INNER JOIN empleados e
            ON e.id_empleado =
               a.id_empleado

          WHERE
            1 = 1

            ${filtroEmpleado}
        `,
        paramsEmpleado
      );


    // ========================================================
    // CATÁLOGO DISPONIBLE
    //
    // Cuenta:
    // - Sugerencias MirrorSoul
    // - Contenido propio
    // ========================================================

    let filtroCatalogo =
      "";


    const paramsCatalogo =
      [];


    if (
      !contexto.esMaster
    ) {

      filtroCatalogo =
        `
          AND
          (
            origen_catalogo = 'mirrorsoul'

            OR
            (
              origen_catalogo = 'empresa'

              AND id_admin_padre = ?
            )
          )
        `;


      paramsCatalogo.push(
        contexto.idAdminPadre ||
        contexto.id_usuario
      );

    }


    const [catalogo] =
      await pool.query(
        `
          SELECT

            COUNT(*)
              AS total,

            SUM(
              CASE

                WHEN tipo = 'dinamica'

                THEN 1

                ELSE 0

              END
            )
              AS dinamicas,

            SUM(
              CASE

                WHEN tipo IN (
                  'curso',
                  'taller',
                  'coaching',
                  'mentoria',
                  'certificacion',
                  'conferencia',
                  'otro'
                )

                THEN 1

                ELSE 0

              END
            )
              AS capacitaciones,

            SUM(
              CASE

                WHEN origen_catalogo =
                     'mirrorsoul'

                THEN 1

                ELSE 0

              END
            )
              AS sugeridas_mirrorsoul,

            SUM(
              CASE

                WHEN origen_catalogo =
                     'empresa'

                THEN 1

                ELSE 0

              END
            )
              AS propias_empresa

          FROM capacitacion_catalogo

          WHERE
            activo = 1

            ${filtroCatalogo}
        `,
        paramsCatalogo
      );


    // ========================================================
    // RESPUESTA
    // ========================================================

    return res.json({

      success:
        true,

      resumen: {

        necesidades_total:
          Number(
            necesidades?.[0]
              ?.total ||
            0
          ),

        necesidades_pendientes:
          Number(
            necesidades?.[0]
              ?.pendientes ||
            0
          ),

        necesidades_prioritarias:
          Number(
            necesidades?.[0]
              ?.prioritarias ||
            0
          ),

        asignaciones_activas:
          Number(
            asignaciones?.[0]
              ?.activas ||
            0
          ),

        capacitaciones_completadas:
          Number(
            asignaciones?.[0]
              ?.completadas ||
            0
          ),

        catalogo_total:
          Number(
            catalogo?.[0]
              ?.total ||
            0
          ),

        capacitaciones_disponibles:
          Number(
            catalogo?.[0]
              ?.capacitaciones ||
            0
          ),

        dinamicas_disponibles:
          Number(
            catalogo?.[0]
              ?.dinamicas ||
            0
          ),

        sugeridas_mirrorsoul:
          Number(
            catalogo?.[0]
              ?.sugeridas_mirrorsoul ||
            0
          ),

        propias_empresa:
          Number(
            catalogo?.[0]
              ?.propias_empresa ||
            0
          )

      }

    });


  } catch (
    error
  ) {

    console.error(
      "❌ Error obteniendo resumen de capacitación:",
      error
    );


    return res
      .status(500)
      .json({

        success:
          false,

        message:
          "Error al obtener el resumen de capacitación."

      });

  }

}
// ============================================================
// PROGRAMACIONES INDIVIDUALES Y GRUPALES
// ============================================================
const estadosProgramacion = ['programada','en_curso','completada','cancelada'];
function errorProgramacion(status, message) {
  return Object.assign(new Error(message), { status });
}
function idProgramacionValido(v) {
  return Number.isSafeInteger(Number(v)) && Number(v) > 0;
}
function fechaProgramacionValida(v) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const d = new Date(v + 'T00:00:00Z');
  return !isNaN(d.getTime()) && d.toISOString().slice(0,10) === v;
}
function horaProgramacionValida(v) {
  return typeof v === 'string' && /^(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?$/.test(v);
}
function responderErrorProgramacion(res, error) {
  console.error('Error de programación:', error);
  return res.status(error.status || 500).json({success:false, message:error.status ? error.message : 'Error al gestionar la programación.'});
}
async function buscarProgramacion(db, id, contexto, bloquear = false) {
  if (!idProgramacionValido(id)) throw errorProgramacion(400,'Programación no válida.');
  const params = [Number(id)];
  let sql = 'SELECT * FROM capacitacion_programaciones WHERE id_programacion = ?';
  if (!contexto.esMaster) { sql += ' AND id_admin_padre = ?'; params.push(contexto.idAdminPadre); }
  const [rows] = await db.query(sql + (bloquear ? ' FOR UPDATE' : ''), params);
  if (!rows.length) throw errorProgramacion(404,'Programación no encontrada.');
  return rows[0];
}

// POST /api/capacitacion/programaciones
// empleados: [1,2] o [{id_empleado:1,id_necesidad:3}, ...]
export async function crearProgramacion(req,res) {
  let conn;
  try {
    const contexto = await validarUsuario(req,res);
    if (!contexto) return;
    const d = req.body || {};
    const entrada = d.empleados ?? d.ids_empleados ?? (d.id_empleado ? [d.id_empleado] : []);
    if (!idProgramacionValido(d.id_capacitacion) || !Array.isArray(entrada) || !entrada.length) throw errorProgramacion(400,'Selecciona una capacitación y al menos un empleado.');
    const participantes = entrada.map(x => typeof x === 'object' && x !== null ? x : {id_empleado:x});
    if (participantes.some(x => !idProgramacionValido(x.id_empleado))) throw errorProgramacion(400,'Empleado no válido.');
    const ids = participantes.map(x => Number(x.id_empleado));
    if (new Set(ids).size !== ids.length) throw errorProgramacion(400,'Hay empleados duplicados.');
    const fecha = d.fecha_programada;
    const fin = d.fecha_fin_programada || fecha;
    const inicioHora = d.hora_inicio || null;
    const finHora = d.hora_fin || null;
    if (!fechaProgramacionValida(fecha) || !fechaProgramacionValida(fin) || fin < fecha || (inicioHora && !horaProgramacionValida(inicioHora)) || (finHora && !horaProgramacionValida(finHora)) || (fin === fecha && inicioHora && finHora && finHora.slice(0,5) <= inicioHora.slice(0,5))) throw errorProgramacion(400,'Revisa las fechas y horarios.');
    conn = await pool.getConnection();
    await conn.beginTransaction();
    const [empleados] = await conn.query('SELECT id_empleado,id_admin_padre FROM empleados WHERE id_empleado IN (?) FOR UPDATE',[ids]);
    if (empleados.length !== ids.length) throw errorProgramacion(404,'Uno o más empleados no existen.');
    const admin = Number(empleados[0].id_admin_padre);
    if (!idProgramacionValido(admin) || empleados.some(e => Number(e.id_admin_padre) !== admin) || (!contexto.esMaster && admin !== Number(contexto.idAdminPadre))) throw errorProgramacion(403,'Los empleados deben pertenecer a la misma empresa autorizada.');
    const [cursos] = await conn.query("SELECT * FROM capacitacion_catalogo WHERE id_capacitacion = ? AND activo = 1 AND (origen_catalogo = 'mirrorsoul' OR (origen_catalogo = 'empresa' AND id_admin_padre = ?)) FOR UPDATE",[Number(d.id_capacitacion),admin]);
    if (!cursos.length) throw errorProgramacion(404,'Curso no disponible para esta empresa.');
    const c = cursos[0];
    const modalidad = d.modalidad || c.modalidad;
    if (!['presencial','virtual','hibrida','autogestiva'].includes(modalidad)) throw errorProgramacion(400,'Modalidad no válida.');
    const cupo = d.cupo_maximo ?? c.participantes_max ?? null;
    if (cupo !== null && (!idProgramacionValido(cupo) || ids.length > Number(cupo))) throw errorProgramacion(400,'El grupo supera el cupo o el cupo no es válido.');
    const costo = Number(d.costo ?? c.costo ?? 0);
    if (!Number.isFinite(costo) || costo < 0 || costo > 99999999.99) throw errorProgramacion(400,'Costo no válido.');
    const flags = {};
    for (const k of ['requiere_evaluacion','requiere_evidencia','genera_constancia','forma_parte_plan']) {
      const v = d[k] ?? c[k];
      if (![true,false,0,1,'0','1'].includes(v)) throw errorProgramacion(400,'Valor no válido: '+k);
      flags[k] = Number(v);
    }
    for (const p of participantes) {
      if (p.id_necesidad != null && p.id_necesidad !== '') {
        if (!idProgramacionValido(p.id_necesidad)) throw errorProgramacion(400,'Necesidad no válida.');
        const [n] = await conn.query("SELECT id_necesidad FROM capacitacion_necesidades WHERE id_necesidad=? AND id_empleado=? AND id_admin_padre=? AND estado IN ('detectada','programada') FOR UPDATE",[Number(p.id_necesidad),Number(p.id_empleado),admin]);
        if (!n.length) throw errorProgramacion(400,'La necesidad no corresponde al empleado o no está disponible.');
      }
    }
    const datos = {id_capacitacion:Number(d.id_capacitacion),id_admin_padre:admin,id_usuario_registro:contexto.id_usuario,nombre_grupo:texto(d.nombre_grupo)||null,motivo:texto(d.motivo)||null,fecha_programada:fecha,hora_inicio:inicioHora,fecha_fin_programada:fin,hora_fin:finHora,instructor:texto(d.instructor ?? c.instructor)||null,proveedor:texto(d.proveedor ?? c.proveedor)||null,modalidad,lugar:texto(d.lugar)||null,enlace_virtual:texto(d.enlace_virtual)||null,cupo_maximo:cupo,costo,...flags,estado:'programada',observaciones:texto(d.observaciones)||null};
    const [r] = await conn.query('INSERT INTO capacitacion_programaciones SET ?',datos);
    for (const p of participantes) {
      const necesidad = p.id_necesidad ? Number(p.id_necesidad) : null;
      await conn.query("INSERT INTO capacitacion_asignaciones (id_empleado,id_capacitacion,id_programacion,id_necesidad,id_usuario_asigna,fecha_asignacion,fecha_programada,estado) VALUES (?,?,?,?,?,CURRENT_DATE(),?,'programada')",[Number(p.id_empleado),datos.id_capacitacion,r.insertId,necesidad,contexto.id_usuario,fecha]);
      if (necesidad) await conn.query("UPDATE capacitacion_necesidades SET estado='programada' WHERE id_necesidad=?",[necesidad]);
    }
    await conn.commit();
    return res.status(201).json({success:true,message:'Capacitación programada correctamente.',id_programacion:r.insertId,total_participantes:ids.length});
  } catch(error) { if(conn) await conn.rollback(); return responderErrorProgramacion(res,error); }
  finally { if(conn) conn.release(); }
}

// GET /api/capacitacion/programaciones
export async function listarProgramaciones(req,res) {
  try {
    const contexto = await validarUsuario(req,res); if(!contexto) return;
    let sql = `SELECT p.*,c.nombre AS capacitacion,c.tipo,c.categoria,
      (SELECT COUNT(*) FROM capacitacion_asignaciones a WHERE a.id_programacion=p.id_programacion) AS total_participantes
      FROM capacitacion_programaciones p JOIN capacitacion_catalogo c ON c.id_capacitacion=p.id_capacitacion WHERE 1=1`;
    const params=[];
    if(!contexto.esMaster){sql+=' AND p.id_admin_padre=?';params.push(contexto.idAdminPadre);}
    if(req.query.estado){if(!estadosProgramacion.includes(req.query.estado)) throw errorProgramacion(400,'Estado no válido.');sql+=' AND p.estado=?';params.push(req.query.estado);}
    if(req.query.id_capacitacion){sql+=' AND p.id_capacitacion=?';params.push(Number(req.query.id_capacitacion));}
    const [rows]=await pool.query(sql+' ORDER BY p.fecha_programada DESC,p.hora_inicio DESC,p.id_programacion DESC',params);
    return res.json({success:true,total:rows.length,programaciones:rows});
  }catch(error){return responderErrorProgramacion(res,error);}
}

// GET /api/capacitacion/programaciones/:id
export async function obtenerProgramacion(req,res){
  try{
    const contexto=await validarUsuario(req,res);if(!contexto)return;
    const p=await buscarProgramacion(pool,req.params.id,contexto);
    const [cursos]=await pool.query('SELECT * FROM capacitacion_catalogo WHERE id_capacitacion=?',[p.id_capacitacion]);
    const [participantes]=await pool.query('SELECT a.*,e.nombre AS empleado FROM capacitacion_asignaciones a JOIN empleados e ON e.id_empleado=a.id_empleado WHERE a.id_programacion=? AND e.id_admin_padre=? ORDER BY e.nombre',[p.id_programacion,p.id_admin_padre]);
    return res.json({success:true,programacion:p,capacitacion:cursos[0],participantes});
  }catch(error){return responderErrorProgramacion(res,error);}
}

// PUT /api/capacitacion/programaciones/:id/estado
export async function actualizarEstadoProgramacion(req,res){
  let conn;
  try{
    const contexto=await validarUsuario(req,res);if(!contexto)return;
    const estado=req.body?.estado;
    if(!estadosProgramacion.includes(estado))throw errorProgramacion(400,'Estado no válido.');
    conn=await pool.getConnection();await conn.beginTransaction();
    const p=await buscarProgramacion(conn,req.params.id,contexto,true);
    const transiciones={programada:['en_curso','cancelada'],en_curso:['completada','cancelada'],completada:[],cancelada:[]};
    if(p.estado!==estado && !transiciones[p.estado].includes(estado))throw errorProgramacion(409,'No se permite ese cambio de estado.');
    if(p.estado!==estado){
      if(estado==='en_curso'){
        await conn.query("UPDATE capacitacion_asignaciones SET estado='en_curso',fecha_inicio=COALESCE(fecha_inicio,NOW()) WHERE id_programacion=? AND estado IN ('asignada','programada')",[p.id_programacion]);
        await conn.query("UPDATE capacitacion_necesidades n JOIN capacitacion_asignaciones a ON a.id_necesidad=n.id_necesidad SET n.estado='en_proceso' WHERE a.id_programacion=? AND a.estado='en_curso' AND n.estado='programada'",[p.id_programacion]);
      }else if(estado==='completada'){
        const [pendientes]=await conn.query("SELECT COUNT(*) AS total FROM capacitacion_asignaciones WHERE id_programacion=? AND estado NOT IN ('completada','no_completada','cancelada')",[p.id_programacion]);
        if(Number(pendientes[0].total)>0)throw errorProgramacion(409,'Registra primero el resultado individual de todos los participantes.');
      }else if(estado==='cancelada'){
        await conn.query("UPDATE capacitacion_asignaciones SET estado='cancelada' WHERE id_programacion=? AND estado IN ('asignada','programada','en_curso')",[p.id_programacion]);
        await conn.query("UPDATE capacitacion_necesidades n JOIN capacitacion_asignaciones a ON a.id_necesidad=n.id_necesidad SET n.estado='detectada' WHERE a.id_programacion=? AND a.estado='cancelada' AND n.estado IN ('programada','en_proceso') AND NOT EXISTS (SELECT 1 FROM capacitacion_asignaciones b WHERE b.id_necesidad=n.id_necesidad AND b.estado IN ('asignada','programada','en_curso','completada'))",[p.id_programacion]);
      }
      await conn.query('UPDATE capacitacion_programaciones SET estado=? WHERE id_programacion=?',[estado,p.id_programacion]);
    }
    await conn.commit();return res.json({success:true,message:'Estado actualizado correctamente.',estado});
  }catch(error){if(conn)await conn.rollback();return responderErrorProgramacion(res,error);}
  finally{if(conn)conn.release();}
}


// ============================================================
// CONTROL DE ASISTENCIA POR JORNADA
// ============================================================
const estadosAsistenciaDiaria = ['pendiente','asistio','no_asistio','justificada','parcial'];

async function buscarAsignacionAsistencia(db, id, contexto) {
  if (!idProgramacionValido(id)) throw errorProgramacion(400,'Asignación no válida.');
  const params = [Number(id)];
  let sql = `SELECT a.*, e.nombre AS empleado FROM capacitacion_asignaciones a
    JOIN empleados e ON e.id_empleado=a.id_empleado
    JOIN capacitacion_programaciones p ON p.id_programacion=a.id_programacion
    WHERE a.id_asignacion=? AND e.id_admin_padre=p.id_admin_padre`;
  if (!contexto.esMaster) { sql += ' AND p.id_admin_padre=?'; params.push(contexto.idAdminPadre); }
  const [rows] = await db.query(sql,params);
  if (!rows.length) throw errorProgramacion(404,'Asignación programada no encontrada.');
  return rows[0];
}

async function jornadasRegistradas(db,id) {
  const [rows] = await db.query(`SELECT s.*, DATE_FORMAT(s.fecha_asistencia,'%Y-%m-%d') AS fecha_asistencia
    FROM capacitacion_asistencias s WHERE s.id_asignacion=? ORDER BY s.fecha_asistencia`,[id]);
  return rows;
}

function resumenJornadas(rows) {
  const resumen = Object.fromEntries(estadosAsistenciaDiaria.map(e=>[e,0]));
  for (const r of rows) resumen[r.asistencia]++;
  return {...resumen,total_registradas:rows.length};
}

export async function listarAsistenciasProgramacion(req,res) {
  try {
    const contexto=await validarUsuario(req,res); if(!contexto)return;
    const p=await buscarProgramacion(pool,req.params.id,contexto);
    const [participantes]=await pool.query(`SELECT a.*,e.nombre AS empleado FROM capacitacion_asignaciones a
      JOIN empleados e ON e.id_empleado=a.id_empleado WHERE a.id_programacion=? AND e.id_admin_padre=? ORDER BY e.nombre`,[p.id_programacion,p.id_admin_padre]);
    const [asistencias]=await pool.query(`SELECT s.*,DATE_FORMAT(s.fecha_asistencia,'%Y-%m-%d') AS fecha_asistencia
      FROM capacitacion_asistencias s JOIN capacitacion_asignaciones a ON a.id_asignacion=s.id_asignacion
      JOIN empleados e ON e.id_empleado=a.id_empleado WHERE a.id_programacion=? AND e.id_admin_padre=? ORDER BY s.fecha_asistencia`,[p.id_programacion,p.id_admin_padre]);
    return res.json({success:true,programacion:p,participantes:participantes.map(a=>{const registros=asistencias.filter(s=>s.id_asignacion===a.id_asignacion);return {...a,asistencias:registros,resumen:resumenJornadas(registros)};}),asistencias});
  }catch(error){return responderErrorProgramacion(res,error);}
}

export async function listarAsistenciasAsignacion(req,res) {
  try {
    const contexto=await validarUsuario(req,res);if(!contexto)return;
    const asignacion=await buscarAsignacionAsistencia(pool,req.params.id,contexto);
    const asistencias=await jornadasRegistradas(pool,asignacion.id_asignacion);
    return res.json({success:true,asignacion,asistencias,resumen:resumenJornadas(asistencias)});
  }catch(error){return responderErrorProgramacion(res,error);}
}

export async function obtenerResumenAsistencia(req,res) {
  return listarAsistenciasAsignacion(req,res);
}

async function guardarJornada(conn,p,d,contexto) {
  const a=await buscarAsignacionAsistencia(conn,d.id_asignacion,contexto);
  if(Number(a.id_programacion)!==Number(p.id_programacion))throw errorProgramacion(400,'El empleado no pertenece a esta programación.');
  const [actual]=await conn.query('SELECT estado FROM capacitacion_asignaciones WHERE id_asignacion=? FOR UPDATE',[a.id_asignacion]);
  if(!actual.length || actual[0].estado!=='en_curso')throw errorProgramacion(409,'La asignación debe estar en curso.');
  const fecha=d.fecha_asistencia;
  const [rango]=await conn.query("SELECT DATE_FORMAT(fecha_programada,'%Y-%m-%d') AS inicio,DATE_FORMAT(COALESCE(fecha_fin_programada,fecha_programada),'%Y-%m-%d') AS fin FROM capacitacion_programaciones WHERE id_programacion=?",[p.id_programacion]);
  if(!fechaProgramacionValida(fecha)||fecha<rango[0].inicio||fecha>rango[0].fin)throw errorProgramacion(400,'Fecha fuera del periodo de capacitación.');
  if(!estadosAsistenciaDiaria.includes(d.asistencia))throw errorProgramacion(400,'Asistencia no válida.');
  const entrada=d.hora_entrada||null,salida=d.hora_salida||null;
  if((entrada&&!horaProgramacionValida(entrada))||(salida&&!horaProgramacionValida(salida)))throw errorProgramacion(400,'Horario no válido.');
  if(entrada&&salida&&(salida.length===5?salida+':00':salida)<(entrada.length===5?entrada+':00':entrada))throw errorProgramacion(400,'La salida no puede ser anterior a la entrada en la misma jornada.');
  if(['pendiente','no_asistio','justificada'].includes(d.asistencia)&&(entrada||salida))throw errorProgramacion(400,'Los horarios requieren asistencia presencial o parcial.');
  await conn.query(`INSERT INTO capacitacion_asistencias (id_asignacion,fecha_asistencia,hora_entrada,hora_salida,asistencia,observaciones,id_usuario_registro)
    VALUES (?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE hora_entrada=VALUES(hora_entrada),hora_salida=VALUES(hora_salida),asistencia=VALUES(asistencia),observaciones=VALUES(observaciones),id_usuario_registro=VALUES(id_usuario_registro)`,[a.id_asignacion,fecha,entrada,salida,d.asistencia,texto(d.observaciones)||null,contexto.id_usuario]);
  // Sin calendario de jornadas obligatorias no se puede inferir asistencia general.
  // Se conserva pendiente hasta el cierre individual con criterios definidos.
  return a.id_asignacion;
}

async function procesarAsistencias(req,res,grupal) {
  let conn;
  try {
    const contexto=await validarUsuario(req,res);if(!contexto)return;
    const datos=grupal?req.body?.asistencias:[{...req.body,id_asignacion:req.params.id??req.body?.id_asignacion}];
    if(!Array.isArray(datos)||!datos.length||datos.length>500||datos.some(d=>!d||typeof d!=='object'||!idProgramacionValido(d.id_asignacion)))throw errorProgramacion(400,'Registros de asistencia no válidos.');
    const claves=datos.map(d=>`${Number(d.id_asignacion)}:${d.fecha_asistencia}`);
    if(new Set(claves).size!==claves.length)throw errorProgramacion(400,'Hay jornadas duplicadas en la solicitud.');
    const id=grupal?req.params.id:(await buscarAsignacionAsistencia(pool,datos[0].id_asignacion,contexto)).id_programacion;
    conn=await pool.getConnection();await conn.beginTransaction();
    const p=await buscarProgramacion(conn,id,contexto,true);
    if(p.estado!=='en_curso')throw errorProgramacion(409,'Inicia la capacitación antes de registrar asistencia.');
    const ids=new Set();
    for(const d of datos)ids.add(await guardarJornada(conn,p,d,contexto));
    const resumen=[];
    for(const idAsignacion of ids)resumen.push({id_asignacion:idAsignacion,...resumenJornadas(await jornadasRegistradas(conn,idAsignacion))});
    await conn.commit();
    return res.json({success:true,message:'Asistencia guardada correctamente.',total:datos.length,resumen});
  }catch(error){if(conn)await conn.rollback();return responderErrorProgramacion(res,error);}
  finally{if(conn)conn.release();}
}

export async function registrarAsistencia(req,res){return procesarAsistencias(req,res,false);}
export async function registrarAsistenciaGrupal(req,res){return procesarAsistencias(req,res,true);}

// RESULTADOS INDIVIDUALES DE PROGRAMACIONES
export async function registrarResultadoIndividual(req,res) {
  let conn;
  try {
    const contexto=await validarUsuario(req,res); if(!contexto)return;
    const inicial=await buscarAsignacionAsistencia(pool,req.params.id,contexto);
    conn=await pool.getConnection(); await conn.beginTransaction();
    const p=await buscarProgramacion(conn,inicial.id_programacion,contexto,true);
    const [rows]=await conn.query('SELECT * FROM capacitacion_asignaciones WHERE id_asignacion=? AND id_programacion=? FOR UPDATE',[inicial.id_asignacion,p.id_programacion]);
    const a=rows[0];
    if(!a||p.estado!=='en_curso'||a.estado!=='en_curso')throw errorProgramacion(409,'La capacitación y la asignación deben estar en curso.');
    const d=req.body||{};
    if(!['completada','no_completada'].includes(d.estado))throw errorProgramacion(400,'Selecciona el estado final.');
    if(!['asistio','no_asistio','justificada'].includes(d.asistencia))throw errorProgramacion(400,'Selecciona la asistencia general.');
    const jornadas=await jornadasRegistradas(conn,a.id_asignacion);
    if(!jornadas.length||jornadas.some(j=>j.asistencia==='pendiente'))throw errorProgramacion(409,'Registra y resuelve las asistencias de las jornadas impartidas.');
    if(d.asistencia==='asistio'&&!jornadas.some(j=>['asistio','parcial'].includes(j.asistencia)))throw errorProgramacion(400,'No hay jornadas con asistencia registrada.');
    if(d.estado==='completada'&&d.asistencia!=='asistio')throw errorProgramacion(400,'La capacitación completada requiere asistencia general.');
    const [evaluaciones]=await conn.query("SELECT * FROM capacitacion_evaluaciones WHERE id_asignacion=? AND id_empleado=? AND momento='despues' AND calificacion_general IS NOT NULL ORDER BY fecha_evaluacion DESC,id_evaluacion DESC LIMIT 1",[a.id_asignacion,a.id_empleado]);
    const requiere=Number(p.requiere_evaluacion)===1;
    if(d.estado==='completada'&&requiere&&!evaluaciones.length)throw errorProgramacion(409,'Registra primero la evaluación final.');
    const valor=evaluaciones.length?evaluaciones[0].calificacion_general:d.calificacion;
    const calificacion=valor===null||valor===undefined||valor===''?null:Number(valor);
    if(calificacion!==null&&(!Number.isFinite(calificacion)||calificacion<0||calificacion>10))throw errorProgramacion(400,'Calificación fuera de rango (0 a 10).');
    if(d.estado==='completada'&&calificacion===null)throw errorProgramacion(400,'Registra una calificación final.');
    const nota=calificacion===null?null:Number(calificacion.toFixed(2));
    const resultado=nota===null?'no_satisfactorio':nota>=9?'excelente':nota>=8?'bueno':nota>=7?'satisfactorio':'no_satisfactorio';
    if(d.estado==='completada'&&resultado==='no_satisfactorio')throw errorProgramacion(400,'La calificación no alcanza el mínimo propuesto de 7.');
    if(d.estado==='completada'&&Number(p.requiere_evidencia)===1){
      const [ev]=await conn.query("SELECT id_evidencia FROM capacitacion_evidencias WHERE id_asignacion=? AND id_empleado=? AND tipo NOT IN ('constancia','certificado') LIMIT 1",[a.id_asignacion,a.id_empleado]);
      if(!ev.length)throw errorProgramacion(409,'Adjunta primero una evidencia de capacitación.');
    }
    if(d.estado==='no_completada'&&!texto(d.observaciones))throw errorProgramacion(400,'Explica el motivo de no completar la capacitación.');
    await conn.query('UPDATE capacitacion_asignaciones SET estado=?,asistencia=?,calificacion=?,resultado=?,observaciones=?,fecha_finalizacion=NOW() WHERE id_asignacion=?',[d.estado,d.asistencia,nota,resultado,texto(d.observaciones)||a.observaciones,a.id_asignacion]);
    if(a.id_necesidad&&d.estado==='completada')await conn.query("UPDATE capacitacion_necesidades SET estado='atendida' WHERE id_necesidad=? AND id_empleado=? AND id_admin_padre=?",[a.id_necesidad,a.id_empleado,p.id_admin_padre]);
    await conn.commit();return res.json({success:true,message:'Resultado individual registrado.',calificacion:nota,resultado,estado:d.estado});
  }catch(error){if(conn)await conn.rollback();return responderErrorProgramacion(res,error);}finally{if(conn)conn.release();}
}

export async function listarEvidenciasAsignacion(req,res){
  try{
    const contexto=await validarUsuario(req,res);if(!contexto)return;
    const a=await buscarAsignacionAsistencia(pool,req.params.id,contexto);
    const [evidencias]=await pool.query('SELECT id_evidencia,id_asignacion,tipo,titulo,descripcion,nombre_original,mime_type,fecha_evidencia,creado_en FROM capacitacion_evidencias WHERE id_asignacion=? AND id_empleado=? ORDER BY id_evidencia DESC',[a.id_asignacion,a.id_empleado]);
    return res.json({success:true,evidencias});
  }catch(error){return responderErrorProgramacion(res,error);}
}
