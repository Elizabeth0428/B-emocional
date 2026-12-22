// ==================================================
// backend/routes/capacitacion.js
// MIRRORSOUL - MÓDULO DE CAPACITACIÓN RH
// ==================================================

import express from "express";

import {
  verifyToken
} from "../middlewares/authMiddleware.js";

// ==================================================
// MULTER PARA EVIDENCIAS DE CAPACITACIÓN
// ==================================================

import {
  uploadEvidenciaCapacitacion
} from "../config/multerCapacitacion.js";

// ==================================================
// MULTER PARA LOGOTIPOS DE CONSTANCIAS
// ==================================================

import {
  uploadLogoConstancia
} from "../config/multerLogoConstancia.js";

// ==================================================
// CONTROLADOR GENERAL DE CAPACITACIÓN
// ==================================================

import {

  listarNecesidades,
  obtenerNecesidad,
  crearNecesidad,
  actualizarNecesidad,

  listarCatalogo,
  crearCapacitacionCatalogo,
  actualizarCapacitacionCatalogo,

  crearProgramacion,
  listarProgramaciones,
  obtenerProgramacion,
  actualizarEstadoProgramacion,

  crearAsignacion,
  listarAsignaciones,
  actualizarAsignacion,

  crearEvaluacion,
  listarEvaluacionesAsignacion,

  listarAsistenciasProgramacion,
  listarAsistenciasAsignacion,
  registrarAsistencia,
  registrarAsistenciaGrupal,
  obtenerResumenAsistencia,

  registrarResultadoIndividual,

  obtenerResumenCapacitacion

} from "../controllers/capacitacionController.js";

// ==================================================
// CONTROLADOR DE EVIDENCIAS
// ==================================================

import {

  subirEvidenciaCapacitacion,
  listarEvidenciasCapacitacion,
  descargarEvidenciaCapacitacion,
  eliminarEvidenciaCapacitacion

} from "../controllers/capacitacionEvidenciasController.js";

// ==================================================
// CONTROLADOR DE CONSTANCIAS
// ==================================================

import {

  generarConstancia,
  obtenerConstancia,
  descargarConstancia,
  vistaPreviaConstancia

} from "../controllers/capacitacionConstanciasController.js";

// ==================================================
// CONTROLADOR DE CONFIGURACIÓN DE CONSTANCIAS
// ==================================================

import {

  obtenerConfiguracionConstancias,
  guardarConfiguracionConstancias,
  restablecerConfiguracionConstancias

} from "../controllers/capacitacionConstanciasConfigController.js";

// ==================================================
// CONTROLADOR DE LOGOTIPOS DE CONSTANCIAS
// ==================================================

import {

  subirLogoConstancia,
  obtenerLogoConstancia,
  visualizarLogoConstancia,
  eliminarLogoConstancia

} from "../controllers/capacitacionConstanciasLogoController.js";

// ==================================================
// CONTROLADOR DE VERIFICACIÓN PÚBLICA DE CONSTANCIAS
// ==================================================

import {

  verificarConstanciaPublica

} from "../controllers/capacitacionConstanciasVerificacionController.js";

// ==================================================
// CONTROLADOR DE REVOCACIÓN DE CONSTANCIAS
// ==================================================

import {

  obtenerEstadoConstancia,

  revocarConstancia

} from "../controllers/capacitacionConstanciasRevocacionController.js";

// ==================================================
// INICIALIZAR ROUTER
// ==================================================

const router = express.Router();

// ==================================================
// MIDDLEWARE DE CARGA DE EVIDENCIAS
// ==================================================

function procesarArchivoEvidencia(req, res, next) {

  uploadEvidenciaCapacitacion.single("archivo")(

    req,

    res,

    (error) => {

      if (!error) {

        return next();

      }

      console.error(
        "Error al cargar evidencia de capacitación:",
        error.message
      );

      // ============================================
      // ARCHIVO DEMASIADO GRANDE
      // ============================================

      if (error.code === "LIMIT_FILE_SIZE") {

        return res.status(413).json({

          success: false,

          message:
            "El archivo supera el tamaño máximo permitido de 10 MB."

        });

      }

      // ============================================
      // FORMATO NO PERMITIDO
      // ============================================

      if (
        error.code === "TIPO_ARCHIVO_NO_PERMITIDO"
      ) {

        return res.status(415).json({

          success: false,

          message: error.message

        });

      }

      // ============================================
      // ARCHIVO O CAMPO INCORRECTO
      // ============================================

      if (
        error.code === "LIMIT_UNEXPECTED_FILE"
      ) {

        return res.status(400).json({

          success: false,

          message:
            "Solo puedes enviar un archivo en el campo archivo."

        });

      }

      // ============================================
      // LÍMITES DE LA SOLICITUD
      // ============================================

      if (

        [
          "LIMIT_FILE_COUNT",
          "LIMIT_FIELD_COUNT",
          "LIMIT_FIELD_VALUE",
          "LIMIT_FIELD_KEY",
          "LIMIT_PART_COUNT"
        ].includes(error.code)

      ) {

        return res.status(400).json({

          success: false,

          message:
            "La solicitud supera los límites permitidos."

        });

      }

      // ============================================
      // OTROS ERRORES
      // ============================================

      return res.status(500).json({

        success: false,

        message:
          "No fue posible procesar el archivo de evidencia."

      });

    }

  );

}

// ==================================================
// MIDDLEWARE DE CARGA DE LOGOTIPOS
//
// Formatos permitidos:
// - PNG
// - JPG
// - JPEG
//
// Tamaño máximo: 2 MB.
// Campo multipart/form-data: logo
// ==================================================

function procesarArchivoLogoConstancia(
  req,
  res,
  next
) {

  if (!req.is("multipart/form-data")) {

    return res.status(415).json({

      success: false,

      message:
        "Debes enviar el logotipo mediante multipart/form-data."

    });

  }

  uploadLogoConstancia.single("logo")(

    req,

    res,

    (error) => {

      // ============================================
      // ARCHIVO RECIBIDO CORRECTAMENTE
      // ============================================

      if (!error) {

        if (!req.file) {

          return res.status(400).json({

            success: false,

            message:
              "Debes seleccionar un logotipo."

          });

        }

        return next();

      }

      console.error(

        "Error al cargar logotipo de constancia:",

        error.message

      );

      // ============================================
      // TAMAÑO MÁXIMO EXCEDIDO
      // ============================================

      if (
        error.code === "LIMIT_FILE_SIZE"
      ) {

        return res.status(413).json({

          success: false,

          message:
            "El logotipo supera el tamaño máximo permitido de 2 MB."

        });

      }

      // ============================================
      // FORMATO NO PERMITIDO
      // ============================================

      if (
        error.code === "TIPO_ARCHIVO_NO_PERMITIDO"
      ) {

        return res.status(415).json({

          success: false,

          message:
            "Solo se permiten logotipos en formato PNG o JPG."

        });

      }

      // ============================================
      // CAMPO O ARCHIVO INCORRECTO
      // ============================================

      if (
        error.code === "LIMIT_UNEXPECTED_FILE"
      ) {

        return res.status(400).json({

          success: false,

          message:
            "Solo puedes enviar un archivo en el campo logo."

        });

      }

      // ============================================
      // LÍMITES DE LA SOLICITUD
      // ============================================

      if (

        [

          "LIMIT_FILE_COUNT",

          "LIMIT_FIELD_COUNT",

          "LIMIT_FIELD_VALUE",

          "LIMIT_FIELD_KEY",

          "LIMIT_PART_COUNT"

        ].includes(error.code)

      ) {

        return res.status(400).json({

          success: false,

          message:
            "La solicitud supera los límites permitidos."

        });

      }

      // ============================================
      // SOLICITUD MULTIPART INCORRECTA
      // ============================================

      if (

        error.message === "Unexpected end of form" ||

        error.message === "Multipart: Boundary not found"

      ) {

        return res.status(400).json({

          success: false,

          message:
            "La solicitud de carga del logotipo está incompleta o no es válida."

        });

      }

      // ============================================
      // OTROS ERRORES
      // ============================================

      return res.status(500).json({

        success: false,

        message:
          "No fue posible procesar el logotipo."

      });

    }

  );

}

// ==================================================
// VERIFICACIÓN PÚBLICA DE CONSTANCIAS MEDIANTE QR
// ==================================================


router.get(

  "/constancias/verificar/:token",

  verificarConstanciaPublica

);

// ==================================================
// RESUMEN GENERAL
// ==================================================

router.get(

  "/resumen",

  verifyToken,

  obtenerResumenCapacitacion

);

// ==================================================
// NECESIDADES DE CAPACITACIÓN
// ==================================================

router.get(

  "/necesidades",

  verifyToken,

  listarNecesidades

);

router.get(

  "/necesidades/:id",

  verifyToken,

  obtenerNecesidad

);

router.post(

  "/necesidades",

  verifyToken,

  crearNecesidad

);

router.put(

  "/necesidades/:id",

  verifyToken,

  actualizarNecesidad

);

// ==================================================
// CATÁLOGO
//
// Cursos
// Talleres
// Dinámicas
// Coaching
// Mentoría
// Certificaciones
// ==================================================

router.get(

  "/catalogo",

  verifyToken,

  listarCatalogo

);

router.post(

  "/catalogo",

  verifyToken,

  crearCapacitacionCatalogo

);

router.put(

  "/catalogo/:id",

  verifyToken,

  actualizarCapacitacionCatalogo

);

// ==================================================
// PROGRAMACIONES INDIVIDUALES Y GRUPALES
// ==================================================

// ==================================================
// LISTAR PROGRAMACIONES
// ==================================================

router.get(

  "/programaciones",

  verifyToken,

  listarProgramaciones

);

// ==================================================
// CREAR PROGRAMACIÓN
// ==================================================

router.post(

  "/programaciones",

  verifyToken,

  crearProgramacion

);

// ==================================================
// OBTENER PROGRAMACIÓN Y PARTICIPANTES
// ==================================================

router.get(

  "/programaciones/:id",

  verifyToken,

  obtenerProgramacion

);

// ==================================================
// ACTUALIZAR ESTADO DE PROGRAMACIÓN
//
// Estados:
// - programada
// - en_curso
// - completada
// - cancelada
// ==================================================

router.put(

  "/programaciones/:id/estado",

  verifyToken,

  actualizarEstadoProgramacion

);

// ==================================================
// ASIGNACIONES INDIVIDUALES
// ==================================================

router.get(

  "/asignaciones",

  verifyToken,

  listarAsignaciones

);

router.post(

  "/asignaciones",

  verifyToken,

  crearAsignacion

);

router.put(

  "/asignaciones/:id",

  verifyToken,

  actualizarAsignacion

);

// ==================================================
// CONTROL DE ASISTENCIA
// ==================================================

// ==================================================
// LISTAR ASISTENCIAS DE UNA PROGRAMACIÓN
// ==================================================

router.get(

  "/programaciones/:id/asistencias",

  verifyToken,

  listarAsistenciasProgramacion

);

// ==================================================
// LISTAR ASISTENCIAS DE UNA ASIGNACIÓN
// ==================================================

router.get(

  "/asignaciones/:id/asistencias",

  verifyToken,

  listarAsistenciasAsignacion

);

// ==================================================
// REGISTRAR ASISTENCIA INDIVIDUAL
// ==================================================

router.post(

  "/asistencias",

  verifyToken,

  registrarAsistencia

);

// ==================================================
// REGISTRAR ASISTENCIA GRUPAL
// ==================================================

router.post(

  "/programaciones/:id/asistencias/grupal",

  verifyToken,

  registrarAsistenciaGrupal

);

// ==================================================
// OBTENER RESUMEN DE ASISTENCIA INDIVIDUAL
// ==================================================

router.get(

  "/asignaciones/:id/asistencias/resumen",

  verifyToken,

  obtenerResumenAsistencia

);

// ==================================================
// EVALUACIONES DE CAPACITACIÓN
// ==================================================

router.post(

  "/evaluaciones",

  verifyToken,

  crearEvaluacion

);

// ==================================================
// CONSULTAR EVALUACIONES DEL PARTICIPANTE
//
// GET /api/capacitacion/asignaciones/:id/evaluaciones
// ==================================================

router.get(

  "/asignaciones/:id/evaluaciones",

  verifyToken,

  listarEvaluacionesAsignacion

);

// ==================================================
// RESULTADO INDIVIDUAL DE CAPACITACIÓN
//
// PUT /api/capacitacion/asignaciones/:id/resultado
// ==================================================

router.put(

  "/asignaciones/:id/resultado",

  verifyToken,

  registrarResultadoIndividual

);

// ==================================================
// CONSULTAR EVIDENCIAS DEL PARTICIPANTE
//
// GET /api/capacitacion/asignaciones/:id/evidencias
// ==================================================

router.get(

  "/asignaciones/:id/evidencias",

  verifyToken,

  listarEvidenciasCapacitacion

);

// ==================================================
// SUBIR EVIDENCIA DEL PARTICIPANTE
// ==================================================

router.post(

  "/asignaciones/:id/evidencias",

  verifyToken,

  procesarArchivoEvidencia,

  subirEvidenciaCapacitacion

);

// ==================================================
// DESCARGAR EVIDENCIA
//
// GET /api/capacitacion/evidencias/:id/descargar
//
// El archivo se encuentra en almacenamiento privado.
// Requiere autenticación y permisos.
// ==================================================

router.get(

  "/evidencias/:id/descargar",

  verifyToken,

  descargarEvidenciaCapacitacion

);

// ==================================================
// ELIMINAR EVIDENCIA
//
// DELETE /api/capacitacion/evidencias/:id
//
// Elimina el registro de evidencia.
// Desactiva el registro de almacenamiento.
// Libera el espacio contabilizado.
// Elimina el archivo físico.
// ==================================================

router.delete(

  "/evidencias/:id",

  verifyToken,

  eliminarEvidenciaCapacitacion

);

// ==================================================
// CONSTANCIAS DE CAPACITACIÓN
// ==================================================

// ==================================================
// CONSULTAR CONSTANCIA DEL PARTICIPANTE
//
// GET /api/capacitacion/asignaciones/:id/constancia
// ==================================================

router.get(

  "/asignaciones/:id/constancia",

  verifyToken,

  obtenerConstancia

);

// ==================================================
// GENERAR CONSTANCIA DEL PARTICIPANTE
//
// POST /api/capacitacion/asignaciones/:id/constancia
// ==================================================

router.post(

  "/asignaciones/:id/constancia",

  verifyToken,

  generarConstancia

);

// ==================================================
// DESCARGAR CONSTANCIA
//
// GET /api/capacitacion/asignaciones/:id/constancia/descargar
// ==================================================

router.get(

  "/asignaciones/:id/constancia/descargar",

  verifyToken,

  descargarConstancia

);

// ==================================================
// CONSULTAR ESTADO PRIVADO DE LA CONSTANCIA
//
// GET /api/capacitacion/asignaciones/:id/constancia/estado
// ==================================================

router.get(

  "/asignaciones/:id/constancia/estado",

  verifyToken,

  obtenerEstadoConstancia

);

// ==================================================
// REVOCAR CONSTANCIA DE CAPACITACIÓN
// ==================================================

router.put(

  "/asignaciones/:id/constancia/revocar",

  verifyToken,

  revocarConstancia

);

// ==================================================
// CONFIGURACIÓN Y PERSONALIZACIÓN DE CONSTANCIAS
// ==================================================

// ==================================================
// CONSULTAR CONFIGURACIÓN DE CONSTANCIAS
//
// GET /api/capacitacion/constancias/configuracion
// ==================================================

router.get(

  "/constancias/configuracion",

  verifyToken,

  obtenerConfiguracionConstancias

);

// ==================================================
// GUARDAR CONFIGURACIÓN DE CONSTANCIAS
//
// PUT /api/capacitacion/constancias/configuracion
// ==================================================

router.put(

  "/constancias/configuracion",

  verifyToken,

  guardarConfiguracionConstancias

);

// ==================================================
// RESTABLECER CONFIGURACIÓN PREDETERMINADA
//
// POST /api/capacitacion/constancias/configuracion/restablecer
//
// No elimina las constancias emitidas.
// No elimina el logotipo.
// ==================================================

router.post(

  "/constancias/configuracion/restablecer",

  verifyToken,

  restablecerConfiguracionConstancias

);

// ==================================================
// CONSULTAR INFORMACIÓN DEL LOGOTIPO
//
// GET /api/capacitacion/constancias/configuracion/logo
// ==================================================

router.get(

  "/constancias/configuracion/logo",

  verifyToken,

  obtenerLogoConstancia

);

// ==================================================
// SUBIR O REEMPLAZAR LOGOTIPO
//
// POST /api/capacitacion/constancias/configuracion/logo
//
// Tamaño máximo: 2 MB.
// Campo multipart/form-data: logo.
// ==================================================

router.post(

  "/constancias/configuracion/logo",

  verifyToken,

  procesarArchivoLogoConstancia,

  subirLogoConstancia

);

// ==================================================
// VISUALIZAR IMAGEN DEL LOGOTIPO
//
// GET /api/capacitacion/constancias/configuracion/logo/imagen
//
// Requiere autenticación.
// Devuelve la imagen PNG optimizada.
// No expone la ruta física del servidor.
// ==================================================

router.get(

  "/constancias/configuracion/logo/imagen",

  verifyToken,

  visualizarLogoConstancia

);

// ==================================================
// ELIMINAR LOGOTIPO PERSONALIZADO
//
// DELETE /api/capacitacion/constancias/configuracion/logo
//
// No elimina la configuración de la organización.
// No modifica las constancias emitidas anteriormente.
// ==================================================

router.delete(

  "/constancias/configuracion/logo",

  verifyToken,

  eliminarLogoConstancia

);

// ==================================================
// VISTA PREVIA PDF DE CONSTANCIAS
//
// POST /api/capacitacion/constancias/configuracion/vista-previa
//
// Genera un documento de muestra.
// No genera un folio definitivo.
// No registra una nueva constancia.
// ==================================================

router.post(

  "/constancias/configuracion/vista-previa",

  verifyToken,

  vistaPreviaConstancia

);

// ==================================================
// EXPORTAR ROUTER
// ==================================================

export default router;