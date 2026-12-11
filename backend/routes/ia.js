// ==================================================
// backend/routes/ia.js
// ==================================================

import express
from "express";

import {
  verifyToken,
  verificarSuscripcionOrganizacion
} from "../middlewares/authMiddleware.js";

import {
  generarAnalisisIA,
  generarAnalisisSesion
} from "../controllers/iaController.js";


const router =
  express.Router();


// ==================================================
// TEST IA
//
// GET
// /api/ia/test
//
// Ruta pública únicamente para comprobar
// que el módulo de IA está cargado.
// ==================================================

router.get(
  "/test",
  (
    req,
    res
  ) => {

    return res.json({

      ok:
        true,

      mensaje:
        "Ruta IA funcionando"

    });

  }
);


// ==================================================
// ANALIZAR DATOS CON IA
//
// POST
// /api/ia/analizar
//
// Requiere:
//
// - Token válido
// - Usuario autenticado
// - Suscripción válida
//
// Esto permite que req.user contenga:
//
// id_usuario
// id_organizacion
// rol
// area
// tipo_admin
// etc.
// ==================================================

router.post(
  "/analizar",

  verifyToken,

  verificarSuscripcionOrganizacion,

  generarAnalisisIA
);


// ==================================================
// PREANÁLISIS DE SESIÓN
//
// POST
// /api/ia/analisis-sesion
//
// Requiere:
//
// - Token válido
// - Usuario autenticado
// - Suscripción válida
//
// El controlador utilizará req.user para
// registrar correctamente el consumo IA.
//
// consumo_ia:
//
// id_usuario
// id_organizacion
// modulo = clinica
// operacion = preanalisis_sesion
// ==================================================

router.post(
  "/analisis-sesion",

  verifyToken,

  verificarSuscripcionOrganizacion,

  generarAnalisisSesion
);


export default router;