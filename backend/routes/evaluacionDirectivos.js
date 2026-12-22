// ==================================================
// backend/routes/evaluacionDirectivos.js
// ==================================================

import express from "express";

import {
  verifyToken
} from "../middlewares/authMiddleware.js";

import {

  listarEvaluacionesDirectivos,

  obtenerEvaluacionDirectivo,

  crearEvaluacionDirectivo,

  generarNecesidadesEvaluacion

} from "../controllers/evaluacionDirectivosController.js";


const router =
  express.Router();


// ==================================================
// LISTAR EVALUACIONES
//
// GET /api/evaluacion-directivos
// ==================================================

router.get(
  "/",
  verifyToken,
  listarEvaluacionesDirectivos
);


// ==================================================
// OBTENER UNA EVALUACIÓN
//
// GET /api/evaluacion-directivos/:id
// ==================================================

router.get(
  "/:id",
  verifyToken,
  obtenerEvaluacionDirectivo
);


// ==================================================
// CREAR EVALUACIÓN
//
// POST /api/evaluacion-directivos
// ==================================================

router.post(
  "/",
  verifyToken,
  crearEvaluacionDirectivo
);


// ==================================================
// GENERAR NECESIDADES DE CAPACITACIÓN
//
// POST
// /api/evaluacion-directivos/:id/generar-necesidades
// ==================================================

router.post(
  "/:id/generar-necesidades",
  verifyToken,
  generarNecesidadesEvaluacion
);


export default router;