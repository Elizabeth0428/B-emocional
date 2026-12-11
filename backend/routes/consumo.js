// ==================================================
// backend/routes/consumo.js
// ==================================================

import express from "express";

import {
  verifyToken
} from "../middlewares/authMiddleware.js";

import {
  obtenerResumenConsumoUsuario,
  obtenerPaquetesRecargaUsuario,
  listarRecargasUsuario,
  crearPagoRecargaUsuario
} from "../controllers/consumoController.js";


const router =
  express.Router();


// ==================================================
// RESUMEN DEL PLAN / CONSUMO
//
// GET /api/consumo/resumen
// ==================================================

router.get(
  "/resumen",
  verifyToken,
  obtenerResumenConsumoUsuario
);


// ==================================================
// PAQUETES DE RECARGA DISPONIBLES
//
// GET /api/consumo/paquetes
// ==================================================

router.get(
  "/paquetes",
  verifyToken,
  obtenerPaquetesRecargaUsuario
);


// ==================================================
// LISTAR RECARGAS IA
//
// GET /api/consumo/recargas
// ==================================================

router.get(
  "/recargas",
  verifyToken,
  listarRecargasUsuario
);


// ==================================================
// COMPRAR RECARGA IA
//
// POST /api/consumo/recargas/comprar
//
// BODY:
//
// {
//   "paquete": "IND_RH_400K"
// }
//
// Esta ruta:
//
// 1. valida el paquete;
// 2. crea recarga pendiente;
// 3. crea Checkout Pro en Mercado Pago;
// 4. devuelve init_point;
// 5. todavía NO activa tokens.
// ==================================================

router.post(
  "/recargas/comprar",
  verifyToken,
  crearPagoRecargaUsuario
);


export default router;