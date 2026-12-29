// ==================================================
// backend/routes/almacenamiento.js
// ==================================================

import express from "express";

import {
  verifyToken
} from "../middlewares/authMiddleware.js";

import {
  obtenerResumenAlmacenamientoUsuario,
  obtenerPaquetesAlmacenamientoUsuario,
  listarAmpliacionesUsuario,
  contratarAlmacenamientoUsuario,
  cancelarRenovacionAlmacenamientoUsuario
} from "../controllers/almacenamientoController.js";

const router = express.Router();

// ==================================================
// RESUMEN DE ALMACENAMIENTO
//
// GET /api/almacenamiento/resumen
// ==================================================

router.get(
  "/resumen",
  verifyToken,
  obtenerResumenAlmacenamientoUsuario
);

// ==================================================
// PAQUETES DISPONIBLES
//
// GET /api/almacenamiento/paquetes
// ==================================================

router.get(
  "/paquetes",
  verifyToken,
  obtenerPaquetesAlmacenamientoUsuario
);

// ==================================================
// HISTORIAL DE AMPLIACIONES
//
// GET /api/almacenamiento/ampliaciones
// ==================================================

router.get(
  "/ampliaciones",
  verifyToken,
  listarAmpliacionesUsuario
);

// ==================================================
// CONTRATAR ALMACENAMIENTO MENSUAL
//
// POST /api/almacenamiento/comprar
//
// BODY:
// {
//   "paquete": "ALM_5GB"
// }
//
// Crea una ampliación pendiente.
// Genera una suscripción en Mercado Pago.
// Devuelve el enlace de contratación.
//
// NO activa almacenamiento.
// ==================================================

router.post(
  "/comprar",
  verifyToken,
  contratarAlmacenamientoUsuario
);

// ==================================================
// CANCELAR RENOVACIÓN AUTOMÁTICA
//
// POST /api/almacenamiento/ampliaciones/:id/cancelar
//
// Detiene los cobros futuros.
// Conserva el periodo pagado.
// NO elimina archivos.
// ==================================================

router.post(
  "/ampliaciones/:id/cancelar",
  verifyToken,
  cancelarRenovacionAlmacenamientoUsuario
);

// ==================================================
// EXPORTAR RUTAS
// ==================================================

export default router;