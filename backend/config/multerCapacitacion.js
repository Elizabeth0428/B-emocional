
// ==================================================
// backend/config/multerCapacitacion.js
// ==================================================

import multer from "multer";
import path from "path";
import fs from "fs";
import crypto from "crypto";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ==================================================
// CARPETA PRIVADA DE EVIDENCIAS
// ==================================================

// No guardar dentro de /uploads porque es público.

export const evidenciasCapacitacionPath = path.join(
  __dirname,
  "../storage/evidencias-capacitacion"
);

// Crear carpeta automáticamente si no existe.

if (!fs.existsSync(evidenciasCapacitacionPath)) {
  fs.mkdirSync(evidenciasCapacitacionPath, {
    recursive: true
  });
}

// ==================================================
// FORMATOS PERMITIDOS
// ==================================================

const formatosPermitidos = new Map([

  [
    ".pdf",
    ["application/pdf"]
  ],

  [
    ".jpg",
    ["image/jpeg"]
  ],

  [
    ".jpeg",
    ["image/jpeg"]
  ],

  [
    ".png",
    ["image/png"]
  ],

  [
    ".doc",
    ["application/msword"]
  ],

  [
    ".docx",
    [
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    ]
  ],

  [
    ".xls",
    ["application/vnd.ms-excel"]
  ],

  [
    ".xlsx",
    [
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    ]
  ]

]);

// ==================================================
// CONFIGURACIÓN DE ALMACENAMIENTO
// ==================================================

const storage = multer.diskStorage({

  destination: (_req, _file, cb) => {

    cb(null, evidenciasCapacitacionPath);

  },

  filename: (_req, file, cb) => {

    const extension = path
      .extname(file.originalname)
      .toLowerCase();

    const nombreSeguro =
      `cap-${Date.now()}-${crypto
        .randomBytes(16)
        .toString("hex")}${extension}`;

    cb(null, nombreSeguro);

  }

});

// ==================================================
// VALIDAR TIPO DE ARCHIVO
// ==================================================

const fileFilter = (_req, file, cb) => {

  const extension = path
    .extname(file.originalname)
    .toLowerCase();

  const mimeType = String(
    file.mimetype || ""
  ).toLowerCase();

  const tiposPermitidos =
    formatosPermitidos.get(extension);

  if (
    !tiposPermitidos ||
    !tiposPermitidos.includes(mimeType)
  ) {

    const error = new Error(
      "Tipo de archivo no permitido. " +
      "Solo PDF, JPG, JPEG, PNG, DOC, DOCX, XLS y XLSX."
    );

    error.code = "TIPO_ARCHIVO_NO_PERMITIDO";
    error.status = 415;

    return cb(error);

  }

  cb(null, true);

};

// ==================================================
// CONFIGURACIÓN MULTER
// ==================================================

export const uploadEvidenciaCapacitacion = multer({

  storage,

  limits: {

    // Máximo 10 MB por archivo.
    fileSize: 10 * 1024 * 1024,

    // Una evidencia por solicitud.
    files: 1,

    // Limitar campos adicionales.
    fields: 10,

    fieldSize: 64 * 1024,

    parts: 11

  },

  fileFilter

});
