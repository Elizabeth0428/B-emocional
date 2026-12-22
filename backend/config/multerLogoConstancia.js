
// ==================================================
// backend/config/multerLogoConstancia.js
// ==================================================

import multer from "multer";
import path from "path";
import fs from "fs";
import crypto from "crypto";

import {
  fileURLToPath
} from "url";


// ==================================================
// CONFIGURACIÓN DE DIRECTORIOS
// ==================================================

const __filename =
  fileURLToPath(import.meta.url);

const __dirname =
  path.dirname(__filename);


// ==================================================
// DIRECTORIO PRIVADO DE LOGOTIPOS
// ==================================================

export const logosConstanciasPath =
  path.join(
    __dirname,
    "../storage/logos-constancias"
  );


// ==================================================
// CREAR DIRECTORIO SI NO EXISTE
// ==================================================

if (!fs.existsSync(logosConstanciasPath)) {

  fs.mkdirSync(
    logosConstanciasPath,
    {
      recursive: true
    }
  );

}


// ==================================================
// TAMAÑO MÁXIMO PERMITIDO
// ==================================================

export const MAX_LOGO_BYTES =
  2 * 1024 * 1024;


// ==================================================
// FORMATOS PERMITIDOS
// ==================================================

const formatosPermitidos = {

  ".png": [
    "image/png"
  ],

  ".jpg": [
    "image/jpeg"
  ],

  ".jpeg": [
    "image/jpeg"
  ]

};


// ==================================================
// GENERAR ERROR PERSONALIZADO
// ==================================================

function crearErrorArchivo(
  mensaje,
  codigo
) {

  const error =
    new Error(mensaje);

  error.code =
    codigo;

  return error;

}


// ==================================================
// GENERAR NOMBRE SEGURO
// ==================================================

export function generarNombreLogo(
  nombreOriginal
) {

  const extension =
    path.extname(
      nombreOriginal || ""
    ).toLowerCase();

  if (!formatosPermitidos[extension]) {

    throw crearErrorArchivo(
      "El formato del logotipo no está permitido.",
      "TIPO_ARCHIVO_NO_PERMITIDO"
    );

  }

  const extensionFinal =
    extension === ".jpeg"
      ? ".jpg"
      : extension;

  const identificador =
    crypto
      .randomBytes(16)
      .toString("hex");

  return (
    `logo-constancia-${identificador}` +
    extensionFinal
  );

}


// ==================================================
// FILTRO DE ARCHIVOS
// ==================================================

function validarTipoArchivo(
  req,
  file,
  cb
) {

  const extension =
    path.extname(
      file.originalname || ""
    ).toLowerCase();

  const mimeType =
    String(
      file.mimetype || ""
    ).toLowerCase();

  const formatos =
    formatosPermitidos[extension];

  if (
    !formatos ||
    !formatos.includes(mimeType)
  ) {

    return cb(

      crearErrorArchivo(

        "Solo se permiten logotipos en formato PNG o JPG.",

        "TIPO_ARCHIVO_NO_PERMITIDO"

      ),

      false

    );

  }

  return cb(null, true);

}


// ==================================================
// VALIDAR FIRMA BINARIA DEL ARCHIVO
//
// Comprueba que el contenido corresponda
// al formato declarado.
//
// No sustituye una decodificación completa
// de la imagen.
// ==================================================

export function validarContenidoLogo(
  buffer,
  mimeType
) {

  if (
    !Buffer.isBuffer(buffer) ||
    buffer.length === 0 ||
    buffer.length > MAX_LOGO_BYTES
  ) {

    return false;

  }


  // ================================================
  // VALIDAR PNG
  // ================================================

  if (mimeType === "image/png") {

    const firmaPNG = Buffer.from([
      0x89,
      0x50,
      0x4E,
      0x47,
      0x0D,
      0x0A,
      0x1A,
      0x0A
    ]);

    if (buffer.length < 33) {

      return false;

    }

    const firmaValida =
      buffer
        .subarray(0, 8)
        .equals(firmaPNG);

    if (!firmaValida) {

      return false;

    }

    const longitudIHDR =
      buffer.readUInt32BE(8);

    const tipoIHDR =
      buffer.toString(
        "ascii",
        12,
        16
      );

    if (
      longitudIHDR !== 13 ||
      tipoIHDR !== "IHDR"
    ) {

      return false;

    }

    const ancho =
      buffer.readUInt32BE(16);

    const alto =
      buffer.readUInt32BE(20);

    if (
      ancho <= 0 ||
      alto <= 0 ||
      ancho > 4096 ||
      alto > 4096 ||
      ancho * alto > 8000000
    ) {

      return false;

    }

    return true;

  }


  // ================================================
  // VALIDAR JPEG
  // ================================================

  if (mimeType === "image/jpeg") {

    if (buffer.length < 4) {

      return false;

    }

    const inicioValido =

      buffer[0] === 0xFF &&

      buffer[1] === 0xD8 &&

      buffer[2] === 0xFF;

    const finalValido =

      buffer[buffer.length - 2] === 0xFF &&

      buffer[buffer.length - 1] === 0xD9;

    return (
      inicioValido &&
      finalValido
    );

  }

  return false;

}


// ==================================================
// ALMACENAMIENTO TEMPORAL EN MEMORIA
//
// El archivo todavía no se guarda físicamente.
//
// El controlador verificará:
//
// - Usuario autenticado
// - Permisos
// - Organización
// - Contenido de la imagen
// - Espacio disponible
//
// Después se guardará en almacenamiento privado.
// ==================================================

const storage =
  multer.memoryStorage();


// ==================================================
// CONFIGURACIÓN DE MULTER
// ==================================================

export const uploadLogoConstancia =
  multer({

    storage,

    fileFilter:
      validarTipoArchivo,

    limits: {

      fileSize:
        MAX_LOGO_BYTES,

      files: 1,

      fields: 2,

      fieldSize: 4096,

      parts: 3

    }

  });
