import {
  openaiClient,
  geminiModel,
  IA_PROVIDER
} from "../config/ia.js";

import fs from "fs";

import {
  registrarConsumoIA
} from "./consumoService.js";


/* ==================================================
   NORMALIZAR TOKENS DE GEMINI
================================================== */

function obtenerTokensGemini(
  result
) {

  const usage =
    result?.response
      ?.usageMetadata ||
    {};


  const tokensEntrada =
    Number(
      usage.promptTokenCount ||
      0
    );


  const tokensSalida =
    Number(
      usage.candidatesTokenCount ||
      0
    );


  const tokensRazonamiento =
    Number(
      usage.thoughtsTokenCount ||
      0
    );


  const tokensTotal =
    Number(
      usage.totalTokenCount ||
      (
        tokensEntrada +
        tokensSalida +
        tokensRazonamiento
      )
    );


  return {
    tokens_entrada:
      tokensEntrada,

    tokens_salida:
      tokensSalida,

    tokens_razonamiento:
      tokensRazonamiento,

    tokens_total:
      tokensTotal
  };
}


/* ==================================================
   NORMALIZAR TOKENS DE OPENAI
================================================== */

function obtenerTokensOpenAI(
  response
) {

  const usage =
    response?.usage ||
    {};


  const tokensEntrada =
    Number(
      usage.prompt_tokens ||
      0
    );


  const tokensSalida =
    Number(
      usage.completion_tokens ||
      0
    );


  const tokensRazonamiento =
    Number(
      usage.completion_tokens_details
        ?.reasoning_tokens ||
      0
    );


  const tokensTotal =
    Number(
      usage.total_tokens ||
      (
        tokensEntrada +
        tokensSalida +
        tokensRazonamiento
      )
    );


  return {
    tokens_entrada:
      tokensEntrada,

    tokens_salida:
      tokensSalida,

    tokens_razonamiento:
      tokensRazonamiento,

    tokens_total:
      tokensTotal
  };
}


/* ==================================================
   MOSTRAR CONSUMO EN CONSOLA

   Sirve para comprobar en consola
   los tokens devueltos por Gemini/OpenAI.

   El mismo consumo también se guarda
   en la tabla consumo_ia.
================================================== */

function mostrarConsumoTokens({
  proveedor,
  modelo,
  tokens_entrada,
  tokens_salida,
  tokens_razonamiento,
  tokens_total
}) {

  console.log(
    "📊 CONSUMO IA:",
    {
      proveedor,
      modelo,

      tokens_entrada:
        Number(
          tokens_entrada ||
          0
        ),

      tokens_salida:
        Number(
          tokens_salida ||
          0
        ),

      tokens_razonamiento:
        Number(
          tokens_razonamiento ||
          0
        ),

      tokens_total:
        Number(
          tokens_total ||
          0
        )
    }
  );
}


/* ==================================================
   GUARDAR CONSUMO EN MYSQL

   El contexto es opcional para no romper
   llamadas existentes.

   Puede recibir:
   - idOrganizacion
   - idUsuario
   - modulo
   - operacion
================================================== */

async function guardarConsumoIA({
  contexto = {},
  proveedor,
  modelo,
  tokens
}) {

  const {
    idOrganizacion = null,
    idUsuario = null,
    modulo = "ia",
    operacion = "generar_reporte"
  } = contexto || {};


  await registrarConsumoIA({
    idOrganizacion,
    idUsuario,

    proveedor,
    modelo,

    modulo,
    operacion,

    tokensEntrada:
      tokens?.tokens_entrada ||
      0,

    tokensSalida:
      tokens?.tokens_salida ||
      0,

    tokensRazonamiento:
      tokens?.tokens_razonamiento ||
      0,

    tokensTotal:
      tokens?.tokens_total ||
      0,

    exitoso:
      true
  });
}


/* ==================================================
   TRANSCRIBIR AUDIO O VIDEO CON GEMINI
================================================== */

export async function transcribirMultimedia(
  rutaArchivo,
  mimeType = "audio/webm",
  contexto = {}
) {

  if (!geminiModel) {

    throw new Error(
      "Gemini no está configurado para realizar transcripciones."
    );

  }


  if (!fs.existsSync(rutaArchivo)) {

    throw new Error(
      `No se encontró el archivo multimedia: ${rutaArchivo}`
    );

  }


  const archivoBuffer =
    fs.readFileSync(
      rutaArchivo
    );


  const archivoBase64 =
    archivoBuffer.toString(
      "base64"
    );


  const prompt = `
Transcribe fielmente el contenido hablado de esta grabación
de una sesión psicológica en español.

REGLAS:

- Transcribe únicamente lo que realmente se escucha.
- Puede haber más de una persona hablando.
- No inventes quién habla si no puede distinguirse.
- No resumas.
- No interpretes clínicamente.
- No agregues diagnósticos.
- No inventes palabras.
- Si una parte no puede entenderse, escribe [inaudible].
- Devuelve únicamente la transcripción.
`;


  const maxIntentos =
    3;


  for (
    let intento = 1;
    intento <= maxIntentos;
    intento++
  ) {

    try {

      console.log(
        `🎙️ Transcribiendo multimedia con Gemini. Intento ${intento}/${maxIntentos}`
      );


      console.log(
        "📦 MIME enviado a Gemini:",
        mimeType
      );


      const result =
        await geminiModel.generateContent([
          {
            text:
              prompt
          },
          {
            inlineData: {
              mimeType,

              data:
                archivoBase64
            }
          }
        ]);


      const texto =
        result.response
          .text()
          ?.trim() ||
        "";


      if (!texto) {

        throw new Error(
          "Gemini no devolvió texto de transcripción."
        );

      }


      const tokens =
        obtenerTokensGemini(
          result
        );


      mostrarConsumoTokens({
        proveedor:
          "gemini",

        modelo:
          "gemini-2.5-flash",

        ...tokens
      });


      await guardarConsumoIA({
        contexto: {
          ...contexto,
          modulo:
            contexto?.modulo ||
            "multimedia",
          operacion:
            contexto?.operacion ||
            "transcribir_multimedia"
        },

        proveedor:
          "gemini",

        modelo:
          "gemini-2.5-flash",

        tokens
      });


      console.log(
        "✅ Grabación transcrita con Gemini. Caracteres:",
        texto.length
      );


      return {
        texto,

        proveedor:
          "gemini",

        modelo:
          "gemini-2.5-flash",

        ...tokens
      };


    } catch (error) {

      console.error(
        `❌ Intento ${intento} falló:`,
        error.message
      );


      const mensaje =
        String(
          error?.message ||
          ""
        ).toLowerCase();


      const errorTemporal =
        mensaje.includes("503") ||
        mensaje.includes("overloaded") ||
        mensaje.includes("temporary") ||
        mensaje.includes("try again later") ||
        mensaje.includes("unavailable");


      if (
        !errorTemporal ||
        intento === maxIntentos
      ) {

        throw error;

      }


      const espera =
        intento *
        3000;


      console.log(
        `⏳ Gemini temporalmente ocupado. Reintentando en ${espera / 1000}s...`
      );


      await new Promise(
        resolve =>
          setTimeout(
            resolve,
            espera
          )
      );

    }

  }

}


/* ==================================================
   COMPATIBILIDAD CON AUDIO EXISTENTE
================================================== */

export async function transcribirAudio(
  rutaArchivo,
  contexto = {}
) {

  return transcribirMultimedia(
    rutaArchivo,
    "audio/webm",
    contexto
  );

}


/* ==================================================
   GENERAR REPORTE IA CON METADATOS

   Devuelve:

   - texto
   - proveedor
   - modelo
   - tokens_entrada
   - tokens_salida
   - tokens_razonamiento
   - tokens_total

   También conserva el fallback
   Gemini -> OpenAI
   o
   OpenAI -> Gemini
================================================== */

export async function generarReporteIAConMeta(
  prompt,
  maxTokens = 1000,
  systemPrompt = null,
  contexto = {}
) {

  const sistema =
    systemPrompt ||
    `Eres un asistente profesional que analiza
información proporcionada por especialistas.

Utiliza únicamente los datos disponibles.
No inventes información.
Distingue hechos registrados de inferencias.
No sustituyes el criterio del profesional.`;


  /* ==================================================
     GEMINI PRIMARIO
  ================================================== */

  if (
    IA_PROVIDER === "gemini" &&
    geminiModel
  ) {

    console.log(
      "🤖 Usando Gemini para generar reporte..."
    );


    try {

      const promptFinal = `
INSTRUCCIONES DEL SISTEMA:

${sistema}

SOLICITUD:

${prompt}
`;


      const result =
        await geminiModel.generateContent(
          promptFinal
        );


      const texto =
        result.response
          .text()
          ?.trim() ||
        "";


      if (!texto) {

        throw new Error(
          "Gemini no devolvió contenido."
        );

      }


      const tokens =
        obtenerTokensGemini(
          result
        );


      mostrarConsumoTokens({
        proveedor:
          "gemini",

        modelo:
          "gemini-2.5-flash",

        ...tokens
      });


      await guardarConsumoIA({
        contexto: {
          ...contexto,
          modulo:
            contexto?.modulo ||
            "ia",
          operacion:
            contexto?.operacion ||
            "generar_reporte"
        },

        proveedor:
          "gemini",

        modelo:
          "gemini-2.5-flash",

        tokens
      });


      return {
        texto,

        proveedor:
          "gemini",

        modelo:
          "gemini-2.5-flash",

        ...tokens
      };


    } catch (err) {

      console.error(
        "❌ Error con Gemini:",
        err.message
      );


      if (!openaiClient) {

        throw err;

      }


      /* ==============================================
         FALLBACK A OPENAI
      ============================================== */

      console.log(
        "🔄 Cambiando a OpenAI como respaldo..."
      );


      const response =
        await openaiClient
          .chat
          .completions
          .create({

            model:
              "gpt-4o-mini",

            messages: [
              {
                role:
                  "system",

                content:
                  sistema
              },
              {
                role:
                  "user",

                content:
                  prompt
              }
            ],

            max_tokens:
              maxTokens

          });


      const texto =
        response
          .choices?.[0]
          ?.message?.content
          ?.trim() ||
        "";


      if (!texto) {

        throw new Error(
          "OpenAI no devolvió contenido."
        );

      }


      const tokens =
        obtenerTokensOpenAI(
          response
        );


      mostrarConsumoTokens({
        proveedor:
          "openai-fallback",

        modelo:
          "gpt-4o-mini",

        ...tokens
      });


      await guardarConsumoIA({
        contexto: {
          ...contexto,
          modulo:
            contexto?.modulo ||
            "ia",
          operacion:
            contexto?.operacion ||
            "generar_reporte"
        },

        proveedor:
          "openai-fallback",

        modelo:
          "gpt-4o-mini",

        tokens
      });


      return {
        texto,

        proveedor:
          "openai-fallback",

        modelo:
          "gpt-4o-mini",

        ...tokens
      };

    }

  }


  /* ==================================================
     OPENAI PRIMARIO
  ================================================== */

  if (
    IA_PROVIDER === "openai" &&
    openaiClient
  ) {

    console.log(
      "🤖 Usando OpenAI para generar reporte..."
    );


    const response =
      await openaiClient
        .chat
        .completions
        .create({

          model:
            "gpt-4o-mini",

          messages: [
            {
              role:
                "system",

              content:
                sistema
            },
            {
              role:
                "user",

              content:
                prompt
            }
          ],

          max_tokens:
            maxTokens

        });


    const texto =
      response
        .choices?.[0]
        ?.message?.content
        ?.trim() ||
      "";


    if (!texto) {

      throw new Error(
        "OpenAI no devolvió contenido."
      );

    }


    const tokens =
      obtenerTokensOpenAI(
        response
      );


    mostrarConsumoTokens({
      proveedor:
        "openai",

      modelo:
        "gpt-4o-mini",

      ...tokens
    });


    await guardarConsumoIA({
      contexto: {
        ...contexto,
        modulo:
          contexto?.modulo ||
          "ia",
        operacion:
          contexto?.operacion ||
          "generar_reporte"
      },

      proveedor:
        "openai",

      modelo:
        "gpt-4o-mini",

      tokens
    });


    return {
      texto,

      proveedor:
        "openai",

      modelo:
        "gpt-4o-mini",

      ...tokens
    };

  }


  /* ==================================================
     OPENAI DISPONIBLE COMO OPCIÓN SECUNDARIA

     Esto conserva compatibilidad si IA_PROVIDER
     llega con algún valor inesperado.
  ================================================== */

  if (
    openaiClient &&
    !geminiModel
  ) {

    console.log(
      "🔄 Gemini no disponible. Usando OpenAI..."
    );


    const response =
      await openaiClient
        .chat
        .completions
        .create({

          model:
            "gpt-4o-mini",

          messages: [
            {
              role:
                "system",

              content:
                sistema
            },
            {
              role:
                "user",

              content:
                prompt
            }
          ],

          max_tokens:
            maxTokens

        });


    const texto =
      response
        .choices?.[0]
        ?.message?.content
        ?.trim() ||
      "";


    if (!texto) {

      throw new Error(
        "OpenAI no devolvió contenido."
      );

    }


    const tokens =
      obtenerTokensOpenAI(
        response
      );


    mostrarConsumoTokens({
      proveedor:
        "openai-fallback",

      modelo:
        "gpt-4o-mini",

      ...tokens
    });


    await guardarConsumoIA({
      contexto: {
        ...contexto,
        modulo:
          contexto?.modulo ||
          "ia",
        operacion:
          contexto?.operacion ||
          "generar_reporte"
      },

      proveedor:
        "openai-fallback",

      modelo:
        "gpt-4o-mini",

      tokens
    });


    return {
      texto,

      proveedor:
        "openai-fallback",

      modelo:
        "gpt-4o-mini",

      ...tokens
    };

  }


  /* ==================================================
     GEMINI COMO RESPALDO
  ================================================== */

  if (geminiModel) {

    console.log(
      "🔄 OpenAI no disponible o proveedor no válido. Usando Gemini..."
    );


    const promptFinal = `
INSTRUCCIONES DEL SISTEMA:

${sistema}

SOLICITUD:

${prompt}
`;


    const result =
      await geminiModel.generateContent(
        promptFinal
      );


    const texto =
      result.response
        .text()
        ?.trim() ||
      "";


    if (!texto) {

      throw new Error(
        "Gemini no devolvió contenido."
      );

    }


    const tokens =
      obtenerTokensGemini(
        result
      );


    mostrarConsumoTokens({
      proveedor:
        "gemini-fallback",

      modelo:
        "gemini-2.5-flash",

      ...tokens
    });


    await guardarConsumoIA({
      contexto: {
        ...contexto,
        modulo:
          contexto?.modulo ||
          "ia",
        operacion:
          contexto?.operacion ||
          "generar_reporte"
      },

      proveedor:
        "gemini-fallback",

      modelo:
        "gemini-2.5-flash",

      tokens
    });


    return {
      texto,

      proveedor:
        "gemini-fallback",

      modelo:
        "gemini-2.5-flash",

      ...tokens
    };

  }


  throw new Error(
    "No existe proveedor IA disponible"
  );

}


/* ==================================================
   GENERAR REPORTE IA
   COMPATIBILIDAD CON CLÍNICA

   IMPORTANTE:

   Esta función continúa devolviendo STRING.

   Por eso NO rompe:
   - iaController.js
   - módulo clínico
   - llamadas existentes

   El conteo de tokens ocurre internamente
   en generarReporteIAConMeta().
================================================== */

export async function generarReporteIA(
  prompt,
  maxTokens = 1000,
  systemPrompt = null,
  contexto = {}
) {

  try {

    const resultado =
      await generarReporteIAConMeta(
        prompt,
        maxTokens,
        systemPrompt,
        contexto
      );


    return resultado.texto;


  } catch (error) {

    console.error(
      "❌ Error al generar reporte IA:",
      error
    );


    throw error;

  }

}


/* ==================================================
   ANALIZAR DATOS DE PACIENTE
================================================== */

export async function analyzeWithIA(
  paciente,
  pruebas,
  emociones,
  reporte,
  contexto = {}
) {

  const prompt = `
Eres un asistente para psicólogos.

Analiza los siguientes datos clínicos.

Paciente:
${paciente?.nombre || "Desconocido"}

Emociones detectadas:
${
  Array.isArray(emociones)
    ? emociones.join(", ")
    : "No detectadas"
}

Pruebas:
${JSON.stringify(
  pruebas || [],
  null,
  2
)}

Reporte preliminar:
${reporte || "Sin reporte"}

Genera observaciones adicionales:

- claras
- humanas
- fáciles de entender
- no dar diagnóstico definitivo
`;


  return await generarReporteIA(
    prompt,
    1000,
    `Eres un asistente clínico profesional
que ayuda a psicólogos.

No realices diagnósticos definitivos.
No inventes información.
Utiliza únicamente los datos proporcionados.`,
    {
      ...contexto,
      modulo:
        contexto?.modulo ||
        "clinica",
      operacion:
        contexto?.operacion ||
        "analizar_paciente"
    }
  );

}