// ==================================================
// backend/config/recargasIA.js
// ==================================================
//
// PAQUETES COMERCIALES DE RECARGA IA
//
// IMPORTANTE:
//
// - El frontend NO decide precios.
// - El backend valida qué paquete corresponde
//   a cada tipo de cuenta.
// - Educativo queda pendiente por ahora.
// ==================================================


// ==================================================
// OBTENER PAQUETES DISPONIBLES
// ==================================================

export function obtenerPaquetesRecargaIA({

  tipoOrganizacion = null,

  perfilIndependiente = null

} = {}) {

  const tipo =
    String(
      tipoOrganizacion ||
      ""
    )
      .trim()
      .toLowerCase();


  const perfil =
    String(
      perfilIndependiente ||
      ""
    )
      .trim()
      .toLowerCase();


  // ==================================================
  // INDEPENDIENTE CLÍNICA
  //
  // Plan mensual:
  // 200,000 tokens
  // ==================================================

  if (
    tipo === "independiente" &&
    perfil === "clinica"
  ) {

    return [

      {
        codigo:
          "IND_CLINICA_100K",

        nombre:
          "Básica",

        tokens:
          100000,

        precio_mxn:
          80,

        recomendada:
          false
      },


      {
        codigo:
          "IND_CLINICA_200K",

        nombre:
          "Recomendada",

        tokens:
          200000,

        precio_mxn:
          150,

        recomendada:
          true
      },


      {
        codigo:
          "IND_CLINICA_500K",

        nombre:
          "Más créditos",

        tokens:
          500000,

        precio_mxn:
          350,

        recomendada:
          false
      }

    ];

  }


  // ==================================================
  // INDEPENDIENTE RH
  //
  // RH utiliza más IA:
  //
  // - entrevistas
  // - transcripciones
  // - preanálisis
  // - reportes
  //
  // Plan mensual:
  // 400,000 tokens
  // ==================================================

  if (
    tipo === "independiente" &&
    perfil === "rh"
  ) {

    return [

      {
        codigo:
          "IND_RH_200K",

        nombre:
          "Básica",

        tokens:
          200000,

        precio_mxn:
          180,

        recomendada:
          false
      },


      {
        codigo:
          "IND_RH_400K",

        nombre:
          "Recomendada",

        tokens:
          400000,

        precio_mxn:
          320,

        recomendada:
          true
      },


      {
        codigo:
          "IND_RH_1M",

        nombre:
          "Más créditos",

        tokens:
          1000000,

        precio_mxn:
          700,

        recomendada:
          false
      }

    ];

  }


  // ==================================================
  // ORGANIZACIÓN CLÍNICA
  //
  // Plan:
  // 1,000,000 tokens totales
  //
  // Si son 5 licencias:
  // 200,000 tokens por licencia.
  //
  // Las recargas también se dividen
  // entre las licencias.
  // ==================================================

  if (
    tipo === "clinica"
  ) {

    return [

      {
        codigo:
          "ORG_CLINICA_500K",

        nombre:
          "Básica",

        tokens:
          500000,

        precio_mxn:
          350,

        recomendada:
          false
      },


      {
        codigo:
          "ORG_CLINICA_1M",

        nombre:
          "Recomendada",

        tokens:
          1000000,

        precio_mxn:
          650,

        recomendada:
          true
      },


      {
        codigo:
          "ORG_CLINICA_2M",

        nombre:
          "Más créditos",

        tokens:
          2000000,

        precio_mxn:
          1200,

        recomendada:
          false
      }

    ];

  }


  // ==================================================
  // ORGANIZACIÓN RH
  //
  // Plan:
  // 2,000,000 tokens totales
  //
  // Si son 5 licencias:
  // 400,000 por licencia.
  //
  // RH tiene paquetes mayores porque
  // utiliza más funciones IA.
  // ==================================================

  if (
    tipo === "rh"
  ) {

    return [

      {
        codigo:
          "ORG_RH_1M",

        nombre:
          "Básica",

        tokens:
          1000000,

        precio_mxn:
          700,

        recomendada:
          false
      },


      {
        codigo:
          "ORG_RH_2M",

        nombre:
          "Recomendada",

        tokens:
          2000000,

        precio_mxn:
          1300,

        recomendada:
          true
      },


      {
        codigo:
          "ORG_RH_5M",

        nombre:
          "Más créditos",

        tokens:
          5000000,

        precio_mxn:
          3000,

        recomendada:
          false
      }

    ];

  }


  // ==================================================
  // EDUCATIVO
  //
  // TODAVÍA NO DEFINIMOS:
  //
  // - consumo
  // - funciones IA
  // - paquetes
  //
  // Por ahora no se muestran recargas.
  // ==================================================

  return [];

}


// ==================================================
// BUSCAR PAQUETE POR CÓDIGO
//
// Esto evita que el usuario modifique desde
// el navegador:
//
// - cantidad de tokens
// - precio
//
// El backend vuelve a validar todo.
// ==================================================

export function buscarPaqueteRecargaIA({

  codigo,

  tipoOrganizacion,

  perfilIndependiente

}) {

  const codigoNormalizado =
    String(
      codigo ||
      ""
    )
      .trim()
      .toUpperCase();


  const paquetes =
    obtenerPaquetesRecargaIA({

      tipoOrganizacion,

      perfilIndependiente

    });


  const paquete =
    paquetes.find(
      item =>
        String(
          item.codigo ||
          ""
        )
          .trim()
          .toUpperCase() ===
        codigoNormalizado
    );


  return paquete ||
    null;

}