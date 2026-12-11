// ==================================================
// src/views/public/RecargaIAResultado.jsx
// ==================================================

import React from "react";

import {
  useNavigate,
  useSearchParams
} from "react-router-dom";


// ==================================================
// VISTA RESULTADO RECARGA IA
// ==================================================

export default function RecargaIAResultado() {

  const navigate =
    useNavigate();


  const [
    searchParams
  ] =
    useSearchParams();


  const estado =
    String(
      searchParams.get(
        "estado"
      ) ||
      ""
    )
      .trim()
      .toLowerCase();


  // ==================================================
  // CONFIGURACIÓN SEGÚN ESTADO
  // ==================================================

  let titulo =
    "Procesando tu recarga";


  let mensaje =
    "Estamos verificando el estado de tu pago.";


  let icono =
    "⏳";


  let tipo =
    "pending";


  if (
    estado ===
    "aprobado"
  ) {

    titulo =
      "Pago recibido";

    mensaje =
      "Mercado Pago recibió tu pago. Tus tokens se acreditarán automáticamente cuando el pago sea confirmado por nuestro sistema.";

    icono =
      "✅";

    tipo =
      "success";

  } else if (
    estado ===
      "pendiente"
  ) {

    titulo =
      "Pago pendiente";

    mensaje =
      "Tu pago todavía está pendiente de confirmación. Los tokens se agregarán automáticamente cuando Mercado Pago apruebe la operación.";

    icono =
      "⏳";

    tipo =
      "pending";

  } else if (
    estado ===
      "fallido"
  ) {

    titulo =
      "Pago no completado";

    mensaje =
      "La recarga no pudo completarse. No se agregaron tokens a tu cuenta y puedes volver a intentarlo.";

    icono =
      "❌";

    tipo =
      "error";

  }


  // ==================================================
  // VOLVER AL DASHBOARD
  // ==================================================

  const volverDashboard =
    () => {

      navigate(
        "/sistema",
        {
          replace:
            true
        }
      );

    };


  // ==================================================
  // VOLVER A INICIO
  // ==================================================

  const volverInicio =
    () => {

      navigate(
        "/",
        {
          replace:
            true
        }
      );

    };


  return (

    <div
      style={
        page
      }
    >

      <div
        style={
          card
        }
      >

        <div
          style={{
            ...iconCircle,
            ...(tipo ===
            "success"

              ? iconSuccess

              : tipo ===
                "error"

                ? iconError

                : iconPending)
          }}
        >

          {icono}

        </div>


        <div
          style={
            brand
          }
        >

          MirrorSoul

        </div>


        <h1
          style={
            title
          }
        >

          {titulo}

        </h1>


        <p
          style={
            description
          }
        >

          {mensaje}

        </p>


        {tipo ===
        "success" && (

          <div
            style={
              infoBox
            }
          >

            <div
              style={
                infoTitle
              }
            >

              🤖 Recarga de Inteligencia Artificial

            </div>


            <p
              style={
                infoText
              }
            >

              La recarga queda vinculada a tu cuenta.
              No necesitas realizar ninguna acción adicional.

            </p>


            <p
              style={
                infoText
              }
            >

              Si Mercado Pago ya confirmó el pago,
              los tokens aparecerán en tu Dashboard.

            </p>

          </div>

        )}


        {tipo ===
        "pending" && (

          <div
            style={
              warningBox
            }
          >

            <strong>
              Tu saldo todavía no cambia.
            </strong>

            <div
              style={
                warningText
              }
            >

              Esto evita acreditar tokens antes
              de que Mercado Pago confirme el pago.

            </div>

          </div>

        )}


        {tipo ===
        "error" && (

          <div
            style={
              errorBox
            }
          >

            <strong>
              No se realizó ningún cargo de tokens.
            </strong>

            <div
              style={
                warningText
              }
            >

              Puedes regresar al Dashboard
              y volver a seleccionar un paquete.

            </div>

          </div>

        )}


        <button
          type="button"
          style={
            primaryButton
          }
          onClick={
            volverDashboard
          }
        >

          ← Volver a mi Dashboard

        </button>


        <button
          type="button"
          style={
            secondaryButton
          }
          onClick={
            volverInicio
          }
        >

          Ir al inicio

        </button>


        <div
          style={
            footerText
          }
        >

          Los tokens de recarga solamente se
          acreditan después de la confirmación
          oficial de Mercado Pago.

        </div>

      </div>

    </div>

  );

}


// ==================================================
// ESTILOS
// ==================================================

const page = {

  minHeight:
    "100vh",

  display:
    "flex",

  alignItems:
    "center",

  justifyContent:
    "center",

  padding:
    24,

  boxSizing:
    "border-box",

  background:
    "linear-gradient(135deg, #f4f8ff 0%, #f8f5ff 100%)",

  fontFamily:
    "Arial, sans-serif"

};


const card = {

  width:
    "100%",

  maxWidth:
    520,

  background:
    "#ffffff",

  border:
    "1px solid #e0e7f0",

  borderRadius:
    24,

  boxShadow:
    "0 20px 60px rgba(31, 55, 90, 0.12)",

  padding:
    "36px 34px",

  boxSizing:
    "border-box",

  textAlign:
    "center"

};


const iconCircle = {

  width:
    82,

  height:
    82,

  borderRadius:
    "50%",

  display:
    "flex",

  alignItems:
    "center",

  justifyContent:
    "center",

  margin:
    "0 auto 18px",

  fontSize:
    36

};


const iconSuccess = {

  background:
    "#eaf8ef",

  border:
    "1px solid #b7e5c5"

};


const iconPending = {

  background:
    "#fff8e7",

  border:
    "1px solid #f4d98b"

};


const iconError = {

  background:
    "#fff0f0",

  border:
    "1px solid #f0bcbc"

};


const brand = {

  color:
    "#6d40d8",

  fontSize:
    14,

  fontWeight:
    900,

  textTransform:
    "uppercase",

  letterSpacing:
    "1px",

  marginBottom:
    9

};


const title = {

  margin:
    0,

  color:
    "#102a52",

  fontSize:
    28,

  fontWeight:
    900,

  lineHeight:
    1.2

};


const description = {

  color:
    "#607086",

  fontSize:
    15,

  lineHeight:
    1.65,

  margin:
    "16px 0 24px"

};


const infoBox = {

  textAlign:
    "left",

  background:
    "#f5f7ff",

  border:
    "1px solid #dce4ff",

  borderRadius:
    14,

  padding:
    16,

  marginBottom:
    22

};


const infoTitle = {

  color:
    "#18345d",

  fontSize:
    14,

  fontWeight:
    900,

  marginBottom:
    10

};


const infoText = {

  margin:
    "6px 0",

  color:
    "#55657b",

  fontSize:
    13,

  lineHeight:
    1.5

};


const warningBox = {

  textAlign:
    "left",

  background:
    "#fff9eb",

  border:
    "1px solid #f2d99d",

  color:
    "#6e5516",

  borderRadius:
    14,

  padding:
    16,

  marginBottom:
    22,

  fontSize:
    13

};


const errorBox = {

  textAlign:
    "left",

  background:
    "#fff1f1",

  border:
    "1px solid #efc0c0",

  color:
    "#922929",

  borderRadius:
    14,

  padding:
    16,

  marginBottom:
    22,

  fontSize:
    13

};


const warningText = {

  marginTop:
    7,

  lineHeight:
    1.5

};


const primaryButton = {

  width:
    "100%",

  border:
    "none",

  borderRadius:
    12,

  padding:
    "13px 18px",

  background:
    "linear-gradient(135deg, #7041dc, #985ee8)",

  color:
    "#ffffff",

  fontSize:
    14,

  fontWeight:
    900,

  cursor:
    "pointer",

  marginBottom:
    10

};


const secondaryButton = {

  width:
    "100%",

  border:
    "1px solid #d6deea",

  borderRadius:
    12,

  padding:
    "12px 18px",

  background:
    "#ffffff",

  color:
    "#304769",

  fontSize:
    13,

  fontWeight:
    800,

  cursor:
    "pointer"

};


const footerText = {

  marginTop:
    20,

  color:
    "#8995a7",

  fontSize:
    11,

  lineHeight:
    1.5

};