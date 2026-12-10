// Blue Mustache Team · chat del vigilante contra la API (/api/yo y /api/preguntar).
// Seguridad: el token vive solo en sessionStorage de esta pestaña; todo lo que viene del modelo
// se pinta con textContent (nunca innerHTML), así una respuesta no puede inyectar HTML ni scripts.
"use strict";

const API = "/api";
const CLAVE_TOKEN = "bmt_token";
const CLAVE_TEMA = "bmt_tema"; // preferencia visual, no es un dato sensible: va en localStorage
const TIEMPO_MAX_MS = 190000; // algo más que el proxy_read_timeout de Nginx (180 s)

const $ = (id) => document.getElementById(id);
let conversacionId = null;
let ocupado = false;

function leerToken() {
  try { return sessionStorage.getItem(CLAVE_TOKEN); } catch { return null; }
}
function guardarToken(t) {
  try { sessionStorage.setItem(CLAVE_TOKEN, t); } catch { /* sin storage: vale para esta carga */ }
}
function borrarToken() {
  try { sessionStorage.removeItem(CLAVE_TOKEN); } catch { /* nada */ }
}

// ------------------------------------------------------------------- tema
function aplicarTema(tema) {
  document.documentElement.dataset.tema = tema;
  const boton = $("tema");
  boton.textContent = tema === "oscuro" ? "Modo claro" : "Modo oscuro";
  boton.setAttribute("aria-pressed", String(tema === "claro"));
}
function temaInicial() {
  try {
    const guardado = localStorage.getItem(CLAVE_TEMA);
    if (guardado === "oscuro" || guardado === "claro") return guardado;
  } catch { /* sin storage */ }
  return "oscuro"; // la identidad visual es la oscura; el claro se elige con el botón y se recuerda
}
function cambiarTema() {
  const nuevo = document.documentElement.dataset.tema === "oscuro" ? "claro" : "oscuro";
  aplicarTema(nuevo);
  try { localStorage.setItem(CLAVE_TEMA, nuevo); } catch { /* sin storage */ }
}

function el(etiqueta, clase, texto) {
  const n = document.createElement(etiqueta);
  if (clase) n.className = clase;
  if (texto !== undefined) n.textContent = texto;
  return n;
}

async function llamar(ruta, token, opciones = {}) {
  const control = new AbortController();
  const temporizador = setTimeout(() => control.abort(), TIEMPO_MAX_MS);
  try {
    const r = await fetch(API + ruta, {
      ...opciones,
      signal: control.signal,
      cache: "no-store",
      credentials: "omit",
      headers: { ...(opciones.headers || {}), Authorization: "Bearer " + token },
    });
    let cuerpo = null;
    try { cuerpo = await r.json(); } catch { /* respuesta sin JSON (p. ej. 502 de Nginx) */ }
    return { estado: r.status, cuerpo };
  } catch (e) {
    return { estado: 0, cuerpo: null, abortado: e.name === "AbortError" };
  } finally {
    clearTimeout(temporizador);
  }
}

function mensajeDeError(r) {
  const detalle = r.cuerpo && typeof r.cuerpo.detail === "string" ? r.cuerpo.detail : "";
  switch (r.estado) {
    case 0: return r.abortado ? "La respuesta ha tardado demasiado. Prueba otra vez." : "No hay conexión con el servidor.";
    case 401: return "Tu token no es válido o ha sido revocado. Vuelve a entrar.";
    case 403: return detalle || "Tu rol no permite esta operación.";
    case 413: return "La pregunta es demasiado larga.";
    case 422: return "La pregunta tiene que tener entre 3 y 1000 caracteres.";
    case 429: return "Demasiadas peticiones seguidas. Espera unos segundos.";
    case 502: case 504: return "La API no responde ahora mismo (túnel o servicio caído).";
    case 503: return detalle || "El asistente está ocupado. Prueba en unos segundos.";
    default: return detalle || "Error inesperado (" + r.estado + ").";
  }
}

// ------------------------------------------------------------------ sesión
function mostrarAcceso(error) {
  $("chat").hidden = true;
  $("sesion").hidden = true;
  $("acceso").hidden = false;
  $("error-acceso").hidden = !error;
  $("error-acceso").textContent = error || "";
  $("token").focus();
}

function mostrarChat(yo) {
  $("acceso").hidden = true;
  $("chat").hidden = false;
  $("sesion").hidden = false;
  $("quien").textContent = yo.usuario_id + " · rol " + yo.rol;
  if (!$("mensajes").childElementCount) {
    const herramientas = yo.herramientas.length ? yo.herramientas.join(", ") : "ninguna (sin acceso al inventario)";
    añadir(el("div", "msg sistema",
      "Conectado como " + yo.rol + ". Herramientas disponibles: " + herramientas + "."));
  }
  $("texto").focus();
}

async function entrar(token) {
  const r = await llamar("/yo", token);
  if (r.estado === 200 && r.cuerpo) {
    guardarToken(token);
    mostrarChat(r.cuerpo);
  } else {
    borrarToken();
    mostrarAcceso(mensajeDeError(r));
  }
}

function salir() {
  borrarToken();
  conversacionId = null;
  $("mensajes").replaceChildren();
  mostrarAcceso();
}

// ------------------------------------------------------------- mensajes
function añadir(nodo) {
  $("mensajes").appendChild(nodo);
  nodo.scrollIntoView({ behavior: "smooth", block: "end" });
}

function burbuja(clase, quien, texto) {
  const caja = el("div", clase);
  caja.appendChild(el("span", "quien", quien));
  caja.appendChild(document.createTextNode(texto));
  return caja;
}

function pintarRespuesta(d) {
  const caja = burbuja("msg", "Vigilante", d.respuesta);

  if (Array.isArray(d.fuentes) && d.fuentes.length) {
    const lista = el("ol", "fuentes");
    for (const f of d.fuentes) lista.appendChild(el("li", "", String(f)));
    const titulo = el("div", "meta", "Fuentes:");
    caja.append(titulo, lista);
  }

  if (Array.isArray(d.pasos) && d.pasos.length) {
    const det = el("details");
    det.appendChild(el("summary", "", "Herramientas usadas (" + d.pasos.length + ")"));
    for (const p of d.pasos) {
      const linea = p.paso + ". " + p.herramienta + " · " + p.ms + " ms" + (p.error ? " · ERROR: " + p.error : "")
        + "\n" + JSON.stringify(p.argumentos, null, 2);
      det.appendChild(el("pre", "", linea));
    }
    caja.appendChild(det);
  }

  const meta = el("div", "meta", (d.ms / 1000).toFixed(1) + " s · rol " + d.rol + " ");
  if (!d.historial_guardado) meta.appendChild(el("span", "aviso", "· no se ha guardado en el historial"));
  caja.appendChild(meta);
  añadir(caja);
}

async function preguntar(texto) {
  const token = leerToken();
  if (!token) { mostrarAcceso("La sesión ha caducado. Vuelve a entrar."); return; }

  ocupado = true;
  $("enviar").disabled = true;
  añadir(burbuja("msg usuario", "Tú", texto));
  const espera = el("div", "msg sistema pensando", "Consultando el vigilante…");
  añadir(espera);
  const inicio = Date.now();
  const reloj = setInterval(() => {
    espera.textContent = "Consultando el vigilante… " + Math.round((Date.now() - inicio) / 1000) + " s ";
  }, 1000);

  const cuerpo = { pregunta: texto };
  if (conversacionId) cuerpo.conversation_id = conversacionId;
  const r = await llamar("/preguntar", token, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(cuerpo),
  });

  clearInterval(reloj);
  espera.remove();
  ocupado = false;
  $("enviar").disabled = false;

  if (r.estado === 200 && r.cuerpo) {
    conversacionId = r.cuerpo.conversation_id;
    pintarRespuesta(r.cuerpo);
  } else if (r.estado === 401) {
    salir();
    mostrarAcceso(mensajeDeError(r));
  } else {
    añadir(el("div", "msg error", mensajeDeError(r)));
  }
  $("texto").focus();
}

// --------------------------------------------------------------- eventos
document.addEventListener("DOMContentLoaded", () => {
  aplicarTema(temaInicial());
  $("tema").addEventListener("click", cambiarTema);

  $("form-acceso").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const token = $("token").value.trim();
    $("token").value = "";
    if (token) entrar(token);
  });

  $("form-pregunta").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const texto = $("texto").value.trim();
    if (ocupado || texto.length < 3) return;
    $("texto").value = "";
    $("contador").textContent = "0/1000";
    preguntar(texto);
  });

  $("texto").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      $("form-pregunta").requestSubmit();
    }
  });
  $("texto").addEventListener("input", () => {
    $("contador").textContent = $("texto").value.length + "/1000";
  });

  $("nueva").addEventListener("click", () => {
    conversacionId = null;
    $("mensajes").replaceChildren();
    añadir(el("div", "msg sistema", "Conversación nueva."));
    $("texto").focus();
  });
  $("salir").addEventListener("click", salir);

  const token = leerToken();
  if (token) entrar(token); else mostrarAcceso();
});
