// Blue Mustache Team · chat del vigilante contra la API (/api/yo, /api/preguntar y /api/historial).
// Seguridad:
//  - el token vive solo en sessionStorage de esta pestaña y viaja solo en la cabecera Authorization;
//  - nada de innerHTML: el Markdown del modelo se convierte a elementos con createElement/textContent,
//    así una respuesta con <script> o <img onerror> se ve como texto y no se ejecuta;
//  - los enlaces solo se crean si son http(s) y se abren aparte con rel="noopener noreferrer".
"use strict";

const API = "/api";
const CLAVE_TOKEN = "bmt_token";
const CLAVE_TEMA = "bmt_tema"; // preferencia visual, no es un dato sensible
const TIEMPO_MAX_MS = 190000;  // algo más que el proxy_read_timeout de Nginx (180 s)
const SUGERENCIAS = [
  "¿Nos afecta la CVE-2021-40438?",
  "Si solo puedo parchear una cosa esta semana, ¿qué parcheo primero?",
  "¿Qué servicios tiene abiertos srv-legacy-01?",
  "Resúmeme el estado de seguridad del laboratorio",
];

const $ = (id) => document.getElementById(id);
const estado = {
  yo: null,
  conversacionId: null,
  conversaciones: new Map(), // id -> { titulo, primera, ultima (ms), turnos: [] | null }
  ocupado: false,
};

// ---------------------------------------------------------------- utilidades
function leer(clave, almacen) { try { return almacen.getItem(clave); } catch { return null; } }
function guardar(clave, valor, almacen) { try { almacen.setItem(clave, valor); } catch { /* sin storage */ } }
function borrar(clave, almacen) { try { almacen.removeItem(clave); } catch { /* sin storage */ } }

function el(etiqueta, clase, texto) {
  const n = document.createElement(etiqueta);
  if (clase) n.className = clase;
  if (texto !== undefined && texto !== null) n.textContent = texto;
  return n;
}
function icono(trazos) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  for (const d of trazos) {
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  }
  return svg;
}
function logo() { const l = el("div", "logo", "BMT"); l.setAttribute("aria-hidden", "true"); return l; }

async function llamar(ruta, opciones = {}) {
  const token = opciones.token || leer(CLAVE_TOKEN, sessionStorage) || "";
  const control = new AbortController();
  const temporizador = setTimeout(() => control.abort(), TIEMPO_MAX_MS);
  try {
    const r = await fetch(API + ruta, {
      method: opciones.method || "GET",
      body: opciones.body,
      signal: control.signal,
      cache: "no-store",
      credentials: "omit",
      headers: { ...(opciones.headers || {}), Authorization: "Bearer " + token },
    });
    let cuerpo = null;
    try { cuerpo = await r.json(); } catch { /* sin JSON (p. ej. 502 de Nginx) */ }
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

// ------------------------------------------------------ Markdown sin innerHTML
const PATRON_EN_LINEA = /(\*\*[^*\n]+\*\*|`[^`\n]+`|\[[^\]\n]+\]\([^)\s]+\)|https?:\/\/[^\s<>()]+)/g;

function enlace(texto, url) {
  let u;
  try { u = new URL(url); } catch { return document.createTextNode(texto); }
  if (u.protocol !== "https:" && u.protocol !== "http:") return document.createTextNode(texto);
  const a = el("a", "", texto);
  a.href = u.href;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}

function enLinea(texto, destino) {
  let ultimo = 0;
  for (const m of texto.matchAll(PATRON_EN_LINEA)) {
    if (m.index > ultimo) destino.appendChild(document.createTextNode(texto.slice(ultimo, m.index)));
    const t = m[0];
    if (t.startsWith("**")) {
      const b = el("strong");
      enLinea(t.slice(2, -2), b);
      destino.appendChild(b);
    } else if (t.startsWith("`")) {
      destino.appendChild(el("code", "", t.slice(1, -1)));
    } else if (t.startsWith("[")) {
      const cierre = t.indexOf("](");
      destino.appendChild(enlace(t.slice(1, cierre), t.slice(cierre + 2, -1)));
    } else {
      const limpio = t.replace(/[.,;:]+$/, "");
      destino.appendChild(enlace(limpio, limpio));
      if (limpio.length < t.length) destino.appendChild(document.createTextNode(t.slice(limpio.length)));
    }
    ultimo = m.index + t.length;
  }
  if (ultimo < texto.length) destino.appendChild(document.createTextNode(texto.slice(ultimo)));
}

function markdown(texto) {
  const raiz = document.createDocumentFragment();
  const lineas = String(texto || "").replace(/\r/g, "").split("\n");
  let parrafo = [];
  let listas = []; // pila de { nodo, nivel, ordenada }

  const cerrarParrafo = () => {
    if (!parrafo.length) return;
    const p = el("p");
    parrafo.forEach((l, i) => { if (i) p.appendChild(el("br")); enLinea(l, p); });
    raiz.appendChild(p);
    parrafo = [];
  };

  for (let i = 0; i < lineas.length; i++) {
    const linea = lineas[i];

    if (/^\s*```/.test(linea)) {                      // bloque de código
      cerrarParrafo(); listas = [];
      const codigo = [];
      while (++i < lineas.length && !/^\s*```/.test(lineas[i])) codigo.push(lineas[i]);
      const pre = el("pre");
      pre.appendChild(el("code", "", codigo.join("\n")));
      raiz.appendChild(pre);
      continue;
    }
    const titulo = linea.match(/^\s*(#{1,4})\s+(.*)$/);
    if (titulo) {
      cerrarParrafo(); listas = [];
      const h = el(titulo[1].length <= 2 ? "h3" : "h4");
      enLinea(titulo[2], h);
      raiz.appendChild(h);
      continue;
    }
    const item = linea.match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);
    if (item) {
      cerrarParrafo();
      const nivel = item[1].replace(/\t/g, "  ").length >= 2 ? 1 : 0;
      const ordenada = /\d/.test(item[2]);
      while (listas.length && listas[listas.length - 1].nivel > nivel) listas.pop();
      let actual = listas[listas.length - 1];
      if (actual && actual.nivel === nivel && actual.ordenada !== ordenada) { listas.pop(); actual = listas[listas.length - 1]; }
      if (!actual || actual.nivel < nivel) {
        const nodo = el(ordenada ? "ol" : "ul");
        const padre = listas[listas.length - 1];
        if (padre && nivel > padre.nivel && padre.nodo.lastElementChild) padre.nodo.lastElementChild.appendChild(nodo);
        else raiz.appendChild(nodo);
        actual = { nodo, nivel, ordenada };
        listas.push(actual);
      }
      const li = el("li");
      enLinea(item[3], li);
      actual.nodo.appendChild(li);
      continue;
    }
    if (!linea.trim()) { cerrarParrafo(); continue; }
    if (listas.length && /^\s{2,}\S/.test(linea)) {   // continuación de un elemento de lista
      const li = listas[listas.length - 1].nodo.lastElementChild;
      if (li) { li.appendChild(el("br")); enLinea(linea.trim(), li); continue; }
    }
    listas = [];
    parrafo.push(linea);
  }
  cerrarParrafo();
  return raiz;
}

// ------------------------------------------------------------------- tema
function temaActual() { return document.documentElement.dataset.tema === "claro" ? "claro" : "oscuro"; }
function aplicarTema(tema) {
  document.documentElement.dataset.tema = tema;
  for (const b of document.querySelectorAll(".boton-tema")) {
    b.title = tema === "oscuro" ? "Cambiar a modo claro" : "Cambiar a modo oscuro";
  }
}
function cambiarTema(ev) {
  const nuevo = temaActual() === "oscuro" ? "claro" : "oscuro";
  guardar(CLAVE_TEMA, nuevo, localStorage);
  const quieto = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!document.startViewTransition || quieto) { aplicarTema(nuevo); return; }

  // Efecto: el tema nuevo se expande en círculo desde el botón pulsado
  const caja = ev.currentTarget.getBoundingClientRect();
  const x = caja.left + caja.width / 2;
  const y = caja.top + caja.height / 2;
  const radio = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
  const transicion = document.startViewTransition(() => aplicarTema(nuevo));
  transicion.ready.then(() => {
    document.documentElement.animate(
      { clipPath: ["circle(0px at " + x + "px " + y + "px)", "circle(" + radio + "px at " + x + "px " + y + "px)"] },
      { duration: 600, easing: "cubic-bezier(.65, 0, .35, 1)", pseudoElement: "::view-transition-new(root)" },
    );
  }).catch(() => { /* si el navegador cancela la transición, el tema ya está aplicado */ });
}

// ------------------------------------------------------------------ sesión
function mostrarAcceso(error) {
  $("app").hidden = true;
  $("acceso").hidden = false;
  $("error-acceso").hidden = !error;
  $("error-acceso").textContent = error || "";
  $("token").focus();
}

async function entrar(token) {
  const r = await llamar("/yo", { token });
  if (r.estado !== 200 || !r.cuerpo) {
    borrar(CLAVE_TOKEN, sessionStorage);
    mostrarAcceso(mensajeDeError(r));
    return;
  }
  guardar(CLAVE_TOKEN, token, sessionStorage);
  estado.yo = r.cuerpo;
  $("acceso").hidden = true;
  $("app").hidden = false;
  $("quien").textContent = estado.yo.usuario_id;
  $("rol").textContent = "rol " + estado.yo.rol + (estado.yo.herramientas.length ? "" : " · sin herramientas");
  $("avatar").textContent = estado.yo.rol.charAt(0);
  nuevaConversacion();
  cargarLista();
}

function salir() {
  borrar(CLAVE_TOKEN, sessionStorage);
  estado.yo = null;
  estado.conversacionId = null;
  estado.conversaciones.clear();
  $("mensajes").replaceChildren();
  $("lista").replaceChildren();
  mostrarAcceso();
}

// --------------------------------------------------------------- historial
function pintarLista() {
  const lista = $("lista");
  const items = [...estado.conversaciones.entries()].sort((a, b) => b[1].ultima - a[1].ultima);
  lista.replaceChildren();
  if (!items.length) { lista.appendChild(el("div", "lista-vacia", "Aún no hay conversaciones.")); return; }
  for (const [id, c] of items) {
    const b = el("button", "item-conv" + (id === estado.conversacionId ? " activa" : ""), c.titulo);
    b.type = "button";
    b.title = c.titulo;
    b.addEventListener("click", () => abrirConversacion(id));
    lista.appendChild(b);
  }
}

async function cargarLista() {
  const q = "?limite=50&usuario_id=" + encodeURIComponent(estado.yo.usuario_id);
  const r = await llamar("/historial" + q);
  if (!estado.yo) return;
  if (r.estado !== 200 || !r.cuerpo) {
    if (!estado.conversaciones.size) {
      $("lista").replaceChildren(el("div", "lista-vacia", "Historial no disponible ahora mismo."));
    }
    return;
  }
  for (const t of r.cuerpo.turnos || []) {
    const id = t.conversation_id;
    const momento = Date.parse(t["@timestamp"]) || 0;
    const c = estado.conversaciones.get(id) || { titulo: t.pregunta, ultima: 0, primera: Infinity, turnos: null };
    if (momento < c.primera) { c.primera = momento; c.titulo = t.pregunta; } // el título es la primera pregunta
    c.ultima = Math.max(c.ultima, momento);
    estado.conversaciones.set(id, c);
  }
  pintarLista();
}

function turnoDesdeHistorial(t) {
  return {
    pregunta: t.pregunta,
    respuesta: t.respuesta,
    fuentes: (t.fuentes || []).map((f) => (typeof f === "string" ? f : f.url)).filter(Boolean),
    pasos: Array.isArray(t.traza) ? t.traza : [],
    ms: t.duracion_ms || 0,
    rol: t.rol,
    historial_guardado: true,
  };
}

async function abrirConversacion(id) {
  cerrarLateral();
  if (estado.ocupado) return;
  const c = estado.conversaciones.get(id);
  estado.conversacionId = id;
  $("titulo-conv").textContent = c ? c.titulo : "Conversación";
  $("inicio").hidden = true;
  $("mensajes").replaceChildren(el("div", "sistema", "Cargando conversación…"));
  pintarLista();

  if (!c || !c.turnos) {
    const q = "?limite=50&usuario_id=" + encodeURIComponent(estado.yo.usuario_id)
      + "&conversation_id=" + encodeURIComponent(id);
    const r = await llamar("/historial" + q);
    if (estado.conversacionId !== id) return;
    if (r.estado !== 200 || !r.cuerpo) {
      $("mensajes").replaceChildren(el("div", "error-turno", mensajeDeError(r)));
      return;
    }
    const turnos = (r.cuerpo.turnos || []).slice()
      .sort((a, b) => (Date.parse(a["@timestamp"]) || 0) - (Date.parse(b["@timestamp"]) || 0))
      .map(turnoDesdeHistorial);
    if (c) c.turnos = turnos;
    else estado.conversaciones.set(id, { titulo: turnos[0]?.pregunta || "Conversación", primera: 0, ultima: Date.now(), turnos });
  }
  $("mensajes").replaceChildren();
  for (const t of estado.conversaciones.get(id).turnos) {
    pintarUsuario(t.pregunta);
    pintarRespuesta(t);
  }
  $("scroll").scrollTop = $("scroll").scrollHeight;
}

function nuevaConversacion() {
  cerrarLateral();
  if (estado.ocupado) return;
  estado.conversacionId = null;
  $("titulo-conv").textContent = "Nueva conversación";
  $("mensajes").replaceChildren();
  $("inicio").hidden = false;
  $("saludo").textContent = estado.yo && !estado.yo.herramientas.length
    ? "Pregunta sobre vulnerabilidades en general"
    : "¿Qué quieres revisar hoy?";
  pintarLista();
  $("texto").focus();
}

// ---------------------------------------------------------------- mensajes
function alFinal() {
  const s = $("scroll");
  s.scrollTo({ top: s.scrollHeight, behavior: "smooth" });
}

function pintarUsuario(texto) {
  const fila = el("div", "turno-usuario");
  fila.appendChild(el("div", "burbuja-usuario", texto));
  $("mensajes").appendChild(fila);
}

function pintarRespuesta(d) {
  const fila = el("div", "turno-vigilante");
  const cuerpo = el("div", "cuerpo");
  const contenido = el("div", "contenido");
  contenido.appendChild(markdown(d.respuesta));
  cuerpo.appendChild(contenido);

  if (Array.isArray(d.fuentes) && d.fuentes.length) {
    const fuentes = el("div", "fuentes");
    for (const f of d.fuentes) {
      const texto = String(f);
      const chip = el("span", "chip-fuente");
      chip.title = texto;
      if (/^https?:\/\//.test(texto)) chip.appendChild(enlace(texto.replace(/^https?:\/\//, ""), texto));
      else chip.textContent = texto;
      fuentes.appendChild(chip);
    }
    cuerpo.appendChild(fuentes);
  }

  const acciones = el("div", "acciones-turno");
  const copiar = el("button", "copiar");
  copiar.type = "button";
  const rotulo = el("span", "", "Copiar");
  copiar.append(icono(["M9 9h10v10H9z", "M5 15V5h10"]), rotulo);
  copiar.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(d.respuesta);
      rotulo.textContent = "Copiado";
    } catch { rotulo.textContent = "No se pudo copiar"; }
    setTimeout(() => { rotulo.textContent = "Copiar"; }, 1500);
  });
  acciones.appendChild(copiar);
  const meta = el("span", "meta", (d.ms / 1000).toFixed(1) + " s · rol " + d.rol);
  if (d.historial_guardado === false) meta.appendChild(el("span", "aviso", " · no guardado en el historial"));
  acciones.appendChild(meta);

  if (Array.isArray(d.pasos) && d.pasos.length) {
    const det = el("details");
    det.appendChild(el("summary", "", "Herramientas usadas (" + d.pasos.length + ")"));
    for (const p of d.pasos) {
      det.appendChild(el("pre", "",
        p.paso + ". " + p.herramienta + " · " + p.ms + " ms" + (p.error ? " · ERROR: " + p.error : "")
        + "\n" + JSON.stringify(p.argumentos, null, 2)));
    }
    acciones.appendChild(det);
  }
  cuerpo.appendChild(acciones);
  fila.append(logo(), cuerpo);
  $("mensajes").appendChild(fila);
}

async function preguntar(texto) {
  if (estado.ocupado) return;
  if (!leer(CLAVE_TOKEN, sessionStorage)) { mostrarAcceso("La sesión ha caducado. Vuelve a entrar."); return; }

  estado.ocupado = true;
  actualizarEnviar();
  $("inicio").hidden = true;
  pintarUsuario(texto);

  const espera = el("div", "turno-vigilante");
  const pensando = el("div", "pensando");
  const puntos = el("span", "puntos");
  puntos.append(el("i"), el("i"), el("i"));
  const segundos = el("span", "", "Consultando el vigilante…");
  pensando.append(puntos, segundos);
  espera.append(logo(), pensando);
  $("mensajes").appendChild(espera);
  alFinal();
  const inicio = Date.now();
  const reloj = setInterval(() => {
    segundos.textContent = "Consultando el vigilante… " + Math.round((Date.now() - inicio) / 1000) + " s";
  }, 1000);

  const cuerpo = { pregunta: texto };
  if (estado.conversacionId) cuerpo.conversation_id = estado.conversacionId;
  const r = await llamar("/preguntar", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(cuerpo),
  });

  clearInterval(reloj);
  espera.remove();
  estado.ocupado = false;
  actualizarEnviar();

  if (r.estado === 200 && r.cuerpo) {
    const d = r.cuerpo;
    const id = d.conversation_id;
    let c = estado.conversaciones.get(id);
    if (!c) { c = { titulo: texto, primera: Date.now(), ultima: 0, turnos: [] }; estado.conversaciones.set(id, c); }
    if (!c.turnos) c.turnos = [];
    c.turnos.push({ ...d, pregunta: texto });
    c.ultima = Date.now();
    estado.conversacionId = id;
    $("titulo-conv").textContent = c.titulo;
    pintarRespuesta(d);
    pintarLista();
  } else if (r.estado === 401) {
    salir();
    mostrarAcceso(mensajeDeError(r));
    return;
  } else {
    const fila = el("div", "turno-vigilante");
    fila.append(logo(), el("div", "error-turno", mensajeDeError(r)));
    $("mensajes").appendChild(fila);
  }
  alFinal();
  $("texto").focus();
}

// --------------------------------------------------------------- compositor
function actualizarEnviar() {
  const n = $("texto").value.trim().length;
  $("enviar").disabled = estado.ocupado || n < 3;
  $("contador").textContent = $("texto").value.length + "/1000";
}
function autoAltura() {
  const t = $("texto");
  t.style.height = "auto";
  t.style.height = Math.min(t.scrollHeight, 220) + "px";
}
function abrirLateral() { $("lateral").classList.add("abierta"); $("velo").hidden = false; }
function cerrarLateral() { $("lateral").classList.remove("abierta"); $("velo").hidden = true; }

// ------------------------------------------------------------------ arranque
document.addEventListener("DOMContentLoaded", () => {
  aplicarTema(leer(CLAVE_TEMA, localStorage) === "claro" ? "claro" : "oscuro"); // por defecto, oscuro
  for (const b of document.querySelectorAll(".boton-tema")) b.addEventListener("click", cambiarTema);

  for (const s of SUGERENCIAS) {
    const b = el("button", "sugerencia", s);
    b.type = "button";
    b.addEventListener("click", () => preguntar(s));
    $("sugerencias").appendChild(b);
  }

  $("form-acceso").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const token = $("token").value.trim();
    $("token").value = "";
    if (token) entrar(token);
  });

  $("form-pregunta").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const texto = $("texto").value.trim();
    if (estado.ocupado || texto.length < 3) return;
    $("texto").value = "";
    autoAltura();
    actualizarEnviar();
    preguntar(texto);
  });
  $("texto").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) {
      ev.preventDefault();
      $("form-pregunta").requestSubmit();
    }
  });
  $("texto").addEventListener("input", () => { autoAltura(); actualizarEnviar(); });

  $("nueva").addEventListener("click", nuevaConversacion);
  $("salir").addEventListener("click", salir);
  $("abrir-lateral").addEventListener("click", abrirLateral);
  $("cerrar-lateral").addEventListener("click", cerrarLateral);
  $("velo").addEventListener("click", cerrarLateral);

  const token = leer(CLAVE_TOKEN, sessionStorage);
  if (token) entrar(token); else mostrarAcceso();
});
