"use strict";
// KontaGo Licencias — app del teléfono del dueño de KontaGo.
// El secreto con el que se firman las claves se crea aquí la primera vez y queda cifrado con el PIN.
// Nada sale del teléfono, salvo el respaldo (también cifrado con el PIN) cuando lo guardas.

const VERSION = "1.2.0";
const ALMACEN = "kgl_datos";
const INTENTOS = "kgl_intentos";
const CUPO_BASE = 5;
const DIAS_AVISO = 3;
const ITER = 250000;

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pesos = (n) => "$" + Math.round(Number(n) || 0).toLocaleString("es-CO");
const nuevoId = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);

let S = null;      // datos abiertos (en memoria solo mientras la app está desbloqueada)
let LLAVE = null;  // llave AES que sale del PIN
let SAL = null;
let OCULTA_DESDE = 0;

// ------------------------------------------------------------------ fechas
function hoy() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}
const fecha = (iso) => (iso ? iso.slice(0, 10).split("-").reverse().join("/") : "");
function diasEntre(a, b) {
  const [y1, m1, d1] = a.split("-").map(Number), [y2, m2, d2] = b.split("-").map(Number);
  return Math.round((Date.UTC(y2, m2 - 1, d2) - Date.UTC(y1, m1 - 1, d1)) / 86400000);
}
function sumarMeses(iso, n) {
  const [y, m, d] = iso.split("-").map(Number);
  const total = (m - 1) + n;
  const ny = y + Math.floor(total / 12), nm = ((total % 12) + 12) % 12;
  const ultimo = new Date(Date.UTC(ny, nm + 1, 0)).getUTCDate();
  return `${ny}-${String(nm + 1).padStart(2, "0")}-${String(Math.min(d, ultimo)).padStart(2, "0")}`;
}
const diasDesdeBase = (iso) => diasEntre("2024-01-01", iso);

// ------------------------------------------------------------------ base32 / base64
const ALF = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32(bytes) {
  let bits = 0, valor = 0, out = "";
  for (const b of bytes) {
    valor = (valor << 8) | b; bits += 8;
    while (bits >= 5) { out += ALF[(valor >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ALF[(valor << (5 - bits)) & 31];
  return out;
}
function deB32(texto) {
  const t = texto.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0, valor = 0;
  const out = [];
  for (const ch of t) {
    valor = (valor << 5) | ALF.indexOf(ch); bits += 5;
    if (bits >= 8) { out.push((valor >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}
const aB64 = (b) => btoa(String.fromCharCode(...b));
const deB64 = (t) => Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
const agrupar = (t, n, sep = "-") => t.match(new RegExp(`.{1,${n}}`, "g")).join(sep);

// ------------------------------------------------------------------ cifrado con el PIN
async function llaveDePin(pin, sal) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt: sal, iterations: ITER, hash: "SHA-256" }, base,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function cifrar(obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, LLAVE, new TextEncoder().encode(JSON.stringify(obj))));
  return { tipo: "kontago-licencias", v: 1, sal: aB64(SAL), iv: aB64(iv), ct: aB64(ct) };
}
async function descifrar(paquete, pin) {
  const sal = deB64(paquete.sal);
  const llave = await llaveDePin(pin, sal);
  const plano = await crypto.subtle.decrypt({ name: "AES-GCM", iv: deB64(paquete.iv) }, llave, deB64(paquete.ct));
  return { datos: JSON.parse(new TextDecoder().decode(plano)), llave, sal };
}
async function guardar(cambio = true) {
  if (cambio) S.cambios = true;
  localStorage.setItem(ALMACEN, JSON.stringify(await cifrar(S)));
}

// ------------------------------------------------------------------ claves de KontaGo
async function sha256(b) { return new Uint8Array(await crypto.subtle.digest("SHA-256", b)); }

async function leerCodigo(texto) {
  const t = (texto || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
  if (t.length !== 16) throw new Error("El código del computador tiene 16 letras y números (ej. ABCD-EFGH-JKLM-NPQR). Revísalo.");
  const b = deB32(t);
  const chequeo = await sha256(Ed.unir(new TextEncoder().encode("KGC"), b.slice(0, 8)));
  if (chequeo[0] !== b[8] || chequeo[1] !== b[9]) throw new Error("Ese código no es válido. Revisa que esté bien copiado.");
  return { bytes: b, texto: agrupar(t, 4) };
}

async function hacerClave(codigo, vence, cupo, liberar = [], dueno = false) {
  const cod = (await leerCodigo(codigo)).bytes;
  const p = new Uint8Array(18 + 5 * liberar.length);
  p[0] = dueno ? 2 : 1;   // 2 = clave de dueño: corta, sin límite de empresas, no reemplaza la del cliente
  p.set(cod, 1);
  const v = vence ? diasDesdeBase(vence) : 0;
  p[11] = v >> 8; p[12] = v & 255;
  const e = diasDesdeBase(hoy());
  p[13] = e >> 8; p[14] = e & 255;
  p[15] = (cupo >> 8) & 255; p[16] = cupo & 255;
  p[17] = liberar.length;
  liberar.forEach((nit, i) => {
    let n = BigInt(nit);
    for (let j = 4; j >= 0; j--) { p[18 + 5 * i + j] = Number(n & 255n); n >>= 8n; }
  });
  const firma = await Ed.firmar(deB64(S.semilla), Ed.unir(new TextEncoder().encode("KONTAGO-LIC1"), p));
  return "KG1-" + agrupar(b32(Ed.unir(p, firma)), 6);
}

// ------------------------------------------------------------------ utilidades de pantalla
function tostada(texto, error = false) {
  $$(".tostada").forEach((x) => x.remove());
  const t = document.createElement("div");
  t.className = "tostada" + (error ? " error" : "");
  t.textContent = texto;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), error ? 5000 : 2800);
}
async function copiar(texto, aviso = "Copiado") {
  try { await navigator.clipboard.writeText(texto); tostada(aviso); }
  catch (e) { tostada("No se pudo copiar. Mantén presionado el texto para copiarlo.", true); }
}
function hoja(html) {
  cerrarHoja();
  const c = document.createElement("div");
  c.className = "capa";
  c.id = "capa";
  c.innerHTML = `<div class="hoja">${html}</div>`;
  c.addEventListener("click", (e) => { if (e.target === c) cerrarHoja(); });
  document.body.appendChild(c);
  return c;
}
function cerrarHoja() { const c = $("#capa"); if (c) c.remove(); }
async function conCarga(boton, fn) {
  const txt = boton.innerHTML;
  boton.disabled = true; boton.innerHTML = "Un momento…";
  try { await fn(); } catch (e) { tostada(e.message || String(e), true); }
  finally { if (boton.isConnected) { boton.disabled = false; boton.innerHTML = txt; } }
}
function pantalla(titulo, cuerpo, { atras = null, tabs = true, tab = "" } = {}) {
  $("#raiz").innerHTML = `
    <header>${atras ? `<button id="atras">‹ Atrás</button>` : ""}<h1>${esc(titulo)}</h1></header>
    <main>${cuerpo}</main>
    ${tabs ? `<nav class="tabs">
      <a href="#/" class="${tab === "clientes" ? "on" : ""}"><span>👥</span>Clientes</a>
      <a href="#/pagos" class="${tab === "pagos" ? "on" : ""}"><span>💵</span>Pagos</a>
      <a href="#/ajustes" class="${tab === "ajustes" ? "on" : ""}"><span>⚙️</span>Ajustes</a></nav>` : ""}`;
  if (atras) $("#atras").onclick = () => (history.length > 1 ? history.back() : (location.hash = atras));
  window.scrollTo(0, 0);
}

// ------------------------------------------------------------------ estado de un equipo
function cupoTotal(eq) { return eq.sinVenc ? 0 : CUPO_BASE + (eq.extras || 0); }
function estadoEquipo(eq) {
  if (eq.cancelado) return { clase: "rojo", texto: "Cancelado", vigente: false, dias: null };
  if (eq.sinVenc) return { clase: "verde", texto: "Sin vencimiento", vigente: true, dias: Infinity };
  if (!eq.vence) return { clase: "gris", texto: "Sin clave", vigente: false, dias: null };
  const d = diasEntre(hoy(), eq.vence);
  if (d < 0) return { clase: "rojo", texto: `Vencida hace ${-d} día${d === -1 ? "" : "s"}`, vigente: false, dias: d };
  if (d === 0) return { clase: "rojo", texto: "Vence hoy", vigente: true, dias: d };
  if (d <= DIAS_AVISO) return { clase: "ambar", texto: `Vence en ${d} día${d === 1 ? "" : "s"}`, vigente: true, dias: d };
  return { clase: "verde", texto: `Hasta ${fecha(eq.vence)}`, vigente: true, dias: d };
}
const buscarCliente = (id) => S.clientes.find((c) => c.id === id);

// ------------------------------------------------------------------ inicio: crear PIN o desbloquear
function pantallaBienvenida() {
  pantalla("KontaGo Licencias", `
    <div class="centro">
      <img class="logo" src="icon-192.png" alt="">
      <h2>Bienvenido</h2>
      <p class="muted">Crea un PIN de al menos 6 números. Con él se protege el secreto con el que firmas las claves de KontaGo.
      Si lo olvidas, solo podrás entrar con un respaldo y el PIN con que lo guardaste.</p>
    </div>
    <div class="tarjeta">
      <div class="campo"><label>PIN nuevo</label><input id="p1" type="password" inputmode="numeric" autocomplete="new-password"></div>
      <div class="campo"><label>Repite el PIN</label><input id="p2" type="password" inputmode="numeric" autocomplete="new-password"></div>
      <button class="btn primario bloque" id="crear">Crear</button>
    </div>
    <div class="tarjeta"><p class="muted" style="margin-top:0">¿Cambiaste de teléfono? Carga tu respaldo:</p>
      <button class="btn bloque" id="restaurar">Restaurar un respaldo</button></div>`, { tabs: false });
  $("#crear").onclick = (ev) => conCarga(ev.target, async () => {
    const a = $("#p1").value.trim(), b = $("#p2").value.trim();
    if (!/^\d{6,}$/.test(a)) throw new Error("El PIN debe tener al menos 6 números.");
    if (a !== b) throw new Error("Los dos PIN no son iguales.");
    SAL = crypto.getRandomValues(new Uint8Array(16));
    LLAVE = await llaveDePin(a, SAL);
    const semilla = crypto.getRandomValues(new Uint8Array(32));
    S = { semilla: aB64(semilla), publica: b32(await Ed.publica(semilla)), creado: hoy(), clientes: [], cambios: true, ultimoRespaldo: null };
    await guardar();
    try { await navigator.storage?.persist?.(); } catch (e) { /* no importa */ }
    location.hash = "#/primera";
    ruta();
  });
  $("#restaurar").onclick = () => elegirRespaldo();
}

function pantallaBloqueo() {
  pantalla("KontaGo Licencias", `
    <div class="centro">
      <img class="logo" src="icon-192.png" alt="">
      <h2>Escribe tu PIN</h2>
    </div>
    <div class="tarjeta">
      <div class="campo"><input id="pin" type="password" inputmode="numeric" autocomplete="current-password" placeholder="PIN"></div>
      <button class="btn primario bloque" id="entrar">Entrar</button>
    </div>`, { tabs: false });
  const entrar = (ev) => conCarga($("#entrar"), async () => {
    const reg = JSON.parse(localStorage.getItem(INTENTOS) || '{"n":0,"hasta":0}');
    if (Date.now() < reg.hasta) throw new Error(`Demasiados intentos. Espera ${Math.ceil((reg.hasta - Date.now()) / 1000)} segundos.`);
    try {
      const r = await descifrar(JSON.parse(localStorage.getItem(ALMACEN)), $("#pin").value.trim());
      S = r.datos; LLAVE = r.llave; SAL = r.sal;
      localStorage.removeItem(INTENTOS);
      ruta();
    } catch (e) {
      reg.n += 1;
      if (reg.n >= 5) { reg.hasta = Date.now() + 30000 * (reg.n - 4); }
      localStorage.setItem(INTENTOS, JSON.stringify(reg));
      $("#pin").value = "";
      throw new Error("PIN incorrecto.");
    }
  });
  $("#entrar").onclick = entrar;
  $("#pin").addEventListener("keydown", (e) => { if (e.key === "Enter") entrar(); });
  setTimeout(() => $("#pin")?.focus(), 100);
}

function pantallaPrimera() {
  pantalla("Listo", `
    <div class="aviso verde"><b>Tu app quedó creada.</b> Ya tiene su secreto, guardado y protegido con tu PIN.</div>
    <div class="tarjeta"><h2>1. Envía tu código de verificación</h2>
      <p class="muted">Este código va dentro de KontaGo para que reconozca tus claves. No es secreto: con él no se pueden fabricar claves.</p>
      <div class="clave pub" id="pub">${esc(agrupar(S.publica, 4, " "))}</div>
      <div style="margin-top:10px"><button class="btn bloque" id="copiar-pub">Copiar código de verificación</button></div></div>
    <div class="tarjeta"><h2>2. Guarda un respaldo ya</h2>
      <p class="muted">Si pierdes o cambias el teléfono sin respaldo, no podrás volver a hacer claves que KontaGo acepte. Envíatelo a tu correo.</p>
      <button class="btn primario bloque" id="respaldo">Guardar respaldo</button></div>
    <button class="btn bloque" id="seguir">Ir a clientes</button>`, { tabs: false });
  $("#copiar-pub").onclick = () => copiar(S.publica, "Código de verificación copiado");
  $("#respaldo").onclick = (ev) => conCarga(ev.target, guardarRespaldo);
  $("#seguir").onclick = () => { location.hash = "#/"; };
}

// ------------------------------------------------------------------ clientes
function pantallaClientes() {
  const h = hoy();
  const alerta = [];
  for (const c of S.clientes) for (const e of c.equipos) {
    if (e.sinVenc || !e.vence || e.cancelado) continue;
    const d = diasEntre(h, e.vence);
    if (d <= DIAS_AVISO && d >= -30) alerta.push({ c, e, d });
  }
  alerta.sort((a, b) => a.d - b.d);
  const filas = (lista) => lista.map((c) => {
    const est = c.equipos.map(estadoEquipo);
    const peor = est.filter((x) => x.dias !== null).sort((a, b) => a.dias - b.dias)[0];
    return `<li class="toca" data-c="${c.id}"><div class="crece"><div class="titulo">${esc(c.nombre)}</div>
      <div class="muted peq">${c.equipos.length} equipo${c.equipos.length === 1 ? "" : "s"}${c.whatsapp ? " · " + esc(c.whatsapp) : ""}</div></div>
      ${peor ? `<span class="chip ${peor.clase}">${esc(peor.texto)}</span>` : `<span class="chip gris">Sin equipos</span>`}</li>`;
  }).join("");
  const orden = [...S.clientes].sort((a, b) => a.nombre.localeCompare(b.nombre, "es"));
  pantalla("Clientes", `
    ${S.cambios ? `<div class="aviso ambar fila"><span class="crece">Tienes cambios sin respaldo.</span><button class="btn chico" id="resp">Guardar respaldo</button></div>` : ""}
    ${S.cancelPendiente ? `<div class="aviso rojo fila"><span class="crece">La lista de cancelados cambió y falta subirla a GitHub.</span><button class="btn chico" id="can-bajar">Descargar</button></div>` : ""}
    ${alerta.length ? `<div class="seccion">Por vencer y vencidos</div><div class="tarjeta" style="border-color:#fecdca"><ul class="lista">
      ${alerta.map(({ c, e }) => { const est = estadoEquipo(e); return `<li class="toca" data-e="${c.id}/${e.id}"><div class="crece">
        <div class="titulo">${esc(c.nombre)}</div><div class="muted peq">${esc(e.nombre)}</div></div><span class="chip ${est.clase}">${esc(est.texto)}</span></li>`; }).join("")}
      </ul></div>` : ""}
    <div class="tarjeta fila"><div class="crece"><div class="titulo">Entrar yo en un computador</div>
      <div class="muted peq">Clave de dueño: hoy, 7 o 30 días${(S.entradas || []).length ? ` · <a href="#/entradas">Mis entradas (${S.entradas.length})</a>` : ""}</div></div>
      <button class="btn" id="entrar-yo">Entrar</button></div>
    <div class="fila" style="margin:6px 0 10px"><input id="buscar" class="crece" placeholder="Buscar cliente"><button class="btn primario" id="nuevo">+ Cliente</button></div>
    <div class="tarjeta"><ul class="lista" id="lista">${orden.length ? filas(orden) : `<li class="vacio">Todavía no tienes clientes.</li>`}</ul></div>`,
  { tab: "clientes" });
  $$("[data-c]").forEach((li) => (li.onclick = () => (location.hash = "#/c/" + li.dataset.c)));
  $$("[data-e]").forEach((li) => (li.onclick = () => (location.hash = "#/e/" + li.dataset.e)));
  if ($("#resp")) $("#resp").onclick = (ev) => conCarga(ev.target, guardarRespaldo);
  if ($("#can-bajar")) $("#can-bajar").onclick = (ev) => conCarga(ev.target, descargarCancelados);
  $("#nuevo").onclick = () => dialogoCliente();
  $("#entrar-yo").onclick = () => dialogoEntrada();
  $("#buscar").oninput = () => {
    const q = $("#buscar").value.trim().toLowerCase();
    const l = orden.filter((c) => !q || c.nombre.toLowerCase().includes(q) || (c.whatsapp || "").includes(q) ||
      c.equipos.some((e) => e.nombre.toLowerCase().includes(q) || e.codigo.toLowerCase().includes(q)));
    $("#lista").innerHTML = l.length ? filas(l) : `<li class="vacio">No hay clientes con eso.</li>`;
    $$("#lista [data-c]").forEach((li) => (li.onclick = () => (location.hash = "#/c/" + li.dataset.c)));
  };
}

function dialogoCliente(c = null) {
  hoja(`<h2>${c ? "Editar cliente" : "Nuevo cliente"}</h2>
    <div class="campo"><label>Nombre o empresa</label><input id="cn" value="${esc(c?.nombre || "")}"></div>
    <div class="campo"><label>WhatsApp (celular)</label><input id="cw" inputmode="tel" value="${esc(c?.whatsapp || "")}" placeholder="300 123 4567"></div>
    <div class="botones dos"><button class="btn" id="cx">Cancelar</button><button class="btn primario" id="cg">Guardar</button></div>`);
  $("#cx").onclick = cerrarHoja;
  $("#cg").onclick = (ev) => conCarga(ev.target, async () => {
    const nombre = $("#cn").value.trim();
    if (!nombre) throw new Error("Escribe el nombre del cliente.");
    if (c) { c.nombre = nombre; c.whatsapp = $("#cw").value.trim(); }
    else { c = { id: nuevoId(), nombre, whatsapp: $("#cw").value.trim(), equipos: [], pagos: [], creado: hoy() }; S.clientes.push(c); }
    await guardar();
    cerrarHoja();
    location.hash = "#/c/" + c.id;
    ruta();
  });
}

function tablaPagos(pagos, conCliente = false) {
  if (!pagos.length) return `<div class="vacio">Sin pagos registrados.</div>`;
  const total = pagos.reduce((s, p) => s + (Number(p.valor) || 0), 0);
  return `<table class="pagos">${pagos.map((p) => `<tr><td>${fecha(p.fecha)}</td><td>${conCliente ? `<b>${esc(p.cliente)}</b><br>` : ""}${esc(p.concepto)}
      <div class="muted peq">${esc(p.equipo || "")}</div></td><td class="v">${pesos(p.valor)}</td></tr>`).join("")}
    <tr class="total"><td colspan="2">Total: ${pagos.length} pago${pagos.length === 1 ? "" : "s"}</td><td class="v">${pesos(total)}</td></tr></table>`;
}

function pantallaCliente(id) {
  const c = buscarCliente(id);
  if (!c) { location.hash = "#/"; return; }
  const pagos = [...c.pagos].sort((a, b) => b.fecha.localeCompare(a.fecha)).map((p) => ({ ...p, equipo: c.equipos.find((e) => e.id === p.equipoId)?.nombre }));
  pantalla(c.nombre, `
    <div class="tarjeta fila"><div class="crece"><div class="titulo">${esc(c.nombre)}</div><div class="muted">${esc(c.whatsapp || "Sin WhatsApp")}</div></div>
      <button class="btn chico" id="editar">Editar</button></div>
    <div class="seccion">Equipos</div>
    <div class="tarjeta"><ul class="lista">${c.equipos.length ? c.equipos.map((e) => { const est = estadoEquipo(e); return `<li class="toca" data-e="${e.id}">
      <div class="crece"><div class="titulo">${esc(e.nombre)}</div><div class="muted peq codigo">${esc(e.codigo)}</div></div>
      <span class="chip ${est.clase}">${esc(est.texto)}</span></li>`; }).join("") : `<li class="vacio">Agrega el computador del cliente con el código que le muestra KontaGo.</li>`}</ul>
      <button class="btn primario bloque" id="nuevo-eq" style="margin-top:8px">+ Equipo</button></div>
    <div class="seccion">Pagos</div>
    <div class="tarjeta">${tablaPagos(pagos)}</div>`, { atras: "#/", tab: "clientes" });
  $("#editar").onclick = () => dialogoCliente(c);
  $("#nuevo-eq").onclick = () => dialogoEquipo(c);
  $$("[data-e]").forEach((li) => (li.onclick = () => (location.hash = `#/e/${c.id}/${li.dataset.e}`)));
}

function dialogoEquipo(c, e = null) {
  hoja(`<h2>${e ? "Editar equipo" : "Nuevo equipo"}</h2>
    <div class="campo"><label>Nombre del equipo</label><input id="en" value="${esc(e?.nombre || "")}" placeholder="Ej. Computador de contabilidad"></div>
    ${e ? "" : `<div class="campo"><label>Código del computador (lo muestra KontaGo)</label><input id="ec" class="codigo" autocapitalize="characters" placeholder="ABCD-EFGH-JKLM-NPQR"></div>`}
    <div class="botones dos"><button class="btn" id="ex">Cancelar</button><button class="btn primario" id="eg">Guardar</button></div>
    ${e && !e.claves.length ? `<button class="btn peligro bloque" id="eb" style="margin-top:10px">Eliminar equipo</button>` : ""}`);
  $("#ex").onclick = cerrarHoja;
  $("#eg").onclick = (ev) => conCarga(ev.target, async () => {
    const nombre = $("#en").value.trim();
    if (!nombre) throw new Error("Escribe un nombre para el equipo.");
    if (e) { e.nombre = nombre; }
    else {
      const cod = await leerCodigo($("#ec").value);
      for (const cc of S.clientes) for (const x of cc.equipos) if (x.codigo === cod.texto && !x.cancelado)
        throw new Error(`Ese código ya está registrado: ${cc.nombre} · ${x.nombre}.`);
      e = { id: nuevoId(), nombre, codigo: cod.texto, vence: null, sinVenc: false, extras: 0, claves: [], traslados: [], liberados: [], creado: hoy() };
      c.equipos.push(e);
    }
    await guardar();
    cerrarHoja();
    location.hash = `#/e/${c.id}/${e.id}`;
    ruta();
  });
  if ($("#eb")) $("#eb").onclick = (ev) => conCarga(ev.target, async () => {
    if (!confirm(`¿Eliminar el equipo ${e.nombre}?`)) return;
    c.equipos = c.equipos.filter((x) => x.id !== e.id);
    await guardar();
    cerrarHoja();
    location.hash = "#/c/" + c.id;
    ruta();
  });
}

// ------------------------------------------------------------------ equipo
function pantallaEquipo(cid, eid) {
  const c = buscarCliente(cid);
  const e = c && c.equipos.find((x) => x.id === eid);
  if (!e) { location.hash = "#/"; return; }
  const est = estadoEquipo(e);
  const cupo = cupoTotal(e);
  pantalla(e.nombre, `
    <div class="tarjeta">
      <div class="fila"><div class="crece"><div class="titulo">${esc(e.nombre)}</div><div class="muted">${esc(c.nombre)}</div></div>
        <span class="chip ${est.clase}">${esc(est.texto)}</span></div>
      <ul class="lista" style="margin-top:6px">
        <li><span class="crece muted">Código</span><span class="codigo">${esc(e.codigo)}</span></li>
        <li><span class="crece muted">Vigente hasta</span><b>${e.sinVenc ? "Sin vencimiento" : e.vence ? fecha(e.vence) : "—"}</b></li>
        <li><span class="crece muted">Empresas</span><b>${cupo ? `${cupo}${e.extras ? ` (${CUPO_BASE} + ${e.extras} extra)` : ""}` : "Sin límite"}</b></li>
        <li><span class="crece muted">Traslados</span><b>${e.traslados.length}</b></li>
      </ul>
    </div>
    <div class="botones">
      <button class="btn primario bloque" id="renovar">${e.vence || e.sinVenc ? "Renovar / generar clave" : "Generar clave"}</button>
      <div class="botones dos">
        <button class="btn" id="cupo">Ampliar cupo</button>
        <button class="btn" id="liberar">Liberar cupo</button>
        <button class="btn" id="trasladar">Cambió de computador</button>
        <button class="btn" id="editar">Editar</button>
      </div>
      <button class="btn ${e.cancelado ? "" : "peligro"} bloque" id="cancelar">${e.cancelado ? "Reactivar computador" : "Cancelar computador"}</button>
    </div>
    <div class="seccion">Claves generadas</div>
    <div class="tarjeta"><ul class="lista">${e.claves.length ? [...e.claves].reverse().map((k, i) => `<li class="toca" data-k="${e.claves.length - 1 - i}">
      <div class="crece"><div class="titulo">${esc(k.motivo)}</div><div class="muted peq">${fecha(k.fecha)} · ${k.sinVenc ? "sin vencimiento" : "hasta " + fecha(k.vence)}</div></div>
      <span class="muted">›</span></li>`).join("") : `<li class="vacio">Todavía no hay claves.</li>`}</ul></div>
    ${e.traslados.length ? `<div class="seccion">Traslados</div><div class="tarjeta"><ul class="lista">${e.traslados.map((t) =>
      `<li><div class="crece"><div class="muted peq">${fecha(t.fecha)}</div><div class="peq codigo">${esc(t.de)} → ${esc(t.a)}</div></div></li>`).join("")}</ul></div>` : ""}`,
  { atras: "#/c/" + c.id, tab: "clientes" });
  $("#renovar").onclick = () => dialogoRenovar(c, e);
  $("#cupo").onclick = () => dialogoCupo(c, e);
  $("#liberar").onclick = () => dialogoLiberar(c, e);
  $("#trasladar").onclick = () => dialogoTrasladar(c, e);
  $("#editar").onclick = () => dialogoEquipo(c, e);
  $("#cancelar").onclick = (ev) => conCarga(ev.target, async () => {
    if (e.cancelado) {
      if (!confirm(`¿Reactivar ${e.nombre}? Vuelve a funcionar con su clave cuando KontaGo lea la lista nueva.`)) return;
      quitarCancelado(e.codigo);
      e.cancelado = false;
    } else {
      if (!confirm(`¿Cancelar ${e.nombre}? Cuando KontaGo lea la lista nueva (con internet), ese computador queda en solo consulta aunque su clave no se haya vencido.`)) return;
      ponerCancelado(e.codigo, c.nombre, e.nombre, "Cancelado");
      e.cancelado = true;
    }
    await guardar();
    ruta();
    avisoSubirCancelados();
  });
  $$("[data-k]").forEach((li) => (li.onclick = () => pantallaResultado(c, e, e.claves[Number(li.dataset.k)], false)));
}

async function emitir(c, e, { motivo, vence, sinVenc, liberar = [], codigo = null }) {
  if (e.cancelado && !codigo) throw new Error("Este computador está cancelado. Reactívalo primero.");
  const cod = codigo || e.codigo;
  const clave = await hacerClave(cod, sinVenc ? null : vence, sinVenc ? 0 : CUPO_BASE + (e.extras || 0), liberar);
  const k = { fecha: hoy(), vence: sinVenc ? null : vence, sinVenc, cupo: sinVenc ? 0 : CUPO_BASE + (e.extras || 0), clave, motivo, codigo: cod };
  e.claves.push(k);
  return k;
}

function dialogoRenovar(c, e) {
  const est = estadoEquipo(e);
  const base = est.vigente && e.vence ? e.vence : hoy();
  let meses = 1, modo = "meses";
  hoja(`<h2>${e.vence || e.sinVenc ? "Renovar" : "Generar clave"} · ${esc(e.nombre)}</h2>
    <p class="muted" style="margin-top:0">${est.vigente && e.vence ? `Está vigente hasta el ${fecha(e.vence)}: el tiempo se suma desde esa fecha.` : "Cuenta desde hoy."}</p>
    <div class="opciones" id="ops">
      <button data-m="1" class="on">1 mes</button><button data-m="3">3 meses</button><button data-m="6">6 meses</button><button data-m="12">12 meses</button>
      <button data-m="fecha">Otra fecha</button><button data-m="sin">Sin vencimiento (tus equipos)</button>
    </div>
    <div class="campo" id="campo-fecha"><label>Quedará vigente hasta</label><input id="rv" type="date"></div>
    <div class="campo" id="campo-valor"><label>Valor recibido (opcional, para tu historial de pagos)</label><input id="rp" inputmode="numeric" placeholder="0"></div>
    ${!est.vigente && e.vence ? `<div class="campo"><label>¿Cambió de computador? Código nuevo (opcional)</label><input id="rc" class="codigo" autocapitalize="characters" placeholder="Déjalo vacío si es el mismo"></div>` : ""}
    <div id="nota-sin" class="aviso ambar" style="display:none">La clave sin vencimiento y sin límite de empresas es solo para tus propios computadores.</div>
    <div class="botones dos"><button class="btn" id="rx">Cancelar</button><button class="btn primario" id="rg">Generar clave</button></div>`);
  const pintar = () => {
    $$("#ops button").forEach((b) => b.classList.toggle("on", modo === "meses" ? b.dataset.m === String(meses) : b.dataset.m === modo));
    $("#campo-fecha").style.display = modo === "sin" ? "none" : "";
    $("#nota-sin").style.display = modo === "sin" ? "" : "none";
    $("#rv").disabled = modo !== "fecha";
    if (modo === "meses") $("#rv").value = sumarMeses(base, meses);
  };
  $$("#ops button").forEach((b) => (b.onclick = () => {
    const m = b.dataset.m;
    if (m === "fecha" || m === "sin") modo = m; else { modo = "meses"; meses = Number(m); }
    pintar();
  }));
  pintar();
  $("#rx").onclick = cerrarHoja;
  $("#rg").onclick = (ev) => conCarga(ev.target, async () => {
    const sinVenc = modo === "sin";
    const vence = $("#rv").value;
    if (!sinVenc) {
      if (!vence) throw new Error("Escoge hasta qué fecha queda vigente.");
      if (vence < hoy()) throw new Error("La fecha ya pasó.");
    }
    const valor = Number(($("#rp").value || "").replace(/\D/g, "")) || 0;
    let codigo = null;
    const nuevoCod = $("#rc") && $("#rc").value.trim();
    if (nuevoCod) {
      codigo = (await leerCodigo(nuevoCod)).texto;
      if (codigo === e.codigo) codigo = null;
    }
    const k = await emitir(c, e, { motivo: e.vence || e.sinVenc ? "Renovación" : "Primera clave", vence, sinVenc, codigo });
    if (codigo) { e.traslados.push({ fecha: hoy(), de: e.codigo, a: codigo }); e.codigo = codigo; e.cancelado = false; k.motivo += " (computador nuevo)"; }
    e.sinVenc = sinVenc;
    e.vence = sinVenc ? null : vence;
    if (valor) c.pagos.push({ id: nuevoId(), fecha: hoy(), equipoId: e.id, concepto: sinVenc ? "Licencia sin vencimiento" : modo === "meses" ? `Mensualidad · ${meses} mes${meses === 1 ? "" : "es"}` : `Licencia hasta ${fecha(vence)}`, meses: modo === "meses" ? meses : null, valor });
    await guardar();
    cerrarHoja();
    pantallaResultado(c, e, k, true);
  });
}

function dialogoCupo(c, e) {
  const est = estadoEquipo(e);
  if (e.sinVenc) return tostada("Este equipo ya no tiene límite de empresas.");
  hoja(`<h2>Ampliar cupo · ${esc(e.nombre)}</h2>
    <p class="muted" style="margin-top:0">Hoy permite ${cupoTotal(e)} empresas. El pago es una sola vez: las renovaciones conservan el cupo.</p>
    <div class="campo"><label>Empresas extra</label><input id="xn" inputmode="numeric" value="1"></div>
    <div class="campo"><label>Valor recibido (opcional)</label><input id="xp" inputmode="numeric" placeholder="0"></div>
    ${est.vigente ? "" : `<div class="aviso ambar">La licencia no está vigente: el cupo queda guardado y saldrá en la próxima clave.</div>`}
    <div class="botones dos"><button class="btn" id="xx">Cancelar</button><button class="btn primario" id="xg">${est.vigente ? "Ampliar y generar clave" : "Guardar"}</button></div>`);
  $("#xx").onclick = cerrarHoja;
  $("#xg").onclick = (ev) => conCarga(ev.target, async () => {
    const n = parseInt($("#xn").value, 10);
    if (!(n > 0)) throw new Error("Escribe cuántas empresas extra.");
    const valor = Number(($("#xp").value || "").replace(/\D/g, "")) || 0;
    e.extras = (e.extras || 0) + n;
    if (valor) c.pagos.push({ id: nuevoId(), fecha: hoy(), equipoId: e.id, concepto: `Cupo extra · ${n} empresa${n === 1 ? "" : "s"}`, meses: null, valor });
    if (!est.vigente) { await guardar(); cerrarHoja(); tostada("Cupo guardado."); return ruta(); }
    const k = await emitir(c, e, { motivo: `Cupo ampliado a ${cupoTotal(e)} empresas`, vence: e.vence, sinVenc: false });
    await guardar();
    cerrarHoja();
    pantallaResultado(c, e, k, true);
  });
}

function dialogoLiberar(c, e) {
  const est = estadoEquipo(e);
  if (!est.vigente) return tostada("La licencia de este equipo no está vigente. Primero renuévala.", true);
  if (e.sinVenc) return tostada("Este equipo no tiene límite de empresas.");
  hoja(`<h2>Liberar cupo · ${esc(e.nombre)}</h2>
    <p class="muted" style="margin-top:0">Para cuando el cliente eliminó una empresa que ya no maneja y quiere usar ese cupo con otra.
    Escribe el NIT de la empresa que eliminó (sin dígito de verificación).</p>
    <div class="campo"><label>NIT de la empresa eliminada</label><input id="ln" inputmode="numeric" placeholder="900123456"></div>
    <div class="botones dos"><button class="btn" id="lx">Cancelar</button><button class="btn primario" id="lg">Generar clave</button></div>`);
  $("#lx").onclick = cerrarHoja;
  $("#lg").onclick = (ev) => conCarga(ev.target, async () => {
    const nit = ($("#ln").value.split("-")[0] || "").replace(/\D/g, "");
    if (nit.length < 5 || nit.length > 12) throw new Error("El NIT no es válido.");
    const k = await emitir(c, e, { motivo: `Cupo liberado (NIT ${nit})`, vence: e.vence, sinVenc: false, liberar: [nit] });
    e.liberados.push({ fecha: hoy(), nit });
    await guardar();
    cerrarHoja();
    pantallaResultado(c, e, k, true);
  });
}

function dialogoTrasladar(c, e) {
  const est = estadoEquipo(e);
  if (!est.vigente) return tostada("La clave está vencida: usa «Renovar» y escribe ahí el código del computador nuevo.", true);
  hoja(`<h2>Cambió de computador · ${esc(e.nombre)}</h2>
    <p class="muted" style="margin-top:0">La licencia pasa al computador nuevo con la misma fecha (${e.sinVenc ? "sin vencimiento" : "hasta " + fecha(e.vence)}), sin costo.</p>
    <div class="campo"><label>Código del computador nuevo</label><input id="tc" class="codigo" autocapitalize="characters" placeholder="ABCD-EFGH-JKLM-NPQR"></div>
    <div class="campo"><label>Nombre del equipo (opcional)</label><input id="tn" value="${esc(e.nombre)}"></div>
    <label class="fila" style="margin-bottom:12px"><input type="checkbox" id="tcan" checked style="width:auto"> <span>Cancelar el computador viejo (se apaga cuando tenga internet)</span></label>
    <div class="botones dos"><button class="btn" id="tx">Cancelar</button><button class="btn primario" id="tg">Generar clave</button></div>`);
  $("#tx").onclick = cerrarHoja;
  $("#tg").onclick = (ev) => conCarga(ev.target, async () => {
    const cod = (await leerCodigo($("#tc").value)).texto;
    if (cod === e.codigo) throw new Error("Es el mismo código de ahora.");
    const k = await emitir(c, e, { motivo: "Cambio de computador", vence: e.vence, sinVenc: e.sinVenc, codigo: cod });
    e.traslados.push({ fecha: hoy(), de: e.codigo, a: cod });
    const cancelarViejo = $("#tcan").checked;
    if (cancelarViejo) ponerCancelado(e.codigo, c.nombre, e.nombre, "Computador viejo (traslado)");
    e.codigo = cod;
    e.nombre = $("#tn").value.trim() || e.nombre;
    await guardar();
    cerrarHoja();
    pantallaResultado(c, e, k, true);
  });
}

function numeroWa(t) {
  let d = (t || "").replace(/\D/g, "");
  if (d.length === 10 && d.startsWith("3")) d = "57" + d;
  return d;
}
function mensajeClave(c, e, k) {
  return `Hola ${c.nombre}, esta es tu clave de KontaGo para el equipo «${e.nombre}»${k.sinVenc ? ", sin vencimiento" : `, vigente hasta el ${fecha(k.vence)}`}:\n\n${k.clave}\n\n` +
    "Abre KontaGo, toca «Poner clave», pégala y dale «Activar».";
}

function pantallaResultado(c, e, k, nueva) {
  hoja(`<h2>${nueva ? "Clave lista" : "Clave"}</h2>
    <ul class="lista">
      <li><span class="crece muted">Cliente</span><b>${esc(c.nombre)}</b></li>
      <li><span class="crece muted">Equipo</span><b>${esc(e.nombre)}</b></li>
      <li><span class="crece muted">Código</span><span class="codigo">${esc(k.codigo || e.codigo)}</span></li>
      <li><span class="crece muted">Vigente hasta</span><b>${k.sinVenc ? "Sin vencimiento" : fecha(k.vence)}</b></li>
      <li><span class="crece muted">Empresas</span><b>${k.cupo ? k.cupo : "Sin límite"}</b></li>
    </ul>
    <div class="clave" style="margin:10px 0">${esc(k.clave)}</div>
    <div class="botones">
      ${c.whatsapp ? `<button class="btn verde bloque" id="wa">Enviar por WhatsApp</button>` : `<div class="muted peq">Agrega el WhatsApp del cliente para enviarla directo.</div>`}
      <div class="botones dos"><button class="btn" id="cp">Copiar clave</button><button class="btn" id="cm">Copiar mensaje</button></div>
      <button class="btn bloque" id="ok">Listo</button>
    </div>`);
  if ($("#wa")) $("#wa").onclick = () => { window.location.href = `https://wa.me/${numeroWa(c.whatsapp)}?text=${encodeURIComponent(mensajeClave(c, e, k))}`; };
  $("#cp").onclick = () => copiar(k.clave, "Clave copiada");
  $("#cm").onclick = () => copiar(mensajeClave(c, e, k), "Mensaje copiado");
  $("#ok").onclick = () => { cerrarHoja(); ruta(); };
}

// ------------------------------------------------------------------ clave de dueño
function dialogoEntrada(codigo = "", lugar = "") {
  let dias = 1;
  hoja(`<h2>Entrar yo en un computador</h2>
    <p class="muted" style="margin-top:0">Clave solo para ti: sin límite de empresas y no reemplaza la licencia del cliente. Al vencerse, el computador vuelve a lo que tenía.</p>
    <div class="campo"><label>Código del computador (lo muestra KontaGo)</label><input id="dc" class="codigo" autocapitalize="characters" value="${esc(codigo)}" placeholder="ABCD-EFGH-JKLM-NPQR"></div>
    <div class="campo"><label>¿Dónde es? (opcional)</label><input id="dl" value="${esc(lugar)}" placeholder="Ej. Oficina de Comercializadora X"></div>
    <div class="opciones" id="dops"><button data-d="1" class="on">Solo hoy</button><button data-d="7">7 días</button><button data-d="30">30 días</button></div>
    <div class="muted" id="dhasta" style="margin-bottom:12px"></div>
    <div class="botones dos"><button class="btn" id="dx">Cancelar</button><button class="btn primario" id="dg">Generar clave</button></div>`);
  const vence = () => { const [y, m, d] = hoy().split("-").map(Number); const f = new Date(Date.UTC(y, m - 1, d + dias - 1)); return f.toISOString().slice(0, 10); };
  const pintar = () => {
    $$("#dops button").forEach((b) => b.classList.toggle("on", Number(b.dataset.d) === dias));
    $("#dhasta").textContent = `Sirve hasta el ${fecha(vence())}.`;
  };
  $$("#dops button").forEach((b) => (b.onclick = () => { dias = Number(b.dataset.d); pintar(); }));
  pintar();
  $("#dx").onclick = cerrarHoja;
  $("#dg").onclick = (ev) => conCarga(ev.target, async () => {
    const cod = (await leerCodigo($("#dc").value)).texto;
    const k = { id: nuevoId(), fecha: hoy(), codigo: cod, lugar: $("#dl").value.trim(), vence: vence(), dias };
    k.clave = await hacerClave(cod, k.vence, 0, [], true);
    S.entradas = S.entradas || [];
    S.entradas.push(k);
    await guardar();
    cerrarHoja();
    resultadoEntrada(k);
  });
}

function resultadoEntrada(k) {
  hoja(`<h2>Clave de dueño</h2>
    <ul class="lista">
      ${k.lugar ? `<li><span class="crece muted">Lugar</span><b>${esc(k.lugar)}</b></li>` : ""}
      <li><span class="crece muted">Código</span><span class="codigo">${esc(k.codigo)}</span></li>
      <li><span class="crece muted">Sirve hasta</span><b>${fecha(k.vence)}</b></li>
    </ul>
    <div class="clave" style="margin:10px 0">${esc(k.clave)}</div>
    <div class="botones"><button class="btn primario bloque" id="cp">Copiar clave</button>
      <button class="btn bloque" id="otra">Otra clave para este computador</button>
      <button class="btn bloque" id="ok">Listo</button></div>`);
  $("#cp").onclick = () => copiar(k.clave, "Clave copiada");
  $("#otra").onclick = () => dialogoEntrada(k.codigo, k.lugar);
  $("#ok").onclick = () => { cerrarHoja(); ruta(); };
}

function pantallaEntradas() {
  const lista = [...(S.entradas || [])].reverse();
  const h = hoy();
  pantalla("Mis entradas", `
    <button class="btn primario bloque" id="nueva" style="margin-bottom:12px">Entrar yo en un computador</button>
    <div class="tarjeta"><ul class="lista">${lista.length ? lista.map((k) => `<li class="toca" data-k="${k.id}"><div class="crece">
      <div class="titulo">${esc(k.lugar || "Computador")}</div><div class="muted peq codigo">${esc(k.codigo)}</div></div>
      <span class="chip ${k.vence >= h ? "verde" : "gris"}">${k.vence >= h ? "Hasta " + fecha(k.vence) : "Vencida"}</span></li>`).join("")
      : `<li class="vacio">Todavía no has entrado en ningún computador.</li>`}</ul></div>`, { atras: "#/", tab: "clientes" });
  $("#nueva").onclick = () => dialogoEntrada();
  $$("[data-k]").forEach((li) => (li.onclick = () => resultadoEntrada(S.entradas.find((x) => x.id === li.dataset.k))));
}

// ------------------------------------------------------------------ lista de cancelados
function ponerCancelado(codigo, cliente, equipo, motivo) {
  S.cancelados = (S.cancelados || []).filter((x) => x.codigo !== codigo);
  S.cancelados.push({ codigo, cliente, equipo, motivo, fecha: hoy() });
  S.cancelPendiente = true;
}
function quitarCancelado(codigo) {
  S.cancelados = (S.cancelados || []).filter((x) => x.codigo !== codigo);
  S.cancelPendiente = true;
}
function avisoSubirCancelados() {
  hoja(`<h2>Falta subir la lista</h2>
    <p class="muted" style="margin-top:0">Para que KontaGo se entere, descarga el archivo de cancelados y súbelo a tu GitHub (Add file → Upload files → Commit changes).</p>
    <div class="botones"><button class="btn primario bloque" id="cb">Descargar archivo</button><button class="btn bloque" id="cl">Después</button></div>`);
  $("#cb").onclick = (ev) => conCarga(ev.target, async () => { await descargarCancelados(); cerrarHoja(); });
  $("#cl").onclick = cerrarHoja;
}
function bajarArchivo(datos, nombre, tipo) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([datos], { type: tipo }));
  a.download = nombre;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 5000);
}
async function descargarCancelados() {
  const ahora = new Date();
  const p2 = (n) => String(n).padStart(2, "0");
  const marca = `${hoy()}T${p2(ahora.getHours())}:${p2(ahora.getMinutes())}:${p2(ahora.getSeconds())}`;
  const datos = JSON.stringify({ fecha: marca, codigos: (S.cancelados || []).map((x) => x.codigo) });
  const firma = await Ed.firmar(deB64(S.semilla), new TextEncoder().encode("KONTAGO-CAN1" + datos));
  const nombre = `kontago-cancelados-${marca.replace(/[-:T]/g, "")}.json`;
  bajarArchivo(JSON.stringify({ tipo: "kontago-cancelados", datos, firma: b32(firma) }), nombre, "application/json");
  S.cancelPendiente = false;
  await guardar();
  tostada(`Descargado ${nombre}. Súbelo a GitHub.`);
  if (location.hash === "#/ajustes" || location.hash === "#/" || !location.hash) ruta();
}

// ------------------------------------------------------------------ firmar actualizaciones
function firmarActualizacion() {
  const inp = document.createElement("input");
  inp.type = "file";
  inp.accept = ".zip,application/zip";
  inp.onchange = async () => {
    const f = inp.files[0];
    if (!f) return;
    const m = f.name.match(/(\d+\.\d+\.\d+)/);
    hoja(`<h2>Firmar actualización</h2>
      <p class="muted" style="margin-top:0">Archivo: <b>${esc(f.name)}</b></p>
      <div class="campo"><label>Versión (revisa que coincida con el nombre del zip)</label><input id="fv" value="${esc(m ? m[1] : "")}" inputmode="decimal" placeholder="1.0.3"></div>
      <div class="botones dos"><button class="btn" id="fx">Cancelar</button><button class="btn primario" id="fg">Firmar</button></div>`);
    $("#fx").onclick = cerrarHoja;
    $("#fg").onclick = (ev) => conCarga(ev.target, async () => {
      const version = $("#fv").value.trim();
      if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error("Escribe la versión así: 1.0.3");
      const zip = new Uint8Array(await f.arrayBuffer());
      if (zip[0] !== 0x50 || zip[1] !== 0x4b) throw new Error("Ese archivo no es un zip.");
      const sha = [...new Uint8Array(await crypto.subtle.digest("SHA-256", zip))].map((b) => b.toString(16).padStart(2, "0")).join("");
      const meta = new TextEncoder().encode(JSON.stringify({ v: 1, version, sha256: sha, fecha: hoy() }));
      const firma = await Ed.firmar(deB64(S.semilla), Ed.unir(new TextEncoder().encode("KONTAGO-UPD1"), meta));
      const largo = new Uint8Array([(meta.length >>> 24) & 255, (meta.length >>> 16) & 255, (meta.length >>> 8) & 255, meta.length & 255]);
      const paquete = Ed.unir(new TextEncoder().encode("KGUP1\n"), largo, meta, firma, zip);
      const nombre = `kontago-${version}.kgup`;
      bajarArchivo(paquete, nombre, "application/octet-stream");
      hoja(`<h2>Actualización firmada</h2>
        <div class="aviso verde">Se descargó <b>${esc(nombre)}</b>.</div>
        <p class="muted">Súbelo a tu GitHub: <b>Add file → Upload files</b>, escoge ese archivo y <b>Commit changes</b>. En unos minutos cada KontaGo con internet avisará la actualización.</p>
        <p class="muted peq">Para un computador sin internet, pásale ese mismo archivo y lo carga en «Actualizar KontaGo».</p>
        <div class="botones"><button class="btn bloque" id="otra">Descargar otra vez</button><button class="btn primario bloque" id="ok">Listo</button></div>`);
      $("#otra").onclick = () => bajarArchivo(paquete, nombre, "application/octet-stream");
      $("#ok").onclick = cerrarHoja;
    });
  };
  inp.click();
}

// ------------------------------------------------------------------ pagos
function pantallaPagos() {
  const todos = [];
  for (const c of S.clientes) for (const p of c.pagos) todos.push({ ...p, cliente: c.nombre, equipo: c.equipos.find((e) => e.id === p.equipoId)?.nombre });
  todos.sort((a, b) => b.fecha.localeCompare(a.fecha));
  const meses = [...new Set(todos.map((p) => p.fecha.slice(0, 7)))];
  const actual = hoy().slice(0, 7);
  if (!meses.includes(actual)) meses.unshift(actual);
  const nombreMes = (m) => { const [y, mm] = m.split("-"); return ["Enero", "Febrero", "Marzo", "Abril", "Mayo", "Junio", "Julio", "Agosto", "Septiembre", "Octubre", "Noviembre", "Diciembre"][Number(mm) - 1] + " " + y; };
  pantalla("Pagos", `
    <div class="campo"><select id="mes">${meses.map((m) => `<option value="${m}">${nombreMes(m)}</option>`).join("")}<option value="">Todos</option></select></div>
    <div class="tarjeta" id="tabla"></div>`, { tab: "pagos" });
  const pintar = () => {
    const m = $("#mes").value;
    $("#tabla").innerHTML = tablaPagos(todos.filter((p) => !m || p.fecha.startsWith(m)), true);
  };
  $("#mes").onchange = pintar;
  pintar();
}

// ------------------------------------------------------------------ ajustes y respaldo
function pantallaAjustes() {
  pantalla("Ajustes", `
    <div class="tarjeta"><h2>Código de verificación</h2>
      <p class="muted">Va dentro de KontaGo para que reconozca tus claves. No es secreto.</p>
      <div class="clave pub">${esc(agrupar(S.publica, 4, " "))}</div>
      <div style="margin-top:10px"><button class="btn bloque" id="copiar-pub">Copiar</button></div></div>
    <div class="tarjeta"><h2>Respaldo</h2>
      <p class="muted">${S.ultimoRespaldo ? `Último respaldo: ${fecha(S.ultimoRespaldo)}.` : "Todavía no has guardado un respaldo."}
      ${S.cambios ? "<b>Tienes cambios sin respaldo.</b>" : ""} El respaldo va cifrado con tu PIN de ese momento.</p>
      <div class="botones"><button class="btn primario bloque" id="resp">Guardar respaldo</button>
      <button class="btn bloque" id="rest">Restaurar un respaldo</button></div></div>
    <div class="tarjeta"><h2>Actualizaciones de KontaGo</h2>
      <p class="muted">Escoge el zip de la actualización (KontaGo_actualizacion_X.zip). La app lo firma y te da el archivo <b>.kgup</b> para subir a GitHub.</p>
      <button class="btn primario bloque" id="firmar">Firmar actualización</button></div>
    <div class="tarjeta"><h2>Computadores cancelados</h2>
      ${(S.cancelados || []).length ? `<ul class="lista">${S.cancelados.map((x) => `<li><div class="crece"><div class="titulo">${esc(x.cliente)} · ${esc(x.equipo)}</div>
        <div class="muted peq codigo">${esc(x.codigo)}</div><div class="muted peq">${esc(x.motivo)} · ${fecha(x.fecha)}</div></div>
        <button class="btn chico" data-reac="${esc(x.codigo)}">Reactivar</button></li>`).join("")}</ul>` : `<p class="muted">No hay computadores cancelados.</p>`}
      ${S.cancelPendiente ? `<div class="aviso rojo">La lista cambió y falta subirla a GitHub.</div>` : ""}
      <button class="btn bloque" id="can-bajar">Descargar archivo de cancelados</button></div>
    <div class="tarjeta"><h2>Seguridad</h2><div class="botones">
      <button class="btn bloque" id="pin">Cambiar PIN</button><button class="btn bloque" id="bloquear">Bloquear ahora</button></div></div>
    <p class="muted peq" style="text-align:center">KontaGo Licencias ${VERSION}</p>`, { tab: "ajustes" });
  $("#copiar-pub").onclick = () => copiar(S.publica, "Código de verificación copiado");
  $("#resp").onclick = (ev) => conCarga(ev.target, guardarRespaldo);
  $("#rest").onclick = () => elegirRespaldo();
  $("#pin").onclick = () => dialogoPin();
  $("#bloquear").onclick = bloquear;
  $("#firmar").onclick = () => firmarActualizacion();
  $("#can-bajar").onclick = (ev) => conCarga(ev.target, descargarCancelados);
  $$("[data-reac]").forEach((b) => (b.onclick = (ev) => conCarga(ev.target, async () => {
    const cod = b.dataset.reac;
    if (!confirm("¿Reactivar este computador?")) return;
    quitarCancelado(cod);
    for (const c of S.clientes) for (const e of c.equipos) if (e.codigo === cod) e.cancelado = false;
    await guardar();
    ruta();
    avisoSubirCancelados();
  })));
}

async function guardarRespaldo() {
  const antes = { ...S };
  S.ultimoRespaldo = hoy();
  S.cambios = false;
  const paquete = await cifrar(S);
  const nombre = `kontago-licencias-respaldo-${hoy()}.json`;
  const archivo = new File([JSON.stringify(paquete)], nombre, { type: "application/json" });
  let hecho = false;
  try {
    if (navigator.canShare && navigator.canShare({ files: [archivo] })) {
      await navigator.share({ files: [archivo], title: "Respaldo KontaGo Licencias", text: "Respaldo de KontaGo Licencias (cifrado con mi PIN)" });
      hecho = true;
    }
  } catch (e) {
    if (e && e.name === "AbortError") { Object.assign(S, antes); throw new Error("No se guardó el respaldo."); }
  }
  if (!hecho) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(archivo);
    a.download = nombre;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 3000);
  }
  await guardar(false);
  tostada("Respaldo listo. Guárdalo en tu correo.");
  if (location.hash !== "#/primera") ruta();
}

function elegirRespaldo() {
  const inp = document.createElement("input");
  inp.type = "file";
  inp.accept = ".json,application/json";
  inp.onchange = async () => {
    const f = inp.files[0];
    if (!f) return;
    let paquete;
    try { paquete = JSON.parse(await f.text()); if (paquete.tipo !== "kontago-licencias") throw new Error(); }
    catch (e) { return tostada("Ese archivo no es un respaldo de KontaGo Licencias.", true); }
    hoja(`<h2>Restaurar respaldo</h2>
      <p class="muted" style="margin-top:0">Escribe el PIN que tenías cuando guardaste ese respaldo.${S ? " Lo que tienes ahora en la app se reemplaza." : ""}</p>
      <div class="campo"><input id="rpin" type="password" inputmode="numeric" placeholder="PIN"></div>
      <div class="botones dos"><button class="btn" id="rx">Cancelar</button><button class="btn primario" id="rg">Restaurar</button></div>`);
    $("#rx").onclick = cerrarHoja;
    $("#rg").onclick = (ev) => conCarga(ev.target, async () => {
      let r;
      try { r = await descifrar(paquete, $("#rpin").value.trim()); }
      catch (e) { throw new Error("PIN incorrecto para ese respaldo."); }
      S = r.datos; LLAVE = r.llave; SAL = r.sal;
      S.cambios = false;
      await guardar(false);
      cerrarHoja();
      tostada("Respaldo restaurado.");
      location.hash = "#/";
      ruta();
    });
  };
  inp.click();
}

function dialogoPin() {
  hoja(`<h2>Cambiar PIN</h2>
    <div class="campo"><label>PIN actual</label><input id="pa" type="password" inputmode="numeric"></div>
    <div class="campo"><label>PIN nuevo (6 números o más)</label><input id="pn" type="password" inputmode="numeric"></div>
    <div class="campo"><label>Repite el PIN nuevo</label><input id="pr" type="password" inputmode="numeric"></div>
    <div class="aviso ambar">Después de cambiarlo, guarda un respaldo nuevo: los anteriores siguen abriendo con el PIN viejo.</div>
    <div class="botones dos"><button class="btn" id="px">Cancelar</button><button class="btn primario" id="pg">Cambiar</button></div>`);
  $("#px").onclick = cerrarHoja;
  $("#pg").onclick = (ev) => conCarga(ev.target, async () => {
    try { await descifrar(JSON.parse(localStorage.getItem(ALMACEN)), $("#pa").value.trim()); }
    catch (e) { throw new Error("El PIN actual no es correcto."); }
    const a = $("#pn").value.trim();
    if (!/^\d{6,}$/.test(a)) throw new Error("El PIN nuevo debe tener al menos 6 números.");
    if (a !== $("#pr").value.trim()) throw new Error("Los dos PIN nuevos no son iguales.");
    SAL = crypto.getRandomValues(new Uint8Array(16));
    LLAVE = await llaveDePin(a, SAL);
    await guardar();
    cerrarHoja();
    tostada("PIN cambiado. Guarda un respaldo nuevo.");
    ruta();
  });
}

function bloquear() {
  S = null; LLAVE = null; SAL = null;
  cerrarHoja();
  ruta();
}

// ------------------------------------------------------------------ rutas
function ruta() {
  if (!localStorage.getItem(ALMACEN)) return pantallaBienvenida();
  if (!S) return pantallaBloqueo();
  const h = location.hash || "#/";
  let m;
  if (h === "#/primera") return pantallaPrimera();
  if ((m = h.match(/^#\/c\/([\w]+)$/))) return pantallaCliente(m[1]);
  if ((m = h.match(/^#\/e\/([\w]+)\/([\w]+)$/))) return pantallaEquipo(m[1], m[2]);
  if (h === "#/pagos") return pantallaPagos();
  if (h === "#/entradas") return pantallaEntradas();
  if (h === "#/ajustes") return pantallaAjustes();
  return pantallaClientes();
}

window.addEventListener("hashchange", () => { cerrarHoja(); ruta(); });
document.addEventListener("visibilitychange", () => {
  if (document.hidden) OCULTA_DESDE = Date.now();
  else if (S && OCULTA_DESDE && Date.now() - OCULTA_DESDE > 5 * 60 * 1000) bloquear();
});
if ("serviceWorker" in navigator && location.protocol === "https:") navigator.serviceWorker.register("sw.js").catch(() => {});
ruta();
