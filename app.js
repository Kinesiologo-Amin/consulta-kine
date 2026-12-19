/* Consulta Kine — datos cifrados en el equipo.
   Todo corre en el navegador. Opcional: sincronización entre equipos vía Supabase, solo con el sobre cifrado. */
'use strict';

/* ---------- utilidades ---------- */
const $ = (s, el = document) => el.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const nowISO = () => new Date().toISOString();
const pad = n => String(n).padStart(2, '0');
const todayISO = (d = new Date()) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const nl = v => esc(v).replace(/\n/g, '<br>');
const r1 = n => (n == null || isNaN(n)) ? null : Math.round(n * 10) / 10;
const dObj = iso => new Date(iso + 'T12:00:00');
const fFecha = iso => iso ? dObj(iso).toLocaleDateString('es-CL', { day: 'numeric', month: 'short', year: 'numeric' }) : '—';
const fFechaLarga = iso => iso ? dObj(iso).toLocaleDateString('es-CL', { weekday: 'long', day: 'numeric', month: 'long' }) : '';
const fStamp = iso => new Date(iso).toLocaleString('es-CL', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const addDays = (iso, n) => { const d = dObj(iso); d.setDate(d.getDate() + n); return todayISO(d); };
const edad = nac => { if (!nac) return null; const n = dObj(nac), h = new Date(); let e = h.getFullYear() - n.getFullYear(); if (h < new Date(h.getFullYear(), n.getMonth(), n.getDate())) e--; return e; };
const iniciales = nombre => (nombre || '').split(/\s+/).filter(Boolean).slice(0, 3).map(w => w[0].toUpperCase()).join('');
function b64(u8) { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); }
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

/* ---------- almacenamiento local (IndexedDB) ---------- */
const idb = {
  db: null,
  open() { return new Promise((res, rej) => { const r = indexedDB.open('consulta-kine', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => { this.db = r.result; res(); }; r.onerror = () => rej(r.error); }); },
  get(k) { return new Promise((res, rej) => { const q = this.db.transaction('kv').objectStore('kv').get(k); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); },
  set(k, v) { return new Promise((res, rej) => { const t = this.db.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); },
};

/* ---------- cifrado (AES-GCM 256, clave derivada con PBKDF2) ---------- */
let KEY = null, SALT = null, S = null, DIR = null;
const ITER = 600000;
async function deriveKey(pass, salt, iter = ITER) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function sellar() {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, KEY, enc.encode(JSON.stringify(S))));
  return { app: 'consulta-kine', v: 1, iter: ITER, salt: b64(SALT), iv: b64(iv), ct: b64(ct), guardado: nowISO() };
}
async function abrirSobre(sobre, pass) {
  const salt = unb64(sobre.salt);
  // Se prueban las iteraciones declaradas y, por si acaso, la otra versión.
  const intentos = [...new Set([sobre.iter || 310000, ITER, 310000])];
  for (const it of intentos) {
    try {
      const k = await deriveKey(pass, salt, it);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(sobre.iv) }, k, unb64(sobre.ct));
      // La clave que se usa para guardar siempre corresponde a ITER, que es lo que dice el sobre nuevo.
      const key = it === ITER ? k : await deriveKey(pass, salt, ITER);
      return { key, salt, data: JSON.parse(dec.decode(pt)) };
    } catch (e) { /* probar la siguiente */ }
  }
  throw new Error('clave');
}

/* ---------- guardado y respaldo automático ---------- */
let saveTimer = null;
function save() { clearTimeout(saveTimer); setSaved('guardando'); saveTimer = setTimeout(guardarYa, 500); }
async function guardarYa() { saveTimer = null; await guardarLocal(); if (NUBE_RENDER_PEND && !$('.modal-bg')) { NUBE_RENDER_PEND = false; render(); } programarNube(); }
async function guardarLocal() {
  if (!KEY) return;
  const sobre = await sellar();
  await idb.set('vault', sobre);
  let respaldo = false;
  try {
    if (DIR && (await DIR.queryPermission({ mode: 'readwrite' })) === 'granted') {
      await escribirArchivo(DIR, 'consulta-kine.kine', JSON.stringify(sobre));
      const sub = await DIR.getDirectoryHandle('respaldos-diarios', { create: true });
      await escribirArchivo(sub, `respaldo-${todayISO()}.kine`, JSON.stringify(sobre));
      respaldo = true;
    }
  } catch (e) { console.warn('respaldo', e); }
  S.meta.ultimoGuardado = sobre.guardado;
  setSaved(respaldo ? 'respaldo' : 'local');
}
async function escribirArchivo(dir, nombre, texto) { const fh = await dir.getFileHandle(nombre, { create: true }); const w = await fh.createWritable(); await w.write(texto); await w.close(); }
function setSaved(estado) {
  const el = $('#saved'); if (!el) return;
  el.dataset.s = estado;
  el.textContent = { guardando: 'Guardando…', local: 'Guardado en este equipo', respaldo: 'Guardado y respaldado' }[estado];
}

/* ---------- modelo de datos ---------- */
function estadoVacio(nombre) {
  return { meta: { version: 1, creado: nowISO() }, config: { nombre: nombre || '', titulo: 'Kinesiólogo', registro: '', telefono: '', email: '', ciudad: '' }, pacientes: [], sesiones: [], escalas: [], citas: [], operativos: [], gastos: [], tutorias: [] };
}
function nuevoPaciente() {
  return {
    id: uid(), creado: nowISO(), estado: 'activo', demo: false,
    datos: { nombre: '', docTipo: 'RUT', rut: '', nacimiento: '', sexo: '', telefono: '', correo: '', direccion: '', comuna: '', prevision: '', ocupacion: '', contacto: '', representante: '' },
    derivacion: { medico: '', especialidad: '', fecha: '', diagnostico: '', indicacion: '' },
    antecedentes: { morbidos: '', quirurgicos: '', otros: '' },
    farmacos: { texto: '' },
    banderas: { presentes: 'sin evaluar', texto: '' },
    evaluacion: { fecha: '', area: '', motivo: '', inicio: '', eva: '', hallazgos: '', funcion: '' },
    cif: { estructura: '', actividad: '', participacion: '', contexto: '', prosa: '' },
    objetivos: [],
    consentimientos: [],
    plan: { frecuencia: '', intensidad: '', tiempo: '', tipo: '', domicilio: '' },
    alta: { fecha: '', motivo: '', estado: '' },
    historial: [],
  };
}
const autor = () => S.config.nombre || 'Profesional';
/* Nada se borra: cada cambio guarda la versión anterior con fecha y autor. */
function registrar(obj, seccion, antes, accion = 'corrección') { (obj.historial ||= []).push({ fecha: nowISO(), autor: autor(), seccion, accion, antes }); }
const pac = id => S.pacientes.find(p => p.id === id);
const sesionesDe = id => S.sesiones.filter(s => s.pacienteId === id).sort((a, b) => (a.fecha + (a.hora || '')).localeCompare(b.fecha + (b.hora || '')));
const escalasDe = id => S.escalas.filter(e => e.pacienteId === id && !e.anulada).sort((a, b) => a.fecha.localeCompare(b.fecha));
const citasDe = id => S.citas.filter(c => c.pacienteId === id);

/* ---------- escalas ----------
   La app NO reproduce el texto de los cuestionarios con derechos de autor:
   el paciente responde el formulario oficial y aquí se anota el puntaje de cada ítem. */
const AREAS = ['', 'Cuello', 'Hombro', 'Codo', 'Muñeca y mano', 'Columna dorsal', 'Columna lumbar', 'Cadera', 'Rodilla', 'Tobillo y pie', 'Otra'];
const SUGERIDAS = { 'Cuello': ['ndi'], 'Hombro': ['spadi', 'quickdash'], 'Codo': ['quickdash'], 'Muñeca y mano': ['quickdash'], 'Columna lumbar': ['odi'], 'Cadera': ['hoos'], 'Rodilla': ['koos'] };
const GENERALES = ['eva', 'psfs', 'pcs', 'groc'];
const items = (pref, n, min, max, extra = {}) => Array.from({ length: n }, (_, i) => ({ id: `${pref}${i + 1}`, label: `${pref}${i + 1}`, min, max, ...extra }));
const vals = (r, ids) => ids.map(id => r[id]).filter(v => v !== '' && v != null && v !== 'na').map(Number);
const sum = a => a.reduce((x, y) => x + y, 0);
function pctSecciones(r, defs, max) { const v = vals(r, defs.map(d => d.id)); if (!v.length) return null; return { principal: r1(sum(v) / (max * v.length) * 100), faltan: defs.length - v.length }; }
function subescalasKH(r, subs) {
  const out = {}; let faltan = 0;
  for (const [nombre, pref, n, minimo] of subs) { const v = vals(r, Array.from({ length: n }, (_, i) => `${pref}${i + 1}`)); faltan += n - v.length; out[nombre] = v.length >= minimo ? r1(100 - (sum(v) / v.length) * 100 / 4) : null; }
  const incompletas = Object.entries(out).filter(([, v]) => v == null).map(([k]) => k);
  return { principal: out['Dolor'], detalle: out, faltan, aviso: incompletas.length ? `Sin puntaje (faltan ítems): ${incompletas.join(', ')}.` : '' };
}
// Mínimo de ítems respondidos por subescala: KOOS User's Guide 2012 (koos.nu). HOOS: sin regla verificada, se exige la subescala completa.
const KOOS_SUBS = [['Síntomas', 'S', 7, 4], ['Dolor', 'P', 9, 5], ['AVD', 'A', 17, 9], ['Deporte/recreación', 'SP', 5, 3], ['Calidad de vida', 'Q', 4, 2]];
const HOOS_SUBS = [['Síntomas', 'S', 5, 5], ['Dolor', 'P', 10, 10], ['AVD', 'A', 17, 17], ['Deporte/recreación', 'SP', 4, 4], ['Calidad de vida', 'Q', 4, 4]];
const subItems = subs => subs.flatMap(([nombre, pref, n, _m]) => items(pref, n, 0, 4, { grupo: nombre }));

const NDI_SEC = ['Intensidad del dolor', 'Cuidado personal', 'Levantar peso', 'Lectura', 'Dolor de cabeza', 'Concentración', 'Trabajo', 'Conducir', 'Dormir', 'Actividades recreativas'];
const ODI_SEC = ['Intensidad del dolor', 'Cuidado personal', 'Levantar peso', 'Caminar', 'Estar sentado', 'Estar de pie', 'Dormir', 'Vida sexual', 'Vida social', 'Viajar'];
const SPADI_DOL = ['Dolor en su peor momento', 'Acostado sobre el lado afectado', 'Alcanzar algo en un estante alto', 'Tocarse la nuca', 'Empujar con el brazo afectado'];
const SPADI_DIS = ['Lavarse el pelo', 'Lavarse la espalda', 'Ponerse camiseta o polerón', 'Ponerse camisa abotonada', 'Ponerse pantalones', 'Poner algo en un estante alto', 'Cargar algo pesado (≈4,5 kg)', 'Sacar algo del bolsillo trasero'];

const SCALES = {
  eva: {
    nombre: 'EVA / ENA — intensidad del dolor', corto: 'EVA', mejor: 'baja', unidad: '/10', max: 10,
    ayuda: '0 = sin dolor · 10 = el peor dolor imaginable.',
    fuente: 'Escala numérica de dolor 0–10, de uso libre. Hawker GA et al. Arthritis Care Res 2011;63(S11):S240-52.',
    items: [{ id: 'v', label: 'Dolor', min: 0, max: 10 }],
    calc: r => { const v = vals(r, ['v']); return v.length ? { principal: v[0] } : null; },
  },
  psfs: {
    nombre: 'PSFS — Escala funcional específica del paciente', corto: 'PSFS', mejor: 'alta', unidad: '/10', max: 10, tipo: 'psfs',
    ayuda: 'El paciente nombra hasta 5 actividades que le cuesta hacer y puntúa cada una: 0 = incapaz de hacerla · 10 = la hace como antes del problema. Puntaje = promedio. Repite las mismas actividades en cada control.',
    fuente: 'Stratford P et al. Physiother Can 1995;47(4):258-63. De uso libre.',
    calc: r => { const v = (r.act || []).filter(a => a.v !== '' && a.v != null).map(a => +a.v); return v.length ? { principal: r1(sum(v) / v.length) } : null; },
  },
  groc: {
    nombre: 'GROC — Cambio global percibido', corto: 'GROC', mejor: 'alta', unidad: '', max: 7, min: -7, soloControl: true,
    ayuda: 'Se pregunta en los controles y al alta: ¿cómo está hoy comparado con el inicio del tratamiento? −7 = muchísimo peor · 0 = igual · +7 = muchísimo mejor.',
    fuente: 'Jaeschke R, Singer J, Guyatt GH. Control Clin Trials 1989;10(4):407-15. Kamper SJ et al. J Man Manip Ther 2009;17(3):163-70.',
    items: [{ id: 'v', label: 'Cambio', min: -7, max: 7 }],
    calc: r => { const v = vals(r, ['v']); return v.length ? { principal: v[0] } : null; },
  },
  pcs: {
    nombre: 'PCS — Escala de catastrofización del dolor', corto: 'PCS', mejor: 'baja', unidad: '/52', max: 52,
    ayuda: '13 ítems de 0 (nada) a 4 (todo el tiempo). Total 0–52. Subescalas: rumiación (8–11), magnificación (6, 7, 13), desesperanza (1–5, 12).',
    fuente: 'Sullivan MJL, Bishop SR, Pivik J. Psychol Assess 1995;7(4):524-32. Versión española: García Campayo J et al. Med Clin (Barc) 2008;131(13):487-92. Licencia vía Mapi Research Trust (ePROVIDE): usa el formulario oficial.',
    items: items('Ítem ', 13, 0, 4),
    calc: r => {
      const g = ids => vals(r, ids.map(i => `Ítem ${i}`)); const all = g([...Array(13)].map((_, i) => i + 1));
      if (!all.length) return null;
      if (all.length < 13) return { principal: null, aviso: `Faltan ${13 - all.length} ítem(s): la PCS se calcula con los 13 respondidos.` };
      return { principal: sum(all), detalle: { 'Rumiación': sum(g([8, 9, 10, 11])), 'Magnificación': sum(g([6, 7, 13])), 'Desesperanza': sum(g([1, 2, 3, 4, 5, 12])) } };
    },
  },
  ndi: {
    nombre: 'NDI — Índice de discapacidad cervical', corto: 'NDI', mejor: 'baja', unidad: '%', max: 100, area: 'Cuello',
    ayuda: '10 secciones de 0 a 5. Resultado en % = suma ÷ (5 × secciones respondidas) × 100.',
    fuente: 'Vernon H, Mior S. J Manipulative Physiol Ther 1991;14(7):409-15. Versión española: Andrade Ortega JA et al. Spine 2010;35(4):E114-8. Usa el formulario oficial.',
    items: NDI_SEC.map((l, i) => ({ id: `s${i + 1}`, label: l, min: 0, max: 5 })),
    calc: r => pctSecciones(r, SCALES.ndi.items, 5),
  },
  odi: {
    nombre: 'ODI — Índice de discapacidad de Oswestry', corto: 'ODI', mejor: 'baja', unidad: '%', max: 100, area: 'Columna lumbar',
    ayuda: '10 secciones de 0 a 5. Resultado en % = suma ÷ (5 × secciones respondidas) × 100.',
    fuente: 'Fairbank JCT, Pynsent PB. Spine 2000;25(22):2940-52. Licencia gratuita para uso clínico vía Mapi Research Trust (ePROVIDE).',
    items: ODI_SEC.map((l, i) => ({ id: `s${i + 1}`, label: l, min: 0, max: 5 })),
    calc: r => pctSecciones(r, SCALES.odi.items, 5),
  },
  spadi: {
    nombre: 'SPADI — Índice de dolor y discapacidad del hombro', corto: 'SPADI', mejor: 'baja', unidad: '%', max: 100, area: 'Hombro',
    ayuda: '13 ítems de 0 a 10 (5 de dolor, 8 de discapacidad). Los ítems "no aplica" no cuentan. Cada subescala y el total en %.',
    fuente: 'Roach KE et al. Arthritis Care Res 1991;4(4):143-9. Versión española: Membrilla-Mesa MD et al. Health Qual Life Outcomes 2015 (doi:10.1186/s12955-015-0397-z).',
    items: [...SPADI_DOL.map((l, i) => ({ id: `d${i + 1}`, label: l, min: 0, max: 10, grupo: 'Dolor' })), ...SPADI_DIS.map((l, i) => ({ id: `f${i + 1}`, label: l, min: 0, max: 10, grupo: 'Discapacidad', na: true }))],
    calc: r => {
      const d = vals(r, SPADI_DOL.map((_, i) => `d${i + 1}`)), f = vals(r, SPADI_DIS.map((_, i) => `f${i + 1}`));
      if (!d.length && !f.length) return null;
      const sinResp = SCALES.spadi.items.filter(it => r[it.id] === '' || r[it.id] == null).length;
      if (sinResp) return { principal: null, aviso: `Faltan ${sinResp} ítem(s) por marcar (usa N/A si no aplica).` };
      const p = a => a.length ? r1(sum(a) / (10 * a.length) * 100) : null;
      return { principal: p([...d, ...f]), detalle: { 'Dolor': p(d), 'Discapacidad': p(f) } };
    },
  },
  quickdash: {
    nombre: 'QuickDASH — Extremidad superior', corto: 'QuickDASH', mejor: 'baja', unidad: '/100', max: 100, area: 'Hombro, codo, muñeca y mano',
    ayuda: '11 ítems de 1 a 5. Puntaje = ((suma ÷ n) − 1) × 25. Necesita al menos 10 de 11 respondidos.',
    fuente: 'Beaton DE et al. J Bone Joint Surg Am 2005;87(5):1038-46. © Institute for Work & Health: uso clínico sin fines de lucro libre, con crédito a los autores. Usa el formulario oficial (dash.iwh.on.ca).',
    items: items('Ítem ', 11, 1, 5),
    calc: r => { const v = vals(r, SCALES.quickdash.items.map(i => i.id)); if (!v.length) return null; if (v.length < 10) return { principal: null, aviso: 'Faltan ítems: se necesitan al menos 10 de 11.' }; return { principal: r1((sum(v) / v.length - 1) * 25), faltan: 11 - v.length }; },
  },
  koos: {
    nombre: 'KOOS — Rodilla (gráfico: subescala Dolor)', corto: 'KOOS-Dolor', mejor: 'alta', unidad: '/100', max: 100, area: 'Rodilla',
    ayuda: '42 ítems de 0 a 4 en 5 subescalas. Cada subescala = 100 − (promedio × 100 ÷ 4). 100 = sin problemas. En el gráfico se sigue la subescala Dolor.',
    fuente: 'Roos EM et al. J Orthop Sports Phys Ther 1998;28(2):88-96. Roos EM, Lohmander LS. Health Qual Life Outcomes 2003;1:64. Licencia vía Mapi Research Trust: usa el formulario oficial.',
    items: subItems(KOOS_SUBS),
    calc: r => subescalasKH(r, KOOS_SUBS),
  },
  hoos: {
    nombre: 'HOOS — Cadera (gráfico: subescala Dolor)', corto: 'HOOS-Dolor', mejor: 'alta', unidad: '/100', max: 100, area: 'Cadera',
    ayuda: '40 ítems de 0 a 4 en 5 subescalas. Cada subescala = 100 − (promedio × 100 ÷ 4). 100 = sin problemas. En el gráfico se sigue la subescala Dolor.',
    fuente: 'Nilsdotter AK et al. BMC Musculoskelet Disord 2003;4:10. Licencia vía Mapi Research Trust: usa el formulario oficial.',
    items: subItems(HOOS_SUBS),
    calc: r => subescalasKH(r, HOOS_SUBS),
  },
};
const fmtPuntaje = (k, v) => v == null ? '—' : `${(k === 'groc' && v > 0) ? '+' : ''}${String(v).replace('.', ',')}${SCALES[k].unidad}`;
/* Lectura del cambio: solo dirección (mejor/peor), sin inventar umbrales. */
function lecturaNeutra(k, a, b) {
  if (a == null || b == null || k === 'groc') return { txt: '—', cls: '' };
  const d = r1(b - a); if (d === 0) return { txt: 'sin cambio', cls: 'igual' };
  const fav = SCALES[k].mejor === 'alta' ? d > 0 : d < 0;
  return { txt: `${d > 0 ? '+' : ''}${String(d).replace('.', ',')} (${SCALES[k].mejor === 'alta' ? 'mayor' : 'menor'} = mejor)`, cls: fav ? 'mejor' : 'peor' };
}
function lecturaCambio(k, a, b) {
  if (a == null || b == null || k === 'groc') return { txt: '', cls: '' };
  const d = r1(b - a); if (d === 0) return { txt: 'sin cambio', cls: 'igual' };
  const mejora = SCALES[k].mejor === 'alta' ? d > 0 : d < 0;
  return { txt: `${d > 0 ? '+' : ''}${String(d).replace('.', ',')} · ${mejora ? 'mejora' : 'retroceso'}`, cls: mejora ? 'mejor' : 'peor' };
}

/* ---------- gráfico de línea (SVG propio, sin librerías) ---------- */
function grafico(puntos, { min = 0, max = 10, mejor = 'baja', titulo = '', unidad = '' } = {}) {
  if (!puntos.length) return `<div class="vacio-graf">Aún no hay datos para graficar.</div>`;
  const W = 560, H = 190, L = 34, R = 16, T = 18, B = 34;
  const xs = puntos.length === 1 ? [L + (W - L - R) / 2] : puntos.map((_, i) => L + i * (W - L - R) / (puntos.length - 1));
  const y = v => T + (1 - (v - min) / (max - min)) * (H - T - B);
  const path = puntos.map((p, i) => `${i ? 'L' : 'M'}${xs[i].toFixed(1)},${y(p.y).toFixed(1)}`).join(' ');
  const area = `${path} L${xs[xs.length - 1].toFixed(1)},${H - B} L${xs[0].toFixed(1)},${H - B} Z`;
  const ticks = [min, (min + max) / 2, max].map(t => `<line x1="${L}" x2="${W - R}" y1="${y(t)}" y2="${y(t)}" class="g-grid"/><text x="${L - 6}" y="${y(t) + 4}" class="g-tick" text-anchor="end">${r1(t)}</text>`).join('');
  const step = Math.ceil(puntos.length / 8);
  const labels = puntos.map((p, i) => (i % step === 0 || i === puntos.length - 1) ? `<text x="${xs[i]}" y="${H - 12}" class="g-tick" text-anchor="middle">${esc(p.lab)}</text>` : '').join('');
  const dots = puntos.map((p, i) => {
    const prev = puntos[i - 1]; let cls = '';
    if (prev) { const d = p.y - prev.y; cls = d === 0 ? '' : ((mejor === 'alta' ? d > 0 : d < 0) ? 'g-up' : 'g-down'); }
    return `<circle cx="${xs[i]}" cy="${y(p.y)}" r="5" class="g-dot ${cls}"><title>${esc(p.lab)}: ${p.y}${unidad}</title></circle>`;
  }).join('');
  const last = puntos[puntos.length - 1];
  const gid = 'g' + uid();
  return `<svg viewBox="0 0 ${W} ${H}" class="graf" role="img" aria-label="${esc(titulo)}">
    <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#26C6DA" stop-opacity=".35"/><stop offset="1" stop-color="#26C6DA" stop-opacity="0"/></linearGradient></defs>
    ${ticks}<text x="${W - R}" y="${T - 6}" class="g-dir" text-anchor="end">${mejor === 'alta' ? '↑ mejor' : '↓ mejor'}</text>
    <path d="${area}" fill="url(#${gid})"/><path d="${path}" class="g-line"/>${dots}${labels}
    <text x="${xs[xs.length - 1]}" y="${y(last.y) - 11}" class="g-last" text-anchor="middle">${String(last.y).replace('.', ',')}</text></svg>`;
}

/* ---------- ventana modal simple ---------- */
function modal(html, onSubmit) {
  const w = document.createElement('div'); w.className = 'modal-bg';
  w.innerHTML = `<form class="modal">${html}<div class="acciones"><button type="button" class="btn sec" data-x>Cancelar</button><button class="btn">Aceptar</button></div></form>`;
  document.body.appendChild(w);
  const cerrar = () => w.remove();
  w.querySelector('[data-x]').onclick = cerrar;
  let escrito = false; w.addEventListener('input', () => { escrito = true; });
  w.onclick = e => { if (e.target !== w) return; if (escrito) toast('Tienes cambios sin guardar. Para salir, aprieta Cancelar'); else cerrar(); };
  w.querySelector('form').onsubmit = async e => { e.preventDefault(); const ok = await onSubmit(Object.fromEntries(new FormData(e.target)), e.target); if (ok !== false) cerrar(); };
  setTimeout(() => w.querySelector('input,textarea,select')?.focus(), 30);
}
function toast(t) { const d = document.createElement('div'); d.className = 'toast'; d.textContent = t; document.body.appendChild(d); setTimeout(() => d.remove(), 2600); }

/* ---------- formularios genéricos ---------- */
const SECCIONES = {
  datos: { titulo: 'Datos personales', campos: [['nombre', 'Nombre completo'], ['docTipo', 'Tipo de documento', 'select', ['RUT', 'Pasaporte', 'Otro documento']], ['rut', 'Número de documento'], ['nacimiento', 'Fecha de nacimiento', 'date'], ['sexo', 'Sexo', 'select', ['', 'Femenino', 'Masculino', 'Otro']], ['telefono', 'Teléfono', 'tel'], ['correo', 'Correo'], ['direccion', 'Domicilio'], ['comuna', 'Comuna'], ['prevision', 'Previsión', 'select', ['', 'FONASA', 'ISAPRE', 'Particular', 'Otra']], ['ocupacion', 'Ocupación'], ['contacto', 'Contacto de emergencia'], ['representante', 'Representante legal o apoderado (si corresponde)']] },
  derivacion: { titulo: 'Derivación', campos: [['medico', 'Médico que deriva'], ['especialidad', 'Especialidad'], ['fecha', 'Fecha de la orden', 'date'], ['diagnostico', 'Diagnóstico médico', 'textarea'], ['indicacion', 'Indicación médica (n° de sesiones, observaciones)', 'textarea']] },
  antecedentes: { titulo: 'Antecedentes', campos: [['morbidos', 'Mórbidos', 'textarea'], ['quirurgicos', 'Quirúrgicos', 'textarea'], ['otros', 'Hábitos, actividad física y contexto social', 'textarea']] },
  farmacos: { titulo: 'Fármacos', campos: [['texto', 'Fármacos en uso (nombre, dosis, horario)', 'textarea']] },
  banderas: { titulo: 'Banderas rojas', campos: [['presentes', '¿Presenta banderas rojas?', 'select', ['sin evaluar', 'no', 'sí', 'en estudio']], ['texto', 'Detalle y conducta tomada', 'textarea']] },
  evaluacion: { titulo: 'Evaluación inicial', campos: [['fecha', 'Fecha', 'date'], ['area', 'Área principal', 'select', AREAS], ['eva', 'Dolor actual (EVA 0–10)', 'number'], ['motivo', 'Motivo de consulta (en palabras del paciente)', 'textarea'], ['inicio', 'Historia del problema actual', 'textarea'], ['hallazgos', 'Examen físico: observación, palpación, rango articular, fuerza, pruebas especiales', 'textarea'], ['funcion', 'Evaluación funcional (marcha, transferencias, AVD)', 'textarea']] },
  plan: { titulo: 'Plan de tratamiento (FITT)', campos: [['frecuencia', 'Frecuencia (sesiones por semana y duración total)'], ['intensidad', 'Intensidad (carga, dolor tolerado, esfuerzo percibido)'], ['tiempo', 'Tiempo (minutos por sesión)'], ['tipo', 'Tipo (intervenciones y ejercicios)', 'textarea'], ['domicilio', 'Indicaciones para la casa', 'textarea']] },
  alta: { titulo: 'Alta', campos: [['fecha', 'Fecha de alta', 'date'], ['motivo', 'Motivo', 'select', ['', 'Objetivos logrados', 'Término de sesiones indicadas', 'Derivación a otro profesional', 'Abandono', 'Otro']], ['estado', 'Estado al alta', 'textarea']] },
};
function campo([k, label, tipo = 'text', opts], val) {
  const v = val ?? '';
  let input;
  if (tipo === 'textarea') input = `<textarea name="${k}" rows="3">${esc(v)}</textarea>`;
  else if (tipo === 'select') input = `<select name="${k}">${opts.map(o => `<option ${o === v ? 'selected' : ''} value="${esc(o)}">${esc(o || '—')}</option>`).join('')}</select>`;
  else input = `<input name="${k}" type="${tipo}" value="${esc(v)}" ${tipo === 'number' ? 'min="0" max="10" step="1"' : ''}>`;
  return `<label class="campo ${tipo === 'textarea' ? 'ancho' : ''}"><span>${esc(label)}</span>${input}</label>`;
}
const formSeccion = (p, key) => `<form class="card" data-sec="${key}"><h3>${SECCIONES[key].titulo}</h3><div class="grid-campos">${SECCIONES[key].campos.map(c => campo(c, p[key][c[0]])).join('')}</div><div class="acciones"><button class="btn">Guardar ${SECCIONES[key].titulo.toLowerCase()}</button></div></form>`;
function guardarSeccion(p, key, form) {
  const nuevo = { ...p[key], ...Object.fromEntries(new FormData(form)) };
  if (JSON.stringify(nuevo) === JSON.stringify(p[key])) { toast('Sin cambios'); return; }
  const vacio = Object.values(p[key]).every(v => !v || v === 'no' || v === 'sin evaluar');
  if (!vacio) registrar(p, SECCIONES[key]?.titulo || key, p[key]);
  p[key] = nuevo; save(); toast('Guardado'); render();
}

/* ---------- RUT ----------
   Dígito verificador, módulo 11: de derecha a izquierda se multiplica por 2,3,4,5,6,7 (y se repite); 11 − resto; 11 → 0, 10 → K. */
const limpiarRut = r => String(r || '').replace(/[.\-\s]/g, '').toUpperCase();
function rutValido(r) {
  const x = limpiarRut(r); if (!/^\d{6,8}[\dK]$/.test(x)) return false;
  let suma = 0, m = 2; for (const d of x.slice(0, -1).split('').reverse()) { suma += +d * m; m = m === 7 ? 2 : m + 1; }
  const dv = 11 - suma % 11; return x.slice(-1) === (dv === 11 ? '0' : dv === 10 ? 'K' : String(dv));
}
const formatoRut = r => { const x = limpiarRut(r); return x.slice(0, -1).replace(/\B(?=(\d{3})+$)/g, '.') + '-' + x.slice(-1); };
const esRut = d => (d.docTipo || 'RUT') === 'RUT';
const docTxt = p => p.datos.rut ? `${p.datos.docTipo || 'RUT'} ${p.datos.rut}` : '';
/* Avisa bajo el campo si el RUT no calza o si ya hay otra ficha con él. No impide guardar. */
function avisoRut(f) {
  const r = f.elements.rut, tipo = f.elements.docTipo?.value || 'RUT'; let msg = '';
  if (r.value.trim() && tipo === 'RUT') { if (rutValido(r.value)) r.value = formatoRut(r.value); else msg = 'Este RUT no calza con su dígito verificador. Revísalo.'; }
  const propio = f.closest('[data-pac]')?.dataset.pac, cfg = f.dataset.cfg !== undefined;
  const otro = !msg && !cfg && r.value.trim() && S.pacientes.find(x => x.id !== propio && limpiarRut(x.datos.rut) === limpiarRut(r.value));
  if (otro) msg = `Ya existe una ficha con este documento: ${otro.datos.nombre}.`;
  let el = r.parentElement.querySelector('.pista'); if (!el) { el = document.createElement('small'); el.className = 'pista'; el.setAttribute('aria-live', 'polite'); r.after(el); }
  el.textContent = msg; r.classList.toggle('malo', !!msg);
  return msg;
}
document.addEventListener('change', e => { const f = e.target.form; if (f && ['rut', 'docTipo'].includes(e.target.name) && f.elements.rut) avisoRut(f); });

/* ---------- qué le falta a la ficha ----------
   "norma": datos que pide el Reglamento sobre Fichas Clínicas (Decreto 41 de 2012, MINSAL, art. 6, letras a, c y d).
   "clinico": lo que conviene tener para una ficha kinésica completa; no es una lista legal. */
function faltantes(p) {
  const d = p.datos, e = edad(d.nacimiento), l = [], no = v => !String(v ?? '').trim();
  const falta = (cond, g, t, tab) => { if (cond) l.push({ g, t, tab }); };
  falta(no(d.nombre), 'norma', 'Nombre completo', 'ficha');
  falta(no(d.rut), 'norma', 'Número de documento', 'ficha');
  falta(!no(d.rut) && esRut(d) && !rutValido(d.rut), 'norma', 'Revisar el RUT: no calza con su dígito verificador', 'ficha');
  falta(no(d.nacimiento), 'norma', 'Fecha de nacimiento', 'ficha');
  falta(no(d.sexo), 'norma', 'Sexo', 'ficha');
  falta(no(d.direccion), 'norma', 'Domicilio', 'ficha');
  falta(no(d.telefono) && no(d.correo), 'norma', 'Teléfono o correo', 'ficha');
  falta(no(d.ocupacion), 'norma', 'Ocupación', 'ficha');
  falta(no(d.prevision), 'norma', 'Previsión', 'ficha');
  falta(e != null && e < 18 && no(d.representante), 'norma', 'Representante legal (es menor de edad)', 'ficha');
  const ses = S.sesiones.filter(s => s.pacienteId === p.id && !s.anulada);
  const sin = citasDe(p.id).filter(c => c.estado === 'asistio' && c.fecha <= todayISO() && !ses.some(s => s.citaId === c.id || s.fecha === c.fecha)).length;
  falta(sin, 'norma', `${plural(sin, 'cita atendida', 'citas atendidas')} sin evolución escrita`, 'sesiones');
  const cons = consentVigentes(p);
  // art. 6 letra d: decisiones del paciente, como consentimientos y rechazos
  falta(!cons.length, 'norma', 'Registrar el consentimiento o el rechazo', 'ficha');
  falta(cons.some(c => c.decision === 'pendiente'), 'norma', 'Hay un consentimiento por firmar', 'ficha');
  falta(p.banderas.presentes === 'sin evaluar', 'clinico', 'Preguntar por banderas rojas', 'ficha');
  falta(no(p.antecedentes.morbidos) && no(p.antecedentes.quirurgicos), 'clinico', 'Antecedentes (si no tiene, escríbelo)', 'ficha');
  falta(no(p.farmacos.texto), 'clinico', 'Fármacos (si no usa, escríbelo)', 'ficha');
  falta(no(p.evaluacion.motivo) || no(p.evaluacion.hallazgos), 'clinico', 'Evaluación inicial: motivo y examen', 'evaluacion');
  falta(no(p.cif.prosa), 'clinico', 'Diagnóstico kinésico', 'diagnostico');
  falta(!p.objetivos.some(o => !o.anulado), 'clinico', 'Objetivos', 'diagnostico');
  falta(no(p.plan.tipo) && no(p.plan.frecuencia), 'clinico', 'Plan de tratamiento', 'plan');
  return l;
}
function tarjetaFaltantes(p) {
  const l = faltantes(p); if (!l.length) return '<p class="ficha-ok">✓ Sin pendientes detectados</p>';
  const grupo = (g, t) => { const x = l.filter(y => y.g === g); return x.length ? `<div><h4>${t}</h4><ul>${x.map(y => `<li><a href="#/p/${p.id}/${y.tab}">${esc(y.t)}</a></li>`).join('')}</ul></div>` : ''; };
  return `<details class="falta"><summary><b>${l.length === 1 ? 'Falta 1 cosa' : `Faltan ${l.length} cosas`}</b><span>Parte por: ${esc(l[0].t)}</span></summary><div class="falta-cols">${grupo('norma', 'Lo pide el reglamento de fichas')}${grupo('clinico', 'Para una ficha completa')}</div></details>`;
}

/* ---------- consentimiento informado ----------
   Ley 20.584: art. 10 (qué se informa) y art. 14 (es verbal por regla general; por escrito en cirugías, procedimientos
   invasivos y los que tengan un riesgo relevante y conocido). Texto vigente revisado en el PDF de la ley que publica MINSAL.
   No se edita ni se borra: si hay un error se anula con motivo y se registra otro. */
const CONS_INFO = [['estado', 'Su estado de salud'], ['diagnostico', 'El posible diagnóstico'], ['alternativas', 'Las alternativas de tratamiento'], ['riesgos', 'Los riesgos'], ['pronostico', 'El pronóstico esperado']];
const CONS_DEC = { acepta: 'Acepta', rechaza: 'Rechaza', pendiente: 'Por firmar' };
const consentVigentes = p => (p.consentimientos || []).filter(c => !c.anulada);
function tarjetaConsent(p) {
  const l = [...(p.consentimientos || [])].sort((a, b) => (b.fecha + b.hora).localeCompare(a.fecha + a.hora));
  return `<section class="card" id="consent"><div class="card-cab"><h3>Consentimiento informado</h3><button class="btn mini" data-act="nuevo-consent" data-id="${p.id}">+ Registrar</button></div>
  ${l.length ? l.map(c => { const sinMarcar = CONS_INFO.filter(([k]) => !c.informado?.[k]).map(x => x[1].toLowerCase()); return `<article class="consent ${c.anulada ? 'anulada' : ''}"><div><b>${esc(c.procedimiento)}</b> <em class="tag-cons c-${c.decision}">${c.anulada ? 'Anulado' : CONS_DEC[c.decision]}</em></div>
    <small>${fFecha(c.fecha)}, ${esc(c.hora)} · ${c.forma}${c.fechaRespuesta ? ', firmado el ' + fFecha(c.fechaRespuesta) : ''} · ${c.otorga === 'representante' ? 'responde ' + esc(c.quien) + ' (representante)' : 'responde el paciente'}${c.oido ? ' · se informó y se oyó al menor' : ''} · registró ${esc(c.autor)}</small>
    ${c.info ? `<p>${nl(c.info)}</p>` : ''}${sinMarcar.length ? `<small class="peor">No quedó marcado que se explicara: ${sinMarcar.join(', ')}.</small>` : ''}${c.menor && !c.oido ? '<small class="peor">No quedó constancia de que se informó y se oyó al menor.</small>' : ''}${c.nota ? `<small>Nota: ${esc(c.nota)}</small>` : ''}
    ${c.anulada ? `<small>Anulado el ${fStamp(c.anulada.fecha)} por ${esc(c.anulada.autor)}: ${esc(c.anulada.motivo)}</small>` : `<div class="fila-acc">${c.decision === 'pendiente' ? `<button class="btn mini" data-act="responder-consent" data-id="${c.id}" data-pac="${p.id}">Registrar respuesta</button>` : ''}${c.forma === 'escrito' ? `<a class="btn mini sec" href="#/informe/${p.id}/consent-${c.id}">Hoja para firmar</a>` : ''}<button class="lnk" data-act="anular-consent" data-id="${c.id}" data-pac="${p.id}">anular</button></div>`}</article>`; }).join('')
    : '<p class="sub">Aún sin registro. Anota qué le explicaste y si aceptó.</p>'}</section>`;
}
function dialogoConsent(id) {
  const p = pac(id), e = edad(p.datos.nacimiento), menor = e != null && e < 18, ahora = new Date();
  modal(`<h3>Registrar consentimiento</h3><p class="sub"><b>${esc(p.datos.nombre)}</b></p><div class="grid-campos">
    <label class="campo ancho"><span>¿Para qué tratamiento o procedimiento?</span><input name="procedimiento" value="Evaluación y tratamiento kinésico" required></label>
    <label class="campo"><span>Fecha</span><input type="date" name="fecha" value="${todayISO()}" max="${todayISO()}" required></label>
    <label class="campo"><span>Hora</span><input type="time" name="hora" value="${pad(ahora.getHours())}:${pad(ahora.getMinutes())}" required></label>
    <label class="campo"><span>Forma</span><select name="forma"><option value="verbal">Verbal</option><option value="escrito">Por escrito</option></select></label>
    <label class="campo"><span>Respuesta</span><select name="decision"><option value="acepta">Acepta</option><option value="rechaza">Rechaza</option><option value="pendiente">Por firmar (solo escrito)</option></select></label>
    <p class="sub campo ancho cons-ley">Basta verbal en general. Va <b>por escrito</b> si el procedimiento es invasivo o tiene un riesgo relevante y conocido (Ley 20.584, art. 14).</p>
    <fieldset class="campo ancho cons-info"><span>Marca lo que le explicaste</span>${CONS_INFO.map(([k, t]) => `<label><input type="checkbox" name="i_${k}"> ${t}</label>`).join('')}</fieldset>
    <label class="campo ancho"><span>Qué le explicaste, con tus palabras</span><textarea name="info" rows="3" placeholder="En simple: qué harás, qué alternativas hay, qué riesgos y qué esperas lograr"></textarea></label>
    <label class="campo"><span>¿Quién responde?</span><select name="otorga"><option value="paciente">El paciente</option><option value="representante" ${menor ? 'selected' : ''}>Su representante</option></select></label>
    <label class="campo"><span>Nombre del representante</span><input name="quien" value="${esc(p.datos.representante || '')}"></label>
    ${menor ? '<label class="campo ancho marca-linea"><input type="checkbox" name="oido"> Se le informó al menor y se le oyó</label>' : ''}
    <label class="campo ancho"><span>Nota (por ejemplo, dónde guardas la hoja firmada)</span><input name="nota"></label></div>`, (d, f2) => {
    const informado = {}; for (const [k] of CONS_INFO) { informado[k] = !!d['i_' + k]; delete d['i_' + k]; }
    if (!d.procedimiento.trim()) { toast('Escribe para qué es'); return false; }
    if (d.forma === 'verbal' && d.decision === 'pendiente') { toast('"Por firmar" es solo para el escrito'); return false; }
    if (d.forma === 'escrito' && (Object.values(informado).includes(false) || !d.info.trim())) { toast('Por escrito deben ir los 5 puntos marcados y la explicación'); return false; }
    if (d.otorga === 'representante' && !d.quien.trim()) { toast('Falta el nombre del representante'); return false; }
    if (d.forma === 'escrito' && d.decision !== 'pendiente' && !d.nota.trim()) { toast('Anota dónde guardas la hoja firmada, o déjalo "Por firmar"'); return false; }
    if (menor && !d.oido && !f2.dataset.visto) { f2.dataset.visto = '1'; f2.querySelector('.acciones .btn:not(.sec)').textContent = 'Registrar igual'; toast('Falta marcar que se informó y se oyó al menor'); return false; }
    if (d.otorga === 'paciente') d.quien = '';
    const q = pac(id); if (!q) return;
    (q.consentimientos ||= []).push({ id: uid(), creado: nowISO(), autor: autor(), ...d, oido: !!d.oido, menor, informado });
    save(); render(); toast(d.decision === 'pendiente' ? 'Listo: ahora abre la hoja para firmar' : 'Consentimiento registrado');
  });
  const f = $('.modal'), ver = () => { f.quien.closest('label').hidden = f.otorga.value !== 'representante'; };
  f.addEventListener('input', ver); ver();
}
function vistaConsent(id, cid) {
  const p = pac(id), x = p?.consentimientos?.find(y => y.id === cid); if (!x) return 'Consentimiento no encontrado';
  const c = S.config, caja = (k, si = x.decision === k) => `<span class="caja">${si ? '✕' : ''}</span>`;
  return `<div class="barra-informe no-print"><a href="#/p/${p.id}/ficha" class="btn sec">‹ Volver</a><span>${x.decision === 'pendiente' ? 'Imprime, conversa la hoja con el paciente y pídele que marque y firme. Después registra su respuesta en la ficha.' : 'Copia de lo registrado.'}</span><button class="btn" onclick="window.print()">Imprimir / Guardar PDF</button></div>
  <article class="hoja">
    <header class="h-cab">${monograma(c.nombre)}<div><b>${esc(c.nombre)}</b><span>${esc(c.titulo)}${c.rut ? ' · RUT ' + esc(c.rut) : ''}${c.registro ? ' · Reg. SIS ' + esc(c.registro) : ''}</span><span>${[c.telefono, c.email, c.ciudad].filter(Boolean).map(esc).join(' · ')}</span></div>
      <div class="h-tipo"><small>Consentimiento informado</small><b>${fFecha(x.fecha)}</b></div></header>
    ${x.anulada ? `<p class="choque-hoja"><b>ANULADO</b> el ${fStamp(x.anulada.fecha)}: ${esc(x.anulada.motivo)}</p>` : ''}
    <section class="h-blq dos"><div><h4>Paciente</h4><p><b>${esc(p.datos.nombre)}</b><br>${esc(docTxt(p))}<br>Ficha ${esc(p.id)}</p></div><div><h4>Tratamiento o procedimiento</h4><p><b>${esc(x.procedimiento)}</b></p></div></section>
    <section class="h-blq"><h4>Información entregada</h4><p>${nl(x.info) || '—'}</p><p>Se conversó sobre: ${CONS_INFO.filter(([k]) => x.informado?.[k]).map(i => i[1].toLowerCase()).join(', ') || '—'}.</p>${x.menor ? `<p>${caja('', x.oido)} Se informó al niño, niña o adolescente según su edad, y se le oyó.</p>` : ''}</section>
    <section class="h-blq"><h4>Decisión</h4><p>Recibí esta información de forma comprensible y pude hacer preguntas. De manera libre y voluntaria:</p><p class="cons-op">${caja('acepta')} Acepto &nbsp;&nbsp;&nbsp; ${caja('rechaza')} No acepto</p></section>
    <footer class="h-firma dos-firmas"><div><span></span><b>${esc(x.otorga === 'representante' ? x.quien : p.datos.nombre)}</b><small>${x.otorga === 'representante' ? 'Representante del paciente' : 'Paciente'} · Fecha y firma</small></div><div><span></span><b>${esc(c.nombre)}</b><small>${esc(c.titulo)} · Firma</small></div></footer>
  </article>`;
}

/* ---------- apariencia: automático, claro u oscuro ----------
   Se guarda solo en este equipo. La pone index.html antes de dibujar, para que no parpadee. */
const temaElegido = () => { try { return localStorage.getItem('tema') || 'auto'; } catch { return 'auto'; } };
function elegirTema(v) { try { v === 'auto' ? localStorage.removeItem('tema') : localStorage.setItem('tema', v); } catch { toast('Este navegador no deja guardar la elección'); } window.ponerTema?.(v);
  // sin volver a dibujar: así no se pierde lo que esté escrito en Ajustes
  document.querySelectorAll('[data-act="tema"]').forEach(b => { b.classList.toggle('on', b.dataset.v === v); b.setAttribute('aria-pressed', b.dataset.v === v); }); }

/* ---------- buscador general ----------
   Busca en lo que ya está abierto en memoria; no guarda ni envía nada. Sin tildes ni mayúsculas, y con todas las palabras. */
const LUPA = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/></svg>';
function buscarTodo(q) {
  const palabras = sinTildes(q).split(/\s+/).filter(Boolean), hoy = todayISO();
  const calza = (...v) => { const t = sinTildes(v.join(' ')); return palabras.every(w => t.includes(w)); };
  // RUT o teléfono escritos con o sin puntos, guion, espacios o +
  const numero = /^[\d\s.+\-()k]+$/i.test(q) && q.replace(/\D/g, '').length >= 4 ? q.replace(/[^\dk]/gi, '').toUpperCase() : '';
  const fechas = f => f ? `${fFechaLarga(f)} ${dObj(f).getFullYear()} ${f.split('-').reverse().join('-')} ${f.split('-').reverse().join('/')} ${f}` : '';
  // primero lo que viene, de lo más próximo a lo más lejano; después lo pasado, de lo más reciente a lo más antiguo
  const orden = (a, b) => { const x = a.fecha >= hoy, y = b.fecha >= hoy; if (x !== y) return x ? -1 : 1; const c = (a.fecha + (a.hora || '')).localeCompare(b.fecha + (b.hora || '')); return x ? c : -c; };
  const tel = t => String(t || '').replace(/\D/g, ''), cuando = x => `${fFecha(x.fecha)}${x.hora ? ', ' + x.hora : ''}`;
  return [
    ['Pacientes', S.pacientes.filter(p => numero && (limpiarRut(p.datos.rut).includes(numero) || tel(p.datos.telefono).includes(numero)) || calza(p.datos.nombre, p.datos.rut, limpiarRut(p.datos.rut), tel(p.datos.telefono), p.datos.correo, p.datos.comuna, p.derivacion.diagnostico, p.evaluacion.area)).sort((a, b) => (a.estado === 'alta') - (b.estado === 'alta') || (a.datos.nombre || '').localeCompare(b.datos.nombre || '')).map(p => ({ t: p.datos.nombre || 'Sin nombre', s: [p.derivacion.diagnostico || 'Sin diagnóstico médico', docTxt(p)].filter(Boolean).join(' · '), cls: p.estado === 'alta' ? 'est-alta' : '', tag: p.estado === 'alta' ? 'De alta' : '', ir: () => irA(`#/p/${p.id}`) }))],
    ['Citas', S.citas.filter(c => pac(c.pacienteId) && calza(pac(c.pacienteId).datos.nombre, c.lugar, c.nota, fechas(c.fecha), c.hora, ESTADOS[c.estado])).sort(orden).map(c => ({ t: pac(c.pacienteId).datos.nombre, s: `${cuando(c)}${c.lugar ? ' · ' + c.lugar : ''}`, cls: 'est-' + c.estado, tag: ESTADOS[c.estado], ir: () => { agendaVista = 'dia'; agendaDia = c.fecha; irA('#/agenda', c.id); } }))],
    ['Operativos', S.operativos.filter(o => calza(o.empresa, o.caja, o.modalidad, o.lugar, o.descripcion, fechas(o.fecha), OP_ESTADOS[o.estado])).sort(orden).map(o => ({ t: o.empresa || 'Empresa sin nombre', s: [cuando(o), o.caja, o.lugar].filter(Boolean).join(' · '), cls: 'opc-' + (o.anulado ? 'cancelado' : o.estado), tag: o.anulado ? 'Anulado' : OP_ESTADOS[o.estado], ir: () => { opPeriodo = periodoDe(o.fecha).clave; irA('#/operativos', o.id); } }))],
    ['Tutorías', S.tutorias.filter(t => calza(t.ramo, t.lugar, t.nota, fechas(t.fecha), TUT_ESTADOS[t.estado])).sort(orden).map(t => ({ t: t.ramo || 'Tutoría', s: [cuando(t), t.lugar].filter(Boolean).join(' · '), cls: 'opc-' + (t.anulado ? 'cancelado' : TUT_COLOR[t.estado]), tag: t.anulado ? 'Anulada' : TUT_ESTADOS[t.estado], ir: () => { tutMes = mesDe(t.fecha); irA('#/tutorias', t.id); } }))],
  ].filter(g => g[1].length);
}
let HALLADO = '';
function irA(hash, id = '') { HALLADO = id; if (location.hash !== hash) location.hash = hash; else { render(); mostrarHallado(); } }
function mostrarHallado() {
  const el = HALLADO && document.getElementById('it-' + HALLADO); HALLADO = ''; if (!el) return;
  el.scrollIntoView({ block: 'center' }); el.classList.add('hallado');
}
function abrirBuscador() {
  if (!S || $('.modal-bg')) return;
  const antes = document.activeElement, w = document.createElement('div'); w.className = 'modal-bg busca-bg';
  w.innerHTML = `<div class="modal busca" role="dialog" aria-modal="true" aria-label="Buscar en toda la consulta"><div class="busca-cab">${LUPA}<input type="search" role="combobox" aria-expanded="false" aria-controls="busca-res" aria-autocomplete="list" aria-label="Buscar" placeholder="Nombre, RUT, empresa, ramo, fecha…" autocomplete="off" autocorrect="off" spellcheck="false" enterkeyhint="go"><button type="button" class="lnk">Cerrar</button></div><div class="busca-res"><div id="busca-res" role="listbox" aria-label="Resultados"></div><p class="sub" role="status"></p></div></div>`;
  document.body.appendChild(w);
  const i = $('input', w), res = $('#busca-res', w), aviso = $('[role=status]', w); let filas = [], sel = 0;
  const cerrar = () => { w.remove(); antes?.isConnected && antes.focus({ preventScroll: true }); };
  const marcar = n => { sel = n; res.querySelectorAll('.busca-fila').forEach((b, k) => { b.classList.toggle('sel', k === n); b.setAttribute('aria-selected', k === n); if (k === n) { b.scrollIntoView({ block: 'nearest' }); i.setAttribute('aria-activedescendant', b.id); } }); };
  const elegir = n => { const f = filas[n]; if (!f) return; w.remove(); f.ir(); };
  const ver = () => {
    const q = i.value.trim(); filas = []; i.removeAttribute('aria-activedescendant');
    const TOPE = 5, grupos = q.length < 2 ? [] : buscarTodo(q), total = sum(grupos.map(g => g[1].length));
    res.innerHTML = grupos.map(([g, l], k) => `<div role="group" aria-labelledby="bg-${k}"><h4 id="bg-${k}">${g} · ${l.length > TOPE ? `${TOPE} de ${l.length}` : l.length}</h4>${l.slice(0, TOPE).map(x => { const n = filas.push(x) - 1; return `<button type="button" class="busca-fila" role="option" tabindex="-1" id="bf-${n}" data-n="${n}"><div><b>${esc(x.t)}</b><small>${esc(x.s)}</small></div>${x.tag ? `<em class="tag-est ${x.cls}">${esc(x.tag)}</em>` : ''}</button>`; }).join('')}</div>`).join('');
    i.setAttribute('aria-expanded', !!filas.length);
    aviso.textContent = q.length < 2 ? 'Busca pacientes, citas, operativos y tutorías. También por fecha: "22 de diciembre".'
      : !total ? `Nada con "${q}". Prueba con menos letras.` : plural(total, 'resultado', 'resultados') + (total > filas.length ? '. Escribe otra palabra para afinar.' : '.');
    res.parentElement.scrollTop = 0; if (filas.length) marcar(0);
  };
  i.addEventListener('input', ver); ver(); i.focus();
  w.addEventListener('keydown', e => {
    if (e.key === 'Escape') { e.preventDefault(); cerrar(); }
    else if (e.key === 'Tab') { e.preventDefault(); (document.activeElement === i ? $('.busca-cab .lnk', w) : i).focus(); }
    else if (e.key === 'Enter' && e.target === i) { e.preventDefault(); elegir(sel); }
    else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && filas.length) { e.preventDefault(); marcar((sel + (e.key === 'ArrowDown' ? 1 : -1) + filas.length) % filas.length); }
  });
  w.addEventListener('click', e => { const b = e.target.closest('.busca-fila'); if (b) elegir(+b.dataset.n); else if (e.target === w || e.target.closest('.lnk')) cerrar(); });
}
document.addEventListener('keydown', e => { if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k' && S) { e.preventDefault(); abrirBuscador(); } });

/* ---------- navegación ---------- */
const route = () => (location.hash.slice(2) || 'agenda').split('/');
window.addEventListener('hashchange', () => { if (render()) toast('Dejaste texto sin guardar. Sigue ahí si vuelves a esa pestaña'); window.scrollTo(0, 0); mostrarHallado(); });
let agendaDia = todayISO(), agendaVista = 'dia';

/* Lo escrito sin guardar en la ficha se repone cada vez que se vuelve a dibujar, también si cambió de pestaña y vuelve.
   Vive solo en la memoria: se borra al bloquear. */
let BORRADOR = {}, hashDibujado = '';
function juntarBorrador() {
  const b = {}; let hay = '';
  document.querySelectorAll('#app form[data-sec]').forEach(f => { for (const x of f.elements) if (x.name && (x.tagName === 'SELECT' ? x.selectedIndex !== Math.max(0, [...x.options].findIndex(o => o.defaultSelected)) : x.value !== x.defaultValue)) { (b[f.dataset.sec] ||= {})[x.name] = x.value; hay = f.dataset.sec; } });
  if (hashDibujado) BORRADOR[hashDibujado] = b;
  return hay;
}
function reponerBorrador() {
  for (const [sec, vs] of Object.entries(BORRADOR[location.hash] || {})) for (const [n, v] of Object.entries(vs)) { const x = document.querySelector(`#app form[data-sec="${sec}"]`)?.elements[n]; if (x) x.value = v; }
  hashDibujado = location.hash;
}
function render() {
  if (!S) return;
  const pendiente = juntarBorrador();
  dibujar(); reponerBorrador();
  return pendiente;
}
function dibujar() {
  S.operativos ||= []; S.gastos ||= []; S.tutorias ||= [];
  const [r, id, tab] = route();
  if (r === 'informe') { document.body.className = 'modo-informe'; $('#app').innerHTML = tab?.startsWith('consent-') ? vistaConsent(id, tab.slice(8)) : vistaInforme(id, tab); return; }
  document.body.className = '';
  const gs0 = $('.gs'), scroll0 = gs0 && { clave: gs0.dataset.clave, x: gs0.scrollLeft };
  const c = S.config;
  const nav = [['agenda', 'Agenda', 'M7 3v2M17 3v2M4 8h16M5 5h14a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1Z'], ['pacientes', 'Pacientes', 'M16 19v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1M9.5 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM21 19v-1a4 4 0 0 0-3-3.9M16 4.1a3 3 0 0 1 0 5.8'], ['operativos', 'Operativos', 'M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M4 7h16a1 1 0 0 1 1 1v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a1 1 0 0 1 1-1ZM3 12h18M12 11v3'], ['tutorias', 'Tutorías', 'M2 9l10-5 10 5-10 5L2 9ZM6 11.5V16c2 2 10 2 12 0v-4.5M22 9v6'], ['ingresos', 'Ingresos', 'M4 20V10M10 20V4M16 20v-8M22 20H2'], ['ajustes', 'Ajustes', 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z']];
  const activo = r === 'p' ? 'pacientes' : r;
  let cuerpo = '';
  if (r === 'agenda') cuerpo = vistaAgenda();
  else if (r === 'pacientes') cuerpo = vistaPacientes();
  else if (r === 'p') cuerpo = vistaPaciente(id, tab || 'resumen');
  else if (r === 'operativos') cuerpo = vistaOperativos();
  else if (r === 'tutorias') cuerpo = vistaTutorias();
  else if (r === 'ingresos') cuerpo = vistaIngresos();
  else if (r === 'ajustes') cuerpo = vistaAjustes();
  $('#app').innerHTML = `
  <aside class="lado">
    <div class="marca">${monograma(c.nombre)}<div><b>${esc(c.nombre || 'Tu nombre')}</b><small>${esc(c.titulo || 'Kinesiólogo')}</small></div></div>
    <button class="lado-busca" data-act="buscar">${LUPA}<span>Buscar</span><kbd>${/Mac|iP/.test(navigator.platform) ? '⌘K' : 'Ctrl K'}</kbd></button>
    <nav>${nav.map(([k, t, d]) => `<a href="#/${k}" class="${activo === k ? 'on' : ''}"><svg viewBox="0 0 24 24"><path d="${d}"/></svg><span>${t}</span></a>`).join('')}</nav>
    <div class="pie-lado"><span id="saved" data-s="local">Guardado en este equipo</span><span id="nube" data-s="${NUBE_ESTADO}">${esc(textoNube())}</span><button class="lnk" data-act="bloquear">Bloquear</button></div>
  </aside>
  <main class="contenido"><div class="barra-movil"><span>${esc(textoNube())}</span><div class="movil-acc"><button class="lnk" data-act="bloquear">Bloquear</button><button class="movil-busca" data-act="buscar" aria-label="Buscar">${LUPA}</button></div></div><div id="banners">${banners()}</div>${cuerpo}</main>`;
  // en el teléfono la semana se desliza hacia el lado: parte en el día elegido y no salta al volver a dibujar
  const gs = $('.gs'); if (gs) gs.scrollLeft = scroll0?.clave === gs.dataset.clave ? scroll0.x : gs.querySelector(`[data-dia="${agendaDia}"]`).offsetLeft - 44;
}
function monograma(nombre) { return `<svg class="mono" viewBox="0 0 48 48"><defs><linearGradient id="mg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#26C6DA"/><stop offset="1" stop-color="#00838F"/></linearGradient></defs><rect width="48" height="48" rx="14" fill="url(#mg)"/><path d="M10 34c6-1 9-6 14-6s8 5 14 6" fill="none" stroke="#E0F7FA" stroke-width="2.4" stroke-linecap="round" opacity=".7"/><text x="24" y="25" text-anchor="middle" font-size="15" font-weight="700" fill="#fff" font-family="inherit">${esc(iniciales(nombre) || 'K')}</text></svg>`; }
function banners() {
  let h = '';
  if (location.protocol === 'file:') h += `<div class="banner"><span><b>Esta es la copia vieja del Mac y no se sincroniza.</b> Usa la app instalada (tu dirección de GitHub Pages). Aquí solo descarga respaldos.</span></div>`;
  if (NUBE?.uid) {
    if (NUBE_ESTADO === 'caida') h += `<div class="banner"><span><b>La nube no responde.</b> Si pasó una semana con poco uso, Supabase pausa el proyecto gratis: entra a supabase.com/dashboard, abre tu proyecto y aprieta <b>Resume project</b>. Mientras, todo queda guardado en este equipo y se sube solo al volver.</span><button class="btn mini sec" data-act="sincronizar">Reintentar</button></div>`;
    else if (NUBE_ESTADO === 'login') h += `<div class="banner"><span>La nube pide que vuelvas a entrar con tu usuario de Supabase.</span><button class="btn mini" data-act="conectar-nube">Entrar</button></div>`;
    else if (NUBE_ESTADO === 'clave') h += `<div class="banner"><span>Las fichas de la nube están cifradas con otra clave.</span><button class="btn mini" data-act="clave-nube">Escribir esa clave</button></div>`;
    else if (NUBE.ultima && Date.now() - new Date(NUBE.ultima) > 5 * 864e5) h += `<div class="banner suave"><span>Hace más de 5 días que no se sincroniza. Si el proyecto de Supabase queda una semana sin uso, se pausa.</span><button class="btn mini sec" data-act="sincronizar">Sincronizar ahora</button></div>`;
  }
  h += avisoPago();
  if (DIR_PENDIENTE) h += `<div class="banner"><span>La carpeta de respaldo necesita tu permiso otra vez.</span><button class="btn mini" data-act="reconectar">Reconectar respaldo</button></div>`;
  else if (!DIR && 'showDirectoryPicker' in window) h += `<div class="banner suave"><span>Activa el respaldo automático en una carpeta de tu Mac (iCloud).</span><a class="btn mini sec" href="#/ajustes">Configurar</a></div>`;
  return h;
}

/* ---------- AGENDA ---------- */
const ESTADOS = { confirmada: 'Confirmada', pendiente: 'Por confirmar', asistio: 'Asistió', no_asistio: 'No asistió', cancelada: 'Cancelada' };
function vistaAgenda() {
  const hoy = todayISO();
  const lunes = addDays(agendaDia, -((dObj(agendaDia).getDay() + 6) % 7));
  const dias = agendaVista === 'dia' ? [agendaDia] : [...Array(7)].map((_, i) => addDays(lunes, i));
  const citasDia = d => S.citas.filter(c => c.fecha === d).sort((a, b) => a.hora.localeCompare(b.hora));
  const opsDia = d => (S.operativos || []).filter(o => o.fecha === d && !o.anulado && o.estado !== 'cancelado');
  const tarjOpAgenda = o => `<a class="cita op op-agenda opc-${o.estado}" href="#/operativos" data-act="op-ir" data-k="${periodoDe(o.fecha).clave}"><div class="hora"><b>${esc(o.hora || '—')}</b><small>Operativo</small></div><div class="info"><span class="nombre">${esc(o.empresa)}</span><small>${esc(o.caja || 'Sin caja')} · ${esc(o.modalidad)}${o.lugar ? ' · ' + esc(o.lugar) : ''}</small><em class="tag-est opc-${o.estado}">${OP_ESTADOS[o.estado]}</em></div></a>`;
  const tutsDia = d => S.tutorias.filter(t => t.fecha === d && !t.anulado && t.estado !== 'cancelada').sort((a, b) => a.hora.localeCompare(b.hora));
  const tarjTutAgenda = t => `<a class="cita op op-agenda tut-agenda opc-${TUT_COLOR[t.estado]}" href="#/tutorias" data-act="tut-ir" data-k="${mesDe(t.fecha)}"><div class="hora"><b>${esc(t.hora || '—')}</b><small>Tutoría</small></div><div class="info"><span class="nombre">${esc(t.ramo)}</span><small>${fHoras(+t.horas || 0)}${t.lugar ? ' · ' + esc(t.lugar) : ''}</small><em class="tag-est opc-${TUT_COLOR[t.estado]}">${TUT_ESTADOS[t.estado]}</em></div></a>`;
  const delDia = citasDia(hoy), atendidas = delDia.filter(c => c.estado === 'asistio').length, activos = S.pacientes.filter(p => p.estado === 'activo').length;
  const titulo = agendaVista === 'dia' ? fFechaLarga(agendaDia) : `Semana del ${fFecha(lunes)}`;
  const cuerpo = agendaVista === 'dia'
    ? ([...opsDia(agendaDia).map(o => [o.hora || '', tarjOpAgenda(o)]), ...tutsDia(agendaDia).map(t => [t.hora || '', tarjTutAgenda(t)]), ...citasDia(agendaDia).map(c => [c.hora, tarjetaCita(c)])].sort((a, b) => a[0].localeCompare(b[0])).map(x => x[1]).join('') || `<div class="vacio"><b>Día libre.</b><span>Agrega una cita con el botón de arriba.</span></div>`)
    : vistaSemana(dias, hoy);
  return `
  <header class="cab cab-agenda"><div><p class="eyebrow">Agenda</p><h1>${esc(titulo)}</h1></div>
    <button class="btn" data-act="nueva-cita" aria-label="Nueva cita">+<span> Nueva cita</span></button></header>
  <div class="barra-agenda barra-dia">
    <div class="seg"><button class="${agendaVista === 'dia' ? 'on' : ''}" data-act="vista" data-v="dia">Día</button><button class="${agendaVista === 'semana' ? 'on' : ''}" data-act="vista" data-v="semana">Semana</button></div>
    <div class="nav-fecha"><button class="btn sec mini" data-act="mover" data-n="-1" aria-label="Anterior">‹</button><button class="btn sec mini" data-act="hoy">Hoy</button><button class="btn sec mini" data-act="mover" data-n="1" aria-label="Siguiente">›</button><label class="ir-fecha"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 3v3M17 3v3M4 9h16M5 5h14a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1Z"/></svg><input type="date" aria-label="Ir a una fecha" value="${agendaDia}" data-act="fecha-agenda"></label></div>
  </div>
  <section class="hoy-resumen res-agenda">
    <div class="kpi"><b>${delDia.length}</b><span>${delDia.length === 1 ? 'cita hoy' : 'citas hoy'}</span></div>
    <div class="kpi"><b>${atendidas}</b><span>${atendidas === 1 ? 'atendida' : 'atendidas'}</span></div>
    <div class="kpi"><b>${activos}</b><span>${activos === 1 ? 'paciente activo' : 'pacientes activos'}</span></div>
  </section>
  ${tarjetaRecordatorios()}
  ${tarjetaSinVolver()}
  <section class="lista-citas">${cuerpo}</section>
  ${leyendaEstados()}`;
}
function tarjetaCita(c) {
  const p = pac(c.pacienteId); if (!p) return '';
  const ses = S.sesiones.find(s => s.citaId === c.id);
  const topa = ['confirmada', 'pendiente'].includes(c.estado) ? choques(c.fecha, c.hora, c.duracion, [c.id]) : [];
  return `<article class="cita est-${c.estado}" id="it-${c.id}">
    <div class="hora"><b>${esc(c.hora)}</b><small>${c.duracion || 60} min${c.serie ? ' · serie' : ''}</small></div>
    <div class="info"><a href="#/p/${p.id}" class="nombre">${esc(p.datos.nombre)}</a>
      <small>${esc(c.lugar || p.datos.direccion || 'Sin dirección')}${c.nota ? ' · ' + esc(c.nota) : ''}</small>
      ${topa.length ? `<span class="cita-topa">⚠ Choca con ${textoChoque(topa)}</span>` : ''}
      <div class="fila-acc">
        <select data-act="estado-cita" data-id="${c.id}">${Object.entries(ESTADOS).map(([k, t]) => `<option value="${k}" ${k === c.estado ? 'selected' : ''}>${t}</option>`).join('')}</select>
        ${ses ? `<a class="btn mini sec" href="#/p/${p.id}/sesiones">Ver evolución</a>` : `<button class="btn mini" data-act="evolucionar" data-id="${c.id}">Evolucionar</button>`}
        ${linkWhatsApp(c, p) ? `<a class="btn mini sec" target="_blank" rel="noopener" data-recordar="${c.id}" href="${linkWhatsApp(c, p)}">${c.recordado ? '✓ Recordada' : 'Recordar por WhatsApp'}</a>` : ''}
        <button class="btn mini sec" data-act="editar-cita" data-id="${c.id}">Editar o mover</button>
        <a class="btn mini sec" target="_blank" rel="noopener" href="${linkCalendar(c, p)}">Google Calendar</a>
        <button class="btn mini sec" data-act="cobro" data-id="${c.id}">${+c.valor > 0 ? `${clp(c.valor)} · ${c.fechaPago ? 'pagada' : 'por cobrar'}` : 'Cobro'}</button>
        ${linkCobro(c, p) ? `<a class="btn mini" target="_blank" rel="noopener" data-cobrar="${c.id}" href="${linkCobro(c, p)}">${c.cobrado ? '✓ Cobro enviado' : 'Cobrar por WhatsApp'}</a>` : ''}
      </div></div></article>`;
}
/* Avisos de la agenda: una línea que se abre al tocarla. En el Mac parten abiertos mientras quede algo pendiente;
   en el teléfono, cerrados, para que la primera cita quede arriba. Se recuerda lo que Amin abre o cierra hasta salir. */
const AVISO = {};
const avisoLinea = (k, titulo, detalle, quedan, falta, cuerpo, cls = '') => `<details class="rec-man ${cls} ${quedan ? '' : 'completo'}" data-aviso="${k}" ${AVISO[k] ?? (quedan && innerWidth > 760) ? 'open' : ''}><summary><b>${titulo}</b><small>${detalle}</small>${quedan ? `<em>${quedan} ${falta}</em>` : ''}</summary>${cuerpo}</details>`;
document.addEventListener('click', e => { const s = e.target.closest('details[data-aviso]>summary'); if (s) AVISO[s.parentElement.dataset.aviso] = !s.parentElement.open; });
/* Recordatorios de mañana: lista de las citas de mañana con su botón de WhatsApp. Al tocarlo queda marcada ✓. */
function tarjetaRecordatorios() {
  const man = addDays(todayISO(), 1);
  const citas = S.citas.filter(c => c.fecha === man && c.estado !== 'cancelada' && pac(c.pacienteId)).sort((a, b) => a.hora.localeCompare(b.hora));
  if (!citas.length) return '';
  const listas = citas.filter(c => c.recordado).length;
  const filas = citas.map(c => {
    const p = pac(c.pacienteId), link = linkWhatsApp(c, p);
    const boton = !link ? `<a class="btn mini sec" href="#/p/${p.id}/ficha">Falta celular</a>`
      : c.recordado ? `<a class="btn mini sec" target="_blank" rel="noopener" data-recordar="${c.id}" href="${link}">✓ Enviado</a>`
      : `<a class="btn mini" target="_blank" rel="noopener" data-recordar="${c.id}" href="${link}">Enviar</a>`;
    const conf = c.estado === 'confirmada' ? `<span class="tag">✓ Confirmó</span>`
      : c.recordado ? `<button class="btn mini" data-act="confirmo" data-id="${c.id}">Confirmó</button>` : '';
    return `<div class="rec-fila ${c.recordado ? 'listo' : ''}"><b>${esc(c.hora)}</b><span>${esc(p.datos.nombre)}</span><div class="rec-acc">${conf}${boton}</div></div>`;
  }).join('');
  return avisoLinea('rec', 'Recordatorios de mañana', `${listas} de ${citas.length} enviados`, citas.length - listas, 'por enviar', filas);
}
/* Pacientes que no vuelven: activos (no de ejemplo) sin cita hace más de N días y sin cita futura. Botón wa.me que Amin revisa y envía. */
let verTodosSinVolver = false;
const diasSinVolver = () => Math.max(1, +(S.config.diasSinVolver ?? 21) || 21);
function pacientesSinVolver() {
  const hoy = todayISO(), lim = diasSinVolver();
  return S.pacientes.filter(p => p.estado === 'activo' && !p.demo).map(p => {
    const cs = S.citas.filter(c => c.pacienteId === p.id && c.estado !== 'cancelada');
    if (cs.some(c => c.fecha >= hoy)) return null;   // ya tiene cita hoy o más adelante
    const ult = cs.filter(c => c.estado !== 'no_asistio').map(c => c.fecha).sort().pop() || cs.map(c => c.fecha).sort().pop();
    if (!ult) return null;                            // nunca ha tenido cita: no es "no volvió"
    const dias = Math.round((dObj(hoy) - dObj(ult)) / 864e5);
    return dias > lim ? { p, ult, dias } : null;
  }).filter(Boolean).sort((a, b) => a.dias - b.dias);
}
function linkSinVolver(p) {
  const n = telWhatsApp(p.datos.telefono); if (!n) return '';
  const nombre = (p.datos.nombre || '').trim().split(/\s+/)[0];
  const firma = S.config.nombre ? `\n${S.config.nombre}, kinesiólogo` : '';
  const txt = `Hola ${nombre}, ¿cómo sigues? Hace un tiempo que no nos vemos. Si quieres retomar las sesiones, avísame y coordinamos 🙌${firma}`;
  return `https://wa.me/${n}?text=${encodeURIComponent(txt)}`;
}
function tarjetaSinVolver() {
  const todos = pacientesSinVolver(); if (!todos.length) return '';
  const escrito = x => x.p.escritoSinVolver && x.p.escritoSinVolver >= x.ult;
  const listos = todos.filter(escrito).length;
  const ver = verTodosSinVolver ? todos : todos.slice(0, 5);
  const filas = ver.map(x => {
    const { p } = x, link = linkSinVolver(p), ok = escrito(x);
    const boton = !link ? `<a class="btn mini sec" href="#/p/${p.id}/ficha">Falta celular</a>`
      : `<a class="btn mini ${ok ? 'sec' : ''}" target="_blank" rel="noopener" data-sinvolver="${p.id}" href="${link}">${ok ? '✓ Escrito' : 'Escribir'}</a>`;
    return `<div class="rec-fila sv-fila ${ok ? 'listo' : ''}"><a href="#/p/${p.id}">${esc(p.datos.nombre || 'Sin nombre')}</a><small>hace ${x.dias} días</small><div class="rec-acc">${boton}</div></div>`;
  }).join('');
  const mas = todos.length > 5 ? `<button class="btn mini sec sv-mas" data-act="sin-volver-todos">${verTodosSinVolver ? 'Ver menos' : `Ver todos (${todos.length})`}</button>` : '';
  return avisoLinea('sv', 'Pacientes que no vuelven', `${listos} de ${todos.length} escritos`, todos.length - listos, 'por escribir', `<p class="sub">Más de ${diasSinVolver()} días sin cita.</p>${filas}${mas}`, 'sv');
}
document.addEventListener('click', e => {
  const l = e.target.closest('a[data-sinvolver]'); if (!l) return;
  const p = pac(l.dataset.sinvolver); if (!p) return;
  p.escritoSinVolver = todayISO(); save();
  setTimeout(render, 400);
});
document.addEventListener('click', e => {
  const l = e.target.closest('a[data-recordar]'); if (!l) return;
  const c = S?.citas.find(x => x.id === l.dataset.recordar); if (!c) return;
  if (!c.recordado) { c.recordado = nowISO(); save(); }
  setTimeout(render, 400);
});
/* Recordatorio: abre el chat del paciente en WhatsApp con el mensaje escrito; Amin aprieta enviar. Nada sale solo. */
function telWhatsApp(tel) {
  let n = String(tel || '').replace(/\D/g, '');
  if (n.length === 8) n = '569' + n;
  else if (n.length === 9 && n[0] === '9') n = '56' + n;
  return n.length >= 11 ? n : '';
}
function linkWhatsApp(c, p) {
  const n = telWhatsApp(p.datos.telefono); if (!n) return '';
  const dia = c.fecha === todayISO() ? 'hoy' : c.fecha === addDays(todayISO(), 1) ? 'mañana' : 'el ' + fFechaLarga(c.fecha).replace(',', '');
  const nombre = (p.datos.nombre || '').trim().split(/\s+/)[0];
  const lugar = c.lugar || p.datos.direccion;
  const firma = S.config.nombre ? `\n${S.config.nombre}, kinesiólogo` : '';
  const txt = `Hola ${nombre}, te recuerdo tu sesión de kinesiología ${dia} a las ${c.hora}${lugar ? ' en ' + lugar : ''}. ¿Me confirmas? 🙌${firma}`;
  return `https://wa.me/${n}?text=${encodeURIComponent(txt)}`;
}
/* Valor general de la sesión (Ajustes). Por defecto $25.000; en cada cita se puede subir según la zona. */
const valorSesion = () => S.config.valorSesion ?? '25000';
/* Cobro: solo si la cita tiene valor y aún no está pagada. Los datos de transferencia los escribe Amin en Ajustes. */
function linkCobro(c, p) {
  if (!(+c.valor > 0) || c.fechaPago || ['cancelada', 'no_asistio'].includes(c.estado)) return '';
  const n = telWhatsApp(p.datos.telefono); if (!n) return '';
  const dia = c.fecha === todayISO() ? 'de hoy' : 'del ' + fFechaLarga(c.fecha).replace(',', '');
  const nombre = (p.datos.nombre || '').trim().split(/\s+/)[0];
  const datos = (S.config.datosTransferencia || '').trim();
  const firma = S.config.nombre ? `\n${S.config.nombre}, kinesiólogo` : '';
  const txt = `Hola ${nombre}, te dejo el monto de la sesión ${dia}: ${clp(c.valor)}.${datos ? `\n\nDatos para transferir:\n${datos}` : ''}\n\n¡Muchas gracias! 🙌${firma}`;
  return `https://wa.me/${n}?text=${encodeURIComponent(txt)}`;
}
document.addEventListener('click', e => {
  const l = e.target.closest('a[data-cobrar]'); if (!l) return;
  const c = S?.citas.find(x => x.id === l.dataset.cobrar); if (!c) return;
  if (!(S.config.datosTransferencia || '').trim()) toast('El mensaje va sin tus datos de transferencia: complétalos en Ajustes');
  if (!c.cobrado) { c.cobrado = nowISO(); save(); }
  setTimeout(render, 400);
});
/* Al calendario va solo la sigla del paciente y el lugar, no el nombre completo. */
function linkCalendar(c, p) {
  const ini = c.fecha.replace(/-/g, '') + 'T' + c.hora.replace(':', '') + '00';
  const fin = new Date(`${c.fecha}T${c.hora}:00`); fin.setMinutes(fin.getMinutes() + (+c.duracion || 60));
  const f = todayISO(fin).replace(/-/g, '') + 'T' + pad(fin.getHours()) + pad(fin.getMinutes()) + '00';
  const q = new URLSearchParams({ action: 'TEMPLATE', text: `Kine · ${iniciales(p.datos.nombre)}`, dates: `${ini}/${f}`, ctz: 'America/Santiago', location: c.lugar || p.datos.direccion || '', details: 'Sesión de kinesiología a domicilio' });
  return 'https://calendar.google.com/calendar/render?' + q;
}
/* Horario de atención (L–V): define la grilla de la semana y la hora que se propone. No impide agendar fuera de él. */
const HORARIO = ['10:30', '18:00'];
const aMin = h => { const [a, b] = String(h || '').split(':').map(Number); return a * 60 + (b || 0); };
const deMin = m => `${pad(Math.floor(m / 60))}:${pad(m % 60)}`;
const fDiaCorto = iso => dObj(iso).toLocaleDateString('es-CL', { weekday: 'short', day: 'numeric', month: 'short' }).replace(',', '');
const nombreCorto = p => { const [a = '?', b = ''] = (p?.datos.nombre || '').trim().split(/\s+/); return b ? `${a} ${b[0]}.` : a || '?'; };
/* Todo lo que ocupa hora ese día. Canceladas y no asistidas dejan la hora libre.
   Un operativo sin horas anotadas queda con sinDur: se dibuja de 1 hora, pero no se sabe cuánto dura. */
function bloquesDia(d) {
  const b = [];
  for (const c of S.citas) if (c.fecha === d && c.estado !== 'cancelada' && c.hora) b.push({ tipo: 'cita', id: c.id, ini: aMin(c.hora), dur: +c.duracion || 60, libera: c.estado === 'no_asistio', nombre: pac(c.pacienteId)?.datos.nombre || 'Paciente', c });
  for (const o of S.operativos) if (o.fecha === d && !o.anulado && o.estado !== 'cancelado' && o.hora) b.push({ tipo: 'op', id: o.id, ini: aMin(o.hora), dur: Math.round(+o.horas * 60) || 60, sinDur: !(+o.horas > 0), nombre: 'operativo ' + (o.empresa || ''), o });
  for (const t of S.tutorias) if (t.fecha === d && !t.anulado && t.estado !== 'cancelada' && t.hora) b.push({ tipo: 'tut', id: t.id, ini: aMin(t.hora), dur: Math.round(+t.horas * 60) || 60, nombre: 'tutoría ' + (t.ramo || ''), t });
  return b.map(x => ({ ...x, fin: Math.min(1440, x.ini + x.dur) })).sort((x, y) => x.ini - y.ini || y.dur - x.dur);
}
function choques(fecha, hora, dur, omitir = []) {
  if (!fecha || !hora) return [];
  const ini = aMin(hora), fin = ini + (+dur || 60);
  return bloquesDia(fecha).filter(b => !b.libera && !omitir.includes(b.id) && b.ini < fin && b.fin > ini);
}
/* Operativo de ese día que parte antes y no tiene horas anotadas: no se sabe si alcanza, así que se avisa. */
const opSinDuracion = (fecha, hora) => bloquesDia(fecha).find(b => b.sinDur && b.ini < aMin(hora) && b.fin <= aMin(hora));
const textoChoque = l => l.map(b => `${esc(b.nombre)} (${deMin(b.ini)}${b.sinDur ? '' : '–' + deMin(b.fin)})`).join(' y ');
function primerHueco(fecha) {
  const desde = fecha === todayISO() ? new Date().getHours() * 60 + new Date().getMinutes() : 0;
  for (let m = aMin(HORARIO[0]); m + 60 <= aMin(HORARIO[1]); m += 30) if (m >= desde && !choques(fecha, deMin(m), 60).length) return deMin(m);
  // hoy ya no queda hueco en el horario: propone la próxima media hora, no una que ya pasó
  return desde >= aMin(HORARIO[0]) ? deMin(Math.min(1410, Math.ceil(desde / 30) * 30)) : HORARIO[0];
}
const DIAS_SEM = [[1, 'Lu'], [2, 'Ma'], [3, 'Mi'], [4, 'Ju'], [5, 'Vi'], [6, 'Sá'], [0, 'Do']];
/* Nueva cita (una o repetida) y editar cita. Con choque avisa, y hay que apretar dos veces para agendar igual. */
function dialogoCita(pacienteId, cita, hueco = {}) {
  const act = S.pacientes.filter(p => p.estado === 'activo');
  if (!cita && !act.length) { toast('Primero crea un paciente'); location.hash = '#/pacientes'; return; }
  const f0 = hueco.fecha || agendaDia;
  const v = cita || { fecha: f0, hora: hueco.hora || primerHueco(f0), duracion: '60', estado: 'confirmada', lugar: '', nota: '' };
  const siguientes = () => cita?.serie ? S.citas.filter(c => c.serie === cita.serie && c.id !== cita.id && c.fecha > v0.fecha && ['confirmada', 'pendiente'].includes(c.estado)) : [];
  const v0 = { ...v }, nSig = siguientes().length;
  const estados = Object.entries(ESTADOS).slice(0, cita ? 5 : 2);
  modal(`<h3>${cita ? 'Editar cita' : 'Nueva cita'}</h3>${cita ? `<p class="sub"><b>${esc(pac(cita.pacienteId)?.datos.nombre || '')}</b> · lo que decía antes queda en el historial.</p>` : ''}<div class="grid-campos">
    ${cita ? '' : `<label class="campo ancho"><span>Paciente</span><select name="pacienteId">${act.map(p => `<option value="${p.id}" ${p.id === pacienteId ? 'selected' : ''}>${esc(p.datos.nombre)}</option>`).join('')}</select></label>`}
    <label class="campo"><span>Fecha</span><input type="date" name="fecha" value="${esc(v.fecha)}" required></label>
    <label class="campo"><span>Hora</span><input type="time" name="hora" value="${esc(v.hora)}" required></label>
    <label class="campo"><span>Duración (min)</span><input type="number" name="duracion" value="${esc(v.duracion || 60)}" min="5" step="5" required></label>
    <label class="campo"><span>Estado</span><select name="estado">${estados.map(([k, t]) => `<option value="${k}" ${k === v.estado ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
    <label class="campo ancho"><span>Lugar (vacío = dirección del paciente)</span><input name="lugar" value="${esc(v.lugar)}"></label>
    <label class="campo ${cita ? 'ancho' : ''}"><span>Nota</span><input name="nota" value="${esc(v.nota)}"></label>
    ${cita ? (nSig ? `<label class="campo ancho marca-linea"><input type="checkbox" name="siguientes"> Aplicar también a ${nSig === 1 ? 'la cita siguiente' : `las ${nSig} siguientes`} de esta serie</label>` : '')
    : `<label class="campo"><span>Valor ($) · súbelo si la zona queda lejos</span><input type="number" name="valor" min="0" step="1" value="${esc(valorSesion())}"></label>
    <fieldset class="campo ancho repetir"><span>Repetir (opcional)</span><div class="rep-fila"><div class="rep-dias">${DIAS_SEM.map(([n, t]) => `<label><input type="checkbox" name="dia" value="${n}"><i>${t}</i></label>`).join('')}</div>
      <label class="rep-sem">durante <input type="number" name="semanas" value="1" min="1" max="20" step="1"> semana(s)</label></div><div class="rep-fechas"></div></fieldset>`}
    </div><div class="aviso-cita" aria-live="polite"></div>`, (d, f) => {
    const ch = avisar();
    if (ch && listo !== ch) { listo = ch; boton.textContent = cita ? 'Guardar igual' : 'Agendar igual'; return false; }
    if (cita) return guardarCita(d);
    const fechas = f.semanas && fechasSerie().length > 1 ? [...f.querySelectorAll('[name=cuando]:checked')].map(x => x.value) : [d.fecha];
    if (!fechas.length) { toast('Marca al menos una fecha'); return false; }
    for (const k of ['dia', 'semanas', 'cuando']) delete d[k];
    const serie = fechas.length > 1 ? { serie: uid() } : {};
    for (const fecha of fechas) S.citas.push({ id: uid(), creado: nowISO(), ...d, fecha, ...serie, historial: [] });
    agendaDia = fechas[0]; save(); render(); toast(fechas.length > 1 ? `${fechas.length} citas agendadas` : 'Cita agendada');
  });
  const f = $('.modal'), boton = f.querySelector('.acciones .btn:not(.sec)'), aviso = f.querySelector('.aviso-cita');
  boton.textContent = cita ? 'Guardar' : 'Agendar';
  let listo = '', marcadas = {}, claveLista = '';
  /* Desde la fecha elegida, los días marcados (más el de esa fecha) durante n semanas. */
  function fechasSerie() {
    if (cita || !f.fecha.value) return f.fecha.value ? [f.fecha.value] : [];
    const n = Math.min(20, Math.max(1, Math.floor(+f.semanas.value) || 1)), propio = dObj(f.fecha.value).getDay();
    const dias = new Set([propio, ...[...f.querySelectorAll('[name=dia]:checked')].map(x => +x.value)]);
    return [...Array(n * 7)].map((_, i) => addDays(f.fecha.value, i)).filter(x => dias.has(dObj(x).getDay()));
  }
  const movidas = () => { const dif = Math.round((dObj(f.fecha.value) - dObj(v0.fecha)) / 864e5); return siguientes().map(c => ({ c, fecha: addDays(c.fecha, dif), hora: f.hora.value !== v0.hora ? f.hora.value : c.hora, dur: f.duracion.value !== String(v0.duracion || 60) ? f.duracion.value : c.duracion })); };
  /* Muestra los avisos y devuelve el texto del choque ('' si no hay). */
  function avisar() {
    const hora = f.hora.value, dur = f.duracion.value, fecha = f.fecha.value; let choque = '', nota = '';
    if (!fecha || !hora) { aviso.innerHTML = ''; return ''; }
    const ocupa = !['cancelada', 'no_asistio'].includes(f.estado.value), serie = fechasSerie();
    if (!cita) {
      const propio = dObj(fecha).getDay(), caja = f.querySelector('.rep-fechas');
      f.querySelectorAll('[name=dia]').forEach(x => x.parentElement.classList.toggle('fijo', +x.value === propio));
      if (serie.length > 1) {
        const clave = serie.join() + hora + dur;
        if (clave !== claveLista) {
          if (claveLista.slice(-(hora + dur).length) !== hora + dur) marcadas = Object.fromEntries(Object.entries(marcadas).filter(x => !x[1])); // lo que desmarcó a mano sigue desmarcado
          claveLista = clave;
          caja.innerHTML = serie.map(x => { const l = choques(x, hora, dur), op = !l.length && opSinDuracion(x, hora); return `<label class="${l.length ? 'topa' : op ? 'con-duda' : ''}"><input type="checkbox" name="cuando" value="${x}" ${(marcadas[x] ?? !l.length) ? 'checked' : ''}><span>${fDiaCorto(x)}${l.length ? `<small>choca con ${textoChoque(l)}</small>` : op ? `<small class="duda">${esc(op.nombre)} a las ${deMin(op.ini)}, sin duración anotada: revisa que alcances</small>` : ''}</span></label>`; }).join('');
        }
        const n = caja.querySelectorAll(':checked').length;
        boton.textContent = n === 1 ? 'Agendar 1 cita' : `Agendar ${n} citas`;
        aviso.innerHTML = caja.querySelector('.topa') ? '<p class="ojo">Las fechas que chocan vienen desmarcadas. Márcalas solo si quieres agendarlas igual.</p>' : '';
        return '';
      }
      caja.innerHTML = ''; claveLista = '';
    }
    // a las siguientes no les llega "Asistió" ni "No asistió": siguen ocupando su hora, salvo que se cancelen
    const todas = f.siguientes?.checked && f.estado.value !== 'cancelada' ? movidas() : [], omitir = cita ? [cita.id, ...todas.map(x => x.c.id)] : [];
    const l = ocupa ? choques(fecha, hora, dur, omitir) : [];
    if (l.length) choque = `A esa hora ya tienes: ${textoChoque(l)}.`;
    const otras = todas.map(x => [x.fecha, choques(x.fecha, x.hora, x.dur, omitir)]).filter(x => x[1].length);
    if (otras.length) choque += ` ${choque ? 'También chocan' : 'Chocan'}: ${otras.map(([x, c]) => `${fDiaCorto(x)} con ${textoChoque(c)}`).join('; ')}.`;
    const serieNueva = [...(ocupa ? [{ fecha, hora, dur }] : []), ...todas].map(x => ({ d: x.fecha, i: aMin(x.hora), t: aMin(x.hora) + (+x.dur || 60) }));
    const encima = [...new Set(serieNueva.filter((x, n) => serieNueva.some((z, m) => m !== n && z.d === x.d && z.i < x.t && z.t > x.i)).map(x => x.d))];
    if (encima.length) choque += ` Citas de esta misma serie quedan encimadas: ${encima.map(fDiaCorto).join(', ')}.`;
    const dudas = [...(ocupa && !l.length ? [{ fecha, hora }] : []), ...todas].map(x => [x.fecha, opSinDuracion(x.fecha, x.hora)]).filter(x => x[1]);
    if (dudas.length) nota = `${dudas.map(([x, op]) => `El ${fDiaCorto(x)} tienes ${esc(op.nombre)} a las ${deMin(op.ini)}`).join('; ')}, sin duración anotada: revisa que alcances.`;
    if (listo !== choque) { listo = ''; boton.textContent = cita ? 'Guardar' : 'Agendar'; }
    if (cita && fecha !== v0.fecha && S.sesiones.some(x => x.citaId === cita.id && !x.anulada)) nota += `${nota ? ' ' : ''}La evolución ya escrita mantiene su fecha: corrígela en la ficha si corresponde.`;
    if (cita && !nota && (fecha !== v0.fecha || hora !== v0.hora)) nota = 'Si ya la pasaste a Google Calendar, cámbiala también allá.';
    aviso.innerHTML = (choque ? `<p class="choque">⚠ ${choque}</p>` : '') + (nota ? `<p class="ojo">${nota}</p>` : '');
    return choque;
  }
  function guardarCita(d) {
    const todas = d.siguientes ? movidas() : []; delete d.siguientes;
    const aplicar = (id, n) => {
      const c = S.citas.find(x => x.id === id); if (!c) return 0;
      const antes = {}; for (const k in n) if (String(c[k] ?? '') !== String(n[k])) antes[k] = k === 'estado' ? ESTADOS[c.estado] : c[k] || '(vacío)';
      if (!Object.keys(antes).length) return 0;
      registrar(c, 'Cita', antes, antes.fecha || antes.hora ? 'cambio de hora' : 'corrección'); Object.assign(c, n);
      if ((antes.fecha || antes.hora || antes.lugar) && c.recordado) c.recordado = '';
      return 1;
    };
    let n = aplicar(cita.id, d);
    // a las siguientes pasa solo lo que se cambió aquí, para no pisar ajustes propios de cada una
    const resto = { ...d }; for (const k in resto) if (resto[k] === String(v0[k] ?? (k === 'duracion' ? 60 : ''))) delete resto[k];
    if (['asistio', 'no_asistio'].includes(d.estado)) delete resto.estado;
    for (const x of todas) n += aplicar(x.c.id, { ...resto, fecha: x.fecha });
    if (!n) { toast('Sin cambios'); return; }
    agendaDia = d.fecha; save(); render(); toast(n > 1 ? `${n} citas actualizadas` : 'Cita actualizada');
  }
  f.addEventListener('input', e => { if (e.target.name === 'cuando') marcadas[e.target.value] = e.target.checked; avisar(); });
  avisar();
}

/* Semana con horas: cada bloque ocupa lo que dura; tocar un espacio libre agenda ahí. */
function vistaSemana(dias, hoy) {
  const porDia = dias.map(bloquesDia), todos = porDia.flat();
  const ini = Math.floor(Math.min(aMin(HORARIO[0]), ...todos.map(b => b.ini)) / 60) * 60, fin = Math.ceil(Math.max(aMin(HORARIO[1]), ...todos.map(b => b.fin)) / 60) * 60;
  const PX_HORA = innerWidth <= 760 ? 76 : 54; // más alto en el teléfono, para el dedo
  const y = m => (m - ini) / 60 * PX_HORA, alto = y(fin), ahora = new Date().getHours() * 60 + new Date().getMinutes();
  const horas = []; for (let m = ini; m <= fin; m += 60) horas.push(`<span style="top:${y(m)}px">${deMin(m)}</span>`);
  const col = (d, k) => {
    const finde = [0, 6].includes(dObj(d).getDay()), bl = porDia[k]; let h = '';
    for (let m = ini; m < fin; m += 30) h += `<button class="hueco ${finde || m < aMin(HORARIO[0]) || m >= aMin(HORARIO[1]) ? 'fuera' : ''}" style="top:${y(m)}px;height:${PX_HORA / 2}px" data-act="hueco" data-d="${d}" data-h="${deMin(m)}" aria-label="Agendar ${fDiaCorto(d)} a las ${deMin(m)}"><i>+ ${deMin(m)}</i></button>`;
    // los que se enciman se reparten el ancho de la columna
    let grupo = [], tope = -1; const cerrar = () => { const n = Math.max(0, ...grupo.map(b => b.via)) + 1; grupo.forEach(b => { b.n = n; }); grupo = []; };
    for (const b of bl) { if (b.ini >= tope) { cerrar(); tope = -1; } const usadas = grupo.filter(g => g.fin > b.ini).map(g => g.via); b.via = 0; while (usadas.includes(b.via)) b.via++; grupo.push(b); tope = Math.max(tope, b.fin); }
    cerrar();
    h += bl.map(b => {
      const pos = `style="top:${y(b.ini) + 1}px;height:${Math.max(20, y(b.fin) - y(b.ini) - 2)}px;left:calc(${b.via / b.n * 100}% + 2px);width:calc(${100 / b.n}% - 4px)"`;
      const tit = `${deMin(b.ini)}${b.sinDur ? ' (sin duración anotada)' : '–' + deMin(b.fin)} · ${b.nombre}${b.c ? ` · ${ESTADOS[b.c.estado]}` : ''}`;
      const [cls, act, txt] = b.tipo === 'cita' ? [`est-${b.c.estado}`, `data-act="editar-cita" data-id="${b.id}"`, nombreCorto(pac(b.c.pacienteId))]
        : b.tipo === 'op' ? ['chip-op' + (b.sinDur ? ' sin-dur' : ''), `data-act="op-ir" data-k="${periodoDe(d).clave}"`, b.o.empresa] : ['chip-tut', `data-act="tut-ir" data-k="${mesDe(d)}"`, b.t.ramo];
      return `<button class="chip-cita bloque ${cls}${b.n > 2 ? ' angosto' : ''}" ${pos} ${act} title="${esc(tit)}" aria-label="${esc(tit)}"><b>${deMin(b.ini)}</b> ${esc(txt)}</button>`;
    }).join('');
    if (d === hoy && ahora >= ini && ahora <= fin) h += `<div class="ahora" style="top:${y(ahora)}px"></div>`;
    return `<div class="gs-col ${d === hoy ? 'hoy' : ''}" style="height:${alto}px">${h}</div>`;
  };
  const sinHora = d => [...S.operativos.filter(o => o.fecha === d && !o.anulado && o.estado !== 'cancelado' && !o.hora).map(o => `<button class="chip-cita chip-op" data-act="op-ir" data-k="${periodoDe(d).clave}">${esc(o.empresa)}</button>`),
    ...S.tutorias.filter(t => t.fecha === d && !t.anulado && t.estado !== 'cancelada' && !t.hora).map(t => `<button class="chip-cita chip-tut" data-act="tut-ir" data-k="${mesDe(d)}">${esc(t.ramo)}</button>`)].join('');
  const cancel = S.citas.filter(c => dias.includes(c.fecha) && c.estado === 'cancelada').length;
  return `<div class="gs" data-clave="${dias[0]}/${agendaDia}"><div class="gs-in"><div class="gs-esq"></div>${dias.map(d => `<div class="gs-cab ${d === hoy ? 'hoy' : ''}" data-dia="${d}"><button class="cab-dia" data-act="ir-dia" data-d="${d}"><small>${dObj(d).toLocaleDateString('es-CL', { weekday: 'short' })}</small><b>${dObj(d).getDate()}</b></button>${sinHora(d)}</div>`).join('')}
    <div class="gs-horas" style="height:${alto}px">${horas.join('')}</div>${dias.map(col).join('')}</div></div>
  <p class="sub">Toca un espacio libre para agendar ahí, o una cita para editarla.${cancel ? ` ${plural(cancel, 'cita cancelada', 'citas canceladas')} esta semana: ${cancel === 1 ? 'no ocupa' : 'no ocupan'} hora, se ${cancel === 1 ? 've' : 'ven'} en la vista Día.` : ''}</p>`;
}

/* ---------- PACIENTES ---------- */
let filtro = '', verAltas = false;
function vistaPacientes() {
  const lista = S.pacientes.filter(p => (verAltas ? p.estado === 'alta' : p.estado === 'activo') && (p.datos.nombre + ' ' + p.datos.rut + ' ' + limpiarRut(p.datos.rut) + ' ' + p.derivacion.diagnostico).toLowerCase().includes(filtro.toLowerCase()));
  return `<header class="cab"><div><p class="eyebrow">Pacientes</p><h1>${verAltas ? 'Dados de alta' : 'En tratamiento'}</h1></div><button class="btn" data-act="nuevo-paciente">+ Nuevo paciente</button></header>
  <div class="barra-agenda"><input class="buscar" placeholder="Buscar por nombre, RUT o diagnóstico" value="${esc(filtro)}" data-act="filtro">
  <div class="seg"><button class="${!verAltas ? 'on' : ''}" data-act="ver-altas" data-v="0">Activos</button><button class="${verAltas ? 'on' : ''}" data-act="ver-altas" data-v="1">Altas</button></div></div>
  <section class="tarjetas-pac">${lista.map(tarjetaPaciente).join('') || `<div class="vacio"><b>No hay pacientes aquí.</b><span>Crea uno nuevo o carga los pacientes de ejemplo en Ajustes.</span></div>`}</section>`;
}
// color del paciente: el de su próxima cita; si está de alta, morado; sin cita, blanco. Siempre va con su palabra.
function colorPaciente(p) {
  if (p.estado === 'alta') return { cls: 'est-alta', tag: 'De alta' };
  const c = S.citas.filter(c => c.pacienteId === p.id && c.fecha >= todayISO() && ['confirmada', 'pendiente'].includes(c.estado)).sort((a, b) => (a.fecha + a.hora).localeCompare(b.fecha + b.hora))[0];
  if (!c) return { cls: '', tag: '' };
  const dia = c.fecha === todayISO() ? 'hoy' : c.fecha === addDays(todayISO(), 1) ? 'mañana' : dObj(c.fecha).toLocaleDateString('es-CL', { weekday: 'short', day: 'numeric', month: 'short' });
  return { cls: 'est-' + c.estado, tag: `${ESTADOS[c.estado]} · ${dia} ${c.hora}` };
}
const leyendaEstados = () => `<div class="leyenda">${Object.entries(ESTADOS).map(([k, t]) => `<span class="est-${k}"><i></i>${t}</span>`).join('')}</div>`;
function tarjetaPaciente(p) {
  const nf = p.estado === 'activo' ? faltantes(p).length : 0;
  const col = colorPaciente(p);
  const ses = sesionesDe(p.id).filter(s => !s.anulada);
  const evas = ses.filter(s => s.evaPre !== '' && s.evaPre != null).map(s => +s.evaPre);
  const ini = p.evaluacion.eva !== '' ? +p.evaluacion.eva : evas[0], act = evas.length ? evas[evas.length - 1] : null;
  const lc = lecturaCambio('eva', ini, act);
  return `<a class="pac ${col.cls}" href="#/p/${p.id}">
    <div class="av">${esc(iniciales(p.datos.nombre))}</div>
    <div class="pi"><b>${esc(p.datos.nombre || 'Sin nombre')}${p.demo ? ' <em class="tag">ejemplo</em>' : ''}${p.banderas.presentes === 'sí' ? ' <em class="tag rojo">bandera roja</em>' : ''}${nf ? ` <em class="tag gris">${nf === 1 ? 'falta 1 dato' : `faltan ${nf} datos`}</em>` : ''}</b>
    <small>${esc(p.derivacion.diagnostico || 'Sin diagnóstico médico')} · ${esc(p.evaluacion.area || 'área sin definir')}</small>${col.tag ? `<em class="tag-est">${esc(col.tag)}</em>` : ''}</div>
    <div class="pd"><b>${ses.length}</b><small>sesiones</small></div>
    <div class="pd"><b class="${lc.cls}">${ini ?? '—'} → ${act ?? '—'}</b><small>EVA</small></div></a>`;
}

const TABS = [['resumen', 'Resumen'], ['ficha', 'Ficha'], ['evaluacion', 'Evaluación'], ['diagnostico', 'Diagnóstico y objetivos'], ['plan', 'Plan'], ['sesiones', 'Evolución'], ['escalas', 'Escalas'], ['informes', 'Informes'], ['historial', 'Historial']];
function vistaPaciente(id, tab) {
  const p = pac(id); if (!p) return `<div class="vacio">Paciente no encontrado.</div>`;
  const e = edad(p.datos.nacimiento);
  const cab = `<header class="cab-pac"><a href="#/pacientes" class="volver">‹ Pacientes</a>
    <div class="cab-fila"><div class="av grande">${esc(iniciales(p.datos.nombre))}</div><div><h1>${esc(p.datos.nombre || 'Paciente nuevo')}</h1>
    <p class="sub">${[e != null ? e + ' años' : '', p.datos.rut, p.datos.prevision, p.evaluacion.area].filter(Boolean).map(esc).join(' · ') || 'Completa la ficha'}${p.estado === 'alta' ? ' · <em class="tag">alta</em>' : ''}${p.demo ? ' · <em class="tag">ejemplo ficticio</em>' : ''}</p></div>
    <div class="cab-acc"><button class="btn sec" data-act="cita-pac" data-id="${p.id}">Agendar</button><button class="btn" data-act="nueva-sesion" data-id="${p.id}">+ Sesión</button></div></div>
    ${!['no', 'sin evaluar'].includes(p.banderas.presentes) ? `<div class="alerta">⚑ Banderas rojas: <b>${esc(p.banderas.presentes)}</b>. ${esc(p.banderas.texto)}</div>` : ''}
    <nav class="tabs">${TABS.map(([k, t]) => `<a href="#/p/${p.id}/${k}" class="${tab === k ? 'on' : ''}">${t}</a>`).join('')}</nav></header>`;
  const vistas = { resumen: tabResumen, ficha: tabFicha, evaluacion: tabEvaluacion, diagnostico: tabDiagnostico, plan: tabPlan, sesiones: tabSesiones, escalas: tabEscalas, informes: tabInformes, historial: tabHistorial };
  return cab + `<div class="tab-cuerpo" data-pac="${p.id}">${(vistas[tab] || tabResumen)(p)}</div>`;
}

function seriesEVA(p) {
  const pts = [];
  if (p.evaluacion.eva !== '' && p.evaluacion.fecha) pts.push({ lab: 'Eval.', y: +p.evaluacion.eva, fecha: p.evaluacion.fecha });
  sesionesDe(p.id).filter(s => !s.anulada && s.evaPre !== '' && s.evaPre != null).forEach((s, i) => pts.push({ lab: `S${i + 1}`, y: +s.evaPre, fecha: s.fecha }));
  return pts;
}
function seriesEscala(p, k) { return escalasDe(p.id).filter(e => e.tipo === k).map(e => ({ lab: dObj(e.fecha).toLocaleDateString('es-CL', { day: 'numeric', month: 'short' }), y: e.resultado?.principal, e })).filter(x => x.y != null); }

function tabResumen(p) {
  const ses = sesionesDe(p.id).filter(s => !s.anulada);
  const cit = citasDe(p.id).filter(c => c.fecha <= todayISO() && c.estado !== 'cancelada' && c.estado !== 'pendiente' && c.estado !== 'confirmada');
  const asist = cit.length ? Math.round(cit.filter(c => c.estado === 'asistio').length / cit.length * 100) : null;
  const eva = seriesEVA(p);
  const lc = eva.length > 1 ? lecturaCambio('eva', eva[0].y, eva[eva.length - 1].y) : { txt: '', cls: '' };
  const obj = p.objetivos.filter(o => !o.anulado);
  const tipos = [...new Set(escalasDe(p.id).map(e => e.tipo))].filter(k => k !== 'eva');
  const proxima = S.citas.filter(c => c.pacienteId === p.id && c.fecha >= todayISO() && ['confirmada', 'pendiente'].includes(c.estado)).sort((a, b) => (a.fecha + a.hora).localeCompare(b.fecha + b.hora))[0];
  return `${tarjetaFaltantes(p)}
  <section class="kpis">
    <div class="kpi grande"><span>Dolor (EVA)</span><b>${eva.length ? `${eva[0].y} → ${eva[eva.length - 1].y}` : '—'}</b><em class="${lc.cls}">${lc.txt || 'registra EVA en cada sesión'}</em></div>
    <div class="kpi"><span>Sesiones</span><b>${ses.length}</b><em>${p.plan.frecuencia ? esc(p.plan.frecuencia) : 'sin plan definido'}</em></div>
    <div class="kpi"><span>Asistencia</span><b>${asist == null ? '—' : asist + '%'}</b><em>de las citas pasadas</em></div>
    <div class="kpi"><span>Objetivos</span><b>${obj.filter(o => o.estado === 'logrado').length}/${obj.length}</b><em>logrados</em></div>
  </section>
  <section class="card"><div class="card-cab"><h3>Dolor sesión a sesión</h3><small>Cada punto: EVA al inicio de la sesión. Verde = mejora respecto a la anterior · ámbar = retroceso.</small></div>${grafico(eva, { max: 10, mejor: 'baja', titulo: 'EVA' })}</section>
  ${tipos.map(k => { const s = seriesEscala(p, k), sc = SCALES[k]; const l = s.length > 1 ? lecturaCambio(k, s[0].y, s[s.length - 1].y) : { txt: 'falta un segundo control', cls: '' }; return `<section class="card"><div class="card-cab"><h3>${esc(sc.nombre)}</h3><small class="${l.cls}">${s.length ? fmtPuntaje(k, s[0].y) + ' → ' + fmtPuntaje(k, s[s.length - 1].y) + ' · ' : ''}${l.txt}</small></div>${grafico(s, { min: sc.min || 0, max: sc.max, mejor: sc.mejor, titulo: sc.corto })}</section>`; }).join('')}
  <section class="dos-col">
    <div class="card"><h3>Próxima cita</h3>${proxima ? `<p class="grande-txt">${fFechaLarga(proxima.fecha)}, ${esc(proxima.hora)}</p><p class="sub">${esc(proxima.lugar || p.datos.direccion)}</p>` : `<p class="sub">Sin citas agendadas.</p><button class="btn sec mini" data-act="cita-pac" data-id="${p.id}">Agendar</button>`}</div>
    <div class="card"><h3>Objetivos</h3>${obj.length ? `<ul class="obj-mini">${obj.map(o => `<li class="o-${o.estado}">${esc(o.texto)}</li>`).join('')}</ul>` : `<p class="sub">Aún sin objetivos. Defínelos en "Diagnóstico y objetivos".</p>`}</div>
  </section>`;
}
const tabFicha = p => `<div class="pila">${tarjetaFaltantes(p)}${['datos', 'derivacion', 'antecedentes', 'farmacos', 'banderas'].map(k => formSeccion(p, k)).join('')}${tarjetaConsent(p)}
  <div class="card"><h3>Estado del tratamiento</h3><p class="sub">${p.estado === 'alta' ? `Dado de alta el ${fFecha(p.alta.fecha)}.` : 'En tratamiento.'}</p>${formSeccion(p, 'alta').replace('<form class="card"', '<form class="sin-borde"')}
  <div class="acciones">${p.estado === 'activo' ? `<button class="btn sec" data-act="dar-alta" data-id="${p.id}">Marcar como alta</button>` : `<button class="btn sec" data-act="reabrir" data-id="${p.id}">Reabrir tratamiento</button>`}</div></div>
  <div class="card"><h3>¿Era un paciente de prueba?</h3><p class="sub">Solo para fichas inventadas. Si es un paciente real, usa "Marcar como alta": su ficha se conserva.</p>
  <div class="acciones izq"><button class="btn sec" data-act="borrar-prueba" data-id="${p.id}">Borrar paciente de prueba</button></div></div></div>`;
/* Borrar un paciente de prueba: se va con sus citas, sesiones y escalas. Hay que escribir su nombre para confirmar.
   Al sincronizar, el otro equipo también lo quita (salvo lo que se haya cambiado allá sin sincronizar, que se conserva). */
const sinTildes = t => String(t || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').trim().replace(/\s+/g, ' ').toLowerCase();
function dialogoBorrarPrueba(id) {
  const p = pac(id), nombre = (p.datos.nombre || '').trim() || 'BORRAR', n = k => S[k].filter(x => x.pacienteId === id).length;
  const cuenta = (k, uno, varios) => `${n(k)} ${n(k) === 1 ? uno : varios}`;
  modal(`<h3>Borrar paciente de prueba</h3><p class="sub">Se borra la ficha de <b>${esc(nombre)}</b> con ${cuenta('citas', 'cita', 'citas')} (y sus cobros), ${cuenta('sesiones', 'sesión', 'sesiones')} y ${cuenta('escalas', 'escala', 'escalas')}, en todos tus equipos. <b>No se puede deshacer.</b></p>${campo(['confirma', `Para confirmar, escribe: ${nombre}`])}`, d => {
    if (sinTildes(d.confirma) !== sinTildes(nombre)) { toast('El nombre no coincide: no se borró nada'); return false; }
    S.pacientes = S.pacientes.filter(x => x.id !== id);
    for (const k of ['sesiones', 'escalas', 'citas']) S[k] = S[k].filter(x => x.pacienteId !== id);
    save(); location.hash = '#/pacientes'; render(); toast('Paciente de prueba borrado');
  });
  const ok = [...document.querySelectorAll('.modal-bg .acciones .btn:not([data-x])')].pop(); if (ok) ok.textContent = 'Borrar';
}
function tabEvaluacion(p) {
  const area = p.evaluacion.area, sug = [...(SUGERIDAS[area] || []), ...GENERALES.filter(k => k !== 'groc')];
  return `<div class="pila">${formSeccion(p, 'evaluacion')}
  <div class="card"><h3>Escalas para la evaluación inicial</h3><p class="sub">${area ? `Para <b>${esc(area)}</b> se sugieren:` : 'Elige el área principal para ver las escalas sugeridas. Generales:'}</p>
  <div class="chips">${sug.map(k => `<button class="chip" data-act="aplicar-escala" data-id="${p.id}" data-k="${k}">${esc(SCALES[k].corto)}</button>`).join('')}</div></div></div>`;
}
function tabDiagnostico(p) {
  const objetivos = p.objetivos.map(o => `<li class="objetivo ${o.anulado ? 'anulado' : ''}">
    <div><span class="tag">${esc(o.tipo)}</span> <b>Se plantea que el paciente logre ${esc(o.texto)}</b>${o.plazo ? ` en un plazo de ${esc(o.plazo)} semanas` : ''}.
    ${o.anulado ? `<small>Anulado: ${esc(o.anulado.motivo)}</small>` : ''}</div>
    ${o.anulado ? '' : `<select data-act="estado-obj" data-pac="${p.id}" data-id="${o.id}">${['en curso', 'logrado', 'parcial', 'no logrado'].map(s => `<option ${s === o.estado ? 'selected' : ''}>${s}</option>`).join('')}</select><button class="lnk" data-act="anular-obj" data-pac="${p.id}" data-id="${o.id}">anular</button>`}</li>`).join('');
  return `<div class="pila">
  <form class="card" data-sec="cif"><h3>Diagnóstico kinésico (CIF)</h3><p class="sub">Completa los cuatro niveles y genera la prosa. Después la puedes corregir a mano.</p>
  <div class="grid-campos">
    ${campo(['estructura', 'Estructura y función corporal (deficiencias)', 'textarea'], p.cif.estructura)}
    ${campo(['actividad', 'Limitaciones en la actividad', 'textarea'], p.cif.actividad)}
    ${campo(['participacion', 'Restricciones en la participación', 'textarea'], p.cif.participacion)}
    ${campo(['contexto', 'Factores contextuales (personales y ambientales; facilitadores y barreras)', 'textarea'], p.cif.contexto)}
    <label class="campo ancho"><span>Diagnóstico en prosa <button type="button" class="lnk" data-act="generar-cif">generar desde los campos</button></span><textarea name="prosa" rows="6">${esc(p.cif.prosa)}</textarea></label>
  </div><div class="acciones"><button class="btn">Guardar diagnóstico</button></div></form>
  <div class="card"><h3>Objetivos</h3><p class="sub">Redáctalos SMART: específico, medible, alcanzable, relevante y con plazo. Ej.: "subir y bajar 12 peldaños sin apoyo de baranda, con dolor ≤ 3/10".</p>
  <ul class="lista-obj">${objetivos || '<li class="sub">Sin objetivos todavía.</li>'}</ul>
  <form class="obj-nuevo" data-act-form="nuevo-obj" data-pac="${p.id}"><select name="tipo"><option>general</option><option selected>específico</option></select>
  <span class="prefijo">Se plantea que el paciente logre</span><input name="texto" required placeholder="…qué, cuánto y en qué condición"><input name="plazo" type="number" min="1" placeholder="semanas"><button class="btn">Agregar</button></form></div></div>`;
}
const tabPlan = p => `<div class="pila">${formSeccion(p, 'plan')}</div>`;

/* ---------- SESIONES (SOAP) ---------- */
function tabSesiones(p) {
  const ses = sesionesDe(p.id);
  let n = 0;
  const filas = ses.map(s => {
    if (!s.anulada) n++;
    const prev = ses.filter(x => !x.anulada && x.evaPre !== '' && x.evaPre != null && x.fecha + (x.hora || '') < s.fecha + (s.hora || '')).pop();
    const lc = lecturaCambio('eva', prev ? +prev.evaPre : (p.evaluacion.eva !== '' ? +p.evaluacion.eva : null), s.evaPre !== '' ? +s.evaPre : null);
    return `<article class="sesion ${s.anulada ? 'anulada' : ''}">
      <div class="ses-cab"><div><b>${s.anulada ? 'Anulada' : 'Sesión ' + n}</b> · ${fFechaLarga(s.fecha)}</div>
      <div class="ses-eva">${s.evaPre !== '' ? `EVA ${s.evaPre}${s.evaPost !== '' && s.evaPost != null ? ' → ' + s.evaPost + ' al salir' : ''}` : ''} <em class="${lc.cls}">${lc.txt}</em></div></div>
      ${s.anulada ? `<p class="sub">Anulada el ${fStamp(s.anulada.fecha)} por ${esc(s.anulada.autor)}: ${esc(s.anulada.motivo)}</p>` : ''}
      <dl class="soap"><dt>S</dt><dd>${nl(s.s) || '—'}</dd><dt>O</dt><dd>${nl(s.o) || '—'}</dd><dt>A</dt><dd>${nl(s.a) || '—'}</dd><dt>P</dt><dd>${nl(s.p) || '—'}</dd>${s.intervencion ? `<dt>Hecho</dt><dd>${nl(s.intervencion)}</dd>` : ''}</dl>
      ${s.anulada ? '' : `<div class="fila-acc"><button class="lnk" data-act="editar-sesion" data-id="${s.id}">corregir</button><button class="lnk" data-act="anular-sesion" data-id="${s.id}">anular</button>${s.historial?.length ? `<small>${s.historial.length} corrección(es) · ver en Historial</small>` : ''}</div>`}</article>`;
  }).reverse().join('');
  return `<div class="pila"><div class="card"><div class="card-cab"><h3>Evolución</h3><button class="btn mini" data-act="nueva-sesion" data-id="${p.id}">+ Sesión</button></div>${grafico(seriesEVA(p), { max: 10, mejor: 'baja' })}</div>${filas || '<div class="vacio"><b>Sin sesiones.</b><span>Registra la primera con "+ Sesión".</span></div>'}</div>`;
}
/* Lo último que se escribió antes de esa fecha, para tenerlo a la vista. Parte por el plan, que es lo que toca hoy. */
function previaHTML(p, fecha, hora, omitir) {
  const ses = sesionesDe(p.id).filter(x => !x.anulada && x.id !== omitir), ant = ses.filter(x => x.fecha < fecha || (x.fecha === fecha && hora && (x.hora || '') < hora)), u = ant[ant.length - 1];
  const bloque = (t, v, cls = '') => String(v || '').trim() ? `<div class="${cls}"><h4>${t}</h4><p>${nl(v)}</p></div>` : '';
  if (u) return { tit: `Sesión anterior · ${fDiaCorto(u.fecha)}`, html: `${u.evaPre !== '' && u.evaPre != null ? `<p class="previa-eva">EVA ${esc(u.evaPre)}${u.evaPost !== '' && u.evaPost != null ? ` → ${esc(u.evaPost)} al salir` : ''}</p>` : ''}${bloque('Lo que dejaste planeado', u.p, 'previa-plan')}${bloque('Lo que hiciste', u.intervencion)}${bloque('Análisis', u.a)}${bloque('Objetivo', u.o)}${bloque('Subjetivo', u.s)}` || '<p>Quedó sin texto.</p>' };
  const ev = p.evaluacion, h = `${bloque('Plan de tratamiento', p.plan.tipo, 'previa-plan')}${bloque('Motivo de consulta', ev.motivo)}${bloque('Examen físico', ev.hallazgos)}${bloque('Función', ev.funcion)}`;
  return { tit: 'Primera sesión · evaluación inicial', html: h || '<p>Aún no hay evaluación inicial escrita.</p>' };
}
function dialogoSesion(pacienteId, sesion, citaId) {
  const s = sesion || { fecha: todayISO(), hora: '', evaPre: '', evaPost: '', s: '', o: '', a: '', p: '', intervencion: '' };
  if (citaId) { const c = S.citas.find(x => x.id === citaId); s.fecha = c.fecha; s.hora = c.hora; }
  const ta = (k, l, ph) => `<label class="campo ancho"><span>${l}</span><textarea name="${k}" rows="3" placeholder="${ph}">${esc(s[k])}</textarea></label>`;
  modal(`<h3>${sesion ? 'Corregir sesión' : 'Nueva sesión'}</h3>${sesion ? '<p class="sub">La versión anterior queda guardada en el historial.</p>' : ''}<div class="con-previa"><details class="previa" ${innerWidth > 760 ? 'open' : ''}><summary></summary><div></div></details><div class="grid-campos">
    <label class="campo"><span>Fecha</span><input type="date" name="fecha" value="${s.fecha}" required></label>
    <label class="campo"><span>Hora</span><input type="time" name="hora" value="${esc(s.hora)}"></label>
    <label class="campo"><span>EVA al llegar (0–10)</span><input type="number" name="evaPre" min="0" max="10" value="${esc(s.evaPre)}"></label>
    <label class="campo"><span>EVA al salir (0–10)</span><input type="number" name="evaPost" min="0" max="10" value="${esc(s.evaPost)}"></label>
    ${ta('s', 'S · Subjetivo', 'Lo que relata: dolor, sueño, qué pudo hacer desde la última sesión')}
    ${ta('o', 'O · Objetivo', 'Lo que mides y observas: rango, fuerza, pruebas, función')}
    ${ta('intervencion', 'Intervención realizada', 'Ejercicios, dosis, técnicas, educación')}
    ${ta('a', 'A · Análisis', '¿Avanza, se mantiene o retrocede? ¿Por qué crees que pasa?')}
    ${ta('p', 'P · Plan', 'Qué sigue: progresión, indicaciones, próxima sesión')}</div></div>`, d => {
    if (sesion) { sesion = S.sesiones.find(x => x.id === sesion.id) || sesion; const antes = { ...sesion }; delete antes.historial; registrar(sesion, 'Sesión ' + fFecha(sesion.fecha), antes); Object.assign(sesion, d); }
    else {
      S.sesiones.push({ id: uid(), pacienteId, creado: nowISO(), autor: autor(), citaId: citaId || null, ...d, historial: [] });
      if (citaId) { const c = S.citas.find(x => x.id === citaId); if (c.estado !== 'asistio') { registrar(c, 'Cita', { estado: c.estado }, 'cambio de estado'); c.estado = 'asistio'; } }
    }
    save(); render(); toast(sesion ? 'Corrección guardada' : 'Sesión registrada');
  });
  const f = $('.modal'), caja = f.querySelector('.previa'), ver = () => { const x = previaHTML(pac(pacienteId), f.fecha.value || s.fecha, f.hora.value || (sesion ? '' : '99'), sesion?.id); caja.firstElementChild.textContent = x.tit; caja.lastElementChild.innerHTML = x.html; };
  f.classList.add('ancha'); f.fecha.addEventListener('change', ver); f.hora.addEventListener('change', ver); ver();
}

/* ---------- ESCALAS ---------- */
function tabEscalas(p) {
  const area = p.evaluacion.area, sug = SUGERIDAS[area] || [];
  const regs = S.escalas.filter(e => e.pacienteId === p.id).sort((a, b) => b.fecha.localeCompare(a.fecha));
  const orden = [...sug, ...GENERALES, ...Object.keys(SCALES).filter(k => !sug.includes(k) && !GENERALES.includes(k))];
  return `<div class="pila"><div class="card"><h3>Aplicar una escala</h3><p class="sub">${sug.length ? `Sugeridas para ${esc(area)} arriba. ` : ''}El paciente responde el formulario oficial y aquí anotas el puntaje de cada ítem: la app calcula el resultado y lo grafica.</p>
  <div class="chips">${orden.map(k => `<button class="chip ${sug.includes(k) ? 'sug' : ''}" data-act="aplicar-escala" data-id="${p.id}" data-k="${k}">${esc(SCALES[k].corto)}<small>${esc(SCALES[k].area || (k === 'eva' ? 'dolor' : k === 'pcs' ? 'catastrofización' : k === 'groc' ? 'cambio percibido' : 'función'))}</small></button>`).join('')}</div></div>
  ${regs.map(e => { const sc = SCALES[e.tipo], res = e.resultado || {}; return `<article class="card reg-escala ${e.anulada ? 'anulada' : ''}"><div class="card-cab"><h3>${esc(sc.nombre)}</h3><small>${fFecha(e.fecha)}</small></div>
    <div class="res"><b>${fmtPuntaje(e.tipo, res.principal)}</b>${res.detalle ? `<ul>${Object.entries(res.detalle).map(([k, v]) => `<li>${esc(k)}: <b>${v == null ? '—' : String(v).replace('.', ',')}</b></li>`).join('')}</ul>` : ''}${res.faltan ? `<small>${res.faltan} ítem(s) sin responder</small>` : ''}${res.aviso ? `<small class="peor">${esc(res.aviso)}</small>` : ''}</div>
    ${e.tipo === 'psfs' ? `<ul class="psfs-lista">${(e.respuestas.act || []).map(a => `<li>${esc(a.nombre)}: <b>${esc(a.v)}</b>/10</li>`).join('')}</ul>` : ''}
    ${e.anulada ? `<p class="sub">Anulada: ${esc(e.anulada.motivo)}</p>` : `<button class="lnk" data-act="anular-escala" data-id="${e.id}">anular</button>`}</article>`; }).join('')}</div>`;
}
function dialogoEscala(pacienteId, k) {
  const sc = SCALES[k], p = pac(pacienteId);
  let cuerpo;
  if (sc.tipo === 'psfs') {
    const prev = escalasDe(pacienteId).filter(e => e.tipo === 'psfs').pop();
    const acts = prev ? prev.respuestas.act.map(a => a.nombre) : ['', '', ''];
    while (acts.length < 5) acts.push('');
    cuerpo = acts.map((a, i) => `<div class="psfs-fila"><input name="n${i}" value="${esc(a)}" placeholder="Actividad ${i + 1}${i > 2 ? ' (opcional)' : ''}"><input name="v${i}" type="number" min="0" max="10" placeholder="0–10"></div>`).join('');
  } else {
    let grupo = '';
    cuerpo = sc.items.map(it => {
      const g = it.grupo && it.grupo !== grupo ? `<h4>${esc(grupo = it.grupo)}</h4>` : '';
      const opciones = []; for (let v = it.min; v <= it.max; v++) opciones.push(v);
      return `${g}<div class="item"><span>${esc(it.label)}</span><div class="opc">${opciones.map(v => `<label><input type="radio" name="${it.id}" value="${v}"><i>${v > 0 && it.min < 0 ? '+' + v : v}</i></label>`).join('')}${it.na ? `<label><input type="radio" name="${it.id}" value="na"><i>N/A</i></label>` : ''}</div></div>`;
    }).join('');
  }
  modal(`<h3>${esc(sc.nombre)}</h3><p class="sub">${esc(p.datos.nombre)} · ${esc(sc.ayuda)}</p>
    <label class="campo"><span>Fecha</span><input type="date" name="_fecha" value="${todayISO()}"></label>
    <div class="escala-items">${cuerpo}</div><div class="calc-vivo" id="calc">—</div><p class="fuente">Fuente: ${esc(sc.fuente)}</p>`, d => {
    const resp = leerRespuestas(k, d);
    const res = sc.calc(resp);
    if (!res) { toast('Anota al menos un ítem'); return false; }
    if (res.principal == null && !(res.detalle && Object.values(res.detalle).some(v => v != null))) { toast(res.aviso || 'Faltan ítems'); return false; }
    S.escalas.push({ id: uid(), pacienteId, tipo: k, fecha: d._fecha, creado: nowISO(), autor: autor(), respuestas: resp, resultado: res });
    save(); render(); toast(`${sc.corto}: ${fmtPuntaje(k, res.principal)}`);
  });
  const f = $('.modal');
  f.addEventListener('input', () => { const r = sc.calc(leerRespuestas(k, Object.fromEntries(new FormData(f)))); $('#calc').innerHTML = r ? `Resultado: <b>${fmtPuntaje(k, r.principal)}</b>${r.detalle ? ' · ' + Object.entries(r.detalle).map(([a, b]) => `${a} ${b == null ? '—' : String(b).replace('.', ',')}`).join(' · ') : ''}${r.aviso ? ' · ' + r.aviso : ''}` : '—'; });
}
function leerRespuestas(k, d) {
  if (SCALES[k].tipo === 'psfs') return { act: [0, 1, 2, 3, 4].map(i => ({ nombre: (d['n' + i] || '').trim(), v: d['v' + i] ?? '' })).filter(a => a.nombre) };
  const r = {}; for (const [a, b] of Object.entries(d)) if (a !== '_fecha') r[a] = b; return r;
}

/* ---------- INFORMES ---------- */
const tabInformes = p => `<div class="pila"><div class="dos-col">
  <a class="card informe-btn" href="#/informe/${p.id}/medico"><b>Informe kinésico para el médico</b><span>Estado actual: evaluación, diagnóstico CIF, objetivos, evolución y escalas.</span></a>
  <a class="card informe-btn" href="#/informe/${p.id}/alta"><b>Informe de alta</b><span>Resumen del tratamiento completo, comparación inicio–alta y recomendaciones.</span></a></div>
  <p class="sub">El informe se abre listo para imprimir o guardar en PDF (en la ventana de imprimir: "Guardar como PDF"). Antes de imprimir puedes editar la conclusión.</p></div>`;
function vistaInforme(id, tipo) {
  const p = pac(id); if (!p) return 'Paciente no encontrado';
  const c = S.config, e = edad(p.datos.nacimiento), alta = tipo === 'alta';
  const ses = sesionesDe(p.id).filter(s => !s.anulada);
  const obj = p.objetivos.filter(o => !o.anulado);
  const tipos = [...new Set(escalasDe(p.id).map(x => x.tipo))];
  const filasEsc = tipos.map(k => {
    const s = seriesEscala(p, k); if (!s.length) return '';
    const a = s[0], b = s[s.length - 1], sc = SCALES[k];
    if (k === 'groc') return `<tr><td>${esc(sc.nombre)}</td><td>—</td><td>${fmtPuntaje(k, b.y)}<small>${fFecha(b.e.fecha)} · escala −7 a +7, ya compara con el inicio</small></td><td>—</td></tr>`;
    const fila = (nom, va, vb, kk = k) => { const l = s.length > 1 ? lecturaNeutra(kk === '_sub' ? k : kk, va, vb) : { txt: 'una medición', cls: '' }; return `<tr><td>${nom}</td><td>${va == null ? '—' : String(va).replace('.', ',') + (kk === k || k === 'spadi' ? sc.unidad : '')}</td><td>${s.length > 1 && vb != null ? String(vb).replace('.', ',') + (kk === k || k === 'spadi' ? sc.unidad : '') : '—'}</td><td class="${l.cls}">${l.txt}</td></tr>`; };
    let h = `<tr><td>${esc(sc.nombre.replace(' (gráfico: subescala Dolor)', ''))}<small>${fFecha(a.e.fecha)}${s.length > 1 ? ' → ' + fFecha(b.e.fecha) : ''}</small></td><td>${a.e.resultado.detalle && (k === 'koos' || k === 'hoos') ? '' : fmtPuntaje(k, a.y)}</td><td>${a.e.resultado.detalle && (k === 'koos' || k === 'hoos') ? '' : (s.length > 1 ? fmtPuntaje(k, b.y) : '—')}</td><td class="${(k === 'koos' || k === 'hoos') ? '' : lecturaNeutra(k, a.y, b.y).cls}">${(k === 'koos' || k === 'hoos') ? '' : (s.length > 1 ? lecturaNeutra(k, a.y, b.y).txt : 'una medición')}</td></tr>`;
    if (a.e.resultado.detalle) Object.keys(a.e.resultado.detalle).forEach(sub => { h += fila(`<span class="subfila">${esc(sub)}</span>`, a.e.resultado.detalle[sub], b.e.resultado.detalle?.[sub], k === 'koos' || k === 'hoos' ? k : '_sub'); });
    return h;
  }).join('');
  const eva = seriesEVA(p), lcEva = eva.length > 1 ? lecturaNeutra('eva', eva[0].y, eva[eva.length - 1].y) : null;
  const conclusionBase = alta
    ? `Paciente completa ${ses.length} sesiones de kinesiología${p.alta.fecha ? ' y es dado de alta el ' + fFecha(p.alta.fecha) : ''}${p.alta.motivo ? ' (' + p.alta.motivo.toLowerCase() + ')' : ''}. ${eva.length > 1 ? `Dolor EVA/ENA de ${eva[0].y}/10 al inicio a ${eva[eva.length - 1].y}/10 al alta. ` : ''}${obj.length ? `Logra ${obj.filter(o => o.estado === 'logrado').length} de ${obj.length} objetivos planteados. ` : ''}${p.alta.estado || ''}`
    : `A la fecha, el paciente ha asistido a ${ses.length} sesiones de kinesiología. ${eva.length > 1 ? `Dolor EVA/ENA de ${eva[0].y}/10 en la evaluación a ${eva[eva.length - 1].y}/10 en la última sesión. ` : ''}${obj.length ? `${obj.filter(o => o.estado === 'logrado').length} de ${obj.length} objetivos logrados. ` : ''}`;
  const sugerBase = alta ? (p.plan.domicilio ? 'Continuar en domicilio: ' + p.plan.domicilio : '') : (p.plan.frecuencia ? `Continuar tratamiento kinésico: ${p.plan.frecuencia}.` : '');
  return `<div class="barra-informe no-print"><a href="#/p/${p.id}/informes" class="btn sec">‹ Volver</a><span>Los textos con fondo calipso se editan aquí y quedan guardados en la ficha.${p.informes?.[tipo] ? ` <button class="lnk" data-act="texto-auto" data-id="${p.id}" data-k="${tipo}">volver al texto automático</button>` : ''}</span><button class="btn" onclick="window.print()">Imprimir / Guardar PDF</button></div>
  <article class="hoja">
    <header class="h-cab">${monograma(c.nombre)}<div><b>${esc(c.nombre)}</b><span>${esc(c.titulo)}${c.registro ? ' · Reg. SIS ' + esc(c.registro) : ''}</span><span>${[c.telefono, c.email, c.ciudad].filter(Boolean).map(esc).join(' · ')}</span></div>
      <div class="h-tipo"><small>${alta ? 'Informe de alta' : 'Informe kinésico'}</small><b>${fFecha(todayISO())}</b></div></header>
    <section class="h-blq dos"><div><h4>Paciente</h4><p><b>${esc(p.datos.nombre)}</b><br>${[docTxt(p), e != null ? e + ' años' : '', p.datos.prevision].filter(Boolean).map(esc).join(' · ')}</p></div>
      <div><h4>Derivación</h4><p>${p.derivacion.medico ? 'Dr(a). ' + esc(p.derivacion.medico) : '—'}${p.derivacion.especialidad ? ', ' + esc(p.derivacion.especialidad) : ''}<br>Diagnóstico médico: <b>${esc(p.derivacion.diagnostico || '—')}</b></p></div></section>
    ${[p.antecedentes.morbidos, p.antecedentes.quirurgicos, p.farmacos.texto].some(Boolean) || p.banderas.presentes !== 'no' ? `<section class="h-blq dos"><div><h4>Antecedentes y fármacos</h4><p>${[['Mórbidos', p.antecedentes.morbidos], ['Quirúrgicos', p.antecedentes.quirurgicos], ['Fármacos', p.farmacos.texto]].filter(x => x[1]).map(([a, b]) => `<b>${a}:</b> ${nl(b)}`).join('<br>') || '—'}</p></div><div><h4>Banderas rojas</h4><p>${p.banderas.presentes === 'no' ? 'No se pesquisan.' : p.banderas.presentes === 'sin evaluar' ? `Sin evaluar. ${nl(p.banderas.texto)}` : `<b>${esc(p.banderas.presentes)}</b>. ${nl(p.banderas.texto)}`}</p></div></section>` : ''}
    <section class="h-blq"><h4>Evaluación inicial${p.evaluacion.fecha ? ' · ' + fFecha(p.evaluacion.fecha) : ''}</h4><p>${nl(p.evaluacion.motivo)}${p.evaluacion.hallazgos ? '<br>' + nl(p.evaluacion.hallazgos) : ''}${p.evaluacion.funcion ? '<br>' + nl(p.evaluacion.funcion) : ''}</p></section>
    <section class="h-blq"><h4>Diagnóstico kinésico</h4><p>${nl(p.cif.prosa) || '—'}</p></section>
    ${obj.length ? `<section class="h-blq"><h4>Objetivos</h4><ol>${obj.map(o => `<li>Se plantea que el paciente logre ${esc(o.texto)}${o.plazo ? ` en ${esc(o.plazo)} semanas` : ''}. <em class="o-${o.estado.replace(' ', '-')}">${esc(o.estado)}</em></li>`).join('')}</ol></section>` : ''}
    <section class="h-blq"><h4>Tratamiento</h4><p>${[['Frecuencia', p.plan.frecuencia], ['Intensidad', p.plan.intensidad], ['Tiempo', p.plan.tiempo], ['Tipo', p.plan.tipo]].filter(x => x[1]).map(([a, b]) => `<b>${a}:</b> ${nl(b)}`).join('<br>') || '—'}<br><b>Sesiones realizadas:</b> ${ses.length}${ses.length ? ` (${fFecha(ses[0].fecha)} – ${fFecha(ses[ses.length - 1].fecha)})` : ''}</p></section>
    ${eva.length ? `<section class="h-blq"><h4>Evolución del dolor (EVA/ENA 0–10)${lcEva ? ` · <span class="${lcEva.cls}">${lcEva.txt}</span>` : ''}</h4>${grafico(eva, { max: 10, mejor: 'baja' })}</section>` : ''}
    ${filasEsc ? `<section class="h-blq"><h4>Escalas de evaluación</h4><table class="h-tabla"><thead><tr><th>Escala</th><th>Inicial</th><th>${alta ? 'Al alta' : 'Última'}</th><th>Cambio</th></tr></thead><tbody>${filasEsc}</tbody></table></section>` : ''}
    <section class="h-blq"><h4>${alta ? 'Conclusión' : 'Estado actual'}</h4><div class="editable" contenteditable="true" data-inf="${p.id}|${tipo}|conclusion">${p.informes?.[tipo]?.conclusion != null ? esc(p.informes[tipo].conclusion) : esc(conclusionBase)}</div></section>
    <section class="h-blq"><h4>Sugerencias</h4><div class="editable" contenteditable="true" data-inf="${p.id}|${tipo}|sugerencias">${p.informes?.[tipo]?.sugerencias != null ? esc(p.informes[tipo].sugerencias) : (esc(sugerBase) || '&nbsp;')}</div></section>
    <footer class="h-firma"><div><span></span><b>${esc(c.nombre)}</b><small>${esc(c.titulo)}${c.registro ? ' · Reg. SIS ' + esc(c.registro) : ''}</small></div></footer>
  </article>`;
}

/* ---------- HISTORIAL ---------- */
function tabHistorial(p) {
  const ev = [];
  p.historial.forEach(h => ev.push({ ...h, donde: 'Ficha' }));
  sesionesDe(p.id).forEach(s => { (s.historial || []).forEach(h => ev.push({ ...h, donde: 'Evolución' })); if (s.anulada) ev.push({ fecha: s.anulada.fecha, autor: s.anulada.autor, seccion: 'Sesión ' + fFecha(s.fecha), accion: 'anulación', antes: { motivo: s.anulada.motivo } }); });
  citasDe(p.id).forEach(c => (c.historial || []).forEach(h => ev.push({ ...h, donde: 'Agenda', seccion: `Cita ${fFecha(c.fecha)}` })));
  S.escalas.filter(e => e.pacienteId === p.id).forEach(e => (e.historial || []).forEach(h => ev.push({ ...h, donde: 'Escalas' })));
  S.escalas.filter(e => e.pacienteId === p.id && e.anulada).forEach(e => ev.push({ fecha: e.anulada.fecha, autor: e.anulada.autor, seccion: SCALES[e.tipo].corto + ' ' + fFecha(e.fecha), accion: 'anulación', antes: { motivo: e.anulada.motivo } }));
  ev.sort((a, b) => b.fecha.localeCompare(a.fecha));
  const OCULTAR = ['id', 'pacienteId', 'citaId', 'creado', 'autor', 'demo'];
  const ETIQ = { evaPre: 'EVA al llegar', evaPost: 'EVA al salir', s: 'Subjetivo', o: 'Objetivo', a: 'Análisis', p: 'Plan', intervencion: 'Intervención', fecha: 'Fecha', hora: 'Hora', estado: 'Estado', texto: 'Texto', motivo: 'Motivo', plazo: 'Plazo (semanas)', tipo: 'Tipo', duracion: 'Duración (min)', lugar: 'Lugar', nota: 'Nota' };
  Object.values(SECCIONES).forEach(sec => sec.campos.forEach(([k, l]) => { ETIQ[k] ||= l; }));
  const mostrar = o => Object.entries(o || {}).filter(([k, v]) => v !== '' && v != null && typeof v !== 'object' && !OCULTAR.includes(k)).map(([k, v]) => `<span><i>${esc(ETIQ[k] || k)}:</i> ${esc(String(v).slice(0, 160))}</span>`).join('');
  return `<div class="pila"><div class="card"><h3>Historial de cambios</h3><p class="sub">Nada se borra. Cada corrección o anulación queda aquí con fecha, autor y lo que decía antes.</p>
  <ul class="hist">${ev.map(h => `<li><div><b>${esc(h.seccion)}</b> · ${esc(h.accion)} <small>${fStamp(h.fecha)} · ${esc(h.autor)}</small></div><div class="antes">${mostrar(h.antes) || '<span>—</span>'}</div></li>`).join('') || '<li class="sub">Sin cambios registrados.</li>'}</ul>
  <p class="sub">Ficha creada el ${fStamp(p.creado)}.</p></div></div>`;
}

/* ---------- OPERATIVOS (trabajo para la empresa de preventivos) ----------
   Reglas del pago, según las condiciones escritas que la empresa le envió a Amin (dic-2026):
   - $3.833 por paciente atendido, con un mínimo garantizado de 20 atenciones.
   - Período: del 21 de un mes al 20 del siguiente; la empresa dice 5.º día hábil del mes subsiguiente, pero en la práctica
     paga a más tardar el día 5 de ese mes (lo confirmó Amin, 14-dic-2026): la app usa el día 5
     (ej.: 21 sep – 20 oct se paga a más tardar el 5 de noviembre).
   - Descuentos por KPI sobre el monto final, acumulativos: −10 % responsabilidad operativa,
     −20 % registro en plataforma, −20 % calidad de servicio e imagen.
   Valor por paciente y mínimo se pueden cambiar en "Condiciones de pago" si la empresa los cambia;
   cada operativo guarda el valor con que se agendó. */
const OP_MODALIDADES = ['Masaje en silla o camilla', 'Evaluación kinésica'];
const OP_ESTADOS = { agendado: 'Por realizar', realizado: 'Realizado', pagado: 'Pagado', cancelado: 'Cancelado' };
const OP_KPI = [['kpiOperativa', 'Responsabilidad operativa', 10], ['kpiRegistro', 'Registro en plataforma', 20], ['kpiCalidad', 'Calidad de servicio e imagen', 20]];
const GASTO_CAT = ['Transporte', 'Materiales', 'Alimentación', 'Teléfono e internet', 'Otro'];
const clp = n => new Intl.NumberFormat('es-CL', { style: 'currency', currency: 'CLP', maximumFractionDigits: 0 }).format(Math.round(n || 0));
const opValor = () => +(S.config.opValor ?? 3833);
const opMinimo = () => +(S.config.opMinimo ?? 20);

const sigMes = (y, m, n = 1) => { const t = y * 12 + (m - 1) + n; return [Math.floor(t / 12), (t % 12) + 1]; };
// período de pago al que pertenece una fecha: la clave es el mes en que parte (el día 21)
function periodoDe(fecha) {
  const [y, m, d] = fecha.split('-').map(Number);
  const [iy, im] = d >= 21 ? [y, m] : sigMes(y, m, -1);
  return periodoClave(`${iy}-${pad(im)}`);
}
function periodoClave(clave) {
  const [iy, im] = clave.split('-').map(Number), [fy, fm] = sigMes(iy, im, 1), [py, pm] = sigMes(iy, im, 2);
  return { clave, desde: `${iy}-${pad(im)}-21`, hasta: `${fy}-${pad(fm)}-20`, pago: `${py}-${pad(pm)}-05` };
}
const fCorta = iso => dObj(iso).toLocaleDateString('es-CL', { day: 'numeric', month: 'short' });

function calcOp(o) {
  if (o.anulado || o.estado === 'cancelado') return { cobrables: 0, base: 0, pct: 0, desc: 0, total: 0, estimado: false };
  const at = o.atendidos === '' || o.atendidos == null ? null : +o.atendidos;
  const cuenta = at ?? (+o.agendados || 0);
  const cobrables = Math.max(cuenta, +o.minimo || 0), base = (+o.valor || 0) * cobrables;
  const pct = OP_KPI.reduce((s, [k, , p]) => s + (o[k] ? p : 0), 0), desc = Math.round(base * pct / 100);
  return { cobrables, base, pct, desc, total: base - desc, estimado: at == null };
}
const opsDe = clave => S.operativos.filter(o => periodoDe(o.fecha).clave === clave).sort((a, b) => (a.fecha + (a.hora || '')).localeCompare(b.fecha + (b.hora || '')));
const gastosDe = clave => S.gastos.filter(g => periodoDe(g.fecha).clave === clave).sort((a, b) => a.fecha.localeCompare(b.fecha));
function totalesPeriodo(clave) {
  const ops = opsDe(clave).filter(o => !o.anulado), gs = gastosDe(clave).filter(g => !g.anulado);
  const ingreso = sum(ops.map(montoOp)), gasto = sum(gs.map(g => +g.monto || 0));
  return { ops, gs, ingreso, gasto, neto: ingreso - gasto, recibido: sum(ops.filter(o => o.estado === 'pagado' && o.recibido !== '' && o.recibido != null).map(o => +o.recibido)) };
}

// si ya te pagaron y anotaste cuánto llegó, manda lo recibido; si no, el cálculo
const montoOp = o => o.estado === 'pagado' && o.recibido !== '' && o.recibido != null ? +o.recibido : calcOp(o).total;
let opPeriodo = null;
// aviso arriba en todas las vistas: un pago de operativos llega en 7 días o menos
function avisoPago() {
  const hoy = todayISO(), porPago = {};
  for (const o of S.operativos || []) if (!o.anulado && o.estado === 'realizado') { const p = periodoDe(o.fecha); if (p.pago <= addDays(hoy, 7)) (porPago[p.pago] ||= []).push(o); }
  return Object.entries(porPago).map(([f, ops]) => `<div class="banner ${f < hoy ? '' : 'suave'}"><span><b>${f < hoy ? `Pago atrasado (era el ${esc(fFechaLarga(f))}):` : f === hoy ? 'Hoy' : 'A más tardar el ' + esc(fFechaLarga(f))}</b> ${f < hoy ? 'faltan' : 'te pagan'} los operativos del período: ${clp(sum(ops.map(calcOp).map(c => c.total)))} (${ops.length} operativo${ops.length > 1 ? 's' : ''}). Cuando llegue, márcalos como pagados.</span><a class="btn mini sec" href="#/operativos" data-act="op-ir" data-k="${periodoDe(ops[0].fecha).clave}">Ver</a></div>`).join('');
}
function vistaOperativos() {
  S.operativos ||= []; S.gastos ||= [];
  const clave = opPeriodo || periodoDe(todayISO()).clave, per = periodoClave(clave);
  const t = totalesPeriodo(clave), realizados = t.ops.filter(o => ['realizado', 'pagado'].includes(o.estado));
  const pacientes = sum(realizados.map(o => +o.atendidos || 0));
  const porCobrar = sum(S.operativos.filter(o => !o.anulado && o.estado === 'realizado').map(o => calcOp(o).total));
  const hayEstimado = t.ops.some(o => o.estado === 'agendado');
  // barras: los últimos 6 períodos hasta el que se mira
  const claves = [...Array(6)].map((_, i) => { const [y, m] = sigMes(...clave.split('-').map(Number), i - 5); return `${y}-${pad(m)}`; });
  const filas = claves.map(k => ({ k, ...totalesPeriodo(k) })), tope = Math.max(1, ...filas.map(f => Math.max(f.ingreso, f.gasto)));
  const barras = filas.map(f => `<button class="op-barra ${f.k === clave ? 'on' : ''}" data-act="op-ir" data-k="${f.k}">
      <span class="op-mes">${dObj(periodoClave(f.k).pago).toLocaleDateString('es-CL', { month: 'short' })}</span>
      <span class="op-pista"><i class="ing" style="width:${f.ingreso / tope * 100}%"></i><i class="gas" style="width:${f.gasto / tope * 100}%"></i></span>
      <span class="op-neto ${f.neto < 0 ? 'peor' : ''}">${f.ingreso || f.gasto ? clp(f.neto) : '—'}</span></button>`).join('');
  return `
  <header class="cab"><div><p class="eyebrow">Operativos · período de pago</p><h1>${fCorta(per.desde)} al ${fCorta(per.hasta)}</h1></div>
    <div class="cab-acc"><button class="btn" data-act="nuevo-op">+ Operativo</button><button class="btn sec" data-act="nuevo-gasto">+ Gasto</button></div></header>
  <div class="barra-agenda"><div class="nav-fecha"><button class="btn sec mini" data-act="op-mover" data-n="-1">‹ Anterior</button><button class="btn sec mini" data-act="op-hoy">Actual</button><button class="btn sec mini" data-act="op-mover" data-n="1">Siguiente ›</button></div></div>
  <section class="kpis op-kpis">
    <div class="kpi grande"><span>${hayEstimado ? 'Te pagan (estimado)' : 'Te pagan'}</span><b>${clp(t.ingreso)}</b><em>a más tardar el ${esc(fFechaLarga(per.pago))}</em></div>
    <div class="kpi"><b>${realizados.length}</b><span>operativos hechos</span><em>${t.ops.length - realizados.length - t.ops.filter(o => o.estado === 'cancelado').length} por hacer</em></div>
    <div class="kpi"><b>${pacientes}</b><span>pacientes atendidos</span></div>
    <div class="kpi"><b class="${t.neto < 0 ? 'peor' : ''}">${clp(t.neto)}</b><span>te queda</span><em>gastos ${clp(t.gasto)}</em></div>
  </section>
  ${S.config.opBoleta ? '<p class="sub">Estos montos van antes de la retención de tu boleta, salvo los que ya recibiste. En Ingresos ves lo que te llega.</p>' : ''}
  ${porCobrar ? `<p class="sub">En total te deben <b>${clp(porCobrar)}</b> de operativos realizados que aún no marcas como pagados.</p>` : ''}
  ${t.recibido ? `<p class="sub">Ya recibiste <b>${clp(t.recibido)}</b> de este período.</p>` : ''}
  <div class="card"><div class="card-cab"><h3>Últimos 6 períodos</h3><small><i class="pt ing"></i> te pagan · <i class="pt gas"></i> gastos · lo que te queda</small></div>
    <div class="op-barras">${barras}</div><p class="sub">Cada barra es un período del 21 al 20, con el mes en que te pagan.</p></div>
  <h3 class="op-tit">Operativos del período</h3>
  <section class="lista-citas">${opsDe(clave).length ? gruposOp(opsDe(clave)) : `<div class="vacio"><b>Sin operativos en este período.</b><span>Agenda uno con "+ Operativo".</span></div>`}</section>
  <h3 class="op-tit">Gastos del período</h3>
  <section class="lista-citas">${gastosDe(clave).map(tarjetaGasto).join('') || `<div class="vacio"><b>Sin gastos en este período.</b><span>Anota bencina, materiales u otros con "+ Gasto".</span></div>`}</section>
  <form class="card" data-opcfg><h3>Condiciones de pago</h3><p class="sub">Se usan al agendar un operativo nuevo. Los que ya agendaste guardan su propio valor.</p><div class="grid-campos">
    <label class="campo"><span>Valor por paciente ($)</span><input type="number" name="opValor" min="0" step="1" value="${opValor()}"></label>
    <label class="campo"><span>Mínimo garantizado (atenciones)</span><input type="number" name="opMinimo" min="0" step="1" value="${opMinimo()}"></label></div>
    <p class="sub">Descuentos por KPI, que se suman: ${OP_KPI.map(([, n, p]) => `${n} −${p} %`).join(' · ')}. Te pagan a más tardar el día 5 del mes siguiente al cierre del período (el día 20).</p>
    <div class="acciones"><button class="btn">Guardar condiciones</button></div></form>`;
}
// los operativos del período, separados por estado (cada grupo con su color)
function gruposOp(ops) {
  return [['agendado', 'Por realizar'], ['realizado', 'Realizados, por cobrar'], ['pagado', 'Pagados'], ['cancelado', 'Cancelados y anulados']].map(([k, t]) => {
    const g = ops.filter(o => (o.anulado ? 'cancelado' : o.estado) === k);
    return g.length ? `<h4 class="op-grupo opc-${k}"><i></i>${t} <b>${g.length}</b></h4>${g.map(tarjetaOp).join('')}` : '';
  }).join('');
}
function tarjetaOp(o) {
  const c = calcOp(o), at = o.atendidos === '' || o.atendidos == null ? null : +o.atendidos;
  const detalle = o.anulado ? `Anulado: ${esc(o.anulado.motivo)}`
    : o.estado === 'cancelado' ? 'Cancelado: no suma al pago'
    : `${at ?? `${+o.agendados || 0} agendados`}${at != null ? ` de ${+o.agendados || 0} pacientes` : ''} · ${c.cobrables > (at ?? (+o.agendados || 0)) ? `se paga el mínimo de ${c.cobrables}` : `${c.cobrables} × ${clp(o.valor)}`}${c.pct ? ` · <span class="peor">KPI −${c.pct} %</span>` : ''}`;
  return `<article class="cita op est-op-${o.anulado ? 'anulado' : o.estado} opc-${o.anulado ? 'cancelado' : o.estado}" id="it-${o.id}">
    <div class="hora"><b>${dObj(o.fecha).getDate()}</b><small>${dObj(o.fecha).toLocaleDateString('es-CL', { month: 'short', weekday: 'short' })}${o.hora ? ' · ' + esc(o.hora) : ''}</small></div>
    <div class="info"><span class="nombre">${esc(o.empresa || 'Empresa sin nombre')}</span>
      <small>${esc(o.caja || 'Sin caja')} · ${esc(o.modalidad)}${o.lugar ? ' · ' + esc(o.lugar) : ''}</small>
      ${o.descripcion ? `<small>${nl(o.descripcion)}</small>` : ''}
      <small>${detalle}</small>
      ${o.anulado ? '' : `<div class="fila-acc">
        <select data-act="estado-op" data-id="${o.id}">${Object.entries(OP_ESTADOS).map(([k, t]) => `<option value="${k}" ${k === o.estado ? 'selected' : ''}>${t}</option>`).join('')}</select>
        <button class="btn mini sec" data-act="editar-op" data-id="${o.id}">Editar</button>
        <button class="btn mini sec" data-act="anular-op" data-id="${o.id}">Anular</button>
        ${o.estado === 'pagado' && o.recibido !== '' && o.recibido != null && +o.recibido !== liquido(c.total, S.config.opBoleta, mesPagoOp(o)) ? `<small class="peor">Según las reglas eran ${clp(liquido(c.total, S.config.opBoleta, mesPagoOp(o)))}${S.config.opBoleta ? ' con la retención descontada' : ''} (diferencia ${clp(o.recibido - liquido(c.total, S.config.opBoleta, mesPagoOp(o)))})</small>` : ''}</div>`}
    </div>
    <div class="op-monto"><b>${clp(o.anulado ? c.total : montoOp(o))}</b><small>${o.anulado || o.estado === 'cancelado' ? '' : montoOp(o) !== c.total ? 'recibido' : c.estimado ? 'estimado' : c.desc ? `antes ${clp(c.base)}` : ''}</small></div></article>`;
}
function tarjetaGasto(g) {
  return `<article class="cita op gasto ${g.anulado ? 'est-op-anulado' : ''}">
    <div class="hora"><b>${dObj(g.fecha).getDate()}</b><small>${dObj(g.fecha).toLocaleDateString('es-CL', { month: 'short' })}</small></div>
    <div class="info"><span class="nombre">${esc(g.concepto || 'Gasto')}</span><small>${esc(g.categoria)}${g.nota ? ' · ' + esc(g.nota) : ''}${g.anulado ? ` · Anulado: ${esc(g.anulado.motivo)}` : ''}</small>
      ${g.anulado ? '' : `<div class="fila-acc"><button class="btn mini sec" data-act="editar-gasto" data-id="${g.id}">Editar</button><button class="btn mini sec" data-act="anular-gasto" data-id="${g.id}">Anular</button></div>`}</div>
    <div class="op-monto"><b class="gas">−${clp(g.monto)}</b></div></article>`;
}
const opt = (lista, v) => lista.map(x => `<option ${x === v ? 'selected' : ''}>${esc(x)}</option>`).join('');
const datalist = (id, campo) => `<datalist id="${id}">${[...new Set(S.operativos.map(o => o[campo]).filter(Boolean))].map(x => `<option value="${esc(x)}">`).join('')}</datalist>`;
function dialogoOperativo(o) {
  const v = o || { fecha: todayISO(), hora: '09:00', modalidad: OP_MODALIDADES[0], empresa: '', caja: '', lugar: '', descripcion: '', agendados: '30', atendidos: '', valor: opValor(), minimo: opMinimo(), estado: 'agendado' };
  const num = (k, label, extra = '') => `<label class="campo"><span>${label}</span><input type="number" name="${k}" min="0" step="1" value="${esc(v[k] ?? '')}" ${extra}></label>`;
  modal(`<h3>${o ? 'Editar operativo' : 'Nuevo operativo'}</h3><div class="grid-campos">
    <label class="campo"><span>Fecha</span><input type="date" name="fecha" value="${esc(v.fecha)}" required></label>
    <label class="campo"><span>Hora</span><input type="time" name="hora" value="${esc(v.hora)}"></label>
    <label class="campo"><span>Modalidad</span><select name="modalidad">${opt(OP_MODALIDADES, v.modalidad)}</select></label>
    <label class="campo"><span>Estado</span><select name="estado">${Object.entries(OP_ESTADOS).map(([k, t]) => `<option value="${k}" ${k === v.estado ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
    <label class="campo"><span>Empresa donde vas</span><input name="empresa" list="dl-emp" value="${esc(v.empresa)}" required>${datalist('dl-emp', 'empresa')}</label>
    <label class="campo"><span>Caja de compensación</span><input name="caja" list="dl-caja" value="${esc(v.caja)}">${datalist('dl-caja', 'caja')}</label>
    <label class="campo ancho"><span>Lugar o dirección</span><input name="lugar" value="${esc(v.lugar)}"></label>
    <label class="campo ancho"><span>Especificación del operativo</span><textarea name="descripcion" rows="2">${esc(v.descripcion)}</textarea></label>
    ${num('agendados', 'Pacientes agendados', 'max="60"')}${num('atendidos', 'Pacientes atendidos (vacío = aún no)', 'max="60"')}
    ${num('valor', 'Valor por paciente ($)')}${num('minimo', 'Mínimo garantizado')}
    <label class="campo"><span>Horas que duró (opcional)</span><input type="number" name="horas" min="0" step="0.25" value="${esc(v.horas ?? '')}"></label>
    <label class="campo"><span>Fecha en que te pagaron</span><input type="date" name="fechaPago" value="${esc(v.fechaPago || '')}"></label>
    <label class="campo"><span>Monto que recibiste (cuando te paguen)</span><input type="number" name="recibido" min="0" step="1" value="${esc(v.recibido ?? '')}"></label>
    <fieldset class="campo ancho op-kpi"><span>Descuentos por KPI (marca solo si te descontaron)</span>${OP_KPI.map(([k, n, p]) => `<label><input type="checkbox" name="${k}" ${v[k] ? 'checked' : ''}> ${n} (−${p} %)</label>`).join('')}</fieldset>
    </div><p class="sub" id="op-calc"></p>`, d => {
    if (!d.empresa.trim()) { toast('Falta la empresa'); return false; }
    let aviso = 'Operativo guardado';
    for (const [k] of OP_KPI) d[k] = !!d[k];
    // si anota la fecha o el monto del pago y olvida el estado, se marca pagado en vez de perder el dato
    if (['agendado', 'realizado'].includes(d.estado) && ((d.fechaPago && d.fechaPago !== (o?.fechaPago || '')) || (d.recibido && d.recibido !== String(o?.recibido ?? '')))) { d.estado = 'pagado'; aviso = 'Guardado y marcado como pagado'; }
    if (d.estado !== 'pagado') d.fechaPago = ''; else if (o?.estado !== 'pagado') d.fechaPago ||= todayISO();
    if (o) {
      for (const k of ['horas', 'fechaPago', 'recibido']) if (d[k] === '' && o[k] == null) delete d[k];
      const antes = sinHist(o); const nuevo = { ...o, ...d };
      if (JSON.stringify(sinHist(nuevo)) === JSON.stringify(antes)) { toast('Sin cambios'); return; }
      registrar(o, 'Operativo', antes); Object.assign(o, d);
    } else S.operativos.push({ id: uid(), creado: nowISO(), ...d, historial: [] });
    opPeriodo = periodoDe(d.fecha).clave; save(); render(); toast(aviso);
  });
  // cálculo en vivo mientras se llena
  const f = $('.modal'), vivo = () => { const d = Object.fromEntries(new FormData(f)); for (const [k] of OP_KPI) d[k] = !!d[k]; const c = calcOp(d), p = periodoDe(d.fecha || todayISO()); $('#op-calc').innerHTML = `Pago${c.estimado ? ' estimado' : ''}: <b>${clp(c.total)}</b>${c.desc ? ` (${clp(c.base)} − ${c.pct} %)` : ''} · te pagan a más tardar el ${esc(fFechaLarga(p.pago))}.${+d.agendados > 35 ? ' <span class="peor">Ojo: la empresa agenda máximo 35.</span>' : ''}`; };
  f.addEventListener('input', vivo); f.addEventListener('change', vivo); vivo();
}
function dialogoGasto(g) {
  const v = g || { fecha: todayISO(), concepto: '', categoria: GASTO_CAT[0], monto: '', nota: '' };
  modal(`<h3>${g ? 'Editar gasto' : 'Nuevo gasto'}</h3><div class="grid-campos">
    <label class="campo"><span>Fecha</span><input type="date" name="fecha" value="${esc(v.fecha)}" required></label>
    <label class="campo"><span>Monto ($)</span><input type="number" name="monto" min="0" step="1" value="${esc(v.monto)}" required></label>
    <label class="campo"><span>Concepto</span><input name="concepto" value="${esc(v.concepto)}" placeholder="Ej.: bencina operativo" required></label>
    <label class="campo"><span>Categoría</span><select name="categoria">${opt(GASTO_CAT, v.categoria)}</select></label>
    <label class="campo ancho"><span>Nota</span><input name="nota" value="${esc(v.nota)}"></label></div>`, d => {
    if (g) { const antes = sinHist(g); if (JSON.stringify({ ...antes, ...d }) === JSON.stringify(antes)) { toast('Sin cambios'); return; } registrar(g, 'Gasto', antes); Object.assign(g, d); }
    else S.gastos.push({ id: uid(), creado: nowISO(), ...d, historial: [] });
    opPeriodo = periodoDe(d.fecha).clave; save(); render(); toast('Gasto guardado');
  });
}
function anularOpGasto(lista, id, que) {
  modal(`<h3>Anular ${que}</h3><p class="sub">No se borra: queda tachado y fuera de las cuentas.</p>${campo(['motivo', 'Motivo', 'textarea'])}`, d => {
    if (!d.motivo.trim()) { toast('Escribe el motivo'); return false; }
    S[lista].find(x => x.id === id).anulado = { fecha: nowISO(), autor: autor(), motivo: d.motivo }; save(); render();
  });
}

/* ---------- TUTORÍAS (universidad, pagadas por hora) ----------
   $10.000 por hora (lo dijo Amin, 16-dic-2026). Cada tutoría guarda el valor con que se agendó. */
const TUT_ESTADOS = { agendada: 'Por hacer', realizada: 'Hecha', pagada: 'Pagada', cancelada: 'Cancelada' };
const TUT_PAGO = { 0: 'El mismo mes', 1: 'El mes siguiente', 2: 'Dos meses después' };
const tutValor = () => +(S.config.tutValor ?? 10000);
const tutDesfase = () => +(S.config.tutDesfase ?? 1);
const mesDe = iso => iso.slice(0, 7);
const masMes = (m, n) => { const [y, x] = sigMes(...m.split('-').map(Number), n); return `${y}-${pad(x)}`; };
const nomMes = (m, largo = true) => dObj(m + '-01').toLocaleDateString('es-CL', largo ? { month: 'long', year: 'numeric' } : { month: 'short' });
const tiene = v => v !== '' && v != null;
const plural = (n, uno, varios) => `${n} ${n === 1 ? uno : varios}`;
const fHoras = h => h.toLocaleString('es-CL', { maximumFractionDigits: 2 }) + ' h';

/* Retención de boletas de honorarios (SII, Ley 21.133): 2025 14,5 % · 2026 15,25 % · 2027 16 % · 2028 en adelante 17 %.
   Fuente: sii.cl/destacados/boletas_honorarios y noticia SII del 26-dic-2025. */
const retencion = mes => { const y = +mes.slice(0, 4); return y >= 2028 ? 0.17 : y === 2027 ? 0.16 : y === 2026 ? 0.1525 : 0.145; };
const fPct = x => (x * 100).toLocaleString('es-CL', { maximumFractionDigits: 2 }) + ' %';
const brutoTut = t => t.anulado || t.estado === 'cancelada' ? 0 : Math.round((+t.horas || 0) * (+t.valor || 0));
// el pago cuenta en el mes en que llega: la fecha real si ya pagaron, o el mes esperado
const mesPagoTut = t => t.estado === 'pagada' && t.fechaPago ? mesDe(t.fechaPago) : masMes(mesDe(t.fecha), tutDesfase());
const mesPagoOp = o => o.estado === 'pagado' && o.fechaPago ? mesDe(o.fechaPago) : mesDe(periodoDe(o.fecha).pago);
const liquido = (bruto, boleta, mes) => bruto - (boleta ? Math.round(bruto * retencion(mes)) : 0);

let tutMes = null, ingMes = null;
function vistaTutorias() {
  const mes = tutMes || mesDe(todayISO()), hoy = todayISO();
  const lista = S.tutorias.filter(t => mesDe(t.fecha) === mes).sort((a, b) => (a.fecha + a.hora).localeCompare(b.fecha + b.hora));
  const vivas = lista.filter(t => !t.anulado && t.estado !== 'cancelada'), hechas = vivas.filter(t => t.estado !== 'agendada');
  const hrs = l => sum(l.map(t => +t.horas || 0)), porPagar = vivas.filter(t => t.estado === 'realizada');
  const atrasadas = vivas.filter(t => t.estado === 'agendada' && t.fecha < hoy);
  return `
  <header class="cab"><div><p class="eyebrow">Tutorías · mes de trabajo</p><h1 class="may">${esc(nomMes(mes))}</h1></div>
    <button class="btn" data-act="nueva-tut">+ Tutoría</button></header>
  <div class="barra-agenda"><div class="nav-fecha"><button class="btn sec mini" data-act="tut-mover" data-n="-1">‹ Anterior</button><button class="btn sec mini" data-act="tut-hoy">Actual</button><button class="btn sec mini" data-act="tut-mover" data-n="1">Siguiente ›</button></div></div>
  <section class="hoy-resumen tut-kpis">
    <div class="kpi grande"><span>${vivas.some(t => t.estado === 'agendada') ? 'Vas a ganar (estimado)' : 'Ganaste'}</span><b>${clp(sum(vivas.map(brutoTut)))}</b><em>${S.config.tutBoleta ? 'antes de la retención' : `${fHoras(hrs(vivas))} en total`}</em></div>
    <div class="kpi"><b>${fHoras(hrs(hechas))}</b><span>hechas</span></div>
    <div class="kpi"><b>${fHoras(hrs(vivas) - hrs(hechas))}</b><span>por hacer</span></div>
  </section>
  ${atrasadas.length ? `<div class="banner"><span>${atrasadas.length === 1 ? 'Hay 1 tutoría que ya pasó' : `Hay ${atrasadas.length} tutorías que ya pasaron`} y ${atrasadas.length === 1 ? 'sigue' : 'siguen'} "Por hacer".</span><button class="btn mini" data-act="tut-hechas">Marcar como hechas</button></div>` : ''}
  ${porPagar.length ? `<div class="banner suave"><span>Te deben <b>${clp(sum(porPagar.map(brutoTut)))}</b> de ${plural(porPagar.length, 'tutoría', 'tutorías')} de este mes${S.config.tutBoleta ? ', antes de la retención' : ''}.</span><button class="btn mini" data-act="tut-pagadas">Ya me pagaron</button></div>` : ''}
  <section class="lista-citas">${gruposTut(lista) || `<div class="vacio"><b>Sin tutorías este mes.</b><span>Agrega una con "+ Tutoría". Si es todas las semanas, se repite sola.</span></div>`}</section>
  <form class="card" data-tutcfg><h3>Condiciones de pago</h3><p class="sub">El valor se usa en las tutorías nuevas; las que ya agendaste guardan el suyo. El mes de pago se aplica a todas las que aún no te pagan.</p><div class="grid-campos">
    <label class="campo"><span>Valor por hora ($)</span><input type="number" name="tutValor" min="0" step="1" value="${tutValor()}"></label>
    <label class="campo"><span>¿Cuándo te pagan?</span><select name="tutDesfase">${Object.entries(TUT_PAGO).map(([k, n]) => `<option value="${k}" ${+k === tutDesfase() ? 'selected' : ''}>${n}</option>`).join('')}</select></label></div>
    <div class="acciones"><button class="btn">Guardar condiciones</button></div></form>`;
}
// las tutorías usan los mismos grupos y colores que los operativos
const TUT_COLOR = { agendada: 'agendado', realizada: 'realizado', pagada: 'pagado', cancelada: 'cancelado' };
function gruposTut(tuts) {
  return [['agendada', 'Por hacer'], ['realizada', 'Hechas, por cobrar'], ['pagada', 'Pagadas'], ['cancelada', 'Canceladas y anuladas']].map(([k, n]) => {
    const g = tuts.filter(t => (t.anulado ? 'cancelada' : t.estado) === k);
    return g.length ? `<h4 class="op-grupo opc-${TUT_COLOR[k]}"><i></i>${n} <b>${g.length}</b></h4>${g.map(tarjetaTut).join('')}` : '';
  }).join('');
}
function tarjetaTut(t) {
  return `<article class="cita op est-op-${t.anulado ? 'anulado' : TUT_COLOR[t.estado]} opc-${t.anulado ? 'cancelado' : TUT_COLOR[t.estado]}" id="it-${t.id}">
    <div class="hora"><b>${dObj(t.fecha).getDate()}</b><small>${dObj(t.fecha).toLocaleDateString('es-CL', { month: 'short', weekday: 'short' })}${t.hora ? ' · ' + esc(t.hora) : ''}</small></div>
    <div class="info"><span class="nombre">${esc(t.ramo)}</span>
      <small>${fHoras(+t.horas || 0)} × ${clp(t.valor)}${t.lugar ? ' · ' + esc(t.lugar) : ''}${t.nota ? ' · ' + esc(t.nota) : ''}</small>
      <small>${t.anulado ? `Anulada: ${esc(t.anulado.motivo)}` : t.estado === 'cancelada' ? 'Cancelada: no suma' : t.estado === 'pagada' && t.fechaPago ? `Te pagaron el ${esc(fFechaLarga(t.fechaPago))}` : `Pago esperado: ${esc(nomMes(mesPagoTut(t)))}`}</small>
      ${t.anulado ? '' : `<div class="fila-acc"><select data-act="estado-tut" data-id="${t.id}">${Object.entries(TUT_ESTADOS).map(([k, n]) => `<option value="${k}" ${k === t.estado ? 'selected' : ''}>${n}</option>`).join('')}</select>
        <button class="btn mini sec" data-act="editar-tut" data-id="${t.id}">Editar</button><button class="btn mini sec" data-act="anular-tut" data-id="${t.id}">Anular</button></div>`}</div>
    <div class="op-monto"><b>${clp(brutoTut(t))}</b></div></article>`;
}
function cambiarTut(t, estado) {
  if (t.estado === estado) return;
  registrar(t, 'Tutoría', { estado: TUT_ESTADOS[t.estado], fechaPago: t.fechaPago || '' }, 'cambio de estado');
  t.estado = estado; t.fechaPago = estado === 'pagada' ? todayISO() : '';
}
function dialogoTutoria(t) {
  const ult = S.tutorias[S.tutorias.length - 1];
  const v = t || { fecha: todayISO(), hora: ult?.hora || '10:00', ramo: ult?.ramo || '', horas: ult?.horas || '1', valor: tutValor(), lugar: ult?.lugar || '', nota: '', estado: 'agendada', fechaPago: '' };
  modal(`<h3>${t ? 'Editar tutoría' : 'Nueva tutoría'}</h3><div class="grid-campos">
    <label class="campo ancho"><span>Ramo</span><input name="ramo" list="dl-ramo" value="${esc(v.ramo)}" required><datalist id="dl-ramo">${[...new Set(S.tutorias.map(x => x.ramo))].map(x => `<option value="${esc(x)}">`).join('')}</datalist></label>
    <label class="campo"><span>Fecha</span><input type="date" name="fecha" value="${esc(v.fecha)}" required></label>
    <label class="campo"><span>Hora</span><input type="time" name="hora" value="${esc(v.hora)}"></label>
    <label class="campo"><span>Horas que te pagan</span><input type="number" name="horas" min="0.25" step="0.25" value="${esc(v.horas)}" required></label>
    <label class="campo"><span>Valor por hora ($)</span><input type="number" name="valor" min="0" step="1" value="${esc(v.valor)}" required></label>
    <label class="campo"><span>Estado</span><select name="estado">${Object.entries(TUT_ESTADOS).map(([k, n]) => `<option value="${k}" ${k === v.estado ? 'selected' : ''}>${n}</option>`).join('')}</select></label>
    ${t ? `<label class="campo"><span>Fecha en que te pagaron</span><input type="date" name="fechaPago" value="${esc(v.fechaPago || '')}"></label>`
      : `<label class="campo"><span>¿Cuántas semanas seguidas?</span><input type="number" name="semanas" min="1" max="20" step="1" value="1"></label>`}
    <label class="campo"><span>Lugar o sala</span><input name="lugar" value="${esc(v.lugar)}"></label>
    <label class="campo"><span>Nota</span><input name="nota" value="${esc(v.nota)}"></label></div><p class="sub" id="tut-calc"></p>`, d => {
    if (!d.ramo.trim()) { toast('Falta el ramo'); return false; }
    let aviso = t ? 'Tutoría guardada' : '';
    if (['agendada', 'realizada'].includes(d.estado) && d.fechaPago && d.fechaPago !== (t?.fechaPago || '')) { d.estado = 'pagada'; aviso = 'Guardada y marcada como pagada'; }
    if (d.estado !== 'pagada') d.fechaPago = ''; else d.fechaPago ||= todayISO();
    if (t) {
      const antes = sinHist(t); if (JSON.stringify({ ...antes, ...d }) === JSON.stringify(antes)) { toast('Sin cambios'); return; }
      registrar(t, 'Tutoría', antes); Object.assign(t, d);
    } else {
      const n = Math.min(20, Math.max(1, +d.semanas || 1)); delete d.semanas; aviso = n > 1 ? `${n} tutorías guardadas` : 'Tutoría guardada';
      for (let i = 0; i < n; i++) S.tutorias.push({ id: uid(), creado: nowISO(), ...d, ...(i ? { estado: 'agendada', fechaPago: '' } : {}), fecha: addDays(d.fecha, 7 * i), historial: [] });
    }
    tutMes = mesDe(d.fecha); save(); render(); toast(aviso);
  });
  const f = $('.modal'), vivo = () => { const n = f.semanas ? Math.min(20, Math.max(1, +f.semanas.value || 1)) : 1, uno = Math.round((+f.horas.value || 0) * (+f.valor.value || 0)); $('#tut-calc').innerHTML = n > 1 && f.fecha.value ? `Se crean <b>${n} tutorías</b>, hasta el ${esc(fFechaLarga(addDays(f.fecha.value, 7 * (n - 1))))}: ${clp(uno * n)} en total.` : `Son <b>${clp(uno)}</b>.`; };
  f.addEventListener('input', vivo); vivo();
}
/* Cobro de una cita: opcional. Mientras ninguna cita tenga valor, Pacientes no aparece en Ingresos. */
function dialogoCobro(c) {
  modal(`<h3>Cobro de la sesión</h3><p class="sub">Es opcional. Con un valor, la sesión se suma a tus ingresos.</p><div class="grid-campos">
    <label class="campo"><span>Valor ($)</span><input type="number" name="valor" min="0" step="1" value="${esc(c.valor ?? valorSesion())}"></label>
    <label class="campo"><span>Fecha en que te pagó (vacío = aún no)</span><input type="date" name="fechaPago" value="${esc(c.fechaPago || '')}"></label></div>`, d => {
    if ((c.valor ?? '') === d.valor && (c.fechaPago || '') === d.fechaPago) { toast('Sin cambios'); return; }
    registrar(c, 'Cobro', { valor: c.valor ?? '', fechaPago: c.fechaPago || '' }); Object.assign(c, d); save(); render(); toast('Cobro guardado');
  });
}

/* ---------- INGRESOS (los tres trabajos juntos, por mes en que llega la plata) ---------- */
const TRABAJOS = { op: ['Operativos', 'var(--op)'], tut: ['Tutorías', 'var(--tut)'], pac: ['Pacientes', 'var(--p)'] };
const citasConValor = () => S.citas.filter(c => +c.valor > 0 && (c.fechaPago || !['cancelada', 'no_asistio'].includes(c.estado)) && pac(c.pacienteId) && !pac(c.pacienteId).demo);
// todos los pagos, cada uno con su mes, su líquido y en qué está: recibido · cobrar · estimado
// lo que no ha llegado y ya debía llegar pasa al mes actual como atrasado: un mes pasado solo muestra plata recibida
function movimientos() {
  const m = [], esteMes = mesDe(todayISO()), alDia = (mes, pagado) => !pagado && mes < esteMes ? esteMes : mes;
  for (const o of S.operativos) if (!o.anulado && o.estado !== 'cancelado') {
    const esperado = mesPagoOp(o), mes = alDia(esperado, o.estado === 'pagado'), real = o.estado === 'pagado' && tiene(o.recibido), bruto = calcOp(o).total;
    m.push({ t: 'op', mes, bruto: real ? +o.recibido : bruto, liq: real ? +o.recibido : liquido(bruto, S.config.opBoleta, mes), est: { pagado: 'recibido', realizado: 'cobrar' }[o.estado] || 'estimado', fecha: o.fecha, horas: +o.horas || 0, atrasado: mes !== esperado });
  }
  for (const t of S.tutorias) if (!t.anulado && t.estado !== 'cancelada') {
    const esperado = mesPagoTut(t), mes = alDia(esperado, t.estado === 'pagada'), bruto = brutoTut(t);
    m.push({ t: 'tut', mes, bruto, liq: liquido(bruto, S.config.tutBoleta, mes), est: { pagada: 'recibido', realizada: 'cobrar' }[t.estado] || 'estimado', fecha: t.fecha, horas: +t.horas || 0, atrasado: mes !== esperado });
  }
  for (const c of citasConValor()) m.push({ t: 'pac', fecha: c.fecha, mes: alDia(mesDe(c.fechaPago || c.fecha), c.fechaPago), atrasado: !c.fechaPago && mesDe(c.fecha) < esteMes, bruto: +c.valor, liq: +c.valor, est: c.fechaPago ? 'recibido' : c.estado === 'asistio' ? 'cobrar' : 'estimado', horas: (+c.duracion || 60) / 60 });
  return m;
}
const gastoMes = mes => sum(S.gastos.filter(g => !g.anulado && mesDe(g.fecha) === mes).map(g => +g.monto || 0));
function vistaIngresos() {
  const mes = ingMes || mesDe(todayISO()), todo = movimientos(), del = todo.filter(x => x.mes === mes);
  const liq = l => sum(l.map(x => x.liq)), por = (l, k) => l.filter(x => x.est === k);
  const total = liq(del), gasto = gastoMes(mes), neto = total - gasto, reten = sum(del.map(x => x.bruto)) - total;
  const trabajos = ['op', 'tut', ...(citasConValor().length ? ['pac'] : [])];
  const deben = liq(por(todo, 'cobrar')), debenAntes = liq(por(todo, 'cobrar').filter(x => x.atrasado));
  const sinMarcar = todo.filter(x => x.est === 'estimado' && x.fecha < todayISO()).sort((a, b) => a.fecha.localeCompare(b.fecha));
  // por hora: con todo lo ya hecho que tiene horas anotadas, no solo este mes
  const porHora = k => { const l = todo.filter(x => x.t === k && x.est !== 'estimado' && x.horas > 0), h = sum(l.map(x => x.horas)); return h ? liq(l) / h : null; };
  const fila = k => {
    const l = del.filter(x => x.t === k), ph = porHora(k), partes = [['recibido', 'recibido'], ['cobrar', 'por cobrar'], ['estimado', 'estimado']].map(([e, n]) => [liq(por(l, e)), n]).filter(x => x[0]);
    return `<div class="ing-fila"><i style="background:${TRABAJOS[k][1]}"></i><div><b>${TRABAJOS[k][0]}</b><small>${partes.map(([v, n]) => `${clp(v)} ${n}`).join(' · ') || 'Nada este mes'}</small><small>${ph ? `Ganas ${clp(ph)} por hora, sin contar gastos` : k === 'op' ? 'Anota las horas de un operativo hecho y te digo cuánto ganas por hora' : 'Cuando marques una como hecha, te digo cuánto ganas por hora'}</small></div><b class="ing-monto">${clp(liq(l))}</b></div>`;
  };
  const meses = [...Array(6)].map((_, i) => masMes(mes, i - 3)).map(m => ({ m, l: todo.filter(x => x.mes === m), g: gastoMes(m) }));
  const tope = Math.max(1, ...meses.map(x => Math.max(liq(x.l), x.g)));
  return `
  <header class="cab"><div><p class="eyebrow">Ingresos · tus trabajos juntos</p><h1 class="may">${esc(nomMes(mes))}</h1></div></header>
  <div class="barra-agenda"><div class="nav-fecha"><button class="btn sec mini" data-act="ing-mover" data-n="-1">‹ Anterior</button><button class="btn sec mini" data-act="ing-hoy">Actual</button><button class="btn sec mini" data-act="ing-mover" data-n="1">Siguiente ›</button></div></div>
  <section class="kpis op-kpis">
    <div class="kpi grande"><span>${del.some(x => x.est !== 'recibido') ? 'Te quedaría si llega todo' : 'Te queda'}</span><b>${clp(neto)}</b><em>${clp(total)} que entran − ${clp(gasto)} en gastos</em></div>
    <div class="kpi"><b>${clp(liq(por(del, 'recibido')))}</b><span>ya recibido</span></div>
    <div class="kpi"><b>${clp(liq(por(del, 'cobrar')))}</b><span>por cobrar</span><em>trabajo hecho</em></div>
    <div class="kpi"><b>${clp(liq(por(del, 'estimado')))}</b><span>estimado</span><em>aún no lo haces</em></div>
  </section>
  ${deben ? `<p class="sub">Sumando todos los meses, hoy te deben <b>${clp(deben)}</b> de trabajo ya hecho${debenAntes ? `. De eso, <b class="peor">${clp(debenAntes)}</b> está atrasado y lo sumé al mes actual` : ''}.</p>` : ''}
  ${sinMarcar.length ? `<div class="banner"><span>${sinMarcar.length === 1 ? 'Hay 1 trabajo' : `Hay ${sinMarcar.length} trabajos`} con fecha pasada sin marcar como ${sinMarcar.length === 1 ? 'hecho' : 'hechos'}: ${sinMarcar.map(x => `${TRABAJOS[x.t][0]} del ${fCorta(x.fecha)}`).slice(0, 4).join(', ')}${sinMarcar.length > 4 ? '…' : ''}. Márcalos como hechos o cancelados para que el total sea real.</span></div>` : ''}
  <div class="pila"><div class="card"><h3>Cuánto aporta cada trabajo</h3>
    ${total > 0 ? `<div class="ing-pila">${trabajos.map(k => { const v = liq(del.filter(x => x.t === k)); return v ? `<i style="width:${v / total * 100}%;background:${TRABAJOS[k][1]}"></i>` : ''; }).join('')}</div>` : ''}
    ${trabajos.map(fila).join('')}
    ${reten ? `<p class="sub">Ya descontada la retención de boletas: ${clp(reten)} (${fPct(retencion(mes))}).</p>` : ''}
    ${trabajos.includes('pac') ? '' : '<p class="sub">Pacientes aparece aquí solo cuando una cita tenga valor.</p>'}</div>
  <div class="card"><div class="card-cab"><h3>Mes a mes</h3><small>${trabajos.map(k => `<i class="pt" style="background:${TRABAJOS[k][1]}"></i> ${TRABAJOS[k][0]}`).join(' · ')} · <i class="pt gas"></i> gastos</small></div>
    <div class="op-barras">${meses.map(x => `<button class="op-barra ${x.m === mes ? 'on' : ''}" data-act="ing-ir" data-k="${x.m}"><span class="op-mes">${nomMes(x.m, false)}</span>
      <span class="op-pista"><span class="ing-seg">${trabajos.map(k => `<i style="width:${liq(x.l.filter(y => y.t === k)) / tope * 100}%;background:${TRABAJOS[k][1]}"></i>`).join('')}</span><i class="gas" style="width:${x.g / tope * 100}%"></i></span>
      <span class="op-neto ${liq(x.l) - x.g < 0 ? 'peor' : ''}">${x.l.length || x.g ? clp(liq(x.l) - x.g) : '—'}</span></button>`).join('')}</div>
    <p class="sub">A la derecha, lo que te queda. Cada pago cuenta en el mes en que te llega, no en el que trabajaste; los gastos, en el mes en que los hiciste.</p></div>
  <form class="card" data-ingcfg><h3>¿En cuáles das boleta de honorarios?</h3><p class="sub">Si marcas uno, la app descuenta la retención del año en que te pagan: 15,25 % en 2026, 16 % en 2027 y 17 % desde 2028 (SII). Si emites la boleta en un año y te pagan en el siguiente, el porcentaje puede variar.</p>
    <div class="op-kpi"><label><input type="checkbox" name="opBoleta" ${S.config.opBoleta ? 'checked' : ''}> Operativos</label><label><input type="checkbox" name="tutBoleta" ${S.config.tutBoleta ? 'checked' : ''}> Tutorías</label></div>
    <div class="acciones"><button class="btn">Guardar</button></div></form></div>`;
}

/* ---------- AJUSTES ---------- */
function vistaAjustes() {
  const c = S.config, fs = 'showDirectoryPicker' in window;
  return `<header class="cab"><div><p class="eyebrow">Ajustes</p><h1>Tu consulta</h1></div></header><div class="pila">
  <div class="card"><div class="card-cab"><h3>Apariencia</h3><div class="seg tema">${[['auto', 'Automática'], ['claro', 'Clara'], ['oscuro', 'Oscura']].map(([k, t]) => `<button type="button" class="${temaElegido() === k ? 'on' : ''}" aria-pressed="${temaElegido() === k}" data-act="tema" data-v="${k}">${t}</button>`).join('')}</div></div><p class="sub">Automática sigue a tu equipo. Se guarda solo en este: el Mac y el iPhone pueden ir distintos. Los informes salen siempre en hoja blanca.</p></div>
  <form class="card" data-cfg><h3>Identidad profesional</h3><p class="sub">Aparece en el menú y en el encabezado y la firma de cada informe.</p><div class="grid-campos">
    ${campo(['nombre', 'Nombre completo'], c.nombre)}${campo(['titulo', 'Título'], c.titulo)}${campo(['rut', 'Tu RUT (sale en la hoja de consentimiento)'], c.rut)}${campo(['registro', 'N° de registro en Superintendencia de Salud'], c.registro)}
    ${campo(['telefono', 'Teléfono', 'tel'], c.telefono)}${campo(['email', 'Correo', 'email'], c.email)}${campo(['ciudad', 'Ciudad o comunas de atención'], c.ciudad)}</div>
    <div class="acciones"><button class="btn">Guardar</button></div></form>
  <form class="card" data-cfg><h3>Cobros y seguimiento</h3><p class="sub">El valor y tus datos van en el mensaje del botón "Cobrar por WhatsApp" de cada cita por cobrar.</p>
    <label class="campo"><span>Valor general de la sesión ($)</span><input type="number" name="valorSesion" min="0" step="1" value="${esc(valorSesion())}"></label>
    <p class="sub">Se pone solo en cada cita nueva. Si la zona queda lejos, lo subes en esa cita.</p>
    <label class="campo"><span>Datos para transferencia</span><textarea name="datosTransferencia" rows="5" placeholder="Banco, tipo de cuenta, número, RUT, nombre y correo">${esc(c.datosTransferencia || '')}</textarea></label>
    ${(c.datosTransferencia || '').trim() ? '' : '<p class="sub peor">Vacío: el mensaje de cobro sale sin datos para transferir.</p>'}
    <label class="campo"><span>"Pacientes que no vuelven": avisar después de (días sin cita)</span><input type="number" name="diasSinVolver" min="1" step="1" value="${diasSinVolver()}"></label>
    <div class="acciones"><button class="btn">Guardar</button></div></form>
  <div class="card"><h3>Respaldo automático</h3>
    ${fs ? `<p class="sub">Elige una carpeta (te recomiendo una dentro de iCloud Drive o del Escritorio, que ya se sincroniza con iCloud). Cada cambio se guarda cifrado ahí, más una copia diaria en "respaldos-diarios".</p>
    <p>${DIR ? `Carpeta vinculada: <b>${esc(DIR.name)}</b>${DIR_PENDIENTE ? ' · <span class="peor">falta permiso</span>' : ' · <span class="mejor">activa</span>'}` : '<span class="peor">Sin carpeta vinculada.</span>'}</p>
    <div class="acciones izq"><button class="btn" data-act="elegir-carpeta">${DIR ? 'Cambiar carpeta' : 'Elegir carpeta'}</button>${DIR_PENDIENTE ? '<button class="btn sec" data-act="reconectar">Reconectar</button>' : ''}</div>`
      : `<p class="sub">Este navegador no permite guardar en una carpeta automáticamente. Ábrela en Google Chrome para el respaldo automático, o descarga respaldos a mano.</p>`}
    <div class="acciones izq"><button class="btn sec" data-act="exportar">Descargar respaldo ahora</button><label class="btn sec">Restaurar desde respaldo<input type="file" accept=".kine,application/json" hidden data-act="importar"></label></div>
    <p class="sub">Los respaldos van cifrados con tu clave: sin la clave nadie puede leerlos, tampoco tú. Guarda tu clave en un lugar seguro.</p></div>
  <div class="card"><h3>Sincronización entre Mac y iPhone</h3>
    <p class="sub">Cada cambio viaja cifrado con tu clave a tu proyecto de Supabase y aparece solo en el otro equipo. Supabase guarda un sobre que no puede leer. Si editas en los dos sin internet, se juntan por registro: nada se pierde y lo que choque queda en el Historial.</p>
    ${NUBE?.uid ? `<p>Conectada como <b>${esc(NUBE.email)}</b> · ${esc(textoNube())}${NUBE_DETALLE && NUBE_ESTADO !== 'ok' ? ` <small class="peor">(${esc(NUBE_DETALLE)})</small>` : ''}</p>
    <div class="acciones izq"><button class="btn" data-act="sincronizar">Sincronizar ahora</button><button class="btn sec" data-act="conectar-nube">Volver a entrar</button><button class="btn sec" data-act="desconectar-nube">Desconectar este equipo</button></div>`
      : `<p class="peor">Este equipo no está conectado.</p><div class="acciones izq"><button class="btn" data-act="conectar-nube">Conectar la nube</button></div>`}</div>
  <div class="card"><h3>Seguridad</h3><p class="sub">La app se bloquea sola tras 20 minutos sin uso.</p><div class="acciones izq"><button class="btn sec" data-act="cambiar-clave">Cambiar clave</button><button class="btn sec" data-act="bloquear">Bloquear ahora</button></div></div>
  <div class="card"><h3>Pacientes de ejemplo</h3><p class="sub">Tres pacientes ficticios para probar la app. Se pueden quitar cuando quieras (solo se quitan los marcados como ejemplo).</p>
    <div class="acciones izq"><button class="btn sec" data-act="demo">Cargar ejemplos</button><button class="btn sec" data-act="quitar-demo">Quitar ejemplos</button></div></div>
  <div class="card"><h3>Escalas y fuentes</h3><ul class="fuentes">${Object.values(SCALES).map(s => `<li><b>${esc(s.nombre)}</b><br><small>${esc(s.fuente)}</small></li>`).join('')}</ul></div></div>`;
}

/* ---------- datos de ejemplo (ficticios) ---------- */
function cargarDemo() {
  const hoy = todayISO(), d = n => addDays(hoy, n);
  const mk = (datos, der, ev, cif, objs, plan, evas, extra) => {
    const p = nuevoPaciente(); p.demo = true; Object.assign(p.datos, datos); Object.assign(p.derivacion, der); Object.assign(p.evaluacion, ev); Object.assign(p.cif, cif); Object.assign(p.plan, plan);
    p.antecedentes.morbidos = 'Sin antecedentes relevantes (dato ficticio).'; p.banderas.presentes = 'no'; p.farmacos.texto = 'Paracetamol 500 mg SOS (dato ficticio).';
    p.objetivos = objs.map(([texto, plazo, estado, tipo]) => ({ id: uid(), texto, plazo, estado, tipo: tipo || 'específico' }));
    S.pacientes.push(p);
    evas.forEach(([dia, pre, post], i) => {
      const cita = { id: uid(), pacienteId: p.id, fecha: d(dia), hora: ['09:00', '11:30', '16:00'][S.pacientes.length % 3], duracion: '60', lugar: '', estado: 'asistio', nota: '', historial: [] };
      S.citas.push(cita);
      S.sesiones.push({ id: uid(), pacienteId: p.id, citaId: cita.id, creado: nowISO(), autor: autor(), fecha: d(dia), hora: cita.hora, evaPre: String(pre), evaPost: String(post), s: i === 3 && extra.retroceso ? 'Refiere más dolor tras sobrecarga en la casa (ejemplo ficticio).' : 'Refiere menos dolor en actividades diarias (ejemplo ficticio).', o: 'Rango y fuerza registrados (ejemplo ficticio).', intervencion: 'Ejercicio terapéutico progresivo (ejemplo ficticio).', a: i === 3 && extra.retroceso ? 'Retroceso puntual asociado a sobrecarga.' : 'Progresa según lo esperado.', p: 'Progresar carga la próxima sesión.', historial: [] });
    });
    S.citas.push({ id: uid(), pacienteId: p.id, fecha: d(extra.prox), hora: '10:00', duracion: '60', lugar: '', estado: 'confirmada', nota: '', historial: [] });
    extra.escalas.forEach(([tipo, dia, resp]) => S.escalas.push({ id: uid(), pacienteId: p.id, tipo, fecha: d(dia), creado: nowISO(), autor: autor(), respuestas: resp, resultado: SCALES[tipo].calc(resp) }));
  };
  const llenar = (ids, v) => Object.fromEntries(ids.map((id, i) => [id, String(Array.isArray(v) ? v[i % v.length] : v)]));
  mk({ nombre: 'María Ejemplo Ficticia', rut: '11.111.111-1', nacimiento: '1968-04-12', sexo: 'Femenino', prevision: 'FONASA', direccion: 'Calle Ficticia 123', comuna: 'Ñuñoa', telefono: '+56 9 0000 0001' },
    { medico: 'Médico Ficticio', especialidad: 'Traumatología', fecha: d(-30), diagnostico: 'Dolor de hombro derecho (diagnóstico ficticio de prueba)', indicacion: '10 sesiones' },
    { fecha: d(-28), area: 'Hombro', eva: '7', motivo: '"Me duele el hombro al peinarme" (ejemplo ficticio).', hallazgos: 'Hallazgos de ejemplo.', funcion: 'Dificultad en AVD sobre la cabeza (ejemplo).' },
    { estructura: 'dolor y disminución del rango de flexión de hombro derecho', actividad: 'peinarse, vestirse y alcanzar objetos en altura', participacion: 'tareas del hogar', contexto: 'vive con su familia, motivada (facilitador)', prosa: '' },
    [['peinarse sin dolor mayor a 3/10', 6, 'en curso'], ['alcanzar un estante a la altura de los ojos con 1 kg', 4, 'logrado']],
    { frecuencia: '2 sesiones por semana durante 5 semanas', intensidad: 'Dolor tolerado ≤ 4/10', tiempo: '60 minutos', tipo: 'Ejercicio terapéutico, educación' },
    [[-26, 7, 6], [-22, 6, 5], [-19, 5, 4], [-15, 6, 5], [-12, 4, 3], [-8, 3, 3], [-5, 3, 2]],
    { retroceso: true, prox: 2, escalas: [['spadi', -28, llenar([...SPADI_DOL.map((_, i) => 'd' + (i + 1)), ...SPADI_DIS.map((_, i) => 'f' + (i + 1))], [7, 6, 8, 5, 6])], ['spadi', -5, llenar([...SPADI_DOL.map((_, i) => 'd' + (i + 1)), ...SPADI_DIS.map((_, i) => 'f' + (i + 1))], [3, 2, 4, 2, 3])], ['pcs', -28, llenar([...Array(13)].map((_, i) => 'Ítem ' + (i + 1)), [2, 3, 2])], ['pcs', -5, llenar([...Array(13)].map((_, i) => 'Ítem ' + (i + 1)), [1, 1, 2])], ['psfs', -28, { act: [{ nombre: 'Peinarse', v: '3' }, { nombre: 'Colgar ropa', v: '2' }, { nombre: 'Ponerse una chaqueta', v: '4' }] }], ['psfs', -5, { act: [{ nombre: 'Peinarse', v: '7' }, { nombre: 'Colgar ropa', v: '6' }, { nombre: 'Ponerse una chaqueta', v: '8' }] }]] });
  const koosIds = KOOS_SUBS.flatMap(([, pref, n]) => [...Array(n)].map((_, i) => pref + (i + 1)));
  mk({ nombre: 'Juan Prueba Ficticio', rut: '22.222.222-2', nacimiento: '1955-09-30', sexo: 'Masculino', prevision: 'ISAPRE', direccion: 'Pasaje Ejemplo 45', comuna: 'Maipú' },
    { medico: 'Médica Ficticia', especialidad: 'Fisiatría', fecha: d(-20), diagnostico: 'Dolor de rodilla izquierda (diagnóstico ficticio de prueba)', indicacion: '12 sesiones' },
    { fecha: d(-18), area: 'Rodilla', eva: '6', motivo: '"Me cuesta subir escaleras" (ejemplo ficticio).' },
    { estructura: 'dolor y debilidad de cuádriceps izquierdo', actividad: 'subir escaleras y caminar más de 15 minutos', participacion: 'paseos con su familia', contexto: 'vive en un segundo piso sin ascensor (barrera)', prosa: '' },
    [['subir y bajar 12 peldaños sin apoyo de baranda con dolor ≤ 3/10', 8, 'en curso']],
    { frecuencia: '2 sesiones por semana', intensidad: 'Esfuerzo moderado', tiempo: '60 minutos', tipo: 'Fortalecimiento progresivo' },
    [[-16, 6, 5], [-12, 5, 5], [-9, 5, 4], [-5, 4, 3]],
    { retroceso: false, prox: 1, escalas: [['koos', -18, llenar(koosIds, [2, 3, 2, 1])], ['koos', -5, llenar(koosIds, [1, 2, 1, 1])]] });
  mk({ nombre: 'Rosa Demo Ficticia', rut: '33.333.333-3', nacimiento: '1980-01-20', sexo: 'Femenino', prevision: 'Particular', direccion: 'Avenida Prueba 900', comuna: 'Providencia' },
    { medico: 'Médico Ficticio', especialidad: 'Medicina general', fecha: d(-6), diagnostico: 'Cervicalgia (diagnóstico ficticio de prueba)' },
    { fecha: d(-4), area: 'Cuello', eva: '5', motivo: '"Me duele el cuello al trabajar en el computador" (ejemplo ficticio).' },
    {}, [], { frecuencia: '1 sesión por semana' }, [[-4, 5, 4]],
    { retroceso: false, prox: 0, escalas: [['ndi', -4, llenar(NDI_SEC.map((_, i) => 's' + (i + 1)), [2, 1, 2])]] });
  S.pacientes.filter(p => p.demo).forEach(p => { if (!p.cif.prosa && p.cif.estructura) p.cif.prosa = prosaCIF(p, p.cif); });
}
function prosaCIF(p, c) {
  const e = edad(p.datos.nacimiento), sexo = p.datos.sexo === 'Masculino' ? 'Paciente de sexo masculino' : p.datos.sexo === 'Femenino' ? 'Paciente de sexo femenino' : 'Paciente';
  let t = `${sexo}${e != null ? ` de ${e} años` : ''}${p.derivacion.diagnostico ? `, con diagnóstico médico de ${p.derivacion.diagnostico.toLowerCase()}` : ''}`;
  t += c.estructura ? `, que presenta a nivel de estructura y función corporal ${c.estructura}` : '';
  t += c.actividad ? `, lo que le genera limitaciones en la actividad para ${c.actividad}` : '';
  t += c.participacion ? ` y restricciones en la participación en ${c.participacion}` : '';
  t += '.'; if (c.contexto) t += ` Como factores contextuales se consideran: ${c.contexto}.`;
  return t;
}

/* ---------- eventos ---------- */
document.addEventListener('click', async e => {
  const b = e.target.closest('[data-act]'); if (!b || b.tagName === 'SELECT' || b.tagName === 'INPUT') return;
  const a = b.dataset.act, id = b.dataset.id;
  const acciones = {
    'bloquear': bloquear,
    'buscar': abrirBuscador,
    'tema': () => elegirTema(b.dataset.v),
    'nueva-cita': () => dialogoCita(),
    'editar-cita': () => { const c = S.citas.find(x => x.id === id); if (c) dialogoCita(null, c); },
    'hueco': () => dialogoCita(null, null, { fecha: b.dataset.d, hora: b.dataset.h }),
    'cita-pac': () => { agendaDia = todayISO(); dialogoCita(id); },
    'vista': () => { agendaVista = b.dataset.v; render(); },
    'confirmo': () => { const c = S.citas.find(x => x.id === id); if (!c) return; registrar(c, 'Cita', { estado: ESTADOS[c.estado] }, 'cambio de estado'); c.estado = 'confirmada'; save(); render(); toast('Cita confirmada'); },
    'mover': () => { agendaDia = addDays(agendaDia, (+b.dataset.n) * (agendaVista === 'dia' ? 1 : 7)); render(); },
    'hoy': () => { agendaDia = todayISO(); render(); },
    'ir-dia': () => { agendaDia = b.dataset.d; agendaVista = 'dia'; render(); },
    'evolucionar': () => { const c = S.citas.find(x => x.id === id); dialogoSesion(c.pacienteId, null, id); },
    'nuevo-paciente': () => modal(`<h3>Nuevo paciente</h3><div class="grid-campos">${campo(['nombre', 'Nombre completo'])}${campo(['rut', 'RUT'])}${campo(['telefono', 'Teléfono', 'tel'])}${campo(['direccion', 'Domicilio'])}</div>`, (d, f) => {
      if (!d.nombre.trim()) { toast('Falta el nombre'); return false; }
      const aviso = avisoRut(f); d.rut = f.rut.value.trim();
      if (aviso && f.dataset.visto !== aviso + d.rut) { f.dataset.visto = aviso + d.rut; f.querySelector('.acciones .btn:not(.sec)').textContent = 'Crear igual'; return false; }
      const p = nuevoPaciente(); Object.assign(p.datos, d); S.pacientes.push(p); save(); location.hash = `#/p/${p.id}/ficha`;
    }),
    'sin-volver-todos': () => { verTodosSinVolver = !verTodosSinVolver; render(); },
    'ver-altas': () => { verAltas = b.dataset.v === '1'; render(); },
    'nuevo-consent': () => dialogoConsent(id),
    'responder-consent': () => modal(`<h3>Respuesta del paciente</h3><div class="grid-campos"><label class="campo"><span>Firmó que…</span><select name="decision"><option value="acepta">Acepta</option><option value="rechaza">Rechaza</option></select></label><label class="campo"><span>Fecha de la firma</span><input type="date" name="fechaRespuesta" value="${todayISO()}" max="${todayISO()}" required></label><label class="campo ancho"><span>Dónde guardas la hoja firmada</span><input name="nota" required></label></div>`, d => {
      const p = pac(b.dataset.pac), c = p?.consentimientos.find(x => x.id === id); if (!c) return;
      registrar(p, 'Consentimiento', { texto: c.procedimiento, estado: CONS_DEC[c.decision], fecha: c.fecha }, 'respuesta registrada'); Object.assign(c, d, { nota: [c.nota, d.nota].filter(Boolean).join(' · ') }); save(); render(); toast('Respuesta registrada');
    }),
    'anular-consent': () => modal(`<h3>Anular consentimiento</h3><p class="sub">No se borra: queda tachado en la ficha con el motivo.</p>${campo(['motivo', 'Motivo', 'textarea'])}`, d => {
      if (!d.motivo.trim()) { toast('Escribe el motivo'); return false; }
      const p = pac(b.dataset.pac), c = p?.consentimientos.find(x => x.id === id); if (!c) return;
      registrar(p, 'Consentimiento', { texto: c.procedimiento, estado: CONS_DEC[c.decision], motivo: d.motivo }, 'anulación'); c.anulada = { fecha: nowISO(), autor: autor(), motivo: d.motivo }; save(); render();
    }),
    'nueva-sesion': () => dialogoSesion(id),
    'editar-sesion': () => { const s = S.sesiones.find(x => x.id === id); dialogoSesion(s.pacienteId, s); },
    'anular-sesion': () => modal(`<h3>Anular sesión</h3><p class="sub">La sesión no se borra: queda tachada en la ficha y en el historial.</p>${campo(['motivo', 'Motivo de la anulación', 'textarea'])}`, d => {
      if (!d.motivo.trim()) { toast('Escribe el motivo'); return false; }
      S.sesiones.find(x => x.id === id).anulada = { fecha: nowISO(), autor: autor(), motivo: d.motivo }; save(); render();
    }),
    'aplicar-escala': () => dialogoEscala(id, b.dataset.k),
    'anular-escala': () => modal(`<h3>Anular registro de escala</h3>${campo(['motivo', 'Motivo', 'textarea'])}`, d => { if (!d.motivo.trim()) return false; S.escalas.find(x => x.id === id).anulada = { fecha: nowISO(), autor: autor(), motivo: d.motivo }; save(); render(); }),
    'anular-obj': () => modal(`<h3>Anular objetivo</h3>${campo(['motivo', 'Motivo (ej.: se replantea)', 'textarea'])}`, d => { if (!d.motivo.trim()) return false; const p = pac(b.dataset.pac), o = p.objetivos.find(x => x.id === id); registrar(p, 'Objetivo', { ...o }, 'anulación'); o.anulado = { fecha: nowISO(), motivo: d.motivo }; save(); render(); }),
    'generar-cif': () => { const f = b.closest('form'), d = Object.fromEntries(new FormData(f)); f.prosa.value = prosaCIF(pac(f.closest('[data-pac]').dataset.pac), d); },
    'dar-alta': () => { const p = pac(id); if (!p.alta.fecha) { toast('Primero completa la fecha y el motivo del alta y guarda'); return; } registrar(p, 'Estado', { estado: p.estado }, 'alta'); p.estado = 'alta'; save(); render(); toast('Paciente dado de alta'); },
    'reabrir': () => { const p = pac(id); registrar(p, 'Estado', { estado: p.estado }, 'reapertura'); p.estado = 'activo'; save(); render(); },
    'texto-auto': () => { const p = pac(id); registrar(p, 'Informe ' + b.dataset.k, { ...p.informes[b.dataset.k] }, 'vuelve a texto automático'); delete p.informes[b.dataset.k]; save(); render(); },
    'nuevo-op': () => dialogoOperativo(),
    'editar-op': () => dialogoOperativo(S.operativos.find(x => x.id === id)),
    'anular-op': () => anularOpGasto('operativos', id, 'operativo'),
    'nuevo-gasto': () => dialogoGasto(),
    'editar-gasto': () => dialogoGasto(S.gastos.find(x => x.id === id)),
    'anular-gasto': () => anularOpGasto('gastos', id, 'gasto'),
    'op-mover': () => { const [y, m] = sigMes(...(opPeriodo || periodoDe(todayISO()).clave).split('-').map(Number), +b.dataset.n); opPeriodo = `${y}-${pad(m)}`; render(); },
    'op-hoy': () => { opPeriodo = null; render(); },
    'op-ir': () => { opPeriodo = b.dataset.k; if (location.hash !== '#/operativos') location.hash = '#/operativos'; else render(); },
    'nueva-tut': () => dialogoTutoria(),
    'editar-tut': () => dialogoTutoria(S.tutorias.find(x => x.id === id)),
    'anular-tut': () => anularOpGasto('tutorias', id, 'tutoría'),
    'tut-mover': () => { tutMes = masMes(tutMes || mesDe(todayISO()), +b.dataset.n); render(); },
    'tut-hoy': () => { tutMes = null; render(); },
    'tut-ir': () => { tutMes = b.dataset.k; location.hash = '#/tutorias'; },
    'tut-hechas': () => { const m = tutMes || mesDe(todayISO()); S.tutorias.filter(t => !t.anulado && t.estado === 'agendada' && mesDe(t.fecha) === m && t.fecha < todayISO()).forEach(t => cambiarTut(t, 'realizada')); save(); render(); toast('Marcadas como hechas'); },
    'tut-pagadas': () => { const m = tutMes || mesDe(todayISO()), l = S.tutorias.filter(t => !t.anulado && t.estado === 'realizada' && mesDe(t.fecha) === m);
      modal(`<h3>Ya me pagaron</h3><p class="sub">Marca como pagadas ${plural(l.length, 'tutoría', 'tutorías')} de ${esc(nomMes(m))}: ${clp(sum(l.map(brutoTut)))}${S.config.tutBoleta ? ' antes de la retención' : ''}.</p><label class="campo"><span>¿Qué día te llegó?</span><input type="date" name="fechaPago" value="${todayISO()}" required></label>`, d => { for (const t of l) { cambiarTut(t, 'pagada'); t.fechaPago = d.fechaPago; } save(); render(); toast('Pago anotado'); }); },
    'cobro': () => dialogoCobro(S.citas.find(x => x.id === id)),
    'ing-mover': () => { ingMes = masMes(ingMes || mesDe(todayISO()), +b.dataset.n); render(); },
    'ing-hoy': () => { ingMes = null; render(); },
    'ing-ir': () => { ingMes = b.dataset.k; render(); },
    'elegir-carpeta': elegirCarpeta,
    'reconectar': reconectar,
    'exportar': exportar,
    'cambiar-clave': cambiarClave,
    'conectar-nube': dialogoConectarNube,
    'desconectar-nube': () => modal('<h3>Desconectar este equipo</h3><p class="sub">Deja de sincronizar aquí. No se borra nada: ni en este equipo ni en la nube.</p>', desconectarNube),
    'sincronizar': () => sincronizar(),
    'clave-nube': dialogoClaveNube,
    'entrada-nube': entradaDesdeNube,
    'borrar-prueba': () => dialogoBorrarPrueba(id),
    'demo': () => { if (S.pacientes.some(p => p.demo)) { toast('Los ejemplos ya están cargados'); return; } cargarDemo(); save(); location.hash = '#/pacientes'; render(); toast('Ejemplos cargados'); },
    'quitar-demo': () => { const ids = S.pacientes.filter(p => p.demo).map(p => p.id); S.pacientes = S.pacientes.filter(p => !p.demo); for (const k of ['sesiones', 'escalas', 'citas']) S[k] = S[k].filter(x => !ids.includes(x.pacienteId)); save(); render(); toast('Ejemplos quitados'); },
  };
  if (acciones[a]) { e.preventDefault(); acciones[a](); }
});
document.addEventListener('change', e => {
  const t = e.target, a = t.dataset.act;
  if (a === 'estado-cita') { const c = S.citas.find(x => x.id === t.dataset.id); registrar(c, 'Cita', { estado: ESTADOS[c.estado] }, 'cambio de estado'); c.estado = t.value; save(); render(); }
  if (a === 'estado-obj') { const p = pac(t.dataset.pac), o = p.objetivos.find(x => x.id === t.dataset.id); registrar(p, 'Objetivo', { texto: o.texto, estado: o.estado }, 'cambio de estado'); o.estado = t.value; save(); render(); }
  if (a === 'estado-op') { const o = S.operativos.find(x => x.id === t.dataset.id); registrar(o, 'Operativo', { estado: OP_ESTADOS[o.estado], fechaPago: o.fechaPago || '' }, 'cambio de estado'); o.estado = t.value; if (t.value === 'pagado') { o.fechaPago = todayISO(); toast('Pagado hoy. Si fue otro día, cámbialo en Editar'); } else if (o.fechaPago) o.fechaPago = ''; save(); render(); if (t.value === 'realizado' && (o.atendidos === '' || o.atendidos == null)) { toast('Anota cuántos pacientes atendiste'); dialogoOperativo(o); } }
  if (a === 'estado-tut') { cambiarTut(S.tutorias.find(x => x.id === t.dataset.id), t.value); save(); render(); if (t.value === 'pagada') toast('Pagada hoy. Si fue otro día, cámbialo en Editar'); }
  if (a === 'fecha-agenda') { agendaDia = t.value || todayISO(); render(); }
  if (a === 'importar' && t.files[0]) importar(t.files[0]);
});
document.addEventListener('focusout', e => {
  const t = e.target; if (!t.dataset?.inf) return;
  const [id, tipo, campoInf] = t.dataset.inf.split('|'), p = pac(id), txt = t.innerText.trim();
  ((p.informes ||= {})[tipo] ||= {});
  if (p.informes[tipo][campoInf] !== txt) { if (p.informes[tipo][campoInf] != null) registrar(p, 'Informe ' + tipo, { [campoInf]: p.informes[tipo][campoInf] }); p.informes[tipo][campoInf] = txt; save(); }
});
document.addEventListener('input', e => { if (e.target.dataset.act === 'filtro') { filtro = e.target.value; const pos = e.target.selectionStart; render(); const i = $('[data-act="filtro"]'); i.focus(); i.setSelectionRange(pos, pos); } });
document.addEventListener('submit', e => {
  const f = e.target;
  if (f.dataset.sec) { e.preventDefault(); guardarSeccion(pac(f.closest('[data-pac]').dataset.pac), f.dataset.sec, f); }
  else if (f.dataset.opcfg !== undefined) { e.preventDefault(); const d = Object.fromEntries(new FormData(f)); S.config.opValor = +d.opValor || 0; S.config.opMinimo = +d.opMinimo || 0; save(); render(); toast('Condiciones guardadas'); }
  else if (f.dataset.tutcfg !== undefined) { e.preventDefault(); const d = Object.fromEntries(new FormData(f)); S.config.tutValor = +d.tutValor || 0; S.config.tutDesfase = +d.tutDesfase; save(); render(); toast('Condiciones guardadas'); }
  else if (f.dataset.ingcfg !== undefined) { e.preventDefault(); S.config.opBoleta = f.opBoleta.checked; S.config.tutBoleta = f.tutBoleta.checked; save(); render(); toast('Guardado'); }
  else if (f.dataset.cfg !== undefined) { e.preventDefault(); Object.assign(S.config, Object.fromEntries(new FormData(f))); save(); render(); toast('Guardado'); }
  else if (f.dataset.actForm === 'nuevo-obj') { e.preventDefault(); const d = Object.fromEntries(new FormData(f)); const p = pac(f.dataset.pac); p.objetivos.push({ id: uid(), creado: nowISO(), texto: d.texto.trim().replace(/\.$/, ''), plazo: d.plazo, tipo: d.tipo, estado: 'en curso' }); save(); render(); }
});

/* ---------- carpeta, respaldo, clave ---------- */
let DIR_PENDIENTE = false;
async function elegirCarpeta() {
  try { const h = await window.showDirectoryPicker({ id: 'consulta-kine', mode: 'readwrite', startIn: 'documents' }); DIR = h; DIR_PENDIENTE = false; await idb.set('dir', h); await guardarYa(); render(); toast('Respaldo automático activado'); }
  catch (e) { if (e.name !== 'AbortError') toast('No se pudo usar esa carpeta'); }
}
async function reconectar() { if (!DIR) return; DIR_PENDIENTE = (await DIR.requestPermission({ mode: 'readwrite' })) !== 'granted'; if (!DIR_PENDIENTE) await guardarYa(); render(); }
async function exportar() { const sobre = await sellar(); const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(sobre)], { type: 'application/json' })); a.download = `consulta-kine-${todayISO()}.kine`; a.click(); }
async function importar(file) {
  let sobre; try { sobre = JSON.parse(await file.text()); if (sobre.app !== 'consulta-kine') throw 0; } catch { toast('Ese archivo no es un respaldo de la app'); return; }
  modal(`<h3>Restaurar respaldo</h3><p class="sub">Respaldo del ${fStamp(sobre.guardado)} · ${KEY && NUBE?.uid ? '<b>Se suma a tus fichas actuales; no se borra nada.</b>' : '<b>Reemplaza lo que hay ahora en este equipo.</b>'} Antes se descarga una copia de lo actual, por si acaso.</p>${campo(['clave', 'Clave del respaldo', 'password'])}`, async d => {
    let r; try { r = await abrirSobre(sobre, d.clave); } catch { toast('Clave incorrecta'); return false; }
    if (KEY && NUBE?.uid) {   // con la nube conectada no se reemplaza nada: el respaldo se suma (lo que choque queda en el Historial)
      await exportar(); const { estado } = fusionar(S, r.data, {}); estado.meta = S.meta; S = estado; await guardarYa(); render(); toast('Respaldo sumado a tus fichas, sin borrar nada'); return;
    }
    try { if (KEY) await exportar(); S = r.data; KEY = r.key; SALT = r.salt; await guardarYa(); if (!location.hash) location.hash = '#/agenda'; reiniciarInactivo(); render(); toast('Respaldo restaurado'); }
    catch { toast('Clave incorrecta'); return false; }
  });
}
function cambiarClave() {
  modal(`<h3>Cambiar clave</h3>${campo(['actual', 'Clave actual', 'password'])}${campo(['nueva', 'Clave nueva (mínimo 8 caracteres)', 'password'])}${campo(['repite', 'Repite la clave nueva', 'password'])}`, async d => {
    try { await abrirSobre(await idb.get('vault'), d.actual); } catch { toast('La clave actual no es correcta'); return false; }
    if (d.nueva.length < 8 || d.nueva !== d.repite) { toast('Las claves nuevas no coinciden o son muy cortas'); return false; }
    SALT = crypto.getRandomValues(new Uint8Array(16)); KEY = await deriveKey(d.nueva, SALT); await guardarYa(); toast('Clave cambiada. Ojo: los respaldos anteriores siguen abriéndose con la clave antigua.');
  });
}

/* ---------- sincronización con la nube (Supabase), cifrada de extremo a extremo ----------
   A Supabase solo viaja el mismo sobre cifrado que se guarda en este equipo ({app, v, iter, salt, iv, ct, guardado}).
   La clave de cifrado nunca sale del equipo. Se habla con Supabase directo con fetch (sin librerías de terceros). */
const COLS = ['pacientes', 'sesiones', 'escalas', 'citas', 'operativos', 'gastos', 'tutorias'];
let NUBE = null;            // { url, key, email, uid, refresh, version, ultima } guardado en IndexedDB ('nube')
let NUBE_TOKEN = null, NUBE_EXP = 0, NUBE_ESTADO = 'off', NUBE_DETALLE = '', NUBE_OCUPADA = false, NUBE_OTRA = false;
let nubeTimer = null, NUBE_RENDER_PEND = false;

// huella corta de un texto (cyrb53): sirve para saber si un registro cambió desde la última sincronización
function huella(str) { let h1 = 0xdeadbeef, h2 = 0x41c6ce57; for (let i = 0; i < str.length; i++) { const c = str.charCodeAt(i); h1 = Math.imul(h1 ^ c, 2654435761); h2 = Math.imul(h2 ^ c, 1597334677); } h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909); h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909); return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36); }
function huellas(st) { const h = { config: huella(JSON.stringify(st.config)) }; for (const c of COLS) for (const r of st[c] || []) h[c + ':' + r.id] = huella(JSON.stringify(r)); return h; }
const huellaTotal = st => huella(JSON.stringify(huellas(st)));
// momento del último cambio de un registro: la fecha más nueva que aparece dentro (creado, historial, anulación…)
function ultimoCambio(r) { let m = ''; for (const x of JSON.stringify(r).matchAll(/"(?:fecha|creado)":"(\d{4}-\d\d-\d\dT[^"]+)"/g)) if (x[1] > m) m = x[1]; return m; }
const sinHist = r => { const c = structuredClone(r); delete c.historial; return c; };

/* Fusión por registro con la última versión común (base): nada se pierde.
   - Cambió solo un lado: gana ese lado.
   - Cambiaron los dos: gana el cambio más reciente; el otro queda completo en el historial del registro
     ("conflicto entre equipos") y se juntan los historiales y los objetivos de ambos. */
function fusionar(local, remoto, base) {
  const out = structuredClone(local); let conflictos = 0;
  const unir = (k, L, R, etiqueta, nuncaQuitar) => {
    if (L && R) {
      const hL = huella(JSON.stringify(L)), hR = huella(JSON.stringify(R));
      if (hL === hR || base[k] === hR) return L;
      if (base[k] === hL) return R;
      conflictos++;
      const [gana, pierde] = ultimoCambio(R) > ultimoCambio(L) ? [R, L] : [L, R];
      const m = structuredClone(gana);
      if (Array.isArray(L.historial) || Array.isArray(R.historial)) {
        const vistos = new Set(), hist = [];
        for (const h of [...(L.historial || []), ...(R.historial || [])]) { const s = JSON.stringify(h); if (!vistos.has(s)) { vistos.add(s); hist.push(h); } }
        hist.sort((a, b) => (a.fecha || '').localeCompare(b.fecha || ''));
        m.historial = hist;
      }
      if (Array.isArray(L.objetivos) && Array.isArray(R.objetivos)) { const ids = new Set(m.objetivos.map(o => o.id)); for (const o of pierde.objetivos) if (!ids.has(o.id)) m.objetivos.push(o); }
      if (L.consentimientos?.length || R.consentimientos?.length) {   // se juntan los de ambos; una anulación o una respuesta no se pierde
        const otros = new Map((pierde.consentimientos || []).map(c => [c.id, c]));
        m.consentimientos = (m.consentimientos || []).map(c => { const o = otros.get(c.id); otros.delete(c.id); if (!o) return c; const base = c.decision === 'pendiente' && o.decision !== 'pendiente' ? o : c; return c.anulada || o.anulada ? { ...base, anulada: c.anulada || o.anulada } : base; }).concat([...otros.values()]);
      }
      (m.historial ||= []).push({ fecha: nowISO(), autor: 'Sincronización', seccion: etiqueta, accion: 'conflicto entre equipos', antes: sinHist(pierde) });
      return m;
    }
    const solo = L || R, h = huella(JSON.stringify(solo));
    if (nuncaQuitar) return solo;   // operativos, gastos y tutorías nunca se quitan, solo se anulan: si falta en un lado es por una versión vieja de la app
    if (base[k] && base[k] === h) return null;  // el otro equipo lo quitó (solo pasa con pacientes de ejemplo o de prueba) y aquí no cambió
    return solo;                                  // registro nuevo, o cambiado aquí: se conserva
  };
  out.config = unir('config', local.config, remoto.config, 'Ajustes') || local.config;
  for (const c of COLS) {
    // si el otro equipo todavía tiene la versión vieja de la app (sin esta lista), lo de aquí se conserva tal cual
    if (!Array.isArray(remoto[c])) { out[c] = local[c] || []; continue; }
    if (!Array.isArray(local[c])) { out[c] = remoto[c]; continue; }
    const mL = new Map((local[c] || []).map(r => [r.id, r])), mR = new Map((remoto[c] || []).map(r => [r.id, r]));
    const ids = [...mL.keys(), ...[...mR.keys()].filter(id => !mL.has(id))];
    out[c] = ids.map(id => unir(c + ':' + id, mL.get(id), mR.get(id), { pacientes: 'Ficha', sesiones: 'Sesión', escalas: 'Escala', citas: 'Cita', operativos: 'Operativo', gastos: 'Gasto', tutorias: 'Tutoría' }[c], ['operativos', 'gastos', 'tutorias'].includes(c))).filter(Boolean);
  }
  return { estado: out, conflictos };
}

/* --- llamadas a Supabase --- */
async function nubeFetch(ruta, opt = {}, conToken = true) {
  const h = { apikey: NUBE.key, 'Content-Type': 'application/json', ...(opt.headers || {}) };
  if (conToken) h.Authorization = 'Bearer ' + await nubeToken();
  let r;
  try { r = await fetch(NUBE.url + ruta, { ...opt, headers: h }); }
  catch (e) { const err = new Error(navigator.onLine === false ? 'offline' : 'sin-respuesta'); throw err; }
  if (r.status === 401 && conToken && !opt._reintento) { NUBE_TOKEN = null; return nubeFetch(ruta, { ...opt, _reintento: true }, true); }
  if (!r.ok) { const t = await r.text().catch(() => ''); const err = new Error(r.status >= 500 ? 'sin-respuesta' : r.status === 401 || r.status === 400 ? 'login' : 'error'); err.detalle = `${r.status} ${t.slice(0, 160)}`; throw err; }
  return r.status === 204 ? null : r.json();
}
async function nubeLogin(email, password) {
  const j = await nubeFetch('/auth/v1/token?grant_type=password', { method: 'POST', body: JSON.stringify({ email, password }) }, false);
  return tomarSesion(j);
}
async function tomarSesion(j) {
  NUBE_TOKEN = j.access_token; NUBE_EXP = Date.now() + (j.expires_in || 3600) * 1000; NUBE.refresh = j.refresh_token; NUBE.uid = j.user?.id || NUBE.uid;
  await idb.set('nube', NUBE);
}
async function nubeToken() {
  if (NUBE_TOKEN && Date.now() < NUBE_EXP - 60000) return NUBE_TOKEN;
  if (!NUBE.refresh) { const e = new Error('login'); throw e; }
  const j = await nubeFetch('/auth/v1/token?grant_type=refresh_token', { method: 'POST', body: JSON.stringify({ refresh_token: NUBE.refresh }) }, false);
  await tomarSesion(j); return NUBE_TOKEN;
}
const nubeLeer = async () => (await nubeFetch(`/rest/v1/bovedas?select=sobre,version&user_id=eq.${NUBE.uid}`))[0] || null;
const nubeVersion = async () => (await nubeFetch(`/rest/v1/bovedas?select=version&user_id=eq.${NUBE.uid}`))[0]?.version ?? null;
async function nubeEscribir(sobre, version) {
  const pref = { Prefer: 'return=representation' };
  if (version == null) return (await nubeFetch('/rest/v1/bovedas', { method: 'POST', headers: pref, body: JSON.stringify({ user_id: NUBE.uid, sobre, version: 1 }) }))[0]?.version ?? null;
  // solo se escribe si nadie más escribió desde que se leyó (si no, se vuelve a leer y a fusionar)
  return (await nubeFetch(`/rest/v1/bovedas?user_id=eq.${NUBE.uid}&version=eq.${version}`, { method: 'PATCH', headers: pref, body: JSON.stringify({ sobre, version: version + 1, actualizado: nowISO() }) }))[0]?.version ?? null;
}

/* --- ciclo de sincronización --- */
function programarNube(ms = 2500) { if (!NUBE?.uid || !KEY) return; clearTimeout(nubeTimer); nubeTimer = setTimeout(sincronizar, ms); }
function estadoNube(e, detalle = '') { NUBE_ESTADO = e; NUBE_DETALLE = detalle; const el = $('#nube'); if (el) { el.dataset.s = e; el.textContent = textoNube(); } const bm = $('.barra-movil span'); if (bm) bm.textContent = textoNube(); const b = $('#banners'); if (b) b.innerHTML = banners(); }
function textoNube() {
  if (!NUBE?.uid) return 'Nube: no conectada';
  return { ok: 'Sincronizado ' + (NUBE.ultima ? new Date(NUBE.ultima).toLocaleTimeString('es-CL', { hour: '2-digit', minute: '2-digit' }) : ''), sync: 'Sincronizando…', offline: 'Sin internet: se sincroniza al volver', caida: 'La nube no responde', login: 'Nube: vuelve a conectar', clave: 'Nube con otra clave', error: 'Error de la nube', off: 'Nube: conectando…' }[NUBE_ESTADO] || '';
}
async function sincronizar(opc = {}) {
  if (!NUBE?.uid || !KEY || NUBE_OCUPADA) return;
  if (saveTimer) { programarNube(1500); return; }                       // primero se termina de guardar lo local
  if ($('.modal-bg') && !opc.claveNube) { programarNube(4000); return; }  // no se toca nada mientras hay una ventana de edición abierta
  NUBE_OCUPADA = true; clearTimeout(nubeTimer); estadoNube('sync');
  try {
    for (let intento = 0; intento < 4; intento++) {
      const fila = await nubeLeer();
      const base = (await idb.get('nube-base')) || {};
      let cambios = false, hNube = base;
      if (fila && fila.version !== NUBE.version) {
        if (fila.sobre.salt !== b64(SALT) && !opc.claveNube) { NUBE_OTRA = true; estadoNube('clave'); return; }
        let remoto;
        if (fila.sobre.salt !== b64(SALT)) { const r = await abrirSobre(fila.sobre, opc.claveNube); KEY = r.key; SALT = r.salt; remoto = r.data; }   // se adopta la clave de la nube
        else { const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(fila.sobre.iv) }, KEY, unb64(fila.sobre.ct)); remoto = JSON.parse(dec.decode(pt)); }
        NUBE_OTRA = false; hNube = huellas(remoto);
        // la fusión y el reemplazo van seguidos, sin esperas, para no pisar lo que se escriba mientras tanto
        const antes = huellaTotal(S), { estado, conflictos } = fusionar(S, remoto, base);
        estado.meta = S.meta; S = estado; cambios = huellaTotal(S) !== antes;
        if (conflictos) toast(`${conflictos} registro(s) editados en los dos equipos: quedó la versión más reciente y la otra en el Historial.`);
      }
      const hLocal = huellas(S);
      const igualNube = fila && JSON.stringify(hLocal) === JSON.stringify(hNube);   // lo de aquí ya es igual a la nube
      let version = fila?.version ?? null;
      if (!igualNube || (fila && fila.sobre.salt !== b64(SALT))) {
        const sobre = await sellar();
        version = await nubeEscribir(sobre, fila ? fila.version : null);
        if (version == null) continue;                                     // otro equipo escribió justo antes: se repite
      }
      NUBE.version = version; NUBE.ultima = nowISO();
      await idb.set('nube', NUBE); await idb.set('nube-base', hLocal);
      if (cambios) { await guardarLocal(); avisarCambios(); }
      estadoNube('ok'); return;
    }
    estadoNube('error', 'Demasiados cambios seguidos; se reintenta en un momento.'); programarNube(15000);
  } catch (e) {
    const m = e.message;
    estadoNube({ offline: 'offline', 'sin-respuesta': 'caida', login: 'login' }[m] || 'error', e.detalle || m);
    if (m === 'offline' || m === 'sin-respuesta') programarNube(60000);
    console.warn('nube', e);
  } finally { NUBE_OCUPADA = false; }
}
function avisarCambios() {
  const a = document.activeElement, escribiendo = $('.modal-bg') || (a && (a.matches('input,textarea,select,[contenteditable]')) && a.closest('#app'));
  if (escribiendo) { NUBE_RENDER_PEND = true; toast('Llegaron cambios del otro equipo'); }
  else render();
}
// cada minuto, si la app está abierta, se pregunta solo el número de versión (consulta muy liviana)
setInterval(async () => {
  if (!NUBE?.uid || !KEY || document.hidden || NUBE_OCUPADA || NUBE_ESTADO === 'clave') return;
  try { const v = await nubeVersion(); if (v !== NUBE.version) sincronizar(); else if (NUBE_ESTADO !== 'ok' && NUBE_ESTADO !== 'sync') sincronizar(); }
  catch (e) { estadoNube(e.message === 'offline' ? 'offline' : e.message === 'login' ? 'login' : 'caida', e.detalle || e.message); }
}, 60000);
window.addEventListener('online', () => programarNube(500));
document.addEventListener('visibilitychange', () => { if (!document.hidden) programarNube(300); });

const limpiarUrl = u => (u || '').trim().replace(/\/+$/, '').replace(/\/rest\/v1$/, '');
function formNube(conClave) {
  return `${campo(['url', 'Project URL de Supabase (https://…supabase.co)', 'url'], NUBE?.url || '')}${campo(['key', 'Clave pública (anon o publishable)'], NUBE?.key || '')}
  ${campo(['email', 'Correo de tu usuario en Supabase', 'email'], NUBE?.email || '')}${campo(['password', 'Contraseña de ese usuario de Supabase', 'password'])}
  ${conClave ? campo(['clave', 'Tu clave de la app (la que cifra las fichas)', 'password']) : ''}`;
}
async function conectarNube(d) {
  NUBE = { url: limpiarUrl(d.url), key: d.key.trim(), email: d.email.trim(), version: null, ultima: null };
  if (!/^(https:\/\/.+|http:\/\/(localhost|127\.0\.0\.1)(:\d+)?)$/.test(NUBE.url) || !NUBE.key) throw new Error('datos');
  await nubeLogin(NUBE.email, d.password);
}
function dialogoConectarNube() {
  modal(`<h3>Conectar la nube</h3><p class="sub">Copia los datos desde Supabase (te los dejé en la guía). Solo viaja el sobre cifrado: Supabase no puede leer las fichas.</p>${formNube(false)}`, async d => {
    const prev = NUBE;
    try {
      await conectarNube(d);
      if (prev?.uid && prev.url === NUBE.url && prev.uid === NUBE.uid) { NUBE.version = prev.version; NUBE.ultima = prev.ultima; }  // solo volvió a entrar: se mantiene la base
      else await idb.set('nube-base', {});
      await idb.set('nube', NUBE); await sincronizar(); render(); toast('Nube conectada');
    }
    catch (e) { NUBE = prev; toast(e.message === 'datos' ? 'Revisa la URL y la clave pública' : e.message === 'login' ? 'Correo o contraseña de Supabase incorrectos' : 'No se pudo conectar: ' + (e.detalle || e.message)); return false; }
  });
}
function dialogoClaveNube() {
  modal(`<h3>La nube tiene otra clave</h3><p class="sub">Las fichas de la nube se cifraron con otra clave (por ejemplo, la cambiaste en el otro equipo). Escríbela: se juntan las fichas de los dos lados y <b>desde ahora este equipo también se abre con esa clave</b>.</p>${campo(['clave', 'Clave de la nube', 'password'])}`, async d => {
    try { await abrirSobre((await nubeLeer()).sobre, d.clave); } catch { toast('Esa no es la clave de la nube'); return false; }
    await sincronizar({ claveNube: d.clave }); await guardarLocal(); render(); toast('Listo: fichas juntas y clave actualizada');
  });
}
async function desconectarNube() { NUBE = null; NUBE_TOKEN = null; await idb.set('nube', null); await idb.set('nube-base', {}); estadoNube('off'); render(); toast('Este equipo dejó de sincronizar. No se borró nada.'); }

/* ---------- entrada: crear clave o desbloquear ---------- */
const VENTANAS = [];
async function bloquear() { if (saveTimer) { clearTimeout(saveTimer); await guardarYa(); } clearTimeout(nubeTimer); KEY = null; BORRADOR = {}; hashDibujado = ''; S = null; $('.busca-bg')?.remove();
  // las ventanas abiertas (con datos del paciente) se sacan de la pantalla y vuelven, con lo escrito, al poner la clave
  VENTANAS.push(...document.querySelectorAll('.modal-bg')); VENTANAS.forEach(w => w.remove()); pantallaEntrada(); }
let inactivo; const reiniciarInactivo = () => { clearTimeout(inactivo); if (KEY) inactivo = setTimeout(bloquear, 20 * 60 * 1000); };
['click', 'keydown', 'touchstart'].forEach(ev => document.addEventListener(ev, reiniciarInactivo, { passive: true }));

async function pantallaEntrada() {
  document.body.className = 'modo-entrada';
  const vault = await idb.get('vault');
  $('#app').innerHTML = `<div class="entrada"><div class="entrada-card">${monograma('')}
    <h1>Consulta Kine</h1>
    ${vault ? `<p>Ingresa tu clave para abrir las fichas.</p><form id="f-entrada"><input type="password" name="clave" placeholder="Clave" autocomplete="current-password" required autofocus><button class="btn">Abrir</button><p class="error" id="err"></p></form>`
      : `<p>Primera vez: crea tu clave. Con ella se cifran todas las fichas en este equipo.</p><form id="f-entrada" data-nuevo>
        <input name="nombre" placeholder="Tu nombre completo" required><input type="password" name="clave" placeholder="Clave (mínimo 8 caracteres)" minlength="8" required autocomplete="new-password"><input type="password" name="repite" placeholder="Repite la clave" required autocomplete="new-password">
        <p class="aviso">Si olvidas la clave, los datos no se pueden recuperar. Anótala en un lugar seguro.</p><button class="btn">Crear mi consulta</button><p class="error" id="err"></p></form>
        <div class="otras"><p>¿Ya usas la app en otro equipo?</p><button class="btn sec" data-act="entrada-nube">Traer mis fichas desde la nube</button><label class="btn sec">Restaurar desde un respaldo<input type="file" accept=".kine,application/json" hidden data-act="importar"></label></div>`}
    <small class="pie">Las fichas se guardan cifradas en este equipo${NUBE?.uid ? ' y en tu nube' : ''}.</small></div></div>`;
  $('#f-entrada').onsubmit = async e => {
    e.preventDefault(); const d = Object.fromEntries(new FormData(e.target)); const err = $('#err');
    // el permiso de la carpeta debe pedirse dentro del clic
    if (DIR) { try { DIR_PENDIENTE = (await DIR.requestPermission({ mode: 'readwrite' })) !== 'granted'; } catch { DIR_PENDIENTE = true; } }
    err.textContent = 'Abriendo…';
    if (e.target.dataset.nuevo !== undefined) {
      if (d.clave !== d.repite) { err.textContent = 'Las claves no coinciden.'; return; }
      SALT = crypto.getRandomValues(new Uint8Array(16)); KEY = await deriveKey(d.clave, SALT); S = estadoVacio(d.nombre.trim()); await guardarYa();
    } else {
      try { const r = await abrirSobre(vault, d.clave); KEY = r.key; SALT = r.salt; S = r.data; } catch { err.textContent = 'Clave incorrecta.'; return; }
    }
    if (!location.hash) location.hash = '#/agenda';
    reiniciarInactivo(); render(); document.body.append(...VENTANAS.splice(0)); programarNube(300);
  };
}
function entradaDesdeNube() {
  modal(`<h3>Traer mis fichas desde la nube</h3><p class="sub">Para un equipo nuevo (por ejemplo, el iPhone). Usa los mismos datos de Supabase y la misma clave de la app que en tu Mac.</p>${formNube(true)}`, async d => {
    try {
      await conectarNube(d);
      const fila = await nubeLeer(); if (!fila) { toast('La nube está vacía: conéctala primero desde el Mac'); NUBE = null; return false; }
      let r; try { r = await abrirSobre(fila.sobre, d.clave); } catch { toast('La clave de la app no abre esas fichas'); NUBE = null; return false; }
      S = r.data; KEY = r.key; SALT = r.salt; NUBE.version = fila.version; NUBE.ultima = nowISO();
      await guardarLocal(); await idb.set('nube', NUBE); await idb.set('nube-base', huellas(S)); estadoNube('ok');
      location.hash = '#/agenda'; reiniciarInactivo(); render(); toast('Fichas traídas desde la nube');
    } catch (e) { NUBE = null; toast(e.message === 'datos' ? 'Revisa la URL y la clave pública' : e.message === 'login' ? 'Correo o contraseña de Supabase incorrectos' : 'No se pudo conectar: ' + (e.detalle || e.message)); return false; }
  });
}

(async function iniciar() {
  if (!window.crypto?.subtle) { $('#app').innerHTML = '<p style="padding:2rem">Abre la app en Google Chrome o Safari actualizado.</p>'; return; }
  await idb.open();
  DIR = (await idb.get('dir')) || null;
  NUBE = (await idb.get('nube')) || null;
  if ('serviceWorker' in navigator && (location.protocol === 'https:' || /^(localhost|127\.0\.0\.1)$/.test(location.hostname))) navigator.serviceWorker.register('sw.js').catch(e => console.warn('sw', e));
  if (DIR) { try { DIR_PENDIENTE = (await DIR.queryPermission({ mode: 'readwrite' })) !== 'granted'; } catch { DIR_PENDIENTE = true; } }
  pantallaEntrada();
})();
document.addEventListener('visibilitychange', () => { if (document.hidden && saveTimer && KEY) { clearTimeout(saveTimer); guardarYa(); } });
window.addEventListener('beforeunload', e => { if (saveTimer && KEY) { clearTimeout(saveTimer); guardarYa(); e.preventDefault(); e.returnValue = ''; } });
