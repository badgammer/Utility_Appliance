// Runs the page's inline scripts against a small DOM stand-in built from the rendered HTML, and reports what they did.
// usage: node net_js_harness.js spec.json     spec = {script, elements:[{tag, attrs, options?, selectedIndex?}], steps:[...]}
const fs = require('fs');
const vm = require('vm');
const spec = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const out = { confirms: [], prevented: 0, reloads: 0, fetches: [], timers: [], errors: [], texts: {}, styles: {}, values: {}, checked: {} };
let now = 1000000;
const timers = [];
const byId = {}, byName = {};
const radios = [];

function opt(o) { return { value: o.attrs.value, attrs: o.attrs, getAttribute(n) { return n in o.attrs ? o.attrs[n] : null; } }; }
function make(d) {
  const el = {
    tagName: d.tag.toUpperCase(), attrs: d.attrs, value: d.attrs.value !== undefined ? d.attrs.value : '', checked: 'checked' in d.attrs,
    style: {}, listeners: {}, textContent: d.text || '',
    getAttribute(n) { return n in this.attrs ? this.attrs[n] : null; },
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); },
  };
  if (d.options) { el.options = d.options.map(opt); el.selectedIndex = d.selectedIndex || 0; el.value = el.options[el.selectedIndex].value; }
  if (d.tag === 'input' && d.attrs.type === 'radio') {
    // A browser unchecks the other radios of the same group when one is checked; the page's script relies on that.
    let state = el.checked;
    Object.defineProperty(el, 'checked', {
      get() { return state; },
      set(v) { state = !!v; if (state) { for (const other of radios) { if (other !== el && other.attrs.name === el.attrs.name) { other._set(false); } } } },
    });
    el._set = (v) => { state = v; };
    radios.push(el);
  }
  return el;
}
for (const d of spec.elements) {
  const el = make(d);
  if (d.attrs.id) { byId[d.attrs.id] = el; }
  if (d.attrs.name) { byName[d.attrs.name] = byName[d.attrs.name] || el; }
}
if (byId['net-form']) { byId['net-form'].elements = byName; }

const sandbox = {
  document: { getElementById: (id) => byId[id] || null },
  window: { confirm: (m) => { out.confirms.push(m); return spec.confirmAnswer !== false; } },
  location: { port: spec.port || '', reload: () => { out.reloads++; } },
  fetch: (url) => { out.fetches.push(url); return Promise.resolve({ ok: true, json: () => Promise.resolve(spec.statusBody || {}) }); },
  setInterval: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
  Date: { now: () => now }, JSON, Math, parseInt, isNaN, Promise, console,
};
sandbox.window.location = sandbox.location;

function fire(id, type) {
  const el = byId[id];
  const ev = { preventDefault() { out.prevented++; }, target: el };
  for (const f of (el.listeners[type] || [])) { f(ev); }
}
async function flush() { for (let i = 0; i < 6; i++) { await Promise.resolve(); } }

(async () => {
  try { vm.runInNewContext(spec.script, sandbox); } catch (e) { out.errors.push('load: ' + e.message); }
  for (const s of spec.steps || []) {
    try {
      if (s.op === 'set') { byId[s.id].value = s.value; }
      else if (s.op === 'check') { for (const [id, v] of Object.entries(s.states)) { if (v) { byId[id].checked = true; } } }
      else if (s.op === 'fire') { fire(s.id, s.type); }
      else if (s.op === 'select') { const el = byId[s.id]; el.selectedIndex = s.index; el.value = el.options[s.index].value; fire(s.id, 'change'); }
      else if (s.op === 'answer') { spec.confirmAnswer = s.value; }
      else if (s.op === 'now') { now = s.ms; }
      else if (s.op === 'timer') { for (const t of timers.filter((t) => t.ms === s.ms)) { t.fn(); } }
    } catch (e) { out.errors.push(s.op + ': ' + e.message); }
    await flush();
  }
  out.timers = timers.map((t) => t.ms);
  for (const [id, el] of Object.entries(byId)) { out.texts[id] = el.textContent; out.styles[id] = el.style.display === undefined ? null : el.style.display; out.values[id] = el.value; out.checked[id] = el.checked; }
  console.log(JSON.stringify(out));
})();
