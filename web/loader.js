// The page's only script. It passes events to app.wasm and carries out the commands that come back;
// what the dashboard does is decided there.
'use strict';
const $ = (s, r = document) => r.querySelector(s), root = document.documentElement, enc = new TextEncoder(), dec = new TextDecoder();
const SIZE = 2 << 20, timers = {}, later = [], media = q => matchMedia(q).matches;
let wasm, state, out, pressed, popped, streaming, finger = false, touched = 0, quiet = false, narrow = innerWidth <= 720;
const calm = () => media('(prefers-reduced-motion: reduce)');
const held = el => Date.now() - touched < 4000 || el.matches(':hover, :focus-within');
const flags = () => calm() | document.hidden << 1 | (scrollY > 80 || [...document.querySelectorAll('[data-hold]')].some(held)) << 2 | media('(prefers-color-scheme: light)') << 3;

// Removing a focused field fires its change event in the middle of a patch: such an event waits.
let sending = false;
function send(kind, target = '', value = '') {
  if (sending) return void setTimeout(send, 0, kind, target, value);
  sending = true;
  try { step(kind, target, value); } finally { sending = false; }
}

function step(kind, target, value) {
  const head = enc.encode(`${kind}\0${target}\0`), body = typeof value === 'string' ? enc.encode(value) : value, n = head.length + body.length;
  const at = wasm.blood_alloc(n, 1) >>> 0, mem = new Uint8Array(wasm.memory.buffer);
  mem.set(head, at); mem.set(body, at + head.length);
  const len = wasm.event(state, at, n, Date.now(), -new Date().getTimezoneOffset(), innerWidth, flags(), out, SIZE) >>> 0;
  const text = dec.decode(new Uint8Array(wasm.memory.buffer, out, len)).split('\0');
  wasm.blood_free(at, n);
  streaming = undefined;
  quiet = kind === 'timer' || target.startsWith('data.');
  for (let i = 0; i + 2 < text.length; i += 3) RUN[text[i]](text[i + 1], text[i + 2]);
  later.splice(0).forEach(f => f());
}

// Changes only the nodes that differ, so typed text, focus and scroll position stay.
function patch(a, b) {
  const keyed = new Map([...a.children].filter(c => c.dataset.key !== undefined).map(c => [c.dataset.key, c]));
  let old = a.firstChild;
  for (const n of [...b.childNodes]) {
    const key = n.dataset?.key, m = key !== undefined ? keyed.get(key) : old?.dataset?.key === undefined ? old : null;
    if (!m || m.nodeName !== n.nodeName) { a.insertBefore(n, old); continue; }
    if (m === old) old = old.nextSibling; else a.insertBefore(m, old);
    if (m.nodeType !== 1) { if (m.data !== n.data) m.data = n.data; continue; }
    const value = m.getAttribute('value') !== n.getAttribute('value'), text = m.nodeName === 'TEXTAREA' && m.defaultValue !== n.defaultValue;
    const picked = m.nodeName === 'OPTION' && m.hasAttribute('selected') !== n.hasAttribute('selected');
    // 'style' is only ever set from here, to place the popup: the page's HTML has none.
    for (const x of [...m.attributes]) if (x.name !== 'style' && !n.hasAttribute(x.name)) m.removeAttribute(x.name);
    for (const x of n.attributes) if (m.getAttribute(x.name) !== x.value) m.setAttribute(x.name, x.value);
    if (m.type === 'checkbox') m.checked = n.hasAttribute('checked'); else if (m.nodeName === 'INPUT' && value) m.value = n.getAttribute('value') ?? '';
    if (picked && n.hasAttribute('selected')) m.selected = true;
    if (m.hasAttribute('data-keep') || (quiet && m.hasAttribute('data-flip') && held(m))) continue;
    const tops = m.hasAttribute('data-flip') && !calm() && new Map([...m.children].map(c => [c.dataset.key, c.offsetTop]));
    patch(m, n);
    if (tops) for (const c of m.children) {
      const d = tops.has(c.dataset.key) ? tops.get(c.dataset.key) - c.offsetTop : 24;
      if (d) c.animate([{ transform: `translateY(${d}px)` }, { transform: 'none' }], { duration: 420, easing: 'cubic-bezier(0.22, 1, 0.36, 1)' });
    }
    if (text) m.value = n.defaultValue;
  }
  while (old) { const next = old.nextSibling; old.remove(); old = next; }
}

// `at` px from the left, kept on the screen and clear of the notch; `w` is the element's width.
const inside = (at, w) => `clamp(8px + env(safe-area-inset-left), ${at}px, 100vw - ${w + 8}px - env(safe-area-inset-right))`;

function place() {
  const p = $('#layer .pop');
  if (p === popped) return;
  popped = p;
  if (!p || !pressed?.isConnected) return;
  const a = pressed.getBoundingClientRect(), w = p.offsetWidth, h = p.offsetHeight;
  const top = $('#tabbar').offsetHeight || 8;
  p.style.left = inside(a.right - w, w);
  p.style.top = `clamp(${top}px, ${a.bottom + 6 + h > innerHeight ? a.top - h - 6 : a.bottom + 6}px, max(${top}px, ${innerHeight - h - 8}px - env(safe-area-inset-bottom)))`;
  $('button, a', p)?.focus({ preventScroll: true });
}

function tip(el, x, y) {
  const t = $('#tip');
  if (!el) { t.hidden = true; return; }
  t.replaceChildren(...el.dataset.tip.split('|').map((s, i) => Object.assign(document.createElement(i ? 'span' : 'b'), { textContent: s, className: i ? 'num' : '' })));
  t.hidden = false;
  if (x === undefined) { const b = el.getBoundingClientRect(); x = b.left; y = b.top + 20; }
  const w = t.offsetWidth, h = t.offsetHeight;
  t.style.transform = `translate(${inside(x + 14, w)}, ${y - h - 14 < 8 ? y + 20 : y - h - 14}px)`;
}

// A cell that travels along `d`, then is handed to `done`.
function move(box, cls, d, ms, delay, done) {
  const c = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
  for (const [k, v] of Object.entries({ x: -9, y: -3.5, width: 18, height: 7, rx: 3.5, class: `dot ${cls}` })) c.setAttribute(k, v);
  c.style.offsetPath = `path("${d}")`;
  box.append(c);
  c.animate([{ offsetDistance: '0%', opacity: 0 }, { opacity: 1, offset: 0.12 }, { offsetDistance: '100%', opacity: 1 }],
    { duration: ms, delay, easing: 'cubic-bezier(0.45, 0.05, 0.55, 0.95)', fill: 'both' }).onfinish = () => done(c);
}

const RUN = {
  html(id, html) {
    const el = document.getElementById(id), t = document.createElement(el.tagName), had = el.contains(document.activeElement);
    t.innerHTML = html;
    el.classList.remove('enter');
    patch(el, t);
    if (id === 'layer') { if (had && !el.firstChild) pressed?.focus({ preventScroll: true }); place(); }
  },
  fresh(id, html) { const el = document.getElementById(id); el.innerHTML = html; el.classList.add('enter'); },
  req(head, body) {
    const [tag, method, url] = head.split(' '), token = sessionStorage.token;
    fetch(url, { method, body: method === 'POST' ? body : undefined, headers: token ? { Authorization: token } : {}, cache: 'no-store',
      // A read that hangs would stop the polling; an edit may rightly take longer.
      signal: method === 'GET' ? AbortSignal.timeout?.(10000) : undefined })
      .then(async r => [r.status, new Uint8Array(await r.arrayBuffer())]).catch(e => [e.name === 'TimeoutError' ? 408 : 0, ''])
      .then(([status, data]) => send('http', `${tag} ${status}`, data));
  },
  timer(name, ms) { clearTimeout(timers[name]); if (+ms) timers[name] = setTimeout(() => send('timer', name), +ms); },
  token(value) { if (value) sessionStorage.token = value; else sessionStorage.removeItem('token'); },
  root(attr, value) { const [op, name] = value.split(':'); if (attr === 'class') root.classList[op](name); },
  // New colors spread from the control that was pressed.
  paint(theme, scheme) {
    const set = () => { root.dataset.theme = theme; root.dataset.scheme = scheme; };
    if (root.dataset.theme === theme && root.dataset.scheme === scheme) return;
    if (!pressed?.isConnected || !document.startViewTransition || calm()) return set();
    const b = pressed.getBoundingClientRect(), x = b.left + b.width / 2, y = b.top + b.height / 2, r = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    document.startViewTransition(set).ready.then(() => root.animate({ clipPath: [`circle(0 at ${x}px ${y}px)`, `circle(${r}px at ${x}px ${y}px)`] },
      { duration: 620, easing: 'cubic-bezier(0.22, 1, 0.36, 1)', pseudoElement: '::view-transition-new(root)' }), () => {}); // skipped by a newer one
  },
  cell(first, next) {
    const box = $('#dots');
    if (!box || box.childElementCount > 140) return;
    // Nothing is drawn while the stream is scrolled out of view. Asked once per batch: it forces a layout.
    if (!(streaming ??= box.ownerSVGElement.getBoundingClientRect().bottom > 0)) return;
    const [cls, ms, delay, ...d] = first.split(' ');
    move(box, cls, d.join(' '), +ms, +delay, c => {
      if (next[0] !== '!') { c.remove(); const [cls, ms, ...d] = next.split(' '); return move(box, cls, d.join(' '), +ms, 0, c => c.remove()); }
      c.animate([{ transform: 'scale(1)', opacity: 1 }, { transform: 'scale(0.45, 4.2)', opacity: 0 }], { duration: 420, fill: 'forwards' }).onfinish = () => c.remove();
      document.getElementById(next.slice(1))?.animate([{ filter: 'brightness(1.6)' }, { filter: 'none' }], { duration: 380 });
    });
  },
  toast(html, ttl) {
    const el = Object.assign(document.createElement('div'), { className: 'toast', innerHTML: html });
    let t;
    const wait = () => clearTimeout(t), go = () => { wait(); t = setTimeout(() => { el.classList.add('gone'); setTimeout(() => el.remove(), 260); }, +ttl); };
    $('#toasts').append(el);
    go();
    el.onpointerenter = el.onfocusin = wait;
    el.onpointerleave = el.onfocusout = go;
  },
  focus(sel) { later.push(() => $(sel)?.focus({ preventScroll: true })); },
  val(sel, value) { later.push(() => { const el = $(sel); if (el) el.value = value; }); },
  tip(sel) { later.push(() => { const el = sel && $(sel); if (el) el.scrollIntoView({ block: 'nearest' }); pressed = el || pressed; tip(el); }); },
  hash(value) { location.hash = value; },
  go(url) { if (new URL(url, location).origin !== location.origin) location.href = url; },
  title(text) { document.title = text; },
  scroll(y) { later.push(() => scrollTo(0, +y)); },
};

// The names in the stream are small for a finger: a touch just above or below one counts too.
function pick(e) {
  if (!finger || !e.target.closest('.stream-svg')) return e.target.closest('[data-act]');
  for (const d of [0, -10, 10, -20, 20]) { const el = document.elementFromPoint(e.clientX, e.clientY + d)?.closest('.stream-svg [data-act]'); if (el) return el; }
}

addEventListener('click', e => {
  if (e.target.closest('.skip')) { e.preventDefault(); return $('#main').focus(); }
  if (finger) tip(e.target.closest('[data-tip]'), e.clientX, e.clientY);
  const el = pick(e);
  if (!el) { if ($('#layer .pop') && (!e.target.closest('.pop') || e.target.closest('.pop a'))) send('click', 'outside'); return; }
  if (el.matches('select, input')) return;
  if (!el.closest('.pop')) pressed = el;
  send('click', el.dataset.act, el.dataset.arg || '');
  el.closest('.toast')?.remove();
});
addEventListener('change', e => {
  const el = e.target;
  if (el.matches('input:not([type=search]), select')) send('change', el.dataset.set || el.dataset.act || el.id, el.type === 'checkbox' ? (el.checked ? '1' : '0') : el.value);
});
addEventListener('input', e => { if (e.target.id === 'fq' || e.target.id === 'toml') send('input', e.target.id, e.target.value); });
addEventListener('submit', e => {
  e.preventDefault();
  send('submit', e.target.dataset.add || 'login', [...e.target.querySelectorAll('input')].map(i => i.value).join('\n'));
});
addEventListener('keydown', e => {
  const t = e.target, menu = t.closest?.('.menu'), arrow = /^Arrow/.test(e.key);
  if (e.key === 'Escape') { tip(); return send('key', 'Escape'); }
  if (/^(Enter| )$/.test(e.key) && t.matches?.('g[data-act]')) { e.preventDefault(); return t.dispatchEvent(new MouseEvent('click', { bubbles: true })); }
  if (menu && /^Arrow(Up|Down)$/.test(e.key)) {
    e.preventDefault();
    const all = [...menu.querySelectorAll('button, a')];
    return all[(all.indexOf(t) + (e.key === 'ArrowDown' ? 1 : all.length - 1)) % all.length].focus();
  }
  if (arrow && t.closest?.('[role=tablist]')) { e.preventDefault(); return send('key', e.key, 'tab'); }
  if ((arrow || e.key === 'Enter') && t.closest?.('.cachemap')) { e.preventDefault(); send('key', e.key, 'cachemap'); }
});
addEventListener('pointermove', e => { if (e.pointerType !== 'touch') tip(e.target.closest?.('[data-tip]'), e.clientX, e.clientY); });
// Safari's click does not say that it came from a finger, so it is kept from here.
addEventListener('pointerdown', e => { finger = e.pointerType === 'touch'; if (finger && e.target.closest('[data-hold], [data-flip]')) touched = Date.now(); }, true);
addEventListener('focusin', e => { const t = e.target.closest?.('g[data-tip]'); if (t) tip(t); });
addEventListener('focusout', e => { const p = $('#layer .pop'); if (p?.contains(e.target) && e.relatedTarget && !p.contains(e.relatedTarget)) send('click', 'outside'); });
addEventListener('scroll', e => {
  const m = e.target.dataset?.mirror;
  if (m) { const pre = document.getElementById(m); pre.scrollTop = e.target.scrollTop; pre.scrollLeft = e.target.scrollLeft; }
  else tip();
}, { capture: true, passive: true });
addEventListener('hashchange', () => send('hash', location.hash));
addEventListener('resize', () => { if (narrow !== (narrow = innerWidth <= 720)) send('resize'); });
matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => send('resize'));
document.addEventListener('visibilitychange', () => { if (!document.hidden) send('visible'); });

WebAssembly.instantiateStreaming(fetch('/app.wasm')).then(({ instance }) => {
  wasm = instance.exports;
  wasm.__wasm_call_ctors?.();
  state = wasm.start();
  out = wasm.blood_alloc(SIZE, 1) >>> 0;
  send('start', location.hash, sessionStorage.token || '');
});
