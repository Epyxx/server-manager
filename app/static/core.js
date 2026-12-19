'use strict';
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const A = {};
const PAGES = [];
const S = { user: null, csrf: null, health: null, page: null, timer: null };
const registerPage = p => PAGES.push(p);

async function api(url, opts = {}) {
  const o = { method: opts.method || 'GET', headers: {}, credentials: 'same-origin' };
  if (opts.body !== undefined) { o.body = JSON.stringify(opts.body); o.headers['Content-Type'] = 'application/json'; }
  if (S.csrf) o.headers['X-CSRF-Token'] = S.csrf;
  const r = await fetch(url, o);
  let j = null;
  try { j = await r.json(); } catch (e) {  }
  if (r.status === 401 && !url.includes('/auth/')) { showLogin(); throw new Error('Session expired'); }
  if (!r.ok) throw Object.assign(new Error((j && (j.error || j.message || j.output)) || `HTTP ${r.status}`), { data: j });
  return j;
}
const post = (u, b = {}) => api(u, { method: 'POST', body: b });
const put = (u, b = {}) => api(u, { method: 'PUT', body: b });
const del = (u, b) => api(u, { method: 'DELETE', body: b });

const bytes = n => { if (n == null) return '–'; const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']; let i = 0; n = +n; while (Math.abs(n) >= 1024 && i < 5) { n /= 1024; i++; } return (i ? n.toFixed(n >= 100 ? 0 : 1) : n.toFixed(0)) + ' ' + u[i]; };
const rate = n => bytes(n) + '/s';
const dt = ts => ts ? new Date(ts * 1000).toLocaleString(LTAG, { dateStyle: 'short', timeStyle: 'short' }) : '–';
const dday = ts => ts ? new Date(ts * 1000).toLocaleDateString(LTAG) : '–';
const dur = s => { s = Math.floor(s); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return (d ? d + 'd ' : '') + (d || h ? h + 'h ' : '') + m + 'm'; };
const ago = ts => ts ? t('{} ago').replace('{}', () => dur(Date.now() / 1000 - ts)) : '–';
const pct = n => (n == null ? '–' : (+n).toFixed(n < 10 ? 1 : 0) + '%');
const LBL = { ok: 'OK', warn: 'Warning', crit: 'Critical', info: 'Info', unknown: 'Unknown' };
const dot = s => `<span class="dot ${esc(s)}"></span>`;
const badge = (s, t) => `<span class="badge ${esc(s)}">${esc(t ?? LBL[s] ?? s)}</span>`;
const bar = (p, warn = 85, crit = 95) => `<div class="bar ${p >= crit ? 'crit' : p >= warn ? 'warn' : ''}"><i style="width:${Math.min(100, Math.max(0, p || 0))}%"></i></div>`;
const kv = o => `<dl class="kv">${Object.entries(o).filter(([, v]) => v != null && v !== '').map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
const btn = (act, label, data = {}, cls = '') => `<button class="btn small ${cls}" data-act="${act}" ${Object.entries(data).map(([k, v]) => `data-${k}="${esc(v)}"`).join(' ')}>${label}</button>`;
const empty = t => `<div class="empty">${esc(t)}</div>`;

function table(cols, rows, opts = {}) {
  if (!rows.length) return empty(opts.empty || 'No entries');
  return `<div class="tbl-wrap"><table><thead><tr>${cols.map(c => `<th class="${c.cls || ''}">${c.h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${cols.map(c => `<td class="${c.cls || ''}">${c.f(r)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}
function tabs(names, active, act = 'tab') {
  return `<div class="tabs">${Object.entries(names).map(([k, v]) => `<button class="${k === active ? 'active' : ''}" data-act="${act}" data-tab="${k}">${v}</button>`).join('')}</div>`;
}
function logHtml(lines) {
  if (!lines || !lines.length) return '<pre class="log"><span class="l-dim">(no entries)</span></pre>';
  return '<pre class="log">' + lines.map(l => {
    const e = esc(l); const x = l.toLowerCase();
    if (/\b(error|fatal|crit|failed|denied|exception|refused)\b/.test(x)) return `<span class="l-err">${e}</span>`;
    if (/\b(warn|warning|timeout|deferred|invalid)\b/.test(x)) return `<span class="l-warn">${e}</span>`;
    if (/\b(debug|trace)\b/.test(x)) return `<span class="l-dim">${e}</span>`;
    return e;
  }).join('\n') + '</pre>';
}
function spark(points, keys, { max = null, fmt = pct, colors = ['s', 's2'] } = {}) {
  if (!points || points.length < 2) return '<div class="muted small">Not enough data yet...</div>';
  const W = 400, H = 60, n = points.length;
  const m = max ?? Math.max(1e-9, ...points.flatMap(p => keys.map(k => p[k] || 0)));
  const path = k => points.map((p, i) => `${i ? 'L' : 'M'}${(i / (n - 1) * W).toFixed(1)},${(H - 3 - (p[k] || 0) / m * (H - 6)).toFixed(1)}`).join('');
  const last = points[n - 1];
  return `<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><path class="a" d="${path(keys[0])}L${W},${H}L0,${H}Z"/>${keys.map((k, i) => `<path class="${colors[i] || 's'}" d="${path(k)}" vector-effect="non-scaling-stroke"/>`).join('')}</svg>
  <div class="chart-legend">${keys.map(k => `<span>${esc(k)}: ${fmt(last[k] || 0)}</span>`).join('')}<span>Max: ${fmt(m)}</span></div>`;
}

function toast(msg, type = '') {
  const t = document.createElement('div'); t.className = 'toast ' + type; t.textContent = msg;
  $('#toasts').appendChild(t); setTimeout(() => t.remove(), type === 'err' ? 9000 : 4500);
}
const fail = e => toast(e.message || String(e), 'err');
function modal({ title, body, buttons = [], wide = false, onclose }) {
  const root = $('#modal-root'); const ov = document.createElement('div'); ov.className = 'overlay';
  ov.innerHTML = `<div class="modal ${wide ? 'wide' : ''}" role="dialog"><h3>${title}</h3><div class="mbody">${body}</div><div class="foot"></div></div>`;
  const close = () => { ov.remove(); onclose && onclose(); };
  const foot = $('.foot', ov);
  buttons.forEach(b => { const e = document.createElement('button'); e.className = 'btn ' + (b.cls || ''); e.textContent = b.label; e.onclick = async () => { if (b.onclick) { const r = await b.onclick(ov, close); if (r === false) return; } if (!b.keep) close(); }; foot.appendChild(e); });
  ov.addEventListener('mousedown', e => { if (e.target === ov) close(); });
  root.appendChild(ov);
  const f = $('input,select,textarea', ov); f && f.focus();
  return { el: ov, close, body: $('.mbody', ov) };
}
const confirmBox = (msg, { danger = false, ok = 'Confirm', title = 'Please confirm' } = {}) => new Promise(res => {
  modal({ title: esc(title), body: `<p>${msg}</p>`, onclose: () => res(false), buttons: [{ label: 'Cancel' }, { label: ok, cls: danger ? 'danger' : 'primary', onclick: () => res(true) }] });
});
function formBox(title, fields, okLabel = 'Save') {
  return new Promise(res => {
    const html = fields.map(f => {
      if (f.type === 'select') return `<label>${f.label}<select name="${f.name}">${f.options.map(o => `<option value="${esc(o.v ?? o)}" ${(o.v ?? o) == f.value ? 'selected' : ''}>${esc(o.t ?? o)}</option>`).join('')}</select></label>`;
      if (f.type === 'checkbox') return `<label class="inline"><input type="checkbox" name="${f.name}" ${f.value ? 'checked' : ''}> ${f.label}</label><br>`;
      if (f.type === 'textarea') return `<label>${f.label}<textarea name="${f.name}" rows="${f.rows || 4}" placeholder="${esc(f.placeholder || '')}">${esc(f.value || '')}</textarea></label>`;
      return `<label>${f.label}<input name="${f.name}" type="${f.type || 'text'}" value="${esc(f.value || '')}" placeholder="${esc(f.placeholder || '')}" ${f.autocomplete ? `autocomplete="${f.autocomplete}"` : 'autocomplete="off"'}></label>`;
    }).join('');
    modal({ title: esc(title), body: `<form>${html}</form>`, onclose: () => res(null), buttons: [{ label: 'Cancel' }, { label: okLabel, cls: 'primary', onclick: ov => {
      const o = {}; $$('[name]', ov).forEach(i => o[i.name] = i.type === 'checkbox' ? i.checked : i.value); res(o);
    } }] });
  });
}
async function runJob(jid, title) {
  let since = 0, done = false;
  const m = modal({ title: esc(title), wide: true, body: '<div id="jstate" class="muted">running...</div><pre class="log" id="jout" style="margin-top:8px;min-height:160px"></pre>', buttons: [{ label: 'Close' }], onclose: () => { done = true; } });
  const out = $('#jout', m.el), st = $('#jstate', m.el);
  while (!done) {
    try {
      const j = await api(`/api/jobs/${jid}?since=${since}`);
      if (j.output.length) { out.textContent += (out.textContent ? '\n' : '') + j.output.join('\n'); out.scrollTop = out.scrollHeight; since = j.total_lines; }
      if (j.state !== 'running') { st.innerHTML = j.state === 'done' ? badge('ok', 'Finished successfully') : badge('crit', `Failed (exit ${j.rc})`); break; }
    } catch (e) { st.textContent = e.message; break; }
    await new Promise(r => setTimeout(r, 1000));
  }
  refreshPage();
}
const showText = (title, text, wide = true) => modal({ title: esc(title), wide, body: `<pre class="log">${esc(text)}</pre>`, buttons: [{ label: 'Close' }] });
async function act(fn, okMsg) { try { const r = await fn(); if (okMsg) toast(typeof okMsg === 'function' ? okMsg(r) : okMsg, 'ok'); return r; } catch (e) { fail(e); } }

const GROUP_OF = { dashboard: [], system: ['System', 'Storage'], services: ['Services'], web: ['Apache', 'Websites', 'Certificates'], nginx: ['Nginx', 'Websites'], mail: ['Mail', 'Mail-DNS'], docker: ['Docker'], firewall: ['Firewall'], minecraft: ['Minecraft'], media: ['Media'] };
function worst(list) { const o = { ok: 0, info: 0, unknown: 1, warn: 2, crit: 3 }; return list.reduce((a, s) => o[s] > o[a] ? s : a, 'ok'); }
function buildNav() {
  let last = null, h = '';
  PAGES.sort((a, b) => a.order - b.order).forEach(p => {
    if (p.section && p.section !== last) { h += `<div class="nav-sep">${esc(p.section)}</div>`; last = p.section; }
    h += `<a href="#/${p.id}" data-page="${p.id}"><span class="ico">${p.icon}</span>${esc(p.title)}<span class="dot unknown" id="nd-${p.id}"></span></a>`;
  });
  $('#nav').innerHTML = h;
}
function updateStatus(h) {
  S.health = h;
  const pill = $('#global-pill'); pill.className = 'pill ' + h.status;
  pill.textContent = h.status === 'ok' ? '● All stable' : h.status === 'warn' ? `● ${h.summary.warn} warning(s)` : `● ${h.summary.crit} critical`;
  PAGES.forEach(p => { const e = $('#nd-' + p.id); if (!e) return; const gs = (GROUP_OF[p.id] || []); const st = gs.length ? worst(h.groups.filter(g => gs.includes(g.name)).map(g => g.status)) : h.status; e.className = 'dot ' + (gs.length || p.id === 'dashboard' ? st : 'unknown'); });
}
async function pollHealth() { try { updateStatus((await api('/api/dashboard')).health); } catch (e) {  } }
async function route() {
  const id = (location.hash.replace(/^#\//, '') || 'dashboard').split('/')[0];
  const p = PAGES.find(x => x.id === id) || PAGES[0];
  S.page = p; clearTimeout(S.timer);
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.page === p.id));
  $('#page-title').textContent = p.title; document.title = t(p.title) + ' - Server Manager';
  $('#sidebar').classList.remove('open');
  await renderPage(true);
}
async function renderPage(first) {
  const p = S.page, v = $('#view');
  if (first) v.innerHTML = '<div class="empty">Loading...</div>';
  const scroll = window.scrollY;
  try { await p.render(v, first); if (!first) window.scrollTo(0, scroll); } catch (e) { if (first || !v.innerHTML) v.innerHTML = `<div class="notice crit">Error: ${esc(e.message)}</div>`; }
  clearTimeout(S.timer);
  const sec = typeof p.auto === 'function' ? p.auto() : p.auto;
  if (sec) S.timer = setTimeout(() => { if (!document.hidden && !$('#modal-root').children.length && !document.activeElement?.matches('input,textarea,select')) renderPage(false); else if (S.page === p) S.timer = setTimeout(() => renderPage(false), 3000); }, sec * 1000);
}
const refreshPage = () => S.page && renderPage(false);

function showLogin(setup) {
  $('#app').classList.add('hidden'); $('#login').classList.remove('hidden');
  $('#setup-hint').textContent = setup ? 'No user exists yet. Run on the server: ./manage.py adduser <name>' : '';
}
async function boot() {
  document.addEventListener('change', e => { const t = e.target.closest('[data-change]'); if (t && A[t.dataset.change]) A[t.dataset.change](t.dataset, t); });
  document.addEventListener('input', e => { const t = e.target.closest('[data-input]'); if (t && window[t.dataset.input]) window[t.dataset.input](); });
  document.addEventListener('click', e => { const b = e.target.closest('[data-act]'); if (b && A[b.dataset.act]) { if (!b.matches('input')) e.preventDefault(); Promise.resolve(A[b.dataset.act](b.dataset, b)).catch(fail); } });
  $('#login-form').addEventListener('submit', async e => {
    e.preventDefault(); const f = e.target; $('#login-error').textContent = '';
    try {
      const j = await post('/api/auth/login', { username: f.username.value, password: f.password.value, totp: f.totp.value });
      S.csrf = j.csrf; S.user = j; startApp();
    } catch (err) { $('#login-error').textContent = err.message; if (err.data && err.data.totp_required) { $('#totp-row').classList.remove('hidden'); f.totp.focus(); } }
  });
  $('#logout').onclick = async () => { await post('/api/auth/logout'); location.reload(); };
  $('#menu-btn').onclick = () => $('#sidebar').classList.toggle('open');
  $('#refresh-btn').onclick = () => { pollHealth(); refreshPage(); };
  window.addEventListener('hashchange', route);
  const me = await api('/api/auth/me');
  if (me.authenticated) { S.csrf = me.csrf; S.user = me; startApp(); } else showLogin(me.setup_needed);
}
async function startApp() {
  $('#login').classList.add('hidden'); $('#app').classList.remove('hidden');
  $('#whoami').textContent = `${S.user.user} (${S.user.role === 'admin' ? 'Admin' : 'Viewer'})`;
  $('#brand-host').textContent = location.hostname;
  try {
    const cfg = await api('/api/settings/'), hidden = cfg.hidden_pages || [];
    S.logDirs = cfg.log_dirs || {};
    showVersionAndWarnings(cfg);
    for (let i = PAGES.length - 1; i >= 0; i--) if (hidden.includes(PAGES[i].id)) PAGES.splice(i, 1);
  } catch (e) {  }
  buildNav(); route(); pollHealth(); setInterval(pollHealth, 30000);
}
function showVersionAndWarnings(cfg) {
  const v = cfg.version || {}, u = v.update || {};
  const ver = $('#ver');
  if (ver) { ver.textContent = v.short ? 'v' + v.short : ''; ver.title = u.text || ''; if (u.state === 'new') { ver.innerHTML = `v${esc(v.short)} <a href="#/settings" style="color:var(--warn)" title="${esc(u.text)}">⬆ Update</a>`; } }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname), bar = $('#http-bar');
  let msg = '';
  if (location.protocol === 'http:' && !loopback) msg = '⚠ Unencrypted connection (HTTP): the password and session can be read by others. Only use the manager over HTTPS (reverse proxy) or an SSH tunnel.';
  else if (location.protocol === 'https:' && cfg.secure_cookies === false) msg = 'Note: "Cookies over HTTPS only" is off. Turn it on under Settings → Paths &amp; values → General.';
  if (bar && msg) { bar.innerHTML = msg; bar.classList.remove('hidden'); }
}
const isAdmin = () => S.user && S.user.role === 'admin';

async function smokeTest(opts = {}) {
  const errors = [], report = [];
  let cur = '';
  const onErr = e => errors.push(`${cur}: ${e.message || e.reason?.message || e.reason || e}`);
  window.addEventListener('error', onErr); window.addEventListener('unhandledrejection', onErr);
  const origErr = console.error; console.error = (...a) => { errors.push(`${cur}: console.error ${a.map(String).join(' ').slice(0, 160)}`); origErr(...a); };
  const check = async label => {
    cur = label;
    const v = $('#view'); const bad = [];
    const loading = () => [...new Set(['Loading...', t('Loading...')])].includes(v.innerText.trim());
    for (let i = 0; i < 100 && loading(); i++) await new Promise(r => setTimeout(r, 100));
    const err = v.querySelector('.notice.crit');
    if (err && ['Error:', t('Error:')].some(p => err.innerText.trim().startsWith(p))) bad.push(err.innerText.trim().slice(0, 200));
    if (v.innerText.trim().length < 20) bad.push('page is empty');
    if (loading()) bad.push('still loading after 10 s');
    if (/undefined|\[object Object\]|NaN/.test(v.innerText)) bad.push('"undefined/[object Object]/NaN" in the text');
    report.push({ page: label, ok: !bad.length, problems: bad });
  };
  const only = opts.only ? new Set([].concat(opts.only)) : null;
  for (const p of PAGES.slice().sort((a, b) => a.order - b.order)) {
    if (only && !only.has(p.id)) continue;
    location.hash = '#/' + p.id; await new Promise(r => setTimeout(r, 150)); await route();
    await check(p.id);
    const first = $$('#view .tabs button').map(b => b.dataset.tab);
    for (const t of first.slice(1)) {
      const b = [...$$('#view .tabs button')].find(x => x.dataset.tab === t);
      if (!b) continue;
      b.click(); await new Promise(r => setTimeout(r, 300)); await check(`${p.id}/${t}`);
    }
    if (first.length > 1) { const b = $$('#view .tabs button')[0]; b?.click(); await new Promise(r => setTimeout(r, 300)); }
  }
  window.removeEventListener('error', onErr); window.removeEventListener('unhandledrejection', onErr); console.error = origErr;
  const fails = report.filter(r => !r.ok);
  return { pages: report.length, failed: fails.length, problems: fails, jsErrors: errors };
}
window.smokeTest = smokeTest;
