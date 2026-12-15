'use strict';

const logs = { source: 'journal', lines: 300, grep: '', priority: '', follow: false, cache: null };
registerPage({ id: 'logs', title: 'Logs', icon: '📜', order: 80, section: 'Tools', async render(el, first) {
  if (!logs.cache) logs.cache = (await api('/api/logs/sources')).sources;
  const groups = {};
  logs.cache.forEach(s => (groups[s.group] = groups[s.group] || []).push(s));
  const opts = Object.entries(groups).map(([g, l]) => `<optgroup label="${esc(g)}">${l.map(s => `<option value="${esc(s.id)}" ${s.id === logs.source ? 'selected' : ''}>${esc(s.label)}</option>`).join('')}</optgroup>`).join('');
  if (first || !$('#log-out')) {
    el.innerHTML = `<div class="card"><div class="toolbar">
      <select id="log-src" style="min-width:260px">${opts}</select>
      <select id="log-lines">${[100, 300, 1000, 3000].map(n => `<option ${n === logs.lines ? 'selected' : ''}>${n}</option>`).join('')}</select>
      <input id="log-grep" placeholder="Suchen / filtern …" value="${esc(logs.grep)}" style="min-width:200px">
      <select id="log-prio" title="Priority (journal only)"><option value="">all priorities</option><option value="err" ${logs.priority === 'err' ? 'selected' : ''}>errors only</option><option value="warning" ${logs.priority === 'warning' ? 'selected' : ''}>warning and above</option></select>
      <label class="inline"><input type="checkbox" id="log-follow" ${logs.follow ? 'checked' : ''}> live (5 s)</label>
      <button class="btn" id="log-go">Load</button><button class="btn ghost" id="log-dl">⬇ Download</button></div>
      <div id="log-meta" class="muted small" style="margin-bottom:6px"></div><div id="log-out"></div></div>`;
    $('#log-go').onclick = loadLog; $('#log-dl').onclick = dlLog;
    ['log-src', 'log-lines', 'log-prio'].forEach(id => $('#' + id).onchange = loadLog);
    $('#log-grep').onkeydown = e => { if (e.key === 'Enter') loadLog(); };
    $('#log-follow').onchange = e => { logs.follow = e.target.checked; followLog(); };
    loadLog();
  }
} });
let logTimer;
function followLog() { clearTimeout(logTimer); if (logs.follow && S.page?.id === 'logs') logTimer = setTimeout(async () => { await loadLog(true); followLog(); }, 5000); }
async function loadLog(keep) {
  logs.source = $('#log-src').value; logs.lines = +$('#log-lines').value; logs.grep = $('#log-grep').value; logs.priority = $('#log-prio').value;
  const out = $('#log-out'); const atBottom = out.scrollHeight - out.scrollTop - out.clientHeight < 40 || keep !== true;
  try {
    const q = new URLSearchParams({ source: logs.source, lines: logs.lines, grep: logs.grep, priority: logs.priority });
    const r = await api('/api/logs/read?' + q);
    out.innerHTML = logHtml(r.lines); $('#log-meta').textContent = `${r.label} · ${r.lines.length} Zeilen · ${new Date().toLocaleTimeString('en-GB')}`;
    const pre = $('pre', out); pre.style.maxHeight = '70vh'; if (atBottom) pre.scrollTop = pre.scrollHeight;
    out.dataset.raw = r.lines.join('\n');
  } catch (e) { out.innerHTML = `<div class="notice crit">${esc(e.message)}</div>`; }
}
function dlLog() { const b = new Blob([$('#log-out').dataset.raw || ''], { type: 'text/plain' }); const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = logs.source.replace(/[^\w.-]+/g, '_') + '.log'; a.click(); }
window.addEventListener('hashchange', () => { if (!location.hash.startsWith('#/logs')) { logs.follow = false; clearTimeout(logTimer); } });

const cfg = { sel: null, list: null, filter: '' };
registerPage({ id: 'configs', title: 'Konfigurationen', icon: '🛠', order: 81, async render(el, first) {
  if (!isAdmin()) { el.innerHTML = '<div class="notice">Administrators only.</div>'; return; }
  if (!first && $('#cfg-edit')) return;
  cfg.list = (await api('/api/configs')).files;
  const groups = {};
  cfg.list.forEach(f => (groups[f.group] = groups[f.group] || []).push(f));
  el.innerHTML = `<div class="split"><div class="card filelist"><input id="cfg-q" placeholder="Find a file..." style="width:100%;margin-bottom:6px" value="${esc(cfg.filter)}">${Object.entries(groups).map(([g, l]) => `<div class="grp">${esc(g)}</div>${l.map(f => `<a href="#" data-act="cfg-open" data-id="${esc(f.id)}" class="${f.id === cfg.sel ? 'active' : ''}">${esc(f.label)}${f.readonly ? ' 🔒' : ''}</a>`).join('')}`).join('')}</div><div id="cfg-pane"><div class="card empty">Select a file on the left. Changes are backed up and validated before saving and rolled back automatically on errors.</div></div></div>`;
  $('#cfg-q').oninput = e => { cfg.filter = e.target.value.toLowerCase(); $$('.filelist a').forEach(a => a.style.display = !cfg.filter || a.textContent.toLowerCase().includes(cfg.filter) ? '' : 'none'); };
  if (cfg.sel) openCfg(cfg.sel);
} });
A['cfg-open'] = d => { cfg.sel = d.id; $$('.filelist a').forEach(a => a.classList.toggle('active', a.dataset.id === d.id)); openCfg(d.id); };
async function openCfg(id) {
  const pane = $('#cfg-pane'); pane.innerHTML = '<div class="card empty">Loading...</div>';
  try {
    const c = await api('/api/configs/' + encodeURIComponent(id)); cfg.cur = c;
    pane.innerHTML = `<div class="card" id="cfg-edit"><div class="toolbar"><h3 style="margin:0">${esc(c.label)}</h3><span class="mono muted small">${esc(c.path)}</span><div class="grow"></div>${c.readonly ? badge('info', 'read only') : ''}</div>
      ${c.note ? `<div class="notice small">${esc(c.note)}</div>` : ''}
      <textarea class="editor" id="cfg-text" spellcheck="false" ${c.readonly ? 'readonly' : ''}>${esc(c.content)}</textarea>
      <div class="toolbar" style="margin-top:10px">${c.readonly ? '' : `${btn('cfg-save', 'Save',  {}, 'primary')}${c.can_apply ? '<label class="inline"><input type="checkbox" id="cfg-apply" checked> reload / apply afterwards</label>' : ''}`}
        <div class="grow"></div>${c.backups.length ? `<select id="cfg-bk"><option value="">View backup...</option>${c.backups.map(b => `<option value="${esc(b.name)}">${esc(b.name.replace('.bak', ''))} (${bytes(b.size)})</option>`).join('')}</select>` : '<span class="muted small">no backups yet</span>'}</div></div>`;
    const bk = $('#cfg-bk'); if (bk) bk.onchange = async () => { if (!bk.value) return; const r = await api(`/api/configs/${encodeURIComponent(id)}/backup/${bk.value}`); if (await confirmBox('Load this backup into the editor? (Nothing is saved until you press "Save".)')) $('#cfg-text').value = r.content; bk.value = ''; };
  } catch (e) { pane.innerHTML = `<div class="notice crit">${esc(e.message)}</div>`; }
}
A['cfg-save'] = async () => {
  const c = cfg.cur, apply = $('#cfg-apply') ? $('#cfg-apply').checked : false;
  if (!await confirmBox(`<b>${esc(c.label)}</b> save${apply ? ' and apply' : ''}? A backup is created automatically; if validation fails the change is rolled back.`, { ok: 'Save' })) return;
  try { const r = await put('/api/configs/' + encodeURIComponent(c.id), { content: $('#cfg-text').value, apply, mtime: c.mtime }); showText('Saved',  r.message, false); openCfg(c.id); }
  catch (e) { showText('Not saved',  e.message, false); }
};

registerPage({ id: 'audit', title: 'Protokoll & Jobs', icon: '🧾', order: 82, auto: 30, async render(el) {
  if (!isAdmin()) { el.innerHTML = '<div class="notice">Administrators only.</div>'; return; }
  const [a, j, e] = await Promise.all([api('/api/dashboard/audit?limit=150'), api('/api/jobs'), api('/api/dashboard/events?limit=60')]);
  el.innerHTML = `<div class="grid g2"><div class="card"><h3>Background jobs</h3>${table([{ h: 'Job', f: x => esc(x.title) }, { h: 'Status', f: x => badge(x.state === 'done' ? 'ok' : x.state === 'running' ? 'info' : 'crit', x.state) }, { h: 'Start', f: x => dt(x.started) }, { h: '', f: x => btn('job-view', 'Output',  { id: x.id, t: x.title }) }], j.jobs, { empty: 'No jobs started yet' })}</div>
  <div class="card"><h3>Status changes</h3>${table([{ h: 'Time', f: x => dt(x.ts) }, { h: 'Check', f: x => esc(x.name) }, { h: 'Change', f: x => `${badge(x.old === 'ok' ? 'ok' : x.old, x.old)} → ${badge(x.new, x.new)}` }, { h: 'Message', cls: 'wrap muted small', f: x => esc(x.message) }], e.events)}</div></div>
  <div class="card"><h3>Audit log (all actions and logins)</h3>${table([{ h: 'Time', f: x => dt(x.ts) }, { h: 'User', f: x => esc(x.user) }, { h: 'IP', cls: 'mono', f: x => esc(x.ip) }, { h: 'Action', f: x => esc(x.action) }, { h: 'Details', cls: 'wrap mono small', f: x => esc(x.detail) }, { h: '', f: x => x.ok ? '' : badge('crit', 'failed') }], a.entries)}</div>`;
} });
A['job-view'] = async d => { const j = await api('/api/jobs/' + d.id); showText(d.t + ' – ' + j.state, j.output.join('\n') || '(no output)'); };
