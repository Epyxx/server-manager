
'use strict';
const ngx = { filter: '' };

registerPage({ id: 'nginx', title: 'Nginx', icon: '🌐', order: 31, section: 'Services', auto: 60, async render(el) {
  const o = await api('/api/nginx/overview');
  const info = o.info, ct = o.configtest;
  const rows = o.sites.filter(s => s.name !== '_default_');
  const kinds = { proxy: 'Proxy', static: 'Statisch', php: 'PHP', redirect: 'Weiterleitung', other: '–' };
  const target = s => s.proxies.length ? `<span class="mono">→ ${esc(s.proxies[0].target)}</span>` : s.docroot ? `<span class="mono">${esc(s.docroot)}</span>` : s.redirects.length ? `<span class="mono">⇢ ${esc(s.redirects[0])}</span>` : '';
  const nProb = rows.filter(s => ['crit', 'warn'].includes(s.state)).length;
  const keep = $('#ngx-filter') ? $('#ngx-filter').value : ngx.filter;
  el.innerHTML = `
  <div class="grid g3">
    <div class="card kpi"><div class="l">Server blocks</div><div class="v">${rows.length}</div><div class="s">${rows.filter(s => s.enabled).length} enabled · Nginx ${esc(info.version || '')}</div></div>
    <div class="card kpi"><div class="l">Probleme</div><div class="v" style="color:var(--${nProb ? 'crit' : 'ok'})">${nProb}</div><div class="s">Erreichbarkeit / TLS</div></div>
    <div class="card kpi"><div class="l">Konfigtest</div><div class="v">${ct.ok ? '✔' : '✖'}</div><div class="s">${esc(ct.output.slice(0, 80))}</div></div>
  </div>
  <div class="card"><div class="toolbar">
    <input id="ngx-filter" placeholder="Filter (Domain, Ziel …)" data-input="ngxFilter" style="min-width:240px">
    <div class="grow"></div>
    ${isAdmin() ? `${btn('ngx-test', 'Config test')}${btn('ngx-act', 'Reload', { a: 'reload' })}${btn('ngx-act', 'Restart',  { a: 'restart' }, 'danger')}` : ''}</div>
  ${table([
    { h: 'Domain', f: s => `<b>${esc(s.name)}</b>${s.aliases.length ? `<div class="muted small">${s.aliases.slice(0, 3).map(esc).join(', ')}${s.aliases.length > 3 ? ' …' : ''}</div>` : ''}` },
    { h: 'Status', f: s => `${badge(s.state === 'info' ? 'info' : s.state, s.state === 'ok' ? 'online' : s.state === 'info' ? 'off' : s.state === 'crit' ? 'Error' : 'Warning')}<div class="muted small">${esc(s.message)}</div>` },
    { h: 'Type', f: s => esc(kinds[s.kind]) + (s.unmanaged ? ' <span class="badge info" title="regular file in sites-enabled/conf.d, not a symlink">File</span>' : '') },
    { h: 'Ziel', cls: 'wrap', f: target },
    { h: 'HTTPS', f: s => s.https ? '🔒' : '<span class="muted">–</span>' },
    { h: 'ms', cls: 'num', f: s => s.probe?.ms ?? '–' },
    { h: '', f: s => `<div class="btns">${s.conf_id ? btn('goto-cfg', 'Konfig', { id: s.conf_id }) : ''}${s.error_log ? btn('goto-log', 'Log', { src: 'nginx:' + s.error_log.split('/').pop() }) : ''}${isAdmin() && !s.unmanaged ? btn('ngx-site', s.enabled ? 'Deaktivieren' : 'Aktivieren', { n: s.name, a: s.enabled ? 'disable' : 'enable' }, s.enabled ? '' : 'primary') : ''}</div>` },
  ], rows)}</div>
  <div class="muted small">Read are <span class="mono">sites-available/-enabled</span> and <span class="mono">conf.d</span> (paths: Settings → Paths &amp; values). Request certificates with <code>certbot --nginx</code>.</div>`;
  if ($('#ngx-filter')) { $('#ngx-filter').value = keep; ngxFilter(); }
} });
function ngxFilter() {
  const q = ($('#ngx-filter')?.value || '').toLowerCase(); ngx.filter = q;
  $$('#view tbody tr').forEach(tr => { tr.style.display = !q || tr.textContent.toLowerCase().includes(q) ? '' : 'none'; });
}
window.ngxFilter = ngxFilter;
A['ngx-test'] = async () => { const r = await post('/api/nginx/configtest'); showText('Nginx-Konfigurationstest', r.output); };
A['ngx-act'] = async d => {
  if (!await confirmBox(d.a === 'reload' ? 'Reload the Nginx configuration? (A config test runs first.)' : '<b>Restart Nginx completely?</b> All connections are interrupted briefly.', { danger: d.a === 'restart' })) return;
  try { const r = await post('/api/nginx/' + d.a); toast(r.output, 'ok'); } catch (e) { showText('Failed', e.message); } refreshPage();
};
A['ngx-site'] = async d => {
  if (!await confirmBox(`${d.a === 'disable' ? 'Disable' : 'Enable'} the server block <b>${esc(d.n)}</b>? Nginx is reloaded afterwards.`, { danger: d.a === 'disable' })) return;
  try { await post(`/api/nginx/sites/${encodeURIComponent(d.n)}/${d.a}`); toast('Done', 'ok'); } catch (e) { showText('Failed', e.message); } refreshPage();
};
