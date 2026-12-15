'use strict';
const web = { tab: 'sites', filter: '', logRange: '24h', logHost: null, sbOff: new Set() };

registerPage({ id: 'web', title: 'Web server & certificates', icon: '🌐', order: 30, section: 'Services', auto: 60, async render(el) {
  const tabsHtml = tabs({ sites: 'Websites (vhosts)', certs: 'Certificates', traffic: 'Traffic', logs: 'Log analysis', scan: 'Scanner blocks' }, web.tab, 'web-tab');
  let body = '';
  if (web.tab === 'sites') body = await webSites();
  else if (web.tab === 'certs') body = await webCerts();
  else if (web.tab === 'logs') body = await webLogs();
  else if (web.tab === 'scan') body = await webScan();
  else body = await webTraffic();
  const keepFilter = $('#web-filter') ? $('#web-filter').value : web.filter;
  el.innerHTML = tabsHtml + body;
  if ($('#web-filter')) { $('#web-filter').value = keepFilter; webFilter(); }
} });
A['web-tab'] = d => { web.tab = d.tab; refreshPage(); };

async function webSites() {
  const o = await api('/api/apache/overview');
  const info = o.info, ct = o.configtest;
  const rows = o.sites.filter(s => s.name !== '_default_');
  const kinds = { proxy: 'Proxy', static: 'Static', php: 'PHP', redirect: 'Redirect', other: '–' };
  const target = s => s.proxies.length ? `<span class="mono">→ ${esc(s.proxies[0].target)}</span>` : s.docroot ? `<span class="mono">${esc(s.docroot)}</span>` : s.redirects.length ? `<span class="mono">⇢ ${esc(s.redirects[0])}</span>` : '';
  const nProb = rows.filter(s => ['crit', 'warn'].includes(s.state)).length;
  return `
  <div class="grid g4">
    <div class="card kpi"><div class="l">Vhosts</div><div class="v">${rows.length}</div><div class="s">${rows.filter(s => s.enabled).length} enabled</div></div>
    <div class="card kpi"><div class="l">Problems</div><div class="v" style="color:var(--${nProb ? 'crit' : 'ok'})">${nProb}</div><div class="s">reachability / TLS</div></div>
    <div class="card kpi"><div class="l">Apache ${esc(info.version || '')}</div><div class="v">${info.processes}</div><div class="s">processes · ${bytes(info.memory)} · ${esc(info.mpm || '')}</div></div>
    <div class="card kpi"><div class="l">Config test</div><div class="v">${ct.ok ? '✔' : '✖'}</div><div class="s">${esc(ct.output.slice(0, 60))}</div></div>
  </div>
  <div class="card"><div class="toolbar">
    <input id="web-filter" placeholder="Filter (domain, target...)" data-input="webFilter" style="min-width:240px">
    <div class="grow"></div>
    ${isAdmin() ? `${btn('ap-new', '+ Add vhost', {}, 'primary')}${btn('ap-test', 'Config test')}${btn('ap-act', 'Reload', { a: 'reload' })}${btn('ap-act', 'Restart', { a: 'restart' }, 'danger')}${btn('ap-probe', 'Check again')}` : ''}</div>
  ${table([
    { h: 'Domain', f: s => `<b>${esc(s.name)}</b>${s.aliases.length ? `<div class="muted small">${s.aliases.slice(0, 3).map(esc).join(', ')}${s.aliases.length > 3 ? ' ...' : ''}</div>` : ''}` },
    { h: 'Status', f: s => `${badge(s.state === 'info' ? 'info' : s.state, s.state === 'ok' ? 'online' : s.state === 'info' ? 'off' : s.state === 'crit' ? 'Error' : 'Warning')}<div class="muted small">${esc(s.message)}</div>` },
    { h: 'Type', f: s => esc(kinds[s.kind]) + (s.unmanaged ? ' <span class="badge info" title="regular file in sites-enabled, not a symlink">File</span>' : '') },
    { h: 'Target', cls: 'wrap', f: target },
    { h: 'HTTPS', f: s => s.https ? '🔒' : '<span class="muted">–</span>' },
    { h: 'ms', cls: 'num', f: s => s.probe?.ms ?? '–' },
    { h: '', f: s => `<div class="btns">${btn('ap-stats', 'Stats', { n: s.name })}${s.conf_id ? btn('goto-cfg', 'Config', { id: s.conf_id }) : ''}${s.error_log ? btn('goto-log', 'Log', { src: ((Object.entries(S.logDirs || {}).find(([, d]) => s.error_log.startsWith(d + '/')) || ['apache'])[0]) + ':' + s.error_log.split('/').pop() }) : ''}${isAdmin() && !s.unmanaged ? btn('ap-site', s.enabled ? 'Disable' : 'Enable', { n: s.name, a: s.enabled ? 'disable' : 'enable' }, s.enabled ? '' : 'primary') : ''}</div>` },
  ], rows)}</div>
  <div class="card"><h3>Active Apache modules</h3><div class="mono muted">${info.modules.map(esc).join(' · ')}</div></div>`;
}
function webFilter() {
  const q = ($('#web-filter')?.value || '').toLowerCase(); web.filter = q;
  $$('#view tbody tr').forEach(tr => { tr.style.display = !q || tr.textContent.toLowerCase().includes(q) ? '' : 'none'; });
}
window.webFilter = webFilter;
A['goto-cfg'] = d => { cfg.sel = d.id; location.hash = '#/configs'; };
A['ap-test'] = async () => { const r = await post('/api/apache/configtest'); showText('Apache config test', r.output); };
A['ap-probe'] = async () => { toast('Checking all vhosts...'); await post('/api/apache/probe'); refreshPage(); };
A['ap-act'] = async d => {
  if (!await confirmBox(d.a === 'reload' ? 'Reload the Apache configuration? (A config test runs first.)' : '<b>Restart Apache completely?</b> All connections are interrupted briefly.', { danger: d.a === 'restart' })) return;
  try { const r = await post('/api/apache/' + d.a); toast(r.output, 'ok'); } catch (e) { showText('Failed', e.message); } refreshPage();
};
A['ap-site'] = async d => {
  if (!await confirmBox(`${d.a === 'disable' ? 'Disable' : 'Enable'} the vhost <b>${esc(d.n)}</b>? Apache is reloaded afterwards.`, { danger: d.a === 'disable' })) return;
  try { const r = await post(`/api/apache/sites/${encodeURIComponent(d.n)}/${d.a}`); toast('Done', 'ok'); } catch (e) { showText('Failed', e.message); } refreshPage();
};
A['ap-stats'] = async d => {
  try {
    const s = await api(`/api/apache/sites/${encodeURIComponent(d.n)}/stats`);
    const pts = s.per_hour.map(v => ({ r: v }));
    modal({ title: 'Traffic: ' + esc(d.n), wide: true, buttons: [{ label: 'Close' }], body: `
      <div class="grid g4"><div class="card kpi"><div class="l">Requests 24 h</div><div class="v">${s.requests_24h}</div></div><div class="card kpi"><div class="l">Data volume</div><div class="v">${bytes(s.bytes_24h)}</div></div>
      <div class="card kpi"><div class="l">Status</div><div class="s">${Object.entries(s.status).map(([k, v]) => `${k}: ${v}`).join(' · ') || '–'}</div></div></div>
      <h4>Requests per hour (last 24 h)</h4>${spark(pts, ['r'], { fmt: v => Math.round(v) })}
      <div class="grid g2" style="margin-top:12px"><div><h4>Top paths</h4>${table([{ h: 'Path', cls: 'wrap mono', f: p => esc(p[0]) }, { h: '#', cls: 'num', f: p => p[1] }], s.top_paths)}</div>
      <div><h4>Top IPs</h4>${table([{ h: 'IP', cls: 'mono', f: p => esc(p[0]) }, { h: '#', cls: 'num', f: p => p[1] }], s.top_ips)}</div></div>
      <div class="muted small">Based on the last ${s.sample} log lines</div>` });
  } catch (e) { fail(e); }
};
A['ap-new'] = async () => {
  const v = await formBox('Add a new vhost', [
    { name: 'domain', label: 'Domain / subdomain', placeholder: 'sub.example.com' },
    { name: 'aliases', label: 'Aliases (comma-separated, optional)', placeholder: 'www.example.com' },
    { name: 'kind', label: 'Type', type: 'select', options: [{ v: 'static', t: 'Static website / PHP (DocumentRoot)' }, { v: 'proxy', t: 'Reverse proxy (e.g. Docker service)' }] },
    { name: 'docroot', label: 'DocumentRoot (static type only)', placeholder: '/var/www/example.com/httpdocs' },
    { name: 'target', label: 'Proxy target (proxy type only)', placeholder: 'http://127.0.0.1:3000/' },
    { name: 'websocket', label: 'WebSocket forwarding', type: 'checkbox' },
  ], 'Add');
  if (!v) return;
  try {
    const r = await post('/api/apache/sites', { domain: v.domain, aliases: v.aliases.split(',').map(x => x.trim()).filter(Boolean), kind: v.kind, docroot: v.docroot, target: v.target, websocket: v.websocket });
    const dnsMsg = r.dns.resolves ? (r.dns.matches ? 'DNS points to this server ✔' : 'DNS resolves to ' + r.dns.ips.join(', ') + ', which is not this server (Cloudflare/proxy?)') : 'The DNS record for the domain is still missing!';
    modal({ title: 'Vhost added', body: `<p>${esc(r.output)}</p><div class="notice ${r.dns.matches ? 'ok' : 'warn'}">${esc(dnsMsg)}</div>`, buttons: [{ label: 'Later' }, { label: 'Request certificate now', cls: 'primary', onclick: () => certIssue([v.domain, ...v.aliases.split(',').map(x => x.trim()).filter(Boolean)]) }] });
  } catch (e) { showText('Failed', e.message); }
  refreshPage();
};

async function webCerts() {
  const c = await api('/api/certs');
  const ti = c.timer;
  const warn = c.thresholds.warn, crit = c.thresholds.crit;
  const st = d => d <= crit ? 'crit' : d <= warn ? 'warn' : 'ok';
  const prob = c.mapping.filter(m => !m.cert || m.stale || m.tls_error || m.missing.length);
  return `
  <div class="grid g3">
    <div class="card kpi"><div class="l">Certificates</div><div class="v">${c.certs.length}</div><div class="s">next expiry in ${c.certs[0] ? c.certs[0].days_left : '–'} days</div></div>
    <div class="card kpi"><div class="l">Automatic renewal</div><div class="v">${ti.timer_active ? '✔ active' : '✖ inactive'}</div><div class="s">next run: ${esc(ti.next || '–')}<br>last run: ${esc((ti.last_finished || '').replace(/ CET| CEST/, ''))} (${esc(ti.last_result || '?')})</div></div>
    <div class="card"><h4>Actions</h4>${isAdmin() ? `<div class="btns">${btn('cert-renew', 'Test run (dry run)', { dry: '1' })}${btn('cert-renew', 'Renew all that are due', {}, 'primary')}${btn('cert-issue', '+ New certificate')}${btn('cert-rescan', 'Rescan')}</div>` : ''}<p class="muted small">Renewal runs through Certbot (Apache plugin). Certificates are renewed automatically 30 days before they expire.</p></div>
  </div>
  ${prob.length ? `<div class="notice warn"><b>HTTPS issues:</b><ul style="margin:6px 0 0 18px;padding:0">${prob.map(m => `<li><b>${esc(m.site)}</b>: ${!m.cert ? 'no matching Let\'s Encrypt certificate' : ''}${m.stale ? ' Apache serves an outdated certificate (reload needed)' : ''}${m.tls_error ? ' TLS error: ' + esc(m.tls_error) : ''}${m.missing.length && m.cert ? ' not covered: ' + m.missing.map(esc).join(', ') : ''}</li>`).join('')}</ul></div>` : ''}
  <div class="card"><h3>Let's Encrypt certificates</h3>${table([
    { h: 'Name', f: x => `<b>${esc(x.name)}</b>` },
    { h: 'Domains', cls: 'wrap', f: x => (x.domains || []).map(esc).join(', ') },
    { h: 'Expires', f: x => x.error ? esc(x.error) : `${dday(x.expires)} <span class="muted">(${x.days_left} days)</span>` },
    { h: 'Time left', f: x => x.error ? '' : `<div style="min-width:100px">${bar(100 - Math.min(100, x.days_left / 90 * 100), 100 - warn / 90 * 100, 100 - crit / 90 * 100)}</div>` },
    { h: '', f: x => x.error ? '' : badge(st(x.days_left), x.days_left + ' d') },
    { h: 'Method', f: x => esc(x.renewal?.authenticator || '') + (x.renewal?.key_type ? ' · ' + esc(x.renewal.key_type) : '') },
    { h: '', f: x => isAdmin() ? `<div class="btns">${btn('cert-renew', 'Renew', { n: x.name, force: '1' })}</div>` : '' },
  ], c.certs)}</div>
  <div class="card"><h3>Vhost → certificate mapping</h3>${table([
    { h: 'Vhost', f: m => `<b>${esc(m.site)}</b>` }, { h: 'Certificate', f: m => m.cert ? esc(m.cert) : badge('crit', 'none') },
    { h: 'Served until', f: m => m.served_expires ? dday(m.served_expires) : '–' },
    { h: 'State', f: m => m.tls_error ? badge('crit', m.tls_error) : m.stale ? badge('warn', 'Reload needed') : m.cert ? badge('ok') : '' },
  ], c.mapping)}</div>`;
}
A['cert-rescan'] = async () => { await post('/api/certs/rescan'); refreshPage(); };
A['cert-renew'] = async d => {
  const ask = d.dry ? 'Start a test run of the renewal? (changes nothing)' : d.n ? `<b>Force</b> the renewal of the certificate <b>${esc(d.n)}</b> now? Let's Encrypt limits how many are allowed per week.` : 'Renew all certificates that are due now?';
  if (!await confirmBox(ask)) return;
  const r = await post('/api/certs/renew', { dry_run: !!d.dry, name: d.n || undefined, force: !!d.force });
  runJob(r.job, d.dry ? 'Renewal (test run)' : 'Renew certificates');
};
async function certIssue(prefill) {
  const v = await formBox('Request a new certificate', [{ name: 'domains', label: 'Domains (comma-separated)', value: (prefill || []).join(', '), placeholder: 'sub.example.com, www.example.com' }, { name: 'dry', label: 'Test run only (dry run)', type: 'checkbox' }], 'Request');
  if (!v) return;
  const r = await post('/api/certs/issue', { domains: v.domains.split(',').map(x => x.trim()).filter(Boolean), dry_run: v.dry });
  runJob(r.job, 'Request certificate');
}
A['cert-issue'] = () => certIssue([]);

async function webTraffic() {
  const t = (await api('/api/apache/traffic')).traffic;
  const max = Math.max(1, ...t.map(x => x.requests));
  return `<div class="card"><h3>Requests in the last 24 h per website</h3><div class="muted small" style="margin-bottom:8px">Based on the last 3000 lines of each access log.</div>${table([
    { h: 'Website', f: x => `<b>${esc(x.name)}</b>` },
    { h: 'Requests', cls: 'num', f: x => x.requests.toLocaleString('en-GB') + (x.sample_full && x.requests >= 2900 ? '+' : '') },
    { h: '', f: x => `<div style="min-width:140px">${bar(x.requests / max * 100, 101, 101)}</div>` },
    { h: '4xx', cls: 'num', f: x => x.client_errors }, { h: '5xx', cls: 'num', f: x => x.errors ? `<b style="color:var(--crit)">${x.errors}</b>` : 0 },
    { h: 'Data', cls: 'num', f: x => bytes(x.bytes) },
  ], t)}</div>`;
}

const WL_CODES = { 200: 'OK', 201: 'Created', 204: 'No content', 206: 'Partial content', 301: 'Moved permanently', 302: 'Found', 304: 'Not modified', 400: 'Bad request', 401: 'Login required', 403: 'Forbidden', 404: 'Not found', 405: 'Method not allowed', 408: 'Timeout', 429: 'Too many requests', 499: 'Client closed request', 500: 'Server error', 502: 'Bad gateway', 503: 'Unavailable', 504: 'Gateway timeout' };
const wlFlag = (code, name) => { if (!code) return '<span class="flag" title="Country unknown (private or not in the database)" style="opacity:.45">🌐</span>'; return `<span class="flag" title="${esc(name || code)}">${[...code.toUpperCase()].map(c => String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65)).join('')}</span>`; };
const wlNum = n => (n || 0).toLocaleString('en-GB');
const wlMs = ms => ms == null ? '–' : ms >= 1e9 ? '> 60 s' : ms >= 1000 ? '< ' + (ms / 1000).toLocaleString('en-GB') + ' s' : '< ' + ms + ' ms';
const wlAvg = ms => ms == null ? '–' : ms >= 1000 ? (ms / 1000).toLocaleString('en-GB', { maximumFractionDigits: 1 }) + ' s' : ms + ' ms';
const wlPct = (n, d) => d ? (n / d * 100).toLocaleString('en-GB', { maximumFractionDigits: n / d < 0.1 ? 2 : 1 }) + ' %' : '–';
const wlHour = t => new Date(t * 1000).toLocaleString('en-GB', { weekday: 'short', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
const wlLevel = l => badge({ error: 'crit', warn: 'warn', notice: 'info' }[l] || 'info', { error: 'Error', warn: 'Warning', notice: 'Notice' }[l] || l);
function wlBars(series) {
  const max = Math.max(1, ...series.map(x => x.n));
  const bars = series.map(x => `<i class="${x.s5 ? 'err' : x.n ? '' : 'e0'}" style="height:${Math.max(x.n ? 3 : 1, x.n / max * 100)}%" title="${esc(wlHour(x.t))}: ${wlNum(x.n)} requests${x.s4 ? ', ' + wlNum(x.s4) + '× 4xx' : ''}${x.s5 ? ', ' + wlNum(x.s5) + '× 5xx' : ''}${x.e ? ', ' + wlNum(x.e) + ' error log entries' : ''}"></i>`).join('');
  return `<div class="hbars">${bars}</div><div class="hbars-x"><span>${esc(wlHour(series[0].t))}</span><span>Peak: ${wlNum(max)} requests/hour</span><span>${esc(wlHour(series[series.length - 1].t))}</span></div>`;
}
const wlRangeBar = () => `<div class="toolbar" style="margin-bottom:10px">${[['24h', 'Last 24 hours'], ['7d', 'Last 7 days']].map(([k, l]) => btn('wl-range', l, { r: k }, web.logRange === k ? 'primary' : '')).join(' ')}<div class="grow"></div><span class="muted small">Internal checks (loopback, Server Manager) are hidden. Times are local, grouped by hour. Response times are only recorded once the log format includes them.</span></div>`;
A['wl-range'] = d => { web.logRange = d.r; refreshPage(); };
A['wl-host'] = d => { web.logHost = d.h || null; refreshPage(); };

async function webLogs() {
  return web.logHost ? webLogDetail() : webLogOverview();
}

async function webLogOverview() {
  const o = await api('/api/weblogs/overview?range=' + web.logRange), t = o.totals;
  const max = Math.max(1, ...o.vhosts.map(v => v.requests));
  const rows = o.vhosts.filter(v => v.requests || v.err_total), idle = o.vhosts.filter(v => !v.requests && !v.err_total);
  return `${wlRangeBar()}
  <div class="grid g4">
    <div class="card kpi"><div class="l">Requests</div><div class="v">${wlNum(t.requests)}</div><div class="s">${t.vhosts} vhosts with traffic · ${bytes(t.bytes)}</div></div>
    <div class="card kpi"><div class="l">Visitors (IPs)</div><div class="v">${wlNum(t.unique_ips)}</div><div class="s">distinct client IPs (real visitor IP, not Cloudflare)</div></div>
    <div class="card kpi"><div class="l">Error responses</div><div class="v"><span class="${t.s5 ? 'crit' : ''}">${wlNum(t.s5)}</span> <span class="muted" style="font-size:15px">5xx</span></div><div class="s">${wlNum(t.s4)}× 4xx (${wlPct(t.s4, t.requests)})</div></div>
    <div class="card kpi"><div class="l">Error log</div><div class="v">${wlNum(t.err_total)}</div><div class="s">${wlNum(t.err_error)} errors, the rest warnings/notices</div></div>
  </div>
  <div class="card"><h3>Requests per hour (all websites)</h3>${wlBars(o.hourly)}<div class="muted small">Red: hours with server errors (5xx).</div></div>
  <div class="card"><h3>Analysis per vhost</h3>${table([
    { h: 'Website', f: v => `<button class="linkbtn" data-act="wl-host" data-h="${esc(v.name)}">${esc(v.label)}</button>` },
    { h: 'Requests', cls: 'num', f: v => wlNum(v.requests) },
    { h: '', f: v => `<div style="min-width:90px">${bar(v.requests / max * 100, 101, 101)}</div>` },
    { h: 'Visitors', cls: 'num', f: v => wlNum(v.unique_ips) },
    { h: '3xx', cls: 'num', f: v => wlNum(v.s3) },
    { h: '4xx', cls: 'num', f: v => v.s4 ? wlNum(v.s4) + ` <span class="muted small">${wlPct(v.s4, v.requests)}</span>` : '0' },
    { h: '5xx', cls: 'num', f: v => v.s5 ? `<b style="color:var(--crit)">${wlNum(v.s5)}</b>` : '0' },
    { h: 'Bots/tools', cls: 'num', f: v => v.requests ? wlPct(v.bots, v.requests) : '–' },
    { h: 'Median', cls: 'num', f: v => v.timed ? wlMs(v.p50) : '<span class="muted">–</span>' },
    { h: '95 %', cls: 'num', f: v => v.timed ? wlMs(v.p95) : '<span class="muted">–</span>' },
    { h: '≥ 1 s', cls: 'num', f: v => v.timed ? (v.slow_1s ? `<b style="color:var(--warn)">${wlNum(v.slow_1s)}</b>` : '0') : '<span class="muted">–</span>' },
    { h: 'Data', cls: 'num', f: v => bytes(v.bytes) },
    { h: 'Peak hour', f: v => v.peak_hour ? `${esc(wlHour(v.peak_hour))} <span class="muted small">(${wlNum(v.peak_requests)})</span>` : '–' },
    { h: 'Error log', cls: 'num', f: v => v.err_total ? `${v.err_error ? `<b style="color:var(--crit)">${wlNum(v.err_error)}</b>` : '0'} <span class="muted small">/ ${wlNum(v.err_warn)} warn.</span>` : '0' },
    { h: 'Last request', f: v => v.last ? esc(dt(v.last)) : '<span class="muted">–</span>' },
  ], rows)}${idle.length ? `<div class="muted small" style="margin-top:8px">No requests or messages in this period (${idle.length}): ${idle.map(v => `<button class="linkbtn" data-act="wl-host" data-h="${esc(v.name)}">${esc(v.label)}</button>`).join(', ')}</div>` : ''}</div>`;
}

async function webLogDetail() {
  const d = await api(`/api/weblogs/vhost/${encodeURIComponent(web.logHost)}?range=${web.logRange}`).catch(e => ({ _err: e.message }));
  if (d._err) return `${wlRangeBar()}<div class="card"><button class="btn small" data-act="wl-host">← Back</button><div class="notice crit" style="margin-top:10px">${esc(d._err)}</div></div>`;
  const s = d.site, er = d.errors;
  const codeRows = d.codes.map(([c, n]) => [c, n]);
  const two = (title, rows, label) => `<div class="card"><h4>${title}</h4>${table([{ h: label, cls: 'mono wrap', f: r => esc(r[0]) }, { h: 'Count', cls: 'num', f: r => wlNum(r[1]) }], rows, { empty: 'No entries in this period' })}</div>`;
  return `${wlRangeBar()}
  <div class="toolbar"><button class="btn small" data-act="wl-host">← All vhosts</button><h3 style="margin:0">${esc(s.label)}</h3></div>
  <div class="grid g4" style="margin-top:10px">
    <div class="card kpi"><div class="l">Requests</div><div class="v">${wlNum(s.requests)}</div><div class="s">${bytes(s.bytes)} transferred${s.last ? ' · last ' + esc(dt(s.last)) : ''}</div></div>
    <div class="card kpi"><div class="l">Visitors (IPs)</div><div class="v">${wlNum(s.unique_ips)}</div><div class="s">${s.requests && s.unique_ips ? '⌀ ' + (s.requests / s.unique_ips).toLocaleString('en-GB', { maximumFractionDigits: 1 }) + ' requests per IP' : '–'}</div></div>
    <div class="card kpi"><div class="l">Success / errors</div><div class="v">${wlPct(s.s2 + s.s3, s.requests)}</div><div class="s">${wlNum(s.s4)}× 4xx · <span style="${s.s5 ? 'color:var(--crit);font-weight:600' : ''}">${wlNum(s.s5)}× 5xx</span></div></div>
    <div class="card kpi"><div class="l">Peak hour</div><div class="v" style="font-size:18px">${s.peak_hour ? esc(wlHour(s.peak_hour)) : '–'}</div><div class="s">${wlNum(s.peak_requests)} requests</div></div>
  </div>
  <div class="card"><h3>Requests per hour</h3>${wlBars(d.hourly)}<div class="muted small">Red: hours with server errors (5xx).</div></div>
  ${wlTiming(d.timing)}
  <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(420px,1fr))">${wlCountries(d)}${wlIps('Most frequent visitor IPs', d.top_ips, d.geo)}</div>
  <div class="grid g2">
    <div class="card"><h4>Status codes</h4>${table([{ h: 'Code', f: r => `<b>${r[0]}</b> <span class="muted small">${esc(WL_CODES[r[0]] || '')}</span>` }, { h: 'Count', cls: 'num', f: r => wlNum(r[1]) }, { h: 'Share', cls: 'num', f: r => wlPct(r[1], s.requests) }], codeRows, { empty: 'No requests in this period' })}</div>
    <div class="card"><h4>Clients &amp; methods</h4>${table([{ h: 'Client type', f: r => esc(r[0]) }, { h: 'Count', cls: 'num', f: r => wlNum(r[1]) }, { h: 'Share', cls: 'num', f: r => wlPct(r[1], s.requests) }], d.ua, { empty: 'No requests' })}
      <div class="muted small" style="margin:8px 0 4px">Methods: ${d.methods.map(m => `<b>${esc(m[0])}</b> ${wlNum(m[1])}`).join(' · ') || '–'}</div></div>
    ${two('Most frequent paths', d.top_paths, 'Path')}
    ${two('Most frequent 404 (not found)', d.top_404, 'Path')}${two('Server errors (5xx) by path', d.top_5xx, 'Path')}
  </div>
  <div class="card"><h3>Error log</h3>
    <div class="grid g4"><div class="kpi"><div class="l">Entries</div><div class="v" style="font-size:20px">${wlNum(er.total)}</div></div><div class="kpi"><div class="l">Errors</div><div class="v" style="font-size:20px"><span class="${er.error ? 'crit' : ''}">${wlNum(er.error)}</span></div></div><div class="kpi"><div class="l">Warnings</div><div class="v" style="font-size:20px"><span class="${er.warn ? 'warn' : ''}">${wlNum(er.warn)}</span></div></div><div class="kpi"><div class="l">Notices</div><div class="v" style="font-size:20px">${wlNum(er.notice)}</div></div></div>
    <h4 style="margin-top:12px">Most frequent messages</h4>${table([{ h: 'Level', f: r => wlLevel(r[0]) }, { h: 'Message', cls: 'mono wrap', f: r => esc(r[1]) }, { h: 'Count', cls: 'num', f: r => wlNum(r[2]) }], er.top, { empty: 'No error log entries in this period' })}
    <div class="grid g2" style="margin-top:12px"><div><h4>Most frequent source IPs</h4>${table([{ h: 'IP', cls: 'mono', f: r => (d.geo ? wlFlag(r[2], r[3]) + ' ' : '') + esc(r[0]) }, { h: 'Count', cls: 'num', f: r => wlNum(r[1]) }], er.ips, { empty: 'None' })}</div>
    <div><h4>Modules</h4>${table([{ h: 'Module', cls: 'mono', f: r => esc(r[0]) }, { h: 'Count', cls: 'num', f: r => wlNum(r[1]) }], er.modules, { empty: 'None' })}</div></div>
    <h4 style="margin-top:12px">Newest entries</h4>${table([{ h: 'Time', f: r => esc(dt(r.t)) }, { h: 'Level', f: r => wlLevel(r.level) }, { h: 'Message', cls: 'mono wrap', f: r => esc(r.msg) }], er.recent.slice().reverse(), { empty: 'None' })}</div>`;
}

function wlTiming(t) {
  if (!t.timed) return `<div class="card"><h3>Response times</h3><div class="muted">There are no measurements for this period yet (the duration is only logged once the log format includes it).</div></div>`;
  const lbl = i => i < t.edges.length ? (i ? wlMs(t.edges[i - 1]).replace('< ', '') + ' – ' : '0 – ') + wlMs(t.edges[i]).replace('< ', '') : '> ' + wlMs(t.edges[t.edges.length - 1]).replace('< ', '');
  const max = Math.max(1, ...t.hist);
  const bars = t.hist.map((n, i) => `<i class="${i >= 9 && n ? 'err' : ''}" style="height:${Math.max(n ? 3 : 1, n / max * 100)}%" title="${esc(lbl(i))}: ${wlNum(n)} requests (${wlPct(n, t.timed)})"></i>`).join('');
  return `<div class="card"><h3>Response times</h3>
    <div class="grid g4" style="margin-bottom:8px"><div class="kpi"><div class="l">Median</div><div class="v" style="font-size:20px">${wlMs(t.p50)}</div></div><div class="kpi"><div class="l">95 % below</div><div class="v" style="font-size:20px">${wlMs(t.p95)}</div></div><div class="kpi"><div class="l">99 % below</div><div class="v" style="font-size:20px">${wlMs(t.p99)}</div></div><div class="kpi"><div class="l">Average</div><div class="v" style="font-size:20px">${wlAvg(t.avg_ms)}</div><div class="s">${wlNum(t.slow_1s)}× ≥ 1 s · ${wlNum(t.slow_5s)}× ≥ 5 s</div></div></div>
    <div class="hbars">${bars}</div><div class="hbars-x"><span>fast</span><span>Distribution of the ${wlNum(t.timed)} measured requests (buckets from &lt; 1 ms to &gt; 60 s, red from 1 s)</span><span>slow</span></div>
    <div class="muted small" style="margin:6px 0">The time measured is until the response has been delivered completely. For downloads, streams and uploads that is the transfer time, not the response time of the application.</div>
    <h4>Slowest paths (average, at least 2 requests)</h4>${table([{ h: 'Path', cls: 'mono wrap', f: r => esc(r[0]) }, { h: 'Avg duration', cls: 'num', f: r => wlAvg(r[1]) }, { h: 'Requests', cls: 'num', f: r => wlNum(r[2]) }, { h: 'Total duration', cls: 'num', f: r => wlAvg(r[3]) }], t.slowest, { empty: 'No paths with several measurements' })}</div>`;
}

function wlIps(title, rows, geo) {
  return `<div class="card"><h4>${title}</h4>${table([{ h: 'IP', cls: 'mono', f: r => (geo ? wlFlag(r[2], r[3]) + ' ' : '') + esc(r[0]) + (geo && r[3] ? ` <span class="muted small">${esc(r[3])}</span>` : '') }, { h: 'Count', cls: 'num', f: r => wlNum(r[1]) }], rows, { empty: 'No entries in this period' })}</div>`;
}

function wlCountries(d) {
  if (!d.geo) return `<div class="card"><h4>Origin of requests</h4><div class="muted">No geo database available.</div></div>`;
  const total = d.site.requests, rows = d.countries.slice();
  if (d.countries_unknown) rows.push(['', 'Not attributable (private/unknown)', d.countries_unknown, 0]);
  return `<div class="card"><h4>Origin of requests (country of the visitor IP)</h4>${table([{ h: 'Country', f: r => wlFlag(r[0], r[1]) + ' ' + esc(r[1]) }, { h: 'Requests', cls: 'num', f: r => wlNum(r[2]) }, { h: 'Share', cls: 'num', f: r => wlPct(r[2], total) }, { h: 'IPs', cls: 'num', f: r => r[3] ? wlNum(r[3]) : '–' }], rows, { empty: 'No requests in this period' })}
    <div class="muted small" style="margin-top:6px">${esc(d.geo_note)}; flags: Twemoji (CC BY 4.0). The attribution is approximate; VPNs and proxies show up with the country of their exit node.</div></div>`;
}

const SB_KIND = { path: ['crit', 'Scan paths'], ua: ['warn', 'Scanner UA'], fake: ['warn', 'Fake bot'], errors: ['info', 'Error flood'] };
const sbNet = r => `${wlFlag(r.cc, r.country)} <span class="mono">${esc(r.net)}</span>${r.ips > 1 ? ` <span class="muted small">(${r.ips} addresses)</span>` : ''}${r.country ? ` <span class="muted small">${esc(r.country)}</span>` : ''}`;
function sbCount() { const b = $('[data-act="sb-apply"]'); if (b) b.textContent = `Ban selected (${$$('[data-act="sb-sel"]:checked').length})`; }
async function webScan() {
  const st = await api('/api/scanblock/state');
  const res = st.result, cands = res ? res.candidates : [], perm = st.permanent;
  const cl = st.cloudflare;
  if (st.running || cl.running || st.geo_info?.running) setTimeout(() => { if (web.tab === 'scan' && location.hash.startsWith('#/web')) refreshPage(); }, 3000);
  const nIps = perm.reduce((a, r) => a + (r.ips || 1), 0);
  const share = res && res.requests ? (res.suspicious_requests * 100 / res.requests) : 0;
  const nSel = cands.filter(c => !web.sbOff.has(c.net)).length;
  const cols = [
    { h: `<input type="checkbox" data-act="sb-all" title="Select/deselect all" ${nSel === cands.length && cands.length ? 'checked' : ''}>`, f: r => `<input type="checkbox" data-act="sb-sel" data-n="${esc(r.net)}" ${web.sbOff.has(r.net) ? '' : 'checked'}>` },
    { h: 'Address / network', f: sbNet },
    { h: 'Type', f: r => badge(...(SB_KIND[r.kind] || ['info', r.kind])) },
    { h: 'Finding', cls: 'wrap', f: r => `${esc(r.why)}<div class="muted small mono">${esc((r.paths || []).join('  '))}${r.ua ? ` · ${esc(r.ua)}` : ''}</div>` },
    { h: 'Requests', cls: 'num', f: r => wlNum(r.n) },
    { h: 'Vhosts', cls: 'wrap', f: r => `<span class="muted small">${esc((r.hosts || []).join(', '))}</span>` },
    { h: 'Last', f: r => `<span class="muted small">${dt(r.last)}</span>` },
    { h: '', f: r => btn('sb-allow', 'Exempt', { n: r.net }) },
  ];
  return `
  <div class="grid g4">
    <div class="card kpi"><div class="l">Permanently banned</div><div class="v">${perm.length}</div><div class="s">${nIps} entries · Apache, HTTP 403</div></div>
    <div class="card kpi"><div class="l">New candidates</div><div class="v" style="color:var(--${cands.length ? 'warn' : 'ok'})">${res ? cands.length : '–'}</div><div class="s">${res ? `${wlNum(cands.reduce((a, c) => a + c.ips, 0))} addresses` : 'not scanned yet'}</div></div>
    <div class="card kpi"><div class="l">Last scan</div><div class="v" style="font-size:1.1rem">${res ? dt(res.time) : '–'}</div><div class="s">${res ? `${res.duration} s · ${wlNum(res.ips)} visitor IPs · ${wlNum(res.requests)} requests` : ''}</div></div>
    <div class="card kpi"><div class="l">New suspicious traffic</div><div class="v">${res ? share.toFixed(1) + ' %' : '–'}</div><div class="s">${res ? `${wlNum(res.suspicious_ips)} new suspicious IPs` : ''}</div></div>
  </div>
  <div class="card"><div class="toolbar">
    ${btn('sb-scan', st.running ? 'Scan running...' : 'Scan now', {}, 'primary')}
    ${btn('sb-apply', `Ban selected (${nSel})`, {}, nSel ? 'primary' : '')}
    ${btn('sb-add', 'Ban an address manually...')}${btn('sb-cf', cl.running ? `Cloudflare: ${cl.done}/${cl.total}...` : 'Sync with Cloudflare')}${btn('sb-auto', 'Automation...')}${btn('sb-geo', st.geo_info?.running ? 'Loading geo data...' : 'Update geo data')}
    <div class="grow"></div>
    <input id="web-filter" placeholder="Filter..." oninput="webFilter()" style="max-width:220px">
  </div>
  ${st.error ? `<div class="banner crit" style="margin-top:8px">Scan failed: ${esc(st.error)}</div>` : ''}
  ${cl.error ? `<div class="banner crit" style="margin-top:8px">Cloudflare sync failed: ${esc(cl.error)}</div>` : ''}
  <div class="small" style="margin-top:8px">☁ <b>Cloudflare</b> ${!cl.configured ? '<span class="muted">– token not set up</span>' : cl.enabled ? badge('ok', 'automatic') : badge('warn', 'manual')}
    ${(cl.history || []).length ? `<details style="display:inline-block;margin-left:8px;vertical-align:top"><summary class="muted" style="cursor:pointer">History (${cl.history.length})</summary><table class="tbl" style="margin-top:4px"><thead><tr><th>Time</th><th class="num">+ added</th><th class="num">− removed</th><th class="num">Errors</th><th>Message</th></tr></thead><tbody>${cl.history.map(h => `<tr><td>${dt(h.time)}</td><td class="num">${h.added}</td><td class="num">${h.removed}</td><td class="num">${h.failed ? `<b style="color:var(--crit)">${h.failed}</b>` : 0}</td><td class="wrap small">${esc(h.error || '')}</td></tr>`).join('')}</tbody></table></details>` : ''}
    ${cl.last ? `<span class="muted">· last ${dt(cl.last.time)}: ${wlNum(perm.filter(r => r.cf).length)} of ${wlNum(perm.length)} bans at the Cloudflare edge${cl.last.failed ? `, <b style="color:var(--crit)">${cl.last.failed} errors</b> (${esc((cl.last.errors[0] || '').slice(0, 120))})` : ''}</span>` : '<span class="muted">· not synced yet</span>'}</div>
  <div class="muted small" style="margin-top:6px">Analyses the access logs of the last few days (takes about 40 s). ${st.settings.auto_scan ? `Automation: ${st.settings.auto_days === 1 ? 'daily' : 'every ' + st.settings.auto_days + ' days'} from ${st.settings.auto_hour}:00, ${st.settings.auto_apply ? '<b>hits are banned automatically</b>' : 'scan only, bans after confirmation'}${st.settings.notify ? ', new candidates are reported by mail/webhook' : ''}.` : 'Automation is off.'} <span title="DB-IP Country Lite, local file">Geo data: ${st.geo_info?.available ? 'as of ' + dt(st.geo_info.build) + (st.geo_info.age_days > 40 ? ' <b style="color:var(--warn)">(outdated)</b>' : '') : '<b>missing</b>'}${st.settings.geo_auto ? ', monthly update on' : ', manual update'}${st.geo_info?.error ? ` · <b style="color:var(--crit)">Error: ${esc(st.geo_info.error)}</b>` : ''}.</span>
  Never banned: own and internal addresses, Cloudflare, admin IPs, search engines verified by reverse DNS (Google, Bing, Apple, Baidu, Yandex), known services/crawlers and shared exit IPs (Cloudflare WARP, iCloud Private Relay).</div></div>
  <div class="card"><h3>New candidates</h3>${res ? table(cols, cands, { empty: 'No new suspicious addresses. Everything detected is already banned.' }) : empty('No scan has run yet. Press "Scan now".')}</div>
  <div class="card"><h3>Permanent bans</h3>${table([
    { h: 'Address / network', f: sbNet },
    { h: 'Reason', cls: 'wrap', f: r => esc(r.why) },
    { h: 'Since', f: r => `<span class="muted small">${esc(r.added || '')}</span>` },
    { h: 'Requests in log', cls: 'num', f: r => r.n ? wlNum(r.n) : '<span class="muted">–</span>' },
    { h: 'Last seen', f: r => r.last ? `<span class="muted small">${dt(r.last)}</span>` : '<span class="muted">–</span>' },
    { h: '☁', f: r => r.cf === undefined ? '<span class="muted">–</span>' : r.cf ? '<span title="Banned at Cloudflare">✔</span>' : '<span class="muted" title="Not at Cloudflare yet">○</span>' },
    { h: '', f: r => btn('sb-unblock', 'Unban...', { n: r.net }) },
  ], perm, { empty: 'No permanent bans yet.' })}
  <div class="muted small" style="margin-top:6px">"Requests in log" counts requests in the current log period (banned addresses get a 403 there); values appear after the next scan.</div></div>
  ${st.allow.length ? `<div class="card"><h3>Exemptions (never suggested)</h3>${table([
    { h: 'Address / network', f: sbNet },
    { h: 'Note', f: r => esc(r.note || '') }, { h: 'Since', f: r => `<span class="muted small">${esc(r.added || '')}</span>` },
    { h: '', f: r => btn('sb-allowdel', 'Remove', { n: r.net }) },
  ], st.allow)}</div>` : ''}`;
}
A['sb-scan'] = async () => {
  try { const r = await post('/api/scanblock/scan'); toast(r.started ? 'Scan started...' : 'A scan is already running'); } catch (e) { toast(e.message, 'err'); }
  refreshPage();
};
A['sb-sel'] = (d, el) => { el.checked ? web.sbOff.delete(d.n) : web.sbOff.add(d.n); sbCount(); };
A['sb-all'] = (d, el) => { $$('[data-act="sb-sel"]').forEach(c => { c.checked = el.checked; el.checked ? web.sbOff.delete(c.dataset.n) : web.sbOff.add(c.dataset.n); }); sbCount(); };
A['sb-apply'] = async () => {
  const nets = $$('[data-act="sb-sel"]:checked').map(c => c.dataset.n);
  if (!nets.length) return toast('Nothing selected', 'warn');
  if (!await confirmBox(`<b>Ban ${nets.length} entries permanently?</b><br>These addresses get HTTP 403 on all vhosts. Apache is reloaded for this. You can lift a ban at any time under "Permanent bans".`, { danger: true, ok: 'Ban permanently' })) return;
  try { const r = await post('/api/scanblock/apply', { nets }); toast(`${r.blocked} entries (${r.ips} addresses) banned`, 'ok'); } catch (e) { toast(e.message, 'err'); }
  refreshPage();
};
A['sb-allow'] = async d => {
  if (!await confirmBox(`Stop suggesting <span class="mono">${esc(d.n)}</span> in the future?`, { ok: 'Exempt' })) return;
  try { await post('/api/scanblock/allow', { net: d.n }); toast('Exemption saved', 'ok'); } catch (e) { toast(e.message, 'err'); }
  refreshPage();
};
A['sb-allowdel'] = async d => { try { await post('/api/scanblock/allow/remove', { net: d.n }); } catch (e) { toast(e.message, 'err'); } refreshPage(); };
A['sb-unblock'] = async d => {
  const o = await formBox('Lift ban', [{ name: 'net', label: 'Address / network', value: d.n }, { name: 'allow', type: 'checkbox', label: 'Add to the exemption list (do not suggest again)', value: true }], 'Unban');
  if (!o) return;
  try { await post('/api/scanblock/unblock', { net: d.n, allow: o.allow }); toast('Unbanned, Apache is reloading', 'ok'); } catch (e) { toast(e.message, 'err'); }
  refreshPage();
};
A['sb-add'] = async () => {
  const o = await formBox('Ban an address permanently', [{ name: 'net', label: 'IP address or network (at most /24 or /64)', placeholder: '203.0.113.7 or 203.0.113.0/24' }, { name: 'why', label: 'Reason (optional)', placeholder: 'banned manually' }], 'Ban');
  if (!o || !o.net.trim()) return;
  try { const r = await post('/api/scanblock/add', { net: o.net.trim(), why: o.why }); toast(`${r.net} banned`, 'ok'); } catch (e) { toast(e.message, 'err'); }
  refreshPage();
};
A['sb-auto'] = async () => {
  const st = await api('/api/scanblock/state'), c = st.settings;
  const o = await formBox('Automatic scan', [
    { name: 'auto_scan', type: 'checkbox', label: 'Scan automatically', value: c.auto_scan },
    { name: 'auto_days', label: 'Interval in days (1–30, e.g. 7 = weekly)', type: 'number', value: c.auto_days },
    { name: 'auto_hour', label: 'From hour (0–23)', type: 'number', value: c.auto_hour },
    { name: 'notify', type: 'checkbox', label: 'Report new candidates by mail/webhook (uses the "alerts" settings)', value: c.notify },
    { name: 'auto_apply', type: 'checkbox', label: 'Ban new hits permanently without asking (not recommended)', value: c.auto_apply },
    { name: 'cf_sync', type: 'checkbox', label: 'Also add permanent bans to Cloudflare automatically (ban at the edge, before the server)', value: c.cf_sync },
    { name: 'geo_auto', type: 'checkbox', label: 'Download the geo database (DB-IP, about 4 MB) from download.db-ip.com automatically every month', value: c.geo_auto }], 'Save');
  if (!o) return;
  try { await post('/api/scanblock/settings', { auto_scan: o.auto_scan, auto_apply: o.auto_apply, auto_hour: o.auto_hour, auto_days: o.auto_days, notify: o.notify, cf_sync: o.cf_sync, geo_auto: o.geo_auto }); toast('Saved', 'ok'); } catch (e) { toast(e.message, 'err'); }
  refreshPage();
};
A['sb-geo'] = async () => {
  if (!await confirmBox('Download the geo database (DB-IP "IP to Country Lite", CC BY 4.0, about 4 MB) from <span class="mono">download.db-ip.com</span> now and replace the local file? None of your own data is sent. If something fails, the existing file is kept.', { ok: 'Download' })) return;
  try { const r = await post('/api/scanblock/geo/update'); toast(r.started ? 'Download started...' : 'A download is already running'); } catch (e) { toast(e.message, 'err'); }
  refreshPage();
};
A['sb-cf'] = async () => {
  if (!await confirmBox('Sync the permanent bans with Cloudflare now? Missing addresses are created as IP access rules (block, note "Scanner block"), addresses that are no longer banned are removed. With many entries this takes a few minutes and runs in the background.', { ok: 'Sync' })) return;
  try { const r = await post('/api/scanblock/cloudflare/sync'); toast(r.started ? 'Sync started...' : 'A sync is already running'); } catch (e) { toast(e.message, 'err'); }
  refreshPage();
};
