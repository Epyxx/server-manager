'use strict';
const vuln = { show: 'fix' };

registerPage({ id: 'vulns', title: 'Security (CVE)', icon: '🛡', order: 13, section: 'System', auto: 30, async render(el) {
  const o = await api('/api/vulns/');
  if (!o.state) { el.innerHTML = `<div class="notice">${o.busy ? 'First check is running (downloads the Debian Security Tracker, takes about a minute)...' : 'No check has been run yet.'}</div>${isAdmin() ? btn('vuln-refresh', 'Check now', {}, 'primary') : ''}`; return; }
  const st = o.state, F = st.findings || [], tot = st.totals || {}, svc = st.services || {};
  const unit = f => svc[f.source];
  const running = f => !unit(f) || unit(f).active !== false;
  const cveLink = c => `<a href="https://security-tracker.debian.org/tracker/${esc(c)}" target="_blank" rel="noopener noreferrer">${esc(c)}</a>`;
  const riskBadge = f => f.kev ? badge('crit', 'actively exploited') : f.risk >= 2 ? badge('warn', 'high risk') : f.risk === 1 ? badge('info', 'medium') : '<span class="muted small">low</span>';
  const epss = f => f.epss == null ? '–' : (f.epss * 100 < 1 ? '<1' : (f.epss * 100).toFixed(0)) + ' %';
  const days = f => Math.max(0, Math.floor((Date.now() / 1000 - f.first_seen) / 86400));
  const fix = F.filter(f => f.kind === 'fixable' && running(f)), fixInactive = F.filter(f => f.kind === 'fixable' && !running(f));
  const reboot = F.filter(f => f.kind === 'reboot'), open = F.filter(f => (f.kind === 'open' || f.kind === 'nofix_yet'));
  const kev = F.filter(f => f.kev && running(f));
  const openPkgs = new Set([...open.map(f => f.source), ...Object.keys((st.low && st.low.open) || {})]).size;
  const age = (Date.now() / 1000 - (st.tracker.fetched || st.checked)) / 3600;

  const actionable = fix.length || kev.filter(f => f.kind !== 'open').length;
  const banner = actionable
    ? `<div class="banner crit"><span class="icon">⚠</span><div><div class="big">${fix.length ? fix.length + ' security fix(es) waiting to be installed' : 'Actively exploited vulnerability with an available fix'}</div><div class="muted">On the server: <code>apt update &amp;&amp; apt upgrade</code>${st.php.some(p => p.status === 'update') ? ' (includes PHP)' : ''}</div></div></div>`
    : tot.reboot ? `<div class="banner warn"><span class="icon">↻</span><div><div class="big">Reboot recommended: ${tot.reboot} CVE(s) are fixed in the installed kernel</div><div class="muted">${esc(st.kernel.running)} is running, ${esc(st.kernel.newest)} is installed.</div></div></div>`
      : `<div class="banner ok"><span class="icon">✔</span><div><div class="big">All available security fixes are installed</div><div class="muted">See below for open vulnerabilities without a fix.</div></div></div>`;
  const kpi = (l, v, s) => `<div class="card kpi"><div class="l">${l}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
  const kpis = `<div class="grid g4">
    ${kpi('Fix available, not installed', `<span class="${fix.length ? 'warn' : 'ok'}">${fix.length}</span>`, fix.length ? `oldest for ${Math.max(...fix.map(days))} d` : fixInactive.length ? `${fixInactive.length} only in services that are not running` : 'nothing pending')}
    ${kpi('Reboot needed for', `<span class="${tot.reboot ? 'warn' : 'ok'}">${tot.reboot || 0}</span>`, tot.reboot ? `Kernel ${esc(st.kernel.running)} → ${esc(st.kernel.newest)}` : 'Kernel up to date')}
    ${kpi('Actively exploited (CISA)', `<span class="${kev.length ? 'crit' : 'ok'}">${kev.length}</span>`, kev.length ? kev.map(f => esc(f.cve)).slice(0, 2).join(', ') : 'none affected')}
    ${kpi('Open without a fix', (tot.open || 0) + (tot.nofix_yet || 0), `in ${openPkgs} packages, mostly low risk`)}
  </div>`;

  const findTable = (rows, empt) => table([
    { h: 'Package', f: f => `<b>${esc(f.source)}</b>${unit(f) ? `<div class="muted small">${unit(f).active ? 'Service running' : 'Service not active'}</div>` : ''}` },
    { h: 'CVE', f: f => cveLink(f.cve) + (f.minor ? ' <span class="muted small" title="Debian does not plan a dedicated security update (minor impact)">(nodsa)</span>' : '') },
    { h: 'Installed → fix', f: f => `<span class="mono small">${esc(f.installed)}${f.fixed ? ' → ' + esc(f.fixed) : ''}</span>` },
    { h: 'Risk', f: riskBadge },
    { h: 'EPSS', cls: 'num', f: epss },
    { h: 'For', cls: 'num', f: f => f.kind === 'fixable' || f.kind === 'reboot' ? days(f) + ' d' : '' },
    { h: 'Description', f: f => `<span class="muted small">${esc(f.desc)}</span>` },
  ], rows, { empty: empt });

  const tabs = { fix: ['Security updates', fix.length], reboot: ['Reboot needed', tot.reboot || 0], kev: ['Actively exploited', kev.length], open: ['Open without a fix', (tot.open || 0) + (tot.nofix_yet || 0)], php: ['PHP', st.php.length] };
  if (!tabs[vuln.show]) vuln.show = 'fix';
  const tabBar = `<div class="tabs" style="margin:14px 0 8px">${Object.entries(tabs).map(([k, [l, n]]) => btn('vuln-tab', `${l} (${n})`, { t: k }, vuln.show === k ? 'primary' : 'ghost')).join(' ')}</div>`;
  let body = '';
  if (vuln.show === 'fix') {
    body = (fix.length ? `<p class="muted">An update for these CVEs exists in the security repository but is not installed yet (<code>apt update &amp;&amp; apt upgrade</code>).</p>` : '')
      + findTable(fix.sort((a, b) => b.risk - a.risk), 'All available security fixes are installed.')
      + (fixInactive.length ? `<h4 style="margin:14px 0 6px">Pending, but the service is not running</h4>${findTable(fixInactive, '')}` : '');
  } else if (vuln.show === 'reboot') {
    body = `<p class="muted">Kernel ${esc(st.kernel.newest)} is installed, but ${esc(st.kernel.running)} is running. These vulnerabilities are only fixed after a <b>reboot</b>. The ${reboot.length} with elevated risk are shown; another ${(tot.reboot || 0) - reboot.length} have low risk.</p>`
      + findTable(reboot.sort((a, b) => b.risk - a.risk || (b.epss || 0) - (a.epss || 0)).slice(0, 60), 'No reboot needed for security fixes.');
  } else if (vuln.show === 'kev') {
    body = `<p class="muted">According to the CISA "Known Exploited Vulnerabilities" catalog, this vulnerability is being attacked in the wild. Whether the software is actually used on this server is best checked by hand (packages without a service are often just dependencies).</p>`
      + findTable(kev, 'No installed software is affected by actively exploited vulnerabilities.');
  } else if (vuln.show === 'open') {
    const by = {};
    open.forEach(f => (by[f.source] = by[f.source] || []).push(f));
    const lowc = (st.low && st.low.open) || {};
    Object.keys(lowc).forEach(s => by[s] = by[s] || []);
    const rows = Object.entries(by).map(([s, fs]) => ({ s, fs, n: fs.length + (lowc[s] || 0), r: Math.max(0, ...fs.map(f => f.kev ? 3 : f.risk)), u: svc[s] }))
      .sort((a, b) => b.r - a.r || b.n - a.n);
    body = `<p class="muted">There is (not yet) a fix for these CVEs in the installed Debian version. That is normal and usually harmless (Debian rates many as low). Nothing to do while the risk is "low"; an update shows up under "Security updates" as soon as it exists.</p>`
      + table([
        { h: 'Package', f: r => `<b>${esc(r.s)}</b>${r.u ? `<div class="muted small">${r.u.active ? 'Service running' : 'Service not active'}</div>` : ''}` },
        { h: 'CVEs', cls: 'num', f: r => r.n },
        { h: 'Highest risk', f: r => r.r >= 3 ? badge('crit', 'actively exploited') : r.r === 2 ? badge('warn', 'high') : r.r === 1 ? badge('info', 'medium') : '<span class="muted small">low</span>' },
        { h: 'Notable CVEs', f: r => r.fs.filter(f => f.risk >= 1).slice(0, 4).map(f => cveLink(f.cve) + ` <span class="muted small">(EPSS ${epss(f)})</span>`).join('<br>') || '<span class="muted small">–</span>' },
      ], rows, { empty: 'No open vulnerabilities.' });
  } else {
    const ps = { ok: badge('ok', 'up to date'), update: badge('warn', 'Update'), update_pending: badge('info', 'Update on php.net'), eol: badge('warn', 'unsupported'), unknown: badge('info', '?') };
    body = `<p class="muted">PHP comes from a third-party repository here (packages.sury.org) that the Debian Security Tracker does not cover. It is compared with the newest version per branch according to php.net.</p>`
      + table([
        { h: 'Branch', f: p => `<b>PHP ${esc(p.branch)}</b>` }, { h: 'Installed', f: p => esc(p.installed) }, { h: 'Newest', f: p => esc(p.latest || '–') + (p.security ? ' ' + badge('warn', 'Security release') : '') },
        { h: 'Status', f: p => (ps[p.status] || '') + (p.note ? `<div class="muted small">${esc(p.note)}</div>` : '') },
      ], st.php, { empty: 'No PHP from third-party sources installed.' });
  }
  const errs = (st.errors || []).map(e => `<div class="notice warn">${esc(e)}</div>`).join('');
  el.innerHTML = `${banner}${errs}${kpis}${tabBar}${body}
    <div class="muted small" style="margin-top:14px">As of ${esc(dt(st.checked))} (${st.packages} packages checked against the Debian Security Tracker, ${esc(st.release)}; tracker data from ${esc(st.tracker.modified || '–')}; CISA KEV ${esc((st.kev_date || '').slice(0, 10))}; EPSS: probability of exploitation within 30 days).
      ${st.ignored ? ` ${st.ignored} CVE(s) are hidden by configuration (vulns.ignore_*).` : ''} Not checked: Docker images, Jellyfin, Netdata, Paper (not in Debian).
      ${isAdmin() ? btn('vuln-refresh', o.busy ? 'Check running...' : 'Check now', {}, 'ghost') : ''}</div>`;
} });
A['vuln-tab'] = d => { vuln.show = d.t; refreshPage(); };
A['vuln-refresh'] = async () => { const r = await post('/api/vulns/refresh'); toast(r.started ? 'Check started (about a minute)...' : 'A check is already running', 'ok'); setTimeout(refreshPage, 5000); };
