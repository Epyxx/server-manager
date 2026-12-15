
'use strict';
const dash = { range: '1h' };

registerPage({ id: 'dashboard', title: 'Dashboard', icon: '◉', order: 0, auto: 30, async render(el) {
  const [d, m] = await Promise.all([api('/api/dashboard'), api('/api/system/metrics?range=1h')]);
  const h = d.health, s = d.system; updateStatus(h);
  const nBad = h.summary.crit + h.summary.warn;
  const banner = h.status === 'ok'
    ? `<div class="banner ok"><span class="icon">✔</span><div><div class="big">All stable</div><div class="muted">${h.checks.length} checks passed · as of ${esc(new Date(h.time).toLocaleTimeString('en-GB'))}</div></div></div>`
    : `<div class="banner ${h.status}"><span class="icon">${h.status === 'crit' ? '✖' : '⚠'}</span><div><div class="big">${h.summary.crit ? h.summary.crit + ' critical problem(s)' : ''}${h.summary.crit && h.summary.warn ? ' · ' : ''}${h.summary.warn ? h.summary.warn + ' warning(s)' : ''}</div><div class="muted">${h.summary.ok} of ${h.checks.length} checks ok · as of ${esc(new Date(h.time).toLocaleTimeString('en-GB'))}</div></div></div>`;
  const worstDisk = [...s.disks].sort((a, b) => b.percent - a.percent)[0];
  const cpuT = s.temps.find(t => t.chip === 'coretemp' && /Package/.test(t.label));
  const kpi = (l, v, sub, extra = '') => `<div class="card kpi"><div class="l">${l}</div><div class="v">${v}</div><div class="s">${sub}</div>${extra}</div>`;
  const kpis = `<div class="grid g4">
    ${kpi('CPU', pct(s.cpu.percent), `Load ${s.load.l1.toFixed(2)} · ${s.cpu.cores} Threads`, bar(s.cpu.percent))}
    ${kpi('Memory',  pct(s.memory.percent), `${bytes(s.memory.used)} of ${bytes(s.memory.total)}`, bar(s.memory.percent, 90, 97))}
    ${kpi('Fullest disk',  pct(worstDisk.percent), `${esc(worstDisk.mount)} · ${bytes(worstDisk.free)} free`, bar(worstDisk.percent))}
    ${kpi('Uptime',  esc(s.uptime), `${esc(s.os)}`, cpuT ? `<div class="s">CPU ${cpuT.current.toFixed(0)}°C</div>` : '')}
  </div>`;
  const charts = `<div class="grid g3">
    <div class="card"><h4>CPU & Last (1 h)</h4>${spark(m.points, ['cpu'])}</div>
    <div class="card"><h4>Arbeitsspeicher (1 h)</h4>${spark(m.points, ['mem'], { max: 100 })}</div>
    <div class="card"><h4>Netzwerk (1 h)</h4>${spark(m.points, ['net_rx', 'net_tx'], { fmt: rate })}</div></div>`;
  const groups = h.groups.map(g => {
    const bad = g.checks.filter(c => ['crit', 'warn', 'unknown'].includes(c.status));
    const rest = g.checks.filter(c => !bad.includes(c));
    const row = c => `<div class="chk">${dot(c.status)}<div class="grow"><div class="n">${esc(c.name)}</div><div class="m">${esc(c.message)}</div></div>${isAdmin() ? btn('mute', c.muted ? 'Stumm ✓' : '🔕', { id: c.id, muted: c.muted ? '' : '1' }, 'ghost') : ''}</div>`;
    return `<div class="card"><h3>${dot(g.status)} ${esc(g.name)} <span class="muted small" style="margin-left:auto">${g.checks.filter(c => c.status === 'ok').length}/${g.checks.length} OK</span></h3>
      ${bad.map(row).join('')}${rest.length ? `<details class="grp" ${bad.length ? '' : ''}><summary>${bad.length ? rest.length + ' more' : 'All ' + rest.length + ' checks'} show</summary>${rest.map(row).join('')}</details>` : ''}</div>`;
  }).join('');
  const ev = d.events.length ? d.events.map(e => `<div class="ev"><span class="t">${dt(e.ts)}</span>${dot(e.new)}<div><b>${esc(e.name)}</b>: ${esc(e.old)} → ${esc(e.new)}<div class="muted small">${esc(e.message)}</div></div></div>`).join('') : empty('No status changes recorded yet');
  el.innerHTML = banner + kpis + charts + `<div class="grid g2">${groups}</div><div class="card"><h3>Letzte Statuswechsel</h3>${ev}</div>`;
} });
A.mute = async d => { const r = await post('/api/dashboard/mute', { id: d.id, muted: !!d.muted }); toast(d.muted ? 'Check muted' : 'Check unmuted', 'ok'); updateStatus(r.health); refreshPage(); };

const proc = { view: 'groups', sort: 'cpu', q: '', n: 15, data: null, open: null };
const KIND = { docker: ['accent', 'Container'], service: ['info', 'Service'], session: ['warn', 'Session'], kernel: ['', 'Kernel'], system: ['', 'System'], other: ['', 'Other'] };
const procAge = s => s >= 86400 ? Math.floor(s / 86400) + ' d ' + Math.floor(s % 86400 / 3600) + ' h' : s >= 3600 ? Math.floor(s / 3600) + ' h ' + Math.floor(s % 3600 / 60) + ' min' : s >= 60 ? Math.floor(s / 60) + ' min' : s + ' s';
const ioCell = r => r.io_r == null ? '–' : `<span title="gelesen / geschrieben">${r.io_r + r.io_w < 1024 ? '–' : bytes(r.io_r) + ' / ' + bytes(r.io_w)}</span>`;
function renderProcs() {
  const el = document.getElementById('proc-card'); if (!el || !proc.data) return;
  const d = proc.data, t = d.totals, q = proc.q.trim().toLowerCase();
  const key = { cpu: r => r.cpu, mem: r => r.pss ?? r.mem, io: r => (r.io_r || 0) + (r.io_w || 0), threads: r => r.threads }[proc.sort];
  const hit = r => !q || [r.origin, r.name, r.cmd, r.user, r.top, String(r.pid || '')].some(x => (x || '').toLowerCase().includes(q));
  const sorter = (a, b) => key(b) - key(a);
  const cpuCell = r => `<span title="${r.cpu.toFixed(1)} % of one core · ${r.cpu_total.toFixed(1)} % of the total CPU">${r.cpu.toFixed(r.cpu < 10 ? 1 : 0)}%</span>`;
  const originCell = r => { const [c, l] = KIND[r.kind] || ['', r.kind]; return `${badge(c || 'info', l)} ${esc(r.origin)}`; };
  let body;
  if (proc.view === 'groups') {
    const rows = d.groups.filter(hit).sort(sorter).slice(0, proc.n);
    body = table([
      { h: 'Container / service', cls: 'wrap', f: g => `<b>${esc(g.origin)}</b> ${badge((KIND[g.kind] || ['info'])[0] || 'info', (KIND[g.kind] || [0, g.kind])[1])}<div class="muted small mono" title="${esc(g.top || '')}" style="max-width:520px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(g.top || '')}</div>` },
      { h: 'Prozesse', cls: 'num', f: g => g.procs }, { h: 'Threads', cls: 'num', f: g => g.threads },
      { h: 'CPU', cls: 'num', f: cpuCell }, { h: 'RAM (anteilig)', cls: 'num', f: g => `${bytes(g.pss)} <span class="muted small">${pct(g.mem_pct)}</span>` },
      { h: 'Disk I/O (read / written)', cls: 'num', f: ioCell }], rows, { empty: 'Nothing found' });
  } else {
    const rows = d.procs.filter(hit).sort(sorter).slice(0, proc.n);
    body = table([
      { h: 'Prozess', cls: 'wrap', f: r => `<b>${esc(r.name)}</b> <span class="muted small">PID ${r.pid}</span><div class="muted small mono" title="${esc(r.cmd)}" style="max-width:520px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(r.cmd)}</div>` },
      { h: 'Belongs to', cls: 'wrap', f: originCell }, { h: 'User', f: r => esc(r.user) },
      { h: 'CPU', cls: 'num', f: cpuCell }, { h: 'RAM (RSS)', cls: 'num', f: r => `${bytes(r.mem)} <span class="muted small">${pct(r.mem_pct)}</span>` },
      { h: 'Threads', cls: 'num', f: r => r.threads }, { h: 'Running for', cls: 'num', f: r => procAge(r.age) },
      { h: 'Disk I/O (read / written)', cls: 'num', f: ioCell }, { h: 'Status', f: r => r.status === 'disk-sleep' ? badge('warn', 'waiting for disk') : esc(r.status) }], rows, { empty: 'Nothing found' });
  }
  const sortBtn = (k, l) => `<button class="btn small ${proc.sort === k ? 'primary' : ''}" data-act="proc-sort" data-k="${k}">${l}</button>`;
  el.innerHTML = `<div class="toolbar"><h3 style="margin:0">Prozesse</h3><div class="grow"></div>
      <span class="muted small">Sort by</span>${sortBtn('cpu', 'CPU')}${sortBtn('mem', 'RAM')}${sortBtn('io', 'Disk I/O')}${sortBtn('threads', 'Threads')}</div>
    ${tabs({ groups: 'By container / service', procs: 'Single processes' }, proc.view, 'proc-view')}
    <div class="toolbar"><input type="search" id="proc-q" placeholder="Filter (name, command, user, PID...)" value="${esc(proc.q)}" data-input="procFilter" style="min-width:260px">
      <label class="inline">Zeilen <select data-change="proc-n">${[15, 30, 60].map(n => `<option ${proc.n === n ? 'selected' : ''}>${n}</option>`).join('')}</select></label>
      <span class="muted small">${t.procs} processes · ${t.threads} threads · ${t.running} running${t.blocked ? ` · <b style="color:var(--warn)">${t.blocked} waiting for disk</b>` : ''}${t.zombie ? ` · ${t.zombie} zombies` : ''} · Disk total ${bytes(t.io_r)}/s read, ${bytes(t.io_w)}/s written</span></div>
    ${body}
    <div class="muted small" style="margin-top:6px">CPU in % of one core (100 % = one full core, ${t.ncpu} threads in total), measured over ${t.window} s; hover over a value to see the share of the total CPU. RAM per container / service is proportional (PSS), shared memory is not counted twice.</div>`;
}
window.procFilter = () => { const i = document.getElementById('proc-q'); proc.q = i.value; const pos = i.selectionStart; renderProcs(); const n = document.getElementById('proc-q'); n.focus(); n.setSelectionRange(pos, pos); };
A['proc-view'] = d => { proc.view = d.tab; renderProcs(); };
A['proc-sort'] = d => { proc.sort = d.k; renderProcs(); };
A['proc-n'] = (d, el) => { proc.n = +el.value; renderProcs(); };

registerPage({ id: 'system', title: 'Hardware & System', icon: '🖥', order: 10, section: 'System', auto: 20, async render(el) {
  const [o, hw, m, pr, up] = await Promise.all([api('/api/system/overview'), api('/api/system/hardware'), api('/api/system/metrics?range=' + dash.range), api('/api/system/processes'), api('/api/system/updates')]);
  const i = hw.info;
  const n = o.cpu.per_core.length;
  const cores = `<div class="cores" style="--n:${n}">${o.cpu.per_core.map((p, i) => `<div class="core" title="Thread ${i}: ${p.toFixed(0)} %"><i class="${p > 85 ? 'crit' : p > 60 ? 'warn' : ''}" style="height:${Math.max(p, 3)}%"></i></div>`).join('')}</div>
    <div class="core-lbl" style="--n:${n}">${o.cpu.per_core.map((p, i) => `<span>${i}</span>`).join('')}</div>`;
  const rng = ['1h', '6h', '24h', '7d'].map(r => `<button class="btn small ${dash.range === r ? 'primary' : ''}" data-act="range" data-r="${r}">${r}</button>`).join('');
  el.innerHTML = `
  <div class="grid g3">
    <div class="card"><h3>System</h3>${kv({ Hostname: esc(o.hostname), 'Operating system': esc(o.os), Kernel: esc(o.kernel), Architecture: esc(o.arch), Uptime: esc(o.uptime), 'Started': dt(o.boot_time), 'Signed in': o.users.length ? o.users.map(u => esc(u.name) + ' (' + esc(u.host || 'local') + ')').join(', ') : 'nobody' })}</div>
    <div class="card"><h3>Prozessor</h3><div class="mono" style="margin-bottom:8px">${esc(i.cpu_model)}</div>
      <div class="muted small" style="margin-top:10px">Auslastung je Thread</div>${cores}
      ${kv({ Auslastung: pct(o.cpu.percent), 'Load 1/5/15': `${o.load.l1.toFixed(2)} / ${o.load.l5.toFixed(2)} / ${o.load.l15.toFixed(2)}`, Kerne: `${i.sockets || 1}× ${i.cores_per_socket || '?'} Kerne, ${(i.cores_per_socket || 0) * (i.threads_per_core || 1) * (i.sockets || 1) || o.cpu.cores} Threads`, Takt: o.cpu.freq ? Math.round(o.cpu.freq) + ' MHz' : '' })}</div>
    <div class="card"><h3>Memory</h3>${bar(o.memory.percent, 90, 97)}<div style="margin:6px 0">${bytes(o.memory.used)} used · ${bytes(o.memory.available)} available · ${bytes(o.memory.cached)} cache</div>
      ${kv({ Gesamt: bytes(o.memory.total), Swap: `${bytes(o.memory.swap_used)} / ${bytes(o.memory.swap_total)} (${pct(o.memory.swap_percent)})`, Module: i.dimms.length ? i.dimms.map(d => `${esc(d.slot.replace('Channel', 'Ch'))}: ${esc(d.size)} ${esc(d.type)} ${esc(d.speed)}`).join('<br>') : '' })}</div>
  </div>
  <div class="card"><div class="toolbar"><h3 style="margin:0">Verlauf</h3><div class="grow"></div>${rng}</div>
    <div class="grid g4" style="margin:0"><div><h4>CPU</h4>${spark(m.points, ['cpu'])}</div><div><h4>Speicher</h4>${spark(m.points, ['mem'], { max: 100 })}</div><div><h4>Netzwerk (${esc(o.network.find(n => n.public)?.name || '')})</h4>${spark(m.points, ['net_rx', 'net_tx'], { fmt: rate })}</div><div><h4>Festplatten-I/O</h4>${spark(m.points, ['disk_r', 'disk_w'], { fmt: rate })}</div></div></div>
  <div class="grid g2">
    <div class="card"><h3>Disks</h3>${table([{ h: 'Mount', f: d => `<b>${esc(d.mount)}</b><div class="muted small">${esc(d.device)} · ${esc(d.fstype)}</div>` }, { h: 'Usage', f: d => `<div style="min-width:120px">${bar(d.percent)}</div>` }, { h: 'Free', cls: 'num', f: d => bytes(d.free) }, { h: 'Total', cls: 'num', f: d => bytes(d.total) }, { h: '', f: d => badge(d.status, pct(d.percent)) }], o.disks)}</div>
    <div class="card"><h3>RAID</h3>${table([{ h: 'Array', f: r => `<b>${esc(r.name)}</b>` }, { h: 'Level', f: r => esc(r.level) }, { h: 'Members', f: r => r.members.map(x => `<span class="${x.failed ? 'badge crit' : ''}">${esc(x.dev)}</span>`).join(' ') }, { h: 'Size', cls: 'num', f: r => bytes(r.blocks) }, { h: 'State', f: r => badge(r.status, r.health + (r.sync ? ` ${r.sync.action} ${r.sync.percent}%` : '')) }], hw.raid)}</div>
  </div>
  <div class="grid g2">
    <div class="card"><h3>SMART (disks)</h3>${table([{ h: 'Device', f: s => `<b>${esc(s.device)}</b><div class="muted small">${esc(s.model || '')}</div>` }, { h: 'Status', f: s => badge(s.status, s.passed ? 'PASSED' : s.passed === false ? 'FAILED' : '?') }, { h: 'Temp.', cls: 'num', f: s => s.temp ? s.temp + '°C' : '–' }, { h: 'Power-on', cls: 'num', f: s => s.power_on_hours ? s.power_on_hours.toLocaleString('en-GB') + ' h (' + Math.round(s.power_on_hours / 8760 * 10) / 10 + ' y)' : '–' }, { h: 'Realloc/Pending', cls: 'num', f: s => `${s.reallocated ?? '–'} / ${s.pending ?? '–'}` }, { h: 'Size', cls: 'num', f: s => bytes(s.size) }], hw.smart)}</div>
    <div class="card"><h3>Temperaturen</h3>${table([{ h: 'Sensor', f: t => esc(t.chip + ' / ' + t.label) }, { h: '°C', cls: 'num', f: t => `<b>${t.current.toFixed(0)}</b>` }, { h: 'Warnschwelle', cls: 'num', f: t => t.high ? t.high.toFixed(0) : '–' }, { h: 'Kritisch', cls: 'num', f: t => t.crit ? t.crit.toFixed(0) : '–' }], o.temps.filter(t => !/^Core/.test(t.label)))}
      <div class="muted small" style="margin-top:6px">CPU-Kerne: ${o.temps.filter(t => /^Core/.test(t.label)).map(t => t.current.toFixed(0) + '°').join(' ')}</div></div>
  </div>
  <div class="grid g2">
    <div class="card"><h3>Network</h3>${table([{ h: 'Interface', f: n => `<b>${esc(n.name)}</b> ${n.public ? badge('accent', 'public') : ''}` }, { h: 'Status', f: n => dot(n.up ? 'ok' : 'crit') + (n.speed ? ' ' + n.speed + ' Mbit/s' : '') }, { h: 'Addresses', cls: 'wrap mono', f: n => n.ips.map(esc).join('<br>') }, { h: '↓ total', cls: 'num', f: n => bytes(n.rx) }, { h: '↑ total', cls: 'num', f: n => bytes(n.tx) }, { h: 'Errors', cls: 'num', f: n => n.errin + n.errout }], o.network)}</div>
    <div class="card"><h3>Hardware</h3>${kv({ Vendor: esc(i.dmi.sys_vendor), Product: esc(i.dmi.product_name), Mainboard:  esc((i.dmi.board_vendor || '') + ' ' + (i.dmi.board_name || '')), BIOS: esc((i.dmi.bios_version || '') + ' (' + (i.dmi.bios_date || '') + ')'), Graphics: i.gpus.map(esc).join('<br>'), 'Block devices': (i.blockdevices || []).filter(b => b.type === 'disk').map(b => `${esc(b.name)}: ${bytes(b.size)} ${esc(b.model || '')} ${b.rota ? '(HDD)' : '(SSD)'}`).join('<br>') })}</div>
  </div>
  <div class="card" id="proc-card"></div>
  <div class="card"><h3>System updates ${up.reboot_required ? badge('warn', 'Reboot required') : ''}</h3>
    <p>${up.count} Paket(e) aktualisierbar, davon <b>${up.security}</b> Sicherheitsupdates.</p>
    ${up.packages.length ? `<div class="mono muted">${up.packages.map(esc).join(', ')}</div>` : ''}
    ${isAdmin() ? `<div class="toolbar" style="margin-top:10px">${btn('apt-refresh', 'Refresh package lists')}<span class="muted small">Installs nothing, only runs apt-get update.</span></div>` : ''}</div>`;
  proc.data = pr; renderProcs();
} });
A.range = d => { dash.range = d.r; refreshPage(); };
A['apt-refresh'] = async () => { toast('Aktualisiere Paketlisten …'); await post('/api/system/updates/refresh'); toast('Fertig', 'ok'); refreshPage(); };

const svc = { all: false };
registerPage({ id: 'services', title: 'Services', icon: '⚙', order: 20, auto: 15, async render(el) {
  const [s, t] = await Promise.all([api('/api/services'), api('/api/services/timers')]);
  const stBadge = x => x.active === 'active' ? badge('ok', x.timer ? 'active' : x.sub === 'exited' ? 'executed' : 'running') : x.active === 'failed' ? badge('crit', 'failed') : badge(x.enabled === 'enabled' ? 'crit' : 'info', x.active);
  const groups = {};
  s.services.forEach(x => (groups[x.group] = groups[x.group] || []).push(x));
  const names = { web: 'Web', mail: 'Mail', db: 'Datenbanken', docker: 'Container', security: 'Sicherheit', media: 'Medien', system: 'System', other: 'Sonstige' };
  el.innerHTML = `<div class="card">${table([
    { h: 'Service', f: x => `<b>${esc(x.label)}</b><div class="muted small mono">${esc(x.unit)}</div>` },
    { h: 'Gruppe', f: x => esc(names[x.group] || x.group) },
    { h: 'Status', f: stBadge },
    { h: 'Autostart', f: x => {
      const lbl = { always: 'immer', never: 'nie', remember: 'Zustand merken' }[x.autostart] || esc(x.enabled || '–');
      if (!isAdmin() || x.timer || x.oneshot || x.protected || x.autostart === 'other' || x.load === 'not-found') return lbl;
      const o = (v, t) => `<option value="${v}" ${x.autostart === v ? 'selected' : ''}>${t}</option>`;
      return `<select data-change="svc-auto" data-u="${esc(x.unit)}" title="Behaviour at server start">${o('always', 'always start')}${o('never', 'never start')}${x.can_remember ? o('remember', 'remember state') : ''}</select>`
        + (x.autostart === 'remember' ? `<div class="muted small">${x.wanted ? 'starts at boot' : 'stays off at boot'}</div>` : '');
    } },
    { h: 'PID', cls: 'num', f: x => x.pid || '–' },
    { h: 'RAM', cls: 'num', f: x => x.memory ? bytes(x.memory) : '–' },
    { h: 'Seit', f: x => esc((x.since || '').replace(/ CET| CEST/, '')) },
    { h: 'Neustarts', cls: 'num', f: x => x.restarts },
    { h: '', f: x => isAdmin() && !x.timer ? `<div class="btns">${btn('svc', 'Restart',  { u: x.unit, a: 'restart' })}${btn('svc', 'Reload', { u: x.unit, a: 'reload' })}${x.active === 'active' && !x.protected ? btn('svc', 'Stop',  { u: x.unit, a: 'stop' }, 'danger') : x.active !== 'active' ? btn('svc', 'Start', { u: x.unit, a: 'start' }, 'primary') : ''}${btn('goto-log', 'Log', { src: 'unit:' + x.unit })}</div>` : btn('goto-log', 'Log', { src: 'unit:' + x.unit }) },
  ], s.services)}</div>
  <div class="card"><h3>Geplante Timer</h3><pre class="log">${esc(t.text)}</pre></div>`;
} });
A.svc = async d => {
  if (['stop', 'restart'].includes(d.a) && !await confirmBox(`Really ${d.a === 'stop' ? 'stop' : 'restart'} the service <b>${esc(d.u)}</b>?`, { danger: d.a === 'stop' })) return;
  const r = await act(() => post(`/api/services/${encodeURIComponent(d.u)}/${d.a}`), 'Action done'); refreshPage(); pollHealth();
};
A['svc-auto'] = async (d, el) => {
  const hint = { always: 'always started at server start', never: 'never started at server start', remember: 'only started at server start if it was running before (stopping it through the Server Manager or the service\'s own web interface remembers "off"; rebooting the server changes nothing). Suitable for standalone services that other services do not wait for at boot' }[el.value];
  if (!await confirmBox(`The service <b>${esc(d.u)}</b> will be ${hint}.`)) { refreshPage(); return; }
  await act(() => post(`/api/services/${encodeURIComponent(d.u)}/autostart`, { mode: el.value }), 'Autostart changed'); refreshPage();
};
A['goto-log'] = d => { logs.source = d.src; location.hash = '#/logs'; };
