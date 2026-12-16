'use strict';

async function mcUpdates() {
  const box = $('#mc-upd'); if (!box) return;
  let o; try { o = await api('/api/updates/minecraft'); } catch (e) { box.innerHTML = ''; return; }
  const st = o.state || {}, p = st.paper || {}, rows = st.plugins || [], staged = o.staged || {};
  const checked = st.checked ? 'last checked ' + ago(st.checked) : (o.busy ? 'check running...' : 'not checked yet');
  const dateOf = s => s ? new Date(s).toLocaleDateString(LTAG) : '';
  let paper;
  if (!p.mc) paper = `<div class="notice">Could not determine the Paper version.</div>`;
  else if (p.error) paper = `<div class="notice warn">${esc(p.error)}</div>`;
  else if (p.update) paper = `<div class="banner warn"><span class="icon">⬆</span><div style="flex:1"><div class="big">Paper update available: build ${p.build} → ${p.latest}</div>
      <div class="muted">Minecraft ${esc(p.mc)} · ${esc(p.channel || '')} · ${esc(dateOf(p.latest_time))} · ${bytes(p.size)}${(p.changes || []).length ? '<br>' + p.changes.map(esc).join('<br>') : ''}</div></div>
      ${isAdmin() ? btn('upd-paper', 'Update Paper', {}, 'primary') : ''}</div>`;
  else paper = `<div class="banner ok"><span class="icon">✔</span><div><div class="big">Paper ${esc(p.mc)} is up to date (build ${p.build})</div><div class="muted">${p.newer_mc ? `A newer Minecraft version is available: <b>${esc(p.newer_mc)}</b>. A version jump needs a plugin check and a backup, so it is not offered as a one-click update.` : 'No newer Minecraft version found.'}</div></div></div>`;

  let upg = '';
  try {
    const [t, us] = await Promise.all([api('/api/mcupgrade/targets'), api('/api/mcupgrade/state')]);
    const cur = t.current, newest = (t.targets || [])[0];
    const supp = x => x.support === 'SUPPORTED' ? badge('ok', 'supported') : x.support ? badge('warn', 'unsupported' + (x.support_end ? ' since ' + new Date(x.support_end).toLocaleDateString(LTAG) : '')) : '';
    const hist = (us.history || []).filter((e, i) => i < 4 || e.backup_exists).map(e => {
      const stb = { success: badge('ok', 'successful'), warnings: badge('warn', 'with warnings'), failed: badge('crit', 'aborted'), rolled_back: badge('info', 'rolled back'), rollback_failed: badge('crit', 'rollback failed'), running: badge('info', 'running') }[e.status] || esc(e.status);
      return `<tr><td>${esc(dt(e.started))}</td><td>${esc(e.mode === 'version' ? e.from_version + ' → ' + e.to_version : 'Plugins')}</td><td>${stb}</td><td class="muted small">${esc((e.plugins || []).join(', '))}</td>
        <td>${isAdmin() && e.backup_exists && e.status !== 'running' ? btn('mcu-rollback', 'Roll back...', { id: e.id, v: e.from_version }, 'danger') + ' ' + btn('mcu-delbackup', 'Delete backup...', { id: e.id, v: e.from_version, to: e.to_version, size: e.backup_size }) + `<div class="muted small">Backup ${bytes(e.backup_size)}</div>` : '<span class="muted small">no backup left</span>'}</td></tr>`;
    }).join('');
    upg = `<h4 style="margin:14px 0 6px">Version upgrade</h4>
      <div class="muted" style="margin-bottom:8px">Running: Minecraft ${cur ? esc(cur.version) + ' ' + supp(cur) : '–'}${newest ? ` · newest version: <b>${esc(newest.version)}</b> ${supp(newest)} (Java ${esc(newest.java_min)})` : ''}</div>
      ${isAdmin() ? btn('mcu-open', 'Plan upgrade & check compatibility...', {}, 'primary') : ''}
      ${hist ? `<div class="tbl-wrap" style="margin-top:10px"><table><thead><tr><th>When</th><th>What</th><th>Result</th><th>Plugins</th><th></th></tr></thead><tbody>${hist}</tbody></table></div>` : ''}`;
  } catch (e) { }
  const stagedCount = Object.keys(staged).length;
  const status = r => {
    if (staged[r.file]) return badge('info', 'queued: ' + esc(staged[r.file].version || '?')) + (isAdmin() ? ' ' + btn('upd-unstage', 'Revert', { f: r.file }, 'ghost') : '');
    if (r.update && r.major) return badge('warn', 'Major version') + ' ' + (isAdmin() ? btn('mcu-open', 'Check & update...', { f: r.file }, 'primary') : '') + `<div class="muted small">Jump ${esc(r.version)} → ${esc(r.latest)}: configuration and commands may change. The wizard checks dependencies, makes a backup first and can roll back.</div>`;
    if (r.update) return (isAdmin() ? btn('upd-plugin', 'Queue update', { f: r.file }, 'primary') : badge('warn', 'Update')) + (r.latest_type && r.latest_type !== 'release' ? ' ' + badge('warn', esc(r.latest_type)) : '');
    if (r.newer_other) return badge('ok', 'up to date for MC ' + esc(p.mc || '')) + `<div class="muted small">A newer version <b>${esc(r.newer_other.version)}</b> exists but is not released for Minecraft ${esc(p.mc || '')} (according to the source only ${r.newer_other.game_versions.map(esc).join(', ')}). It only becomes selectable with a Minecraft version upgrade.</div>`;
    if (r.source) return badge('ok', 'up to date');
    return `<span class="muted small" title="${esc(r.note || '')}">no update source</span>`;
  };
  const plug = table([
    { h: 'Plugin', f: r => `<b>${esc(r.name)}</b><div class="muted small mono">${esc(r.file)}</div>` },
    { h: 'Installed', f: r => esc(r.version || '–') },
    { h: 'Available', f: r => r.latest ? `<span title="${esc((r.changelog || '').replace(/\s+/g, ' ').trim())}">${esc(r.latest)}</span>${r.date ? `<div class="muted small">${esc(dateOf(r.date))}</div>` : ''}` : '<span class="muted">–</span>' },
    { h: 'Source', f: r => r.source ? esc({ modrinth: 'Modrinth', github: 'GitHub', jenkins: 'CI server (dev build)' }[r.source] || r.source) : '<span class="muted">–</span>' },
    { h: 'Status', f: status },
  ], rows);
  const nUp = rows.filter(r => r.update && !r.major && !staged[r.file]).length;
  box.innerHTML = `<div class="card"><div class="toolbar"><h3 style="margin:0">Updates: Paper & plugins</h3><div class="grow"></div><span class="muted small">${esc(checked)}</span>${isAdmin() ? btn('upd-mc-check', 'Check now') : ''}</div>
    ${paper}
    ${stagedCount ? `<div class="banner warn" style="margin-top:10px"><span class="icon">⟳</span><div style="flex:1"><div class="big">${stagedCount} plugin update(s) queued</div><div class="muted">Bukkit installs them at the <b>next server start</b>. Until then the current version keeps running.</div></div>${isAdmin() ? btn('mc-svc', 'Restart server now', { a: 'restart' }, 'danger') : ''}</div>` : ''}
    ${upg}
    <h4 style="margin:14px 0 6px">Plugins (${rows.length})${nUp ? ` · ${nUp} update(s) available` : ''}</h4>${plug}
    <div class="muted small" style="margin-top:6px">Sources: Modrinth (matched by file hash) and GitHub releases for selected plugins. An update is downloaded, verified by checksum and queued in <span class="mono">plugins/update/</span>; the previous file is saved in <span class="mono">backup/plugin-jars/</span>. Plugins without a source can be added in the configuration under <span class="mono">updates.plugin_sources</span>.${o.channels ? ' Channels considered: ' + o.channels.map(esc).join(', ') + '.' : ''}</div></div>`;
}

A['upd-mc-check'] = async () => { toast('Checking Paper and plugins...'); await act(() => post('/api/updates/minecraft/check'), 'Check finished'); refreshPage(); };

A['upd-paper'] = async () => {
  let note = '';
  try {
    const o = await api('/api/minecraft/overview');
    if (o.ping && o.ping.online && o.ping.players_online) note += `<div class="notice warn" style="margin:8px 0"><b>${o.ping.players_online} players online</b> (${(o.ping.sample || []).map(esc).join(', ')}). They will be disconnected.</div>`;
    if (o.backup && o.backup.age_hours != null) note += `<div class="muted">Last world backup: ${o.backup.age_hours.toFixed(0)} h ago.</div>`;
  } catch (e) { }
  if (!await confirmBox(`<b>Update Paper now?</b><br>The server is stopped (the world is saved), the new <span class="mono">paper.jar</span> is put in place and the server is started again. Takes a few minutes. The previous version is kept as <span class="mono">paper.jar.1</span>; if the server does not start, it is restored automatically.${note}`, { danger: true })) return;
  const r = await act(() => post('/api/updates/minecraft/paper')); if (r) runJob(r.job, 'Paper update');
};

A['upd-plugin'] = async d => {
  if (!await confirmBox(`Download the update for <b>${esc(d.f)}</b> and queue it?<br>The running plugin stays unchanged; the new version is installed at the next server start. The previous file is backed up.`)) return;
  toast('Downloading update...');
  const r = await act(() => post('/api/updates/minecraft/plugin', { file: d.f })); if (r) toast(`${d.f}: ${r.old} → ${r.new} queued`, 'ok'); refreshPage();
};
A['upd-unstage'] = async d => { if (await confirmBox(`Revert the queued update for <b>${esc(d.f)}</b>?`)) { await act(() => post('/api/updates/minecraft/plugin/unstage', { file: d.f }), 'Reverted'); refreshPage(); } };

function dkUpdateBadge(c) {
  const u = c.update; if (!u) return '<span class="muted small">not checked</span>';
  const parts = [];
  if (u.status === 'update') { parts.push(badge('warn', 'Update available')); if (!c.update_mode) parts.push(`<span class="muted small" title="${esc(c.update_blocked || '')}">update manually</span>`); }
  else if (u.status === 'ok') parts.push(badge('ok', 'up to date'));
  else if (u.status === 'pending') parts.push(`<span class="muted small" title="${esc(u.note || '')}">checking...</span>`);
  else if (u.status === 'local') parts.push(badge('info', 'built locally'));
  else if (u.status === 'pinned') parts.push(badge('info', 'pinned (digest)'));
  else parts.push(`<span class="muted small" title="${esc(u.note || '')}">check failed</span>`);
  if ((u.status === 'update' || u.stale_container) && u.guard) parts.push(`<span class="muted small">Node ${esc(u.guard.local || '?')} → ${esc(u.guard.remote || '?')}</span>${u.guard.major_jump ? ' ' + badge('crit', 'Major version') : ''}`);
  if (u.stale_container) parts.push(badge('warn', 'Container uses an older image'));
  return parts.join('<br>');
}
A['dk-check'] = async () => { toast('Checking images in the registries...'); await act(() => post('/api/updates/docker/check'), 'Check finished'); refreshPage(); };
const DK_DB = /(^|\/)(redis|valkey|postgres|mariadb|mysql|mongo|influxdb|memcached|rabbitmq|elasticsearch|clickhouse)(:|$)/i;
A['dk-update'] = async d => {
  const db = DK_DB.test(d.i || '') ? '<br><br><b>Warning, database/service with data:</b> new major versions can change the data format, and rolling back may no longer be possible afterwards. Back up the data first.' : '';
  const how = d.m === 'compose'
    ? 'The image is pulled again (<span class="mono">docker compose pull</span>) and the container is recreated with the new version.'
    : 'The image is pulled again and the container is recreated with the <b>same settings</b> (ports, volumes, networks, environment variables, restart policy). If the new container does not run stably, the old one is restored automatically. The settings are saved beforehand; to roll back later use <span class="mono">tools/docker_recreate.py rollback</span>.';
  const node = d.gl !== undefined || /(^|\/)node(:|$)/i.test(d.i || '');
  const nodeInfo = !node ? '' : `<br><br><b>Node pre-check:</b> Before the swap, the Node major version is compared and all dependencies of the app (<span class="mono">package.json</span>) are loaded with the old <i>and</i> the new Node version (throwaway container, no network, app directory read-only). If anything can no longer be loaded with the new image, the update is <b>aborted without touching the running container</b>.${d.gl ? `<br>Version: <b>${esc(d.gl)}</b> → <b>${esc(d.gr || '?')}</b>` : ''}`;
  const major = d.gj === '1';
  const majorWarn = major ? `<br><br><b style="color:var(--crit)">Major version jump:</b> Node ${esc(d.gl)} → ${esc(d.gr)}. Native modules and older packages may stop working; the check catches many cases, but not all.` : '';
  if (!await confirmBox(`Update the container <b>${esc(d.n)}</b>?<br>${how} Short downtime; data in volumes and directories is kept.${nodeInfo}${majorWarn}${db}`, { danger: true, ok: major ? 'Allow major version and update' : 'Confirm' })) return;
  const url = `/api/docker/containers/${encodeURIComponent(d.n)}/update`;
  try {
    let r;
    try { r = await post(url, major ? { allow_major: true } : {}); }
    catch (e) {
      if (!/Major version jump/.test(e.message)) throw e;
      if (!await confirmBox(`${esc(e.message)}<br><br>Update anyway?`, { danger: true, ok: 'Allow major version' })) return;
      r = await post(url, { allow_major: true });
    }
    runJob(r.job, 'Update ' + d.n);
  } catch (e) { toast(e.message, 'err'); }
};

const mcu = { chk: null };
const MCU_ST = { ok_current: ['ok', 'supported'], update: ['info', 'Update needed'], update_unverified: ['warn', 'Update possible, compatibility unknown'], needs_java: ['warn', 'newer Java needed'], declared: ['warn', 'per project page'], no_compat: ['crit', 'no compatible version'], unknown: ['warn', 'cannot be checked'] };
const MCU_DEP = { ok: '', together: ' (only together with the update)', wrong_version: ' (different version needed)', missing: ' (MISSING)' };

A['mcu-open'] = async d => {
  let t; try { t = await api('/api/mcupgrade/targets'); } catch (e) { fail(e); return; }
  const cur = t.current ? t.current.version : '';
  const opts = [`<option value="${esc(cur)}">Plugins only (Minecraft stays on ${esc(cur)})</option>`].concat((t.targets || []).map(x => `<option value="${esc(x.version)}">Minecraft ${esc(x.version)} – ${x.support === 'SUPPORTED' ? 'supported' : 'unsupported'}, Java ${esc(x.java_min)}</option>`));
  mcu.chk = null;
  const m = modal({ title: 'Plan upgrade', wide: true, body: `<div class="toolbar"><label>Target <select id="mcu-target">${opts.join('')}</select></label><button class="btn primary" id="mcu-check">Check compatibility</button><span class="muted small">The check does not change anything on the server.</span></div><div id="mcu-result" class="muted" style="margin-top:10px">Pick a target and press "Check compatibility".</div>`,
    buttons: [{ label: 'Cancel' }, { label: 'Start upgrade...', cls: 'danger', keep: true, onclick: () => mcuStart(m) }] });
  const startBtn = $$('.foot button', m.el)[1]; startBtn.disabled = true;
  const sel = $('#mcu-target', m.el);
  if (d.f) sel.value = cur;
  const go = async () => {
    const out = $('#mcu-result', m.el); out.innerHTML = '<div class="muted">Checking compatibility (Modrinth, GitHub, PaperMC, Java)...</div>'; startBtn.disabled = true;
    try { mcu.chk = await post('/api/mcupgrade/check', { target: sel.value }); } catch (e) { out.innerHTML = `<div class="notice crit">${esc(e.message)}</div>`; return; }
    mcuRender(m, d.f); startBtn.disabled = !!mcu.chk.blockers.length;
  };
  $('#mcu-check', m.el).onclick = go; sel.onchange = () => { mcu.chk = null; startBtn.disabled = true; };
  if (d.f) go();
};

function mcuRender(m, preFile) {
  const c = mcu.chk, out = $('#mcu-result', m.el), ver = c.mode === 'version';
  const pre = preFile ? new Set([preFile]) : null;
  if (pre) {
    let ch = true; while (ch) { ch = false; c.plugins.forEach(r => { if (pre.has(r.file)) r.deps.forEach(dp => { const o = c.plugins.find(x => x.name === dp.name); if (o && dp.state === 'together' && !pre.has(o.file)) { pre.add(o.file); ch = true; } }); }); }
  }
  const act = r => pre ? (pre.has(r.file) ? 'update' : 'keep') : r.default_action;
  const sel = r => { const a = r.status === 'update_unverified' && !(pre && pre.has(r.file)) ? 'keep' : act(r); const o = r.status === 'update' || r.status === 'update_unverified' ? ['update', 'keep', 'disable'] : r.status === 'needs_java' ? ['keep', 'disable'] : r.status === 'no_compat' ? ['disable', 'keep'] : ['keep', 'disable'];
    const L = { update: 'update', keep: 'leave unchanged', disable: 'disable' };
    return `<select data-f="${esc(r.file)}">${o.map(x => `<option value="${x}" ${x === a ? 'selected' : ''}>${L[x]}</option>`).join('')}</select>`; };
  const info = [];
  if (ver) {
    const p = c.paper, j = c.java;
    info.push(kv({ 'Paper': p ? `Build ${p.build} (${esc(p.channel)}), ${bytes(p.size)}` : '–', 'Support': c.target_info.support === 'SUPPORTED' ? badge('ok', 'supported') : badge('warn', esc(c.target_info.support || '?')), 'Java': j ? `${j.required ? 'from ' + j.required : '–'} · running ${j.in_use.major || '?'} ${j.ok ? badge('ok', 'fits') : j.fix === 'install' ? badge('warn', 'will be installed (' + esc(j.package) + ')') : j.fix === 'use_installed' ? badge('warn', 'installed Java will be selected') : badge('crit', 'not available')}` : '–' }));
  }
  info.push(kv({ 'Backup to': `<span class="mono">${esc(c.disk.path)}</span>`, 'Space free / needed': `${bytes(c.disk.free)} / approx. ${bytes(c.disk.need)}`, 'Players online': c.players || 0 }));
  const rows = c.plugins.map(r => { const st = MCU_ST[r.status] || ['info', r.status];
    return `<tr><td><b>${esc(r.name)}</b><div class="muted small">${esc(r.version || '')}${r.source ? ' · ' + ({ modrinth: 'Modrinth', github: 'GitHub', jenkins: 'CI server' }[r.source] || r.source) : ''}</div></td>
      <td>${r.latest ? esc(r.latest) + (r.major ? ' ' + badge('warn', 'Major version') : '') + (r.latest_type && r.latest_type !== 'release' ? ' ' + badge('warn', r.latest_type === 'dev' ? 'Dev build' : r.latest_type) : '') : '–'}</td><td>${badge(st[0], st[1])}</td>
      <td class="small">${r.deps.map(dp => `${esc(dp.name)}${MCU_DEP[dp.state] ?? ''}`).join('<br>')}${r.note ? `<div class="muted">${esc(r.note)}</div>` : ''}${(r.status === 'update' || r.status === 'update_unverified') && r.changelog ? `<div class="muted" title="${esc(r.changelog)}">Changes: ${esc(r.changelog.replace(/\s+/g, ' ').slice(0, 90))}...</div>` : ''}</td><td>${sel(r)}</td></tr>`; }).join('');
  out.innerHTML = `${c.blockers.length ? `<div class="banner crit"><span class="icon">✖</span><div><div class="big">The upgrade is not possible as it stands</div><div>${c.blockers.map(esc).join('<br>')}</div></div></div>` : '<div class="banner ok"><span class="icon">✔</span><div><div class="big">No blockers found</div><div class="muted">Review the notes and plugin actions below, then press "Start upgrade".</div></div></div>'}
    ${c.warnings.length ? `<div class="notice warn" style="margin:8px 0">${c.warnings.map(esc).join('<br>')}</div>` : ''}
    <div class="grid g2" style="margin:8px 0">${info.map(h => `<div class="card">${h}</div>`).join('')}</div>
    <div class="tbl-wrap"><table><thead><tr><th>Plugin</th><th>Target version</th><th>Compatibility</th><th>Dependencies / notes</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table></div>
    <div style="margin-top:10px">${ver ? '' : `<label class="inline"><input type="checkbox" id="mcu-bw"> also back up the worlds (takes longer, plugin data is always backed up)</label><br>`}
      ${c.java && c.java.fix === 'install' ? `<label class="inline"><input type="checkbox" id="mcu-java" checked> install Java ${c.java.required} via apt (${esc(c.java.package)}) and select it for the Minecraft server (<span class="mono">/etc/init.d/minecraft</span>, the original is backed up)</label>` : ''}</div>
    <div class="muted small" style="margin-top:8px">Steps: check downloads → warn players → stop server → backup (verified) → swap (a version upgrade also updates the version number in the MOTD) → start and check the log. If the server does not start, everything is restored from the backup automatically. Afterwards "Roll back" stays available in the history (game progress since the upgrade is lost).</div>`;
}

async function mcuStart(m) {
  const c = mcu.chk; if (!c || c.blockers.length) return false;
  const actions = {}; $$('#mcu-result select[data-f]', m.el).forEach(s => actions[s.dataset.f] = s.value);
  const ups = Object.entries(actions).filter(([, v]) => v === 'update').length, dis = Object.entries(actions).filter(([, v]) => v === 'disable').map(([k]) => k);
  const ver = c.mode === 'version';
  if (!ver && !ups) { toast('No plugin updates selected', 'err'); return false; }
  const players = c.players ? `<div class="notice warn" style="margin:8px 0"><b>${c.players} players online</b>. They get a warning 60 seconds beforehand and are then disconnected.</div>` : '';
  const ok = await confirmBox(`<b>${ver ? `Upgrade Minecraft ${esc(c.current.mc)} → ${esc(c.target)}` : 'Install plugin updates'}?</b>${players}
    <ul><li>${ups} plugin(s) are updated${dis.length ? `, <b>${dis.length} disabled</b> (${dis.map(esc).join(', ')})` : ''}.</li>
    <li>The server is <b>stopped</b>, a <b>backup</b> (${ver || $('#mcu-bw', m.el)?.checked ? 'worlds + configuration' : 'configuration + plugin data'}) is created and verified, then the server is started again.</li>
    ${ver ? '<li><b>Worlds are converted to the new version on the first start</b>, and that can only be undone through the backup.</li>' : ''}
    <li>Total time: ${ver ? 'about 15–40 minutes' : 'about 5–15 minutes'}; automatic rollback if the start fails.</li></ul>`, { danger: true, ok: 'Run now', title: 'Start upgrade' });
  if (!ok) return false;
  const r = await act(() => post('/api/mcupgrade/start', { target: c.target, actions, confirm: 'upgrade', options: { install_java: !!$('#mcu-java', m.el)?.checked, backup_worlds: !!$('#mcu-bw', m.el)?.checked } }));
  if (!r) return false;
  m.close(); runJob(r.job, ver ? `Upgrade ${c.current.mc} → ${c.target}` : 'Plugin upgrade'); return true;
}

A['mcu-delbackup'] = async d => {
  const v = await formBox('Delete upgrade backup', [{ name: 'confirm', label: `The backup from before the upgrade ${esc(d.v)}${d.to ? ' → ' + esc(d.to) : ''} (${bytes(d.size)}: worlds, configuration, Paper jar) will be <b>deleted permanently</b>. Afterwards it is <b>no longer possible to roll back</b> to that state. The nightly backup is not touched.<br>Type "delete" to confirm:`, placeholder: 'delete' }], 'Delete backup');
  if (!v) return;
  const r = await act(() => post('/api/mcupgrade/backup/delete', { id: d.id, confirm: v.confirm }));
  if (r) { toast(`Backup deleted, ${bytes(r.freed)} freed`, 'ok'); refreshPage(); }
};
A['mcu-rollback'] = async d => {
  const v = await formBox('Roll back to the state before the upgrade', [{ name: 'confirm', label: `<b>Warning:</b> The server is stopped. Worlds, plugins, configuration, Paper jar and Java setting are restored from the backup taken before the upgrade (Minecraft ${esc(d.v)}). <b>Everything that happened in the game since the upgrade is lost.</b><br>Type "rollback" to confirm:`, placeholder: 'rollback' }], 'Roll back');
  if (!v) return;
  const r = await act(() => post('/api/mcupgrade/rollback', { id: d.id, confirm: v.confirm }));
  if (r) runJob(r.job, 'Rollback to ' + d.v);
};
