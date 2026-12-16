'use strict';
const dk = { tab: 'containers', filter: '', onlyRunning: false };

registerPage({ id: 'docker', title: 'Docker containers', icon: '🐳', order: 50, auto: 20, async render(el) {
  const t = tabs({ containers: 'Container', images: 'Images', system: 'System' }, dk.tab, 'dk-tab');
  const fn = { containers: dkContainers, images: dkImages, system: dkSystem }[dk.tab];
  const keep = $('#dk-filter') ? $('#dk-filter').value : dk.filter;
  el.innerHTML = t + await fn();
  if ($('#dk-filter')) { $('#dk-filter').value = keep; dkFilter(); }
} });
A['dk-tab'] = d => { dk.tab = d.tab; refreshPage(); };

const EXPO = { open: ['crit', 'public'], restricted: ['warn', 'restricted'], blocked: ['ok', 'blocked'], local: ['info', 'local'] };
async function dkContainers() {
  const o = await api('/api/docker/containers');
  const s = o.summary;
  const stBadge = c => c.restarting ? badge('crit', 'restart loop') : c.running ? (c.health === 'unhealthy' ? badge('crit', 'unhealthy') : c.state === 'paused' ? badge('warn', 'paused') : badge('ok', c.health === 'healthy' ? 'healthy' : 'running')) : badge(c.exit_code ? 'warn' : 'info', c.exit_code ? 'exited (' + c.exit_code + ')' : 'stopped');
  const ports = c => c.ports.filter(p => p.host_port).map(p => { const e = EXPO[p.exposure?.verdict]; return `<span class="mono" title="${esc(p.exposure?.detail || '')}">${p.host_ip === '127.0.0.1' ? '127.0.0.1:' : ''}${p.host_port}→${p.container_port}/${p.proto}</span>${e ? ' ' + badge(e[0], e[1]) : ''}`; }).join('<br>') || '<span class="muted">–</span>';
  let rows = o.containers; if (dk.onlyRunning) rows = rows.filter(c => c.running);
  return `<div class="grid g4">
    <div class="card kpi"><div class="l">Container</div><div class="v">${s.total}</div><div class="s">${s.running} running · ${s.stopped} stopped</div></div>
    <div class="card kpi"><div class="l">Problems</div><div class="v" style="color:var(--${s.unhealthy ? 'crit' : 'ok'})">${s.unhealthy}</div><div class="s">unhealthy</div></div>
    <div class="card kpi"><div class="l">CPU total</div><div class="v">${pct(o.containers.reduce((a, c) => a + (c.stats?.cpu || 0), 0))}</div><div class="s">all containers</div></div>
    <div class="card kpi"><div class="l">RAM total</div><div class="v">${bytes(o.containers.reduce((a, c) => a + (c.stats?.mem || 0), 0))}</div><div class="s">all containers</div></div></div>
  <div class="card"><div class="toolbar"><input id="dk-filter" placeholder="Filter..." data-input="dkFilter" style="min-width:220px"><label class="inline"><input type="checkbox" ${dk.onlyRunning ? 'checked' : ''} data-act="dk-run"> running only</label><div class="grow"></div><span class="muted small">${s.updates_checked ? 'Image updates checked ' + ago(s.updates_checked) + ' · ' + s.updates + ' available' : 'Image updates not checked yet'}</span>${isAdmin() ? btn('dk-check', 'Check for updates') : ''}</div>${table([
    { h: 'Name', f: c => `<b>${esc(c.name)}</b><div class="muted small">${esc(c.image)}${c.compose ? ' · ' + esc(c.compose) : ''}</div>` },
    { h: 'Status', f: c => stBadge(c) + `<div class="muted small">${c.running ? (c.started ? dur(Date.now() / 1000 - c.started) : '') : (c.finished ? ago(c.finished) : '')}${c.restart_count ? ` · ${c.restart_count}× restarts` : ''}</div>` },
    { h: 'CPU', cls: 'num', f: c => c.stats ? pct(c.stats.cpu) : '–' }, { h: 'RAM', cls: 'num', f: c => c.stats ? bytes(c.stats.mem) : '–' },
    { h: 'Image update', f: dkUpdateBadge },
    { h: 'Ports (Host→Container)', cls: 'wrap', f: ports },
    { h: '', f: c => `<div class="btns">${isAdmin() && (c.update?.status === 'update' || c.update?.stale_container) && c.update_mode ? btn('dk-update', 'Update', { n: c.name, m: c.update_mode, i: c.image, ...(c.update.guard ? { gl: c.update.guard.local || '', gr: c.update.guard.remote || '', gj: c.update.guard.major_jump ? '1' : '0' } : {}) }, 'primary') : ''}${isAdmin() && c.rollback ? btn('dk-rollback', 'Rollback', { n: c.name, v: c.rollback.image_id, t: dt(c.rollback.ts) }) : ''}${isAdmin() ? (c.running ? btn('dk', 'Restart', { n: c.name, a: 'restart' }) + btn('dk', 'Stop', { n: c.name, a: 'stop' }, 'danger') : btn('dk', 'Start', { n: c.name, a: 'start' }, 'primary')) : ''}${btn('goto-log', 'Logs', { src: 'docker:' + c.name })}${isAdmin() ? btn('dk-info', 'Details', { n: c.name }) : ''}</div>` },
  ], rows)}</div>`;
}
function dkFilter() { const q = ($('#dk-filter')?.value || '').toLowerCase(); dk.filter = q; $$('#view tbody tr').forEach(tr => tr.style.display = !q || tr.textContent.toLowerCase().includes(q) ? '' : 'none'); }
window.dkFilter = dkFilter;
A['dk-run'] = (d, el) => { dk.onlyRunning = el.checked; refreshPage(); };
A.dk = async d => {
  if (['stop', 'restart'].includes(d.a) && !await confirmBox(`${d.a === 'stop' ? 'Stop' : 'Restart'} the container <b>${esc(d.n)}</b>?`, { danger: d.a === 'stop' })) return;
  await act(() => post(`/api/docker/containers/${encodeURIComponent(d.n)}/${d.a}`), 'Done'); refreshPage(); pollHealth();
};
A['dk-info'] = async d => {
  const c = await api('/api/docker/containers/' + encodeURIComponent(d.n));
  modal({ title: esc(c.name), wide: true, buttons: [...(c.update_mode ? [{ label: c.update_mode === 'compose' ? 'Update image (pull + up)' : 'Update image (recreate container)', cls: 'primary', onclick: () => A['dk-update']({ n: c.name, m: c.update_mode, i: c.image }) }] : []), { label: 'Close' }], body: `
    ${kv({ Image: esc(c.image), Command: `<span class="mono">${esc(c.cmd)}</span>`, Restart_Policy: esc(c.restart_policy), Networks: c.networks.map(esc).join(', '), Network_mode: esc(c.net_mode), Compose: c.compose ? esc(c.compose) + ' (' + esc(c.compose_dir || '') + ')' : '', Created: dt(c.created), Privileged: c.privileged ? badge('warn', 'yes') : 'no', Memory_limit: c.mem_limit ? bytes(c.mem_limit) : 'none', Healthcheck: c.health ? esc(c.health) + (c.health_log.length ? `<pre class="log">${c.health_log.map(esc).join('\n')}</pre>` : '') : 'none' })}
    <h4 style="margin-top:12px">Mounts</h4>${table([{ h: 'Type', f: m => esc(m.type) }, { h: 'Source', cls: 'mono wrap', f: m => esc(m.src) }, { h: 'Target', cls: 'mono wrap', f: m => esc(m.dst) }, { h: 'RW', f: m => m.rw ? 'yes' : 'read only' }], c.mounts, { empty: 'none' })}
    <h4 style="margin-top:12px">Environment variables (secrets masked)</h4><pre class="log">${c.env.map(esc).join('\n') || '(none)'}</pre>` });
};

async function dkImages() {
  const o = await api('/api/docker/images');
  const ud = ((await api('/api/updates/docker').catch(() => ({}))).state || {}).images || {};
  const upd = i => ud[i.repo + ':' + i.tag] || ud[i.repo];
  const dang = o.images.filter(i => i.dangling).length;
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Images (${o.images.length})</h3><div class="grow"></div>${isAdmin() ? btn('dk-prune', `Delete unused (dangling) images${dang ? ' (' + dang + ')' : ''}`, { w: 'images' }) : ''}</div>${table([
    { h: 'Repository', f: i => `<b>${esc(i.repo)}</b>` }, { h: 'Tag', f: i => esc(i.tag) }, { h: 'ID', cls: 'mono', f: i => esc(i.id) }, { h: 'Size', cls: 'num', f: i => esc(i.size) }, { h: 'Created', f: i => esc(i.created) },
    { h: 'Status', f: i => (i.dangling ? badge('warn', 'dangling') : i.in_use ? badge('ok', 'in use') : badge('info', 'unused')) + (i.rollback_for.length ? `<div class="muted small" title="Needed for a rollback and removed along with "Delete unused images"">Rollback image:  ${esc(i.rollback_for.join(', '))}</div>` : '') },
    { h: 'Update', f: i => { const u = upd(i); return !u ? '<span class="muted">–</span>' : u.status === 'update' ? badge('warn', 'available') : u.status === 'ok' ? badge('ok', 'up to date') : u.status === 'local' ? badge('info', 'built locally') : '<span class="muted">–</span>'; } },
  ], o.images)}</div>`;
}
A['dk-prune'] = async d => {
  if (!await confirmBox('Delete dangling images permanently?', { danger: true })) return;
  try {
    let r;
    try { r = await post('/api/docker/prune', { what: d.w }); }
    catch (e) {
      if (!/Rollback-Images/.test(e.message)) throw e;
      if (!await confirmBox(`${esc(e.message)}<br><br>Afterwards <b>no rollback</b> is possible for these containers. Delete anyway?`, { danger: true, ok: 'Delete anyway' })) return;
      r = await post('/api/docker/prune', { what: d.w, force_rollback: true });
    }
    runJob(r.job, 'Docker Prune');
  } catch (e) { toast(e.message, 'err'); }
};
A['dk-rollback'] = async d => {
  if (!await confirmBox(`Roll the container <b>${esc(d.n)}</b> back to the state before the last update (image <span class="mono">${esc(d.v)}</span>, saved ${esc(d.t)})?<br>The container is recreated with the saved settings; if it is not stable afterwards, the current state is kept. Short downtime, data in volumes and directories is kept.<br><span class="muted small">The image tag then points to the old state again. Other containers with the same image are not affected, but would also get the old state if they are recreated later.</span>`, { danger: true, ok: 'Roll back' })) return;
  const r = await act(() => post(`/api/docker/containers/${encodeURIComponent(d.n)}/rollback`)); if (r) runJob(r.job, 'Rollback ' + d.n);
};

async function dkSystem() {
  const o = await api('/api/docker/system');
  return `<div class="grid g2"><div class="card"><h3>Disk usage (Docker ${esc(o.version)})</h3>${table([{ h: 'Type', f: d => esc(d.Type) }, { h: 'Count', cls: 'num', f: d => d.TotalCount }, { h: 'Active', cls: 'num', f: d => d.Active }, { h: 'Size', cls: 'num', f: d => esc(d.Size) }, { h: 'Reclaimable', cls: 'num', f: d => esc(d.Reclaimable) }], o.df)}</div>
  <div class="card"><h3>Networks</h3>${table([{ h: 'Name', f: n => esc(n.Name) }, { h: 'Driver', f: n => esc(n.Driver) }, { h: 'Scope', f: n => esc(n.Scope) }], o.networks)}</div></div>
  <div class="card"><h3>Volumes (${o.volumes.length})</h3>${table([{ h: 'Name', cls: 'mono wrap', f: v => esc(v.Name) }, { h: 'Driver', f: v => esc(v.Driver) }], o.volumes)}</div>`;
}
