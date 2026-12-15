'use strict';

const mc = { out: '' };
document.addEventListener('submit', async e => {
  const f = e.target.closest('[data-form="mc-cmd"]'); if (!f) return; e.preventDefault();
  const cmd = f.cmd.value.trim(); if (!cmd) return;
  try { const r = await post('/api/minecraft/command', { command: cmd }); mc.out = r.output.join('\n') || '(command sent, no direct output)'; f.cmd.value = ''; refreshPage(); } catch (err) { fail(err); }
});
registerPage({ id: 'minecraft', title: 'Minecraft server', icon: '⛏', order: 71, auto: 20, async render(el) {
  const o = await api('/api/minecraft/overview'); const p = o.process, pg = o.ping, b = o.backup;
  const online = pg.online ? pg.sample.length ? pg.sample : o.log.online?.map(x => x.player) || [] : [];
  const log = isAdmin() ? (await api('/api/minecraft/log?lines=80')).lines : [];
  const heap = p && o.xmx ? p.rss / o.xmx * 100 : null;
  el.innerHTML = `
  <div class="grid g4">
    <div class="card kpi"><div class="l">Server</div><div class="v">${o.running ? '✔ running' : '✖ off'}</div><div class="s">${p ? 'for ' + dur(p.uptime) : ''}${pg.online ? ' · ' + esc(pg.version) : ''}</div></div>
    <div class="card kpi"><div class="l">Players</div><div class="v">${pg.online ? pg.players_online + ' / ' + pg.players_max : '–'}</div><div class="s">${online.map(esc).join(', ') || 'nobody online'}</div></div>
    <div class="card kpi"><div class="l">Memory (RSS)</div><div class="v">${p ? bytes(p.rss) : '–'}</div><div class="s">${o.xmx ? 'Xmx ' + bytes(o.xmx) : ''}${p ? ' · CPU ' + pct(p.cpu) : ''}</div>${heap ? bar(heap, 95, 110) : ''}</div>
    <div class="card kpi"><div class="l">Last backup</div><div class="v" style="color:var(--${b.age_hours > b.max_age ? 'crit' : 'ok'})">${b.age_hours != null ? b.age_hours.toFixed(0) + ' h' : '–'}</div><div class="s">${b.count} backups · ${bytes(b.total_size)}</div></div></div>
  ${isAdmin() ? `<div class="card"><div class="toolbar"><h3 style="margin:0">Controls</h3><div class="grow"></div>${btn('mc-svc', 'Start', { a: 'start' }, 'primary')}${btn('mc-svc', 'Restart', { a: 'restart' })}${btn('mc-svc', 'Stop', { a: 'stop' }, 'danger')}${btn('mc-svc', 'Back up now', { a: 'backup' })}${btn('mc-tps', 'Measure TPS')}${btn('goto-cfg', 'server.properties', { id: 'mc.properties' })}</div>
    <div class="muted small">Start, stop and backup use the existing init script (<span class="mono">/etc/init.d/minecraft</span>, screen session).</div></div>` : ''}
  <div class="grid g2">
    <div class="card"><h3>Server info</h3>${kv({ MOTD: esc(pg.motd || o.properties.motd), Version: esc(pg.version), Paper: esc((() => { try { return JSON.parse(o.version).currentVersion || ''; } catch (e) { return ''; } })()), 'Ping': pg.online ? pg.latency_ms + ' ms' : badge('crit', pg.error), 'Startup time': o.log.startup_seconds ? o.log.startup_seconds + ' s' : '', 'Lag warnings (10 min)': o.log.lag_warnings_10m, 'Errors (1 h)': o.log.errors_1h, Whitelist: esc(o.properties['white-list']), Difficulty: esc(o.properties.difficulty), 'View distance': esc(o.properties['view-distance']), 'Online mode': esc(o.properties['online-mode']) })}</div>
    <div class="card"><h3>Players & permissions</h3>${kv({ 'Whitelist': o.whitelist.map(esc).join(', ') || '–', 'Operators': o.ops.map(esc).join(', ') || '–', 'Banned': o.banned.map(esc).join(', ') || '–' })}
      ${isAdmin() ? `<div class="btns" style="margin-top:10px">${btn('mc-player', 'Whitelist +', { a: 'whitelist_add' })}${btn('mc-player', 'Whitelist −', { a: 'whitelist_remove' })}${btn('mc-player', 'Kick', { a: 'kick' })}${btn('mc-player', 'Ban', { a: 'ban' }, 'danger')}${btn('mc-player', 'Unban', { a: 'pardon' })}</div>` : ''}</div></div>
  <div class="grid g2">
    <div class="card"><h3>Worlds</h3>${table([{ h: 'World', f: w => w.sub ? `<span class="muted">↳</span> ${esc(w.name)}${w.folder ? ` <span class="muted small mono">${esc(w.folder)}</span>` : ''}` : `<b>${esc(w.name)}</b>` }, { h: 'Size', cls: 'num', f: w => bytes(w.size) }], o.worlds)}</div>
    <div class="card"><h3>Backups</h3>${table([{ h: 'File', cls: 'mono wrap', f: x => esc(x.name) }, { h: 'Size', cls: 'num', f: x => bytes(x.size) }, { h: 'Created', f: x => dt(x.mtime) }], o.backups.slice(0, 8))}</div></div>
  <div id="mc-upd"></div>
  <div class="grid g2"><div class="card"><h3>Plugins (${o.plugins.length})</h3><div class="mono muted">${o.plugins.map(x => esc(x.name.replace('.jar', ''))).join(' · ')}</div></div>
    <div class="card"><h3>Crash reports</h3>${o.crash_reports.length ? o.crash_reports.map(n => `<div>${btn('mc-crash', esc(n), { n })}</div>`).join('') : empty('no crash reports ✔')}</div></div>
  ${isAdmin() ? `<div class="card"><h3>Console</h3><form data-form="mc-cmd" class="toolbar"><input name="cmd" placeholder="Server command (without /), e.g. say Hello or list" style="flex:1;min-width:240px" autocomplete="off"><button class="btn primary" type="submit">Send</button></form>
    <pre class="log" style="margin-bottom:10px;display:${mc.out ? 'block' : 'none'}">${esc(mc.out)}</pre><h4>Log (latest.log, 80 lines)</h4>${logHtml(log)}</div>` : ''}`;
  mcUpdates();
} });
A['mc-svc'] = async d => {
  const txt = { start: 'Start the Minecraft server?', stop: '<b>Stop the Minecraft server?</b> Players are disconnected, the world is saved first.', restart: '<b>Restart the Minecraft server?</b> Players are disconnected.', backup: 'Create a world backup now? (Takes several minutes, writes are paused during the backup.)' }[d.a];
  if (!await confirmBox(txt, { danger: ['stop', 'restart'].includes(d.a) })) return;
  const r = await post('/api/minecraft/service/' + d.a); runJob(r.job, 'Minecraft: ' + d.a);
};
A['mc-tps'] = async () => { toast('Querying TPS...'); const r = await post_get('/api/minecraft/tps'); toast(r.tps ? `TPS (1m/5m/15m): ${r.tps.join(' / ')}` : 'No TPS output received', r.tps ? 'ok' : 'err'); };
async function post_get(u) { return api(u); }
A['mc-player'] = async d => {
  const v = await formBox({ whitelist_add: 'Add to whitelist', whitelist_remove: 'Remove from whitelist', kick: 'Kick player', ban: 'Ban player', pardon: 'Unban player' }[d.a], [{ name: 'name', label: 'Player name' }], 'Run');
  if (v) { const r = await act(() => post('/api/minecraft/player/' + d.a, v)); if (r) toast((r.output || []).join('\n') || 'Command sent', 'ok'); refreshPage(); }
};
A['mc-crash'] = async d => showText(d.n, (await api('/api/minecraft/crash/' + encodeURIComponent(d.n))).text);

const md = { tab: 'library', path: '', statPath: '', busy: false, sel: new Set(), f: { q: '', res: '', codec: '', container: '', path: '', convertible: '', sort: 'size', dir: 'desc', offset: 0 }, filters: null };
registerPage({ id: 'media', title: 'Media & downloads', icon: '🎬', order: 72, auto: () => (md.tab === 'convert' || md.busy) ? 3 : 30, async render(el) {
  const t = tabs({ library: 'Library', stats: 'Statistics', files: 'Files', convert: 'Conversion', jf: 'Jellyfin', jd: 'jDownloader' }, md.tab, 'md-tab');
  el.innerHTML = t + await { library: mdLibrary, stats: mdStats, files: mdFiles, convert: mdConvert, jf: mdJellyfin, jd: mdJd }[md.tab]();
} });
A['md-tab'] = d => { md.tab = d.tab; refreshPage(); };

async function mdLibrary() {
  const [l, b] = await Promise.all([api('/api/media/library'), api('/api/media/browse?path=' + encodeURIComponent(md.path))]);
  const recent = await api('/api/media/recent');
  const crumbs = ['<a href="#" data-act="md-go" data-p="">Library</a>', ...md.path.split('/').filter(Boolean).map((s, i, a) => `<a href="#" data-act="md-go" data-p="${esc(a.slice(0, i + 1).join('/'))}">${esc(s)}</a>`)].join(' / ');
  return `<div class="grid g4"><div class="card kpi"><div class="l">Storage /home</div><div class="v" style="color:var(--${l.disk.percent >= 95 ? 'crit' : l.disk.percent >= 85 ? 'warn' : 'ok'})">${pct(l.disk.percent)}</div><div class="s">${bytes(l.disk.free)} free of ${bytes(l.disk.total)}</div>${bar(l.disk.percent)}</div>
    ${l.dirs.map(d => `<div class="card kpi"><div class="l">${esc(d.name)}</div><div class="v">${d.size == null ? '…' : bytes(d.size)}</div><div class="s">${d.items} entries (top level)</div></div>`).join('')}</div>
  ${l.disk.percent >= 90 ? `<div class="notice ${l.disk.percent >= 95 ? 'crit' : 'warn'}"><b>Low disk space:</b> only ${bytes(l.disk.free)} left on the /home (media) disk.</div>` : ''}
  <div class="card"><div class="toolbar"><h3 style="margin:0">Files</h3><span class="muted">${crumbs}</span><div class="grow"></div>${isAdmin() ? btn('md-mkdir', '+ Folder') : ''}</div>${table([
    { h: 'Name', cls: 'wrap', f: e => e.dir ? `<a href="#" data-act="md-go" data-p="${esc((md.path ? md.path + '/' : '') + e.name)}">📁 ${esc(e.name)}</a>` : '📄 ' + esc(e.name) },
    { h: 'Size', cls: 'num', f: e => e.dir ? '' : bytes(e.size) }, { h: 'Modified', f: e => dt(e.mtime) },
    { h: '', f: e => isAdmin() ? `<div class="btns">${btn('md-move', 'Move', { n: e.name })}${md.path ? btn('md-del', 'Delete', { n: e.name }, 'danger') : ''}</div>` : '' },
  ], b.entries, { empty: 'Folder is empty' })}</div>
  <div class="card"><h3>New in the last 7 days</h3>${recent.computing ? '<div class="muted">Being calculated in the background... (large library, please wait a moment)</div>' : table([{ h: 'File', cls: 'wrap mono', f: f => esc(f.path) }, { h: 'Size', cls: 'num', f: f => bytes(f.size) }, { h: 'Time', f: f => dt(f.mtime) }], recent.files.slice(0, 25), { empty: 'no new files' })}</div>`;
}
A['md-go'] = d => { md.path = d.p; refreshPage(); };
const mdRel = n => (md.path ? md.path + '/' : '') + n;
A['md-mkdir'] = async () => { const v = await formBox('New folder', [{ name: 'n', label: 'Name' }]); if (v) { await act(() => post('/api/media/fs/mkdir', { path: mdRel(v.n) }), 'Folder created'); refreshPage(); } };
A['md-move'] = async d => { const v = await formBox('Move / rename', [{ name: 'dst', label: 'New path (relative to the media library)', value: mdRel(d.n) }], 'Move'); if (v) { await act(() => post('/api/media/fs/move', { src: mdRel(d.n), dst: v.dst }), 'Moved'); refreshPage(); } };
A['md-del'] = async d => { const v = await formBox('Delete permanently', [{ name: 'c', label: `Type the name to confirm: <b>${esc(d.n)}</b>` }], 'Delete'); if (v) { await act(() => post('/api/media/fs/delete', { path: mdRel(d.n), confirm: v.c }), 'Deleted'); refreshPage(); } };

async function mdJellyfin() {
  const o = await api('/api/media/jellyfin'); const i = o.info, e = o.extra;
  const logs = isAdmin() ? (await api('/api/media/jellyfin/log?lines=60')).lines : [];
  return `<div class="grid g4"><div class="card kpi"><div class="l">Jellyfin</div><div class="v">${i.up ? '✔ ' + esc(i.health) : '✖ down'}</div><div class="s">${i.up ? 'v' + esc(i.version) + ' · ' + esc(i.name) : esc(i.error)}</div></div>
    <div class="card kpi"><div class="l">Active streams</div><div class="v">${i.sessions ? i.sessions.length : '–'}</div><div class="s">${i.api_key ? '' : 'API key needed'}</div></div>
    <div class="card kpi"><div class="l">Hardware transcoding</div><div class="v">${e.hw_device ? '✔' : '✖'}</div><div class="s">/dev/dri/renderD128</div></div>
    <div class="card kpi"><div class="l">RAM / metadata</div><div class="v">${e.memory ? bytes(e.memory) : '–'}</div><div class="s">/var/lib/jellyfin: ${o.metadata_size ? bytes(o.metadata_size) : '…'}</div></div></div>
  <div class="notice small">Jellyfin runs <b>natively as a systemd service</b> here (port 8096), not as a Docker container. ${i.api_key ? '' : 'For streams, library counts and "Scan library", put an API key (Jellyfin → Dashboard → API keys) into <span class="mono">data/config.json</span> under <span class="mono">jellyfin.api_key</span>.'}</div>
  ${i.sessions ? `<div class="card"><h3>Current playback</h3>${table([{ h: 'User', f: s => esc(s.user) }, { h: 'Title', f: s => esc(s.playing) }, { h: 'Device', f: s => esc(s.client + ' / ' + s.device) }, { h: '', f: s => s.transcoding ? badge('warn', 'Transcoding') : badge('ok', 'Direct') }], i.sessions, { empty: 'Nobody is streaming right now' })}</div>` : ''}
  ${i.counts ? `<div class="card"><h3>Library</h3>${kv({ Movies: i.counts.MovieCount, Series: i.counts.SeriesCount, Episodes: i.counts.EpisodeCount, Albums: i.counts.AlbumCount })}${isAdmin() ? `<div class="toolbar" style="margin-top:10px">${btn('jf-scan', 'Scan library')}</div>` : ''}</div>` : ''}
  ${i.tasks ? `<div class="card"><h3>Scheduled tasks</h3>${table([{ h: 'Name', f: t => esc(t.name) }, { h: 'Status', f: t => esc(t.state) }, { h: 'Last result', f: t => esc(t.last || '–') }], i.tasks)}</div>` : ''}
  <div class="grid g2"><div class="card"><h3>Related containers</h3>${table([{ h: 'Name', f: c => esc(c.name) }, { h: 'Status', f: c => badge(c.state === 'running' ? 'ok' : 'info', c.state + (c.health ? ' / ' + c.health : '')) }], o.related)}${btn('goto-svc', 'Manage service', {})}</div>
  <div class="card"><h3>Jellyfin log</h3>${logHtml(logs)}</div></div>`;
}
A['goto-svc'] = () => location.hash = '#/services';
A['jf-scan'] = async () => { await act(() => post('/api/media/jellyfin/scan'), 'Library scan started'); };

async function mdJd() {
  const o = await api('/api/media/jdownloader'); const p = o.process;
  const logs = isAdmin() ? (await api('/api/media/jdownloader/log?lines=60')).lines : [];
  return `<div class="grid g4"><div class="card kpi"><div class="l">jDownloader</div><div class="v">${o.running ? '✔ running' : '✖ off'}</div><div class="s">${p ? 'for ' + dur(p.uptime) : ''} ${o.build ? '· build ' + esc(o.build.slice(4, 16)) : ''}</div></div>
    <div class="card kpi"><div class="l">Memory</div><div class="v">${p ? bytes(p.rss) : '–'}</div><div class="s">${p ? 'CPU ' + pct(p.cpu) : ''}</div></div>
    <div class="card kpi"><div class="l">Download folder</div><div class="v">${o.inbox_size != null ? bytes(o.inbox_size) : '…'}</div><div class="s mono">${esc(o.download_dir)}</div></div>
    <div class="card kpi"><div class="l">Unfinished downloads</div><div class="v">${o.partial}</div><div class="s">.part files</div></div></div>
  <div class="card"><div class="toolbar"><h3 style="margin:0">Service</h3><div class="grow"></div>${isAdmin() ? `${btn('svc', 'Restart', { u: 'jdownloader', a: 'restart' })}${btn('svc', 'Stop', { u: 'jdownloader', a: 'stop' }, 'danger')}${btn('svc', 'Start', { u: 'jdownloader', a: 'start' }, 'primary')}` : ''}</div><div class="muted small">Runs headless and is controlled through MyJDownloader; here you see its state, files and logs.</div></div>
  <div class="grid g2"><div class="card"><h3>Newest files in the download folder</h3>${table([{ h: 'Name', cls: 'wrap', f: f => (f.dir ? '📁 ' : '') + esc(f.name) }, { h: 'Size', cls: 'num', f: f => f.dir ? '' : bytes(f.size) }, { h: 'Time', f: f => dt(f.mtime) }], o.files.slice(0, 20), { empty: 'The folder is empty' })}</div>
  <div class="card"><h3>Log</h3>${logHtml(logs)}</div></div>`;
}
