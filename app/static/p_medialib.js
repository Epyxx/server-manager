'use strict';

const fmtDur = s => { s = Math.round(s || 0); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`; };
const fmtRt = s => { s = Math.round(s || 0); const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60), x = s % 60; return h ? `${h}:${String(m).padStart(2, '0')}:${String(x).padStart(2, '0')}` : `${m}:${String(x).padStart(2, '0')}`; };
const mbit = b => b ? (b / 1e6).toFixed(1) + ' Mbit/s' : '–';
const hbar = (v, max, cls = '') => `<div class="bar ${cls}" style="min-width:90px"><i style="width:${max ? Math.max(1, v / max * 100) : 0}%"></i></div>`;
const RES_BADGE = { '2160p': 'accent', '1440p': 'accent', '1080p': 'ok', '720p': 'info', '576p': 'warn', '480p': 'warn', 'SD': 'warn' };
const codecBadge = (c, l) => badge(c === 'hevc' ? 'ok' : c === 'h264' ? 'info' : 'warn', l || c);

async function mdStats() {
  if (!md.filters) md.filters = await api('/api/medialib/filters');
  const s = await api('/api/medialib/stats?path=' + encodeURIComponent(md.statPath));
  const sc = s.scan; md.busy = !!sc.running;
  const tot = s.totals;
  let scanBox;
  if (sc.running) {
    const f = sc.total ? sc.done / sc.total : 0;
    scanBox = `<div class="notice"><b>Scan running</b> (${esc(sc.mode)}) – ${esc(sc.phase)}: ${sc.done}/${sc.total} files · ${sc.errors} errors<div style="margin:8px 0">${bar(f * 100, 101, 101)}</div><div class="muted small mono">${esc(sc.current || '')}</div>${isAdmin() ? '<div style="margin-top:8px">' + btn('ml-scan-cancel', 'Cancel') + '</div>' : ''}</div>`;
  } else if (!sc.rows) {
    scanBox = `<div class="notice warn"><b>The library has not been analysed yet.</b> The scan reads resolution, codec and duration of every video file (ffprobe, low priority). With about 6,000 files this takes a few minutes, afterwards the results are cached. ${isAdmin() ? '<div style="margin-top:8px">' + btn('ml-scan', 'Analyse library now', { full: '1' }, 'primary') + '</div>' : ''}</div>`;
  } else {
    scanBox = `<div class="toolbar"><span class="muted">Last scan: ${sc.last_scan ? dt(sc.last_scan) : '–'} · ${sc.rows.toLocaleString('en-GB')} files in the database${sc.finished ? ` · last run: ${sc.new} new/changed, ${sc.removed} removed` : ''}</span><div class="grow"></div>${isAdmin() ? btn('ml-scan', 'Check for changes') + btn('ml-scan', 'Rescan everything', { full: '1' }) : ''}</div>`;
  }
  const dirOpts = ['<option value="">Whole library</option>'].concat((md.filters.dirs || []).map(d => `<option value="${esc(d)}" ${d === md.statPath ? 'selected' : ''}>${esc(d)}</option>`)).join('');
  if (!tot.files) return `${scanBox}<div class="card">${empty('No data. Run the scan first.')}</div>`;
  const maxRes = Math.max(...s.by_res.map(r => r.files), 1), maxCod = Math.max(...s.by_codec.map(r => r.files), 1);
  const resRows = s.by_res.map(r => `<tr><td>${badge(RES_BADGE[r.key] || 'info', r.key)}</td><td style="width:35%">${hbar(r.files, maxRes)}</td><td class="num">${r.files.toLocaleString('en-GB')}</td><td class="num">${bytes(r.size)}</td><td class="num">${fmtDur(r.duration)}</td><td class="num">${mbit(r.bitrate)}</td></tr>`).join('');
  const codRows = s.by_codec.map(r => `<tr><td>${codecBadge(r.key, r.label)}</td><td style="width:35%">${hbar(r.files, maxCod)}</td><td class="num">${r.files.toLocaleString('en-GB')}</td><td class="num">${bytes(r.size)}</td><td class="num">${fmtDur(r.duration)}</td><td class="num">${mbit(r.bitrate)}</td></tr>`).join('');
  const SHORT = { hevc: 'x265', h264: 'x264', mpeg4: 'MPEG-4', av1: 'AV1', mpeg2video: 'MPEG-2', vc1: 'VC-1' };
  const mcols = s.by_codec.slice().sort((x, y) => y.files - x.files).slice(0, 5).map(c => c.key);
  const mkey = c => mcols.includes(c) ? c : '_other';
  const mhead = [...mcols, ...(s.by_codec.some(c => !mcols.includes(c.key)) ? ['_other'] : [])];
  const cell = (res, k) => { const rows = s.matrix.filter(x => x.res === res && mkey(x.vcodec) === k); const f = rows.reduce((a, x) => a + x.files, 0), z = rows.reduce((a, x) => a + (x.size || 0), 0); return f ? `<td class="num" title="${bytes(z)}">${f.toLocaleString('en-GB')}</td>` : '<td class="num muted">·</td>'; };
  const matrix = `<table><thead><tr><th>Resolution</th>${mhead.map(k => `<th class="num" title="${esc(k === '_other' ? 'all other codecs' : (s.by_codec.find(c => c.key === k) || {}).label || k)}">${esc(k === '_other' ? 'Other' : SHORT[k] || k)}</th>`).join('')}</tr></thead><tbody>${s.by_res.map(r => `<tr><td>${badge(RES_BADGE[r.key] || 'info', r.key)}</td>${mhead.map(k => cell(r.key, k)).join('')}</tr>`).join('')}</tbody></table>`;
  const pot = s.potential, ex = s.extras;
  const potCard = (mode, title, sub, p) => `<div class="card"><h4>${title}</h4><div class="kpi"><div class="v">${p.est_saving ? '~' + bytes(p.est_saving) : '–'}</div><div class="s">estimated saving</div></div>
    <div class="muted small" style="margin:6px 0">${p.files.toLocaleString('en-GB')} files · ${bytes(p.size)} · ${fmtDur(p.duration)} runtime<br>${sub}${p.measured ? `<br>Estimate based on ${p.samples} earlier conversions` : ''}</div>
    ${isAdmin() && p.files && mode !== 'both' ? btn('ml-convert', 'Convert...', { mode, path: md.statPath }, 'primary') : ''}</div>`;
  const dirShare = (r) => `<div style="min-width:150px">${hbar(r.hevc, r.files, '')}</div><div class="muted small">${r.files ? Math.round(r.hevc / r.files * 100) : 0}% x265 · ${r.files ? Math.round(r.r1080 / r.files * 100) : 0}% 1080p</div>`;
  const fileRow = f => `<tr><td class="wrap mono small">${esc(f.path)}</td><td>${badge(RES_BADGE[f.res] || 'info', f.res)} <span class="muted small">${f.width}×${f.height}</span></td><td>${codecBadge(f.vcodec, f.vcodec)}</td><td class="num">${fmtRt(f.duration)}</td><td class="num">${bytes(f.size)}</td><td class="num">${mbit(f.bitrate)}</td></tr>`;
  const fileTable = rows => `<div class="tbl-wrap"><table><thead><tr><th>File</th><th>Resolution</th><th>Codec</th><th class="num">Duration</th><th class="num">Size</th><th class="num">Bitrate</th></tr></thead><tbody>${rows.map(fileRow).join('')}</tbody></table></div>`;
  const maxHist = Math.max(...s.duration_hist.map(h => h.files), 1);
  const order = ['up to 25 min', '25–60 min', '60–90 min', '90–120 min', 'over 2 h'];
  const hist = order.map(k => s.duration_hist.find(h => h.key === k)).filter(Boolean).map(h => `<tr><td>${esc(h.key)}</td><td style="width:50%">${hbar(h.files, maxHist)}</td><td class="num">${h.files.toLocaleString('en-GB')}</td></tr>`).join('');
  return `${scanBox}
  <div class="toolbar"><label class="inline">Area: <select data-change="ml-path" style="margin-left:6px">${dirOpts}</select></label><span class="muted small">${s.prefix ? 'Statistics for ' + esc(s.prefix) + ' only' : 'whole library'}</span></div>
  <div class="grid g4">
    <div class="card kpi"><div class="l">Video files</div><div class="v">${tot.files.toLocaleString('en-GB')}</div><div class="s">${tot.unreadable ? tot.unreadable + ' unreadable' : 'all readable'}</div></div>
    <div class="card kpi"><div class="l">Total size</div><div class="v">${bytes(tot.size)}</div><div class="s">avg ${bytes(tot.size / tot.files)} per file</div></div>
    <div class="card kpi"><div class="l">Total duration</div><div class="v">${fmtDur(tot.duration)}</div><div class="s">avg ${fmtDur(tot.duration / tot.files)} per file</div></div>
    <div class="card kpi"><div class="l">Avg bitrate</div><div class="v">${mbit(tot.bitrate)}</div><div class="s">${ex.ten_bit || 0} files 10-bit · ${ex.hdr || 0} HDR</div></div></div>
  <div class="grid g3">
    ${potCard('scale', '1080p → 720p (x265)', 'all 1080p files (MKV, MP4, AVI...), without HDR', pot.scale)}
    ${potCard('codec', 'Codec → x265', 'x264, XviD/DivX, MPEG-2/4 → x265, resolution stays', pot.codec)}
    ${potCard('both', 'Both together', 'shrink 1080p + re-encode the remaining old codecs', pot.both)}</div>
  ${ex.non_mkv ? `<div class="notice small"><b>${ex.non_mkv.toLocaleString('en-GB')}</b> file(s) are not MKV (MP4, AVI...). The converter also handles MP4, AVI, M4V, MOV and MPG; the result is always an MKV container (the extension becomes <span class="mono">.mkv</span>)${ex.no_convert ? `. <b>${ex.no_convert}</b> file(s) in other formats (e.g. TS, WMV, WebM) are not supported` : ''}.</div>` : ''}
  <div class="grid g2">
    <div class="card"><h3>Resolutions</h3><div class="tbl-wrap"><table><thead><tr><th></th><th></th><th class="num">Files</th><th class="num">Size</th><th class="num">Duration</th><th class="num">Avg bitrate</th></tr></thead><tbody>${resRows}</tbody></table></div></div>
    <div class="card"><h3>Codecs</h3><div class="tbl-wrap"><table><thead><tr><th></th><th></th><th class="num">Files</th><th class="num">Size</th><th class="num">Duration</th><th class="num">Avg bitrate</th></tr></thead><tbody>${codRows}</tbody></table></div></div></div>
  <div class="grid g2">
    <div class="card"><h3>Resolution × codec (number of files)</h3>${matrix}<div class="muted small" style="margin-top:8px">Hover over a number to see the size.</div></div>
    <div class="card"><h3>Containers</h3>${table([{ h: 'Format', f: c => `<b>.${esc(c.key)}</b>` }, { h: 'Files', cls: 'num', f: c => c.files.toLocaleString('en-GB') }, { h: 'Size', cls: 'num', f: c => bytes(c.size) }], s.by_container)}
      <h4 style="margin-top:14px">Duration distribution</h4><table><tbody>${hist}</tbody></table>
      <div class="muted small" style="margin-top:8px">${ex.multi_audio || 0} files with several audio tracks · ${ex.with_subs || 0} with subtitles</div></div></div>
  <div class="card"><h3>Directories</h3>${table([{ h: 'Area', f: d => `<b>${esc(d.key.replace(/\/$/, ''))}</b>` }, { h: 'Files', cls: 'num', f: d => d.files.toLocaleString('en-GB') }, { h: 'Size', cls: 'num', f: d => bytes(d.size) }, { h: 'Duration', cls: 'num', f: d => fmtDur(d.duration) }, { h: 'Share x265 / 1080p', f: dirShare }, { h: '', f: d => btn('ml-open-files', 'Files', { path: d.key.replace(/\/$/, '') }) }], s.by_dir)}</div>
  <div class="card"><h3>Biggest titles / series (top 25)</h3>${table([{ h: 'Title', cls: 'wrap', f: d => `<b>${esc(d.key.split('/').slice(2).join('/'))}</b><div class="muted small">${esc(d.key.split('/').slice(0, 2).join('/'))}</div>` }, { h: 'Files', cls: 'num', f: d => d.files }, { h: 'Size', cls: 'num', f: d => bytes(d.size) }, { h: 'Duration', cls: 'num', f: d => fmtDur(d.duration) }, { h: 'Avg per hour', cls: 'num', f: d => d.duration ? bytes(d.size / (d.duration / 3600)) : '–' }, { h: 'x265 / 1080p', f: dirShare }, { h: '', f: d => btn('ml-open-files', 'Files', { path: d.key }) }], s.titles)}</div>
  <div class="grid g2">
    <div class="card"><h3>Biggest files</h3>${fileTable(s.biggest)}</div>
    <div class="card"><h3>Highest bitrate (space hogs)</h3>${fileTable(s.hungry)}</div></div>
  <div class="card"><h3>Longest files</h3>${fileTable(s.longest)}</div>`;
}
A['ml-path'] = (d, el) => { md.statPath = el.value; refreshPage(); };
A['ml-scan'] = async d => { const r = await act(() => post('/api/medialib/scan', { full: !!d.full }), 'Scan started'); md.busy = true; refreshPage(); };
A['ml-scan-cancel'] = async () => { await post('/api/medialib/scan/cancel'); toast('Cancelling the scan...'); };
A['ml-open-files'] = d => { md.f = { ...md.f, path: d.path, offset: 0 }; md.tab = 'files'; refreshPage(); };

async function mdFiles() {
  if (!md.filters) md.filters = await api('/api/medialib/filters');
  const f = md.f, F = md.filters;
  const q = new URLSearchParams({ sort: f.sort, dir: f.dir, limit: 100, offset: f.offset });
  ['q', 'res', 'codec', 'container', 'path', 'convertible'].forEach(k => f[k] && q.set(k, f[k]));
  const r = await api('/api/medialib/files?' + q);
  const sortTh = (key, label, cls = '') => `<th class="${cls}"><a href="#" data-act="mdf-sort" data-k="${key}" style="color:inherit">${label}${f.sort === key ? (f.dir === 'asc' ? ' ▲' : ' ▼') : ''}</a></th>`;
  const sel = md.sel;
  const opt = (arr, val, label = x => x) => ['<option value="">all</option>'].concat(arr.map(x => { const v = x.key ?? x; return `<option value="${esc(v)}" ${v === val ? 'selected' : ''}>${esc(x.label ?? label(x))}</option>`; })).join('');
  const rows = r.files.map(x => `<tr><td><input type="checkbox" data-act="mdf-sel" data-p="${esc(x.path)}" ${sel.has(x.path) ? 'checked' : ''}></td>
    <td class="wrap"><div>${esc(x.path.split('/').pop())}</div><div class="muted small mono">${esc(x.path.split('/').slice(0, -1).join('/'))}</div></td>
    <td>${badge(RES_BADGE[x.res] || 'info', x.res)} <span class="muted small">${x.width}×${x.height}</span></td><td>${codecBadge(x.vcodec, x.codec_label)}${x.pix_fmt && x.pix_fmt.includes('10') ? ' <span class="muted small">10-bit</span>' : ''}${x.hdr ? ' ' + badge('warn', 'HDR') : ''}</td>
    <td class="num">${fmtRt(x.duration)}</td><td class="num">${bytes(x.size)}</td><td class="num">${mbit(x.bitrate)}</td><td class="small">${x.audio}♪ ${x.subs}💬 <span class="muted">${esc(x.langs || '')}</span></td>
    <td>${x.can_scale ? badge('ok', '→720p') : ''} ${x.can_codec ? badge('accent', '→x265') : ''}${x.container !== 'mkv' ? ' <span class="muted small">.' + esc(x.container) + ' → .mkv</span>' : ''}</td></tr>`).join('');
  const pages = Math.ceil(r.total / 100), page = Math.floor(f.offset / 100) + 1;
  return `<div class="card"><div class="toolbar">
    <input data-input="mdFilter" id="mdf-q" placeholder="Search in the path..." value="${esc(f.q)}" style="min-width:200px">
    <select data-change="mdf-set" data-k="res" title="Resolution">${opt(F.res_order.filter(x => F.res.includes(x)), f.res)}</select>
    <select data-change="mdf-set" data-k="codec" title="Codec">${opt(F.codecs, f.codec)}</select>
    <select data-change="mdf-set" data-k="container" title="Container">${opt(F.containers, f.container)}</select>
    <select data-change="mdf-set" data-k="convertible" title="Convertible"><option value="">all files</option><option value="scale" ${f.convertible === 'scale' ? 'selected' : ''}>convertible: 1080p → 720p</option><option value="codec" ${f.convertible === 'codec' ? 'selected' : ''}>convertible: codec → x265</option></select>
    <select data-change="mdf-set" data-k="path" title="Area"><option value="">whole library</option>${(F.dirs || []).map(d => `<option value="${esc(d)}" ${d === f.path ? 'selected' : ''}>${esc(d)}</option>`).join('')}${f.path && !(F.dirs || []).includes(f.path) ? `<option value="${esc(f.path)}" selected>${esc(f.path)}</option>` : ''}</select>
    ${btn('mdf-reset', 'Reset filters')}</div>
    <div class="toolbar"><span class="muted">${r.total.toLocaleString('en-GB')} matches · ${bytes(r.size)} · ${fmtDur(r.duration)}</span><div class="grow"></div>
      ${isAdmin() ? `${sel.size ? btn('mdf-clear', `Clear selection (${sel.size})`) : ''}${btn('mdf-convert-sel', `Convert selection (${sel.size})...`, {}, sel.size ? 'primary' : '')}${btn('mdf-convert-all', `Convert all ${r.total.toLocaleString('en-GB')} matches...`)}` : ''}</div>
    ${r.files.length ? `<div class="tbl-wrap"><table><thead><tr><th><input type="checkbox" data-act="mdf-selpage" title="Select page"></th>${sortTh('name', 'File')}${sortTh('res', 'Resolution')}${sortTh('codec', 'Codec')}${sortTh('duration', 'Duration', 'num')}${sortTh('size', 'Size', 'num')}${sortTh('bitrate', 'Bitrate', 'num')}<th>Tracks</th><th>Convertible</th></tr></thead><tbody>${rows}</tbody></table></div>` : empty(md.filters.res.length ? 'No matches for these filters' : 'No data yet. Run the scan in the "Statistics" tab first.')}
    <div class="toolbar" style="margin-top:10px"><button class="btn small" data-act="mdf-page" data-d="-1" ${page <= 1 ? 'disabled' : ''}>← back</button><span class="muted">Page ${page} of ${Math.max(1, pages)}</span><button class="btn small" data-act="mdf-page" data-d="1" ${page >= pages ? 'disabled' : ''}>next →</button></div></div>`;
}
let mdFilterTimer;
window.mdFilter = () => { clearTimeout(mdFilterTimer); mdFilterTimer = setTimeout(() => { md.f.q = $('#mdf-q').value; md.f.offset = 0; refreshPage(); }, 500); };
A['mdf-sort'] = d => { md.f.dir = md.f.sort === d.k && md.f.dir === 'desc' ? 'asc' : 'desc'; md.f.sort = d.k; md.f.offset = 0; refreshPage(); };
A['mdf-set'] = (d, el) => { md.f[d.k] = el.value; md.f.offset = 0; refreshPage(); };
A['mdf-reset'] = () => { md.f = { q: '', res: '', codec: '', container: '', path: '', convertible: '', sort: 'size', dir: 'desc', offset: 0 }; refreshPage(); };
A['mdf-page'] = d => { md.f.offset = Math.max(0, md.f.offset + 100 * +d.d); refreshPage(); };
A['mdf-sel'] = (d, el) => { el.checked ? md.sel.add(d.p) : md.sel.delete(d.p); refreshPage(); };
A['mdf-selpage'] = (d, el) => { $$('input[data-act="mdf-sel"]').forEach(c => el.checked ? md.sel.add(c.dataset.p) : md.sel.delete(c.dataset.p)); refreshPage(); };
A['mdf-clear'] = () => { md.sel.clear(); refreshPage(); };
A['mdf-convert-sel'] = () => md.sel.size ? mdConvertDialog({ paths: [...md.sel] }, null) : toast('Tick some files first', 'err');
A['mdf-convert-all'] = () => mdConvertDialog({ filter: { q: md.f.q, res: md.f.res, codec: md.f.codec, container: md.f.container, path: md.f.path } }, md.f.convertible || null);
A['ml-convert'] = d => mdConvertDialog({ filter: { path: d.path } }, d.mode);

async function mdConvertDialog(scope, mode0) {
  const st = await api('/api/medialib/convert/status');
  if (st.run.state === 'running') return toast('A conversion is already running, see the "Conversion" tab.', 'err');
  const dfl = st.defaults;
  let mode = mode0 || 'scale', timer;
  const m = modal({ title: 'Convert', wide: true, buttons: [{ label: 'Cancel' }, { label: 'Start conversion', cls: 'primary', keep: true, onclick: async (ov, close) => {
    const g = n => $(`[name="${n}"]`, ov);
    const original = $('input[name=orig]:checked', ov).value;
    const body = { mode, scope, limit: g('limit').value ? +g('limit').value : 0, confirm: original === 'delete' ? g('confirm').value : undefined,
      options: { crf: +g('crf').value, preset: g('preset').value, threads: +g('threads').value, cpu_limit: +g('cpu').value, ten_bit: g('ten').checked, deep_verify: g('deep').checked, original, backup_dir: g('bdir').value } };
    try { await post('/api/medialib/convert/start', body); toast('Conversion started', 'ok'); close(); md.sel.clear(); md.tab = 'convert'; refreshPage(); }
    catch (e) { fail(e); }
    return false;
  } }], body: `
  <div class="notice small">The conversion runs in the background at low priority, even if you close this page. The original is only replaced after it passes verification (codec, resolution, duration, tracks, spot-check decoding, at least 10 % smaller).</div>
  <div class="grid g2" style="margin-bottom:0"><div>
    <h4>Type of conversion</h4>
    <label class="inline"><input type="radio" name="mode" value="scale" ${mode === 'scale' ? 'checked' : ''}> 1080p → 720p (x265)</label><br>
    <label class="inline" style="margin-top:6px"><input type="radio" name="mode" value="codec" ${mode === 'codec' ? 'checked' : ''}> Codec → x265 (x264, XviD/DivX, MPEG-4...; resolution stays)</label>
    <div class="muted small" style="margin:6px 0 12px">File names are adjusted: <span class="mono">1080p → 720p</span>, <span class="mono">x264/h264/AVC/XviD/DivX → x265/h265/HEVC</span> and for MP4/AVI the extension <span class="mono">→ .mkv</span> (companion files such as .srt/.nfo follow).</div>
    <h4>Quality</h4>
    <div class="toolbar"><label>CRF (14–34)<input name="crf" type="number" min="14" max="34" value="${dfl.crf}" style="width:90px"></label>
      <label>Preset<select name="preset">${dfl.presets.map(p => `<option ${p === dfl.preset ? 'selected' : ''}>${p}</option>`).join('')}</select></label>
      <label>Threads<input name="threads" type="number" min="1" max="${dfl.max_threads}" value="${dfl.threads}" style="width:80px"></label>
      <label>CPU limit (% of total CPU)<input name="cpu" type="number" min="5" max="100" value="${dfl.cpu_limit}" style="width:110px"></label></div>
    <div class="muted small" style="margin:-4px 0 10px">Low priority alone lowers neither load nor temperature, the CPU is still fully used. The limit caps the compute time hard (e.g. 30 % ≈ ${Math.round(dfl.max_threads * 0.3)} of ${dfl.max_threads} threads): cooler and quieter, but the conversion takes longer.</div>
    <label class="inline"><input type="checkbox" name="ten"> 10-bit (less banding, but not every device plays it directly)</label><br>
    <label class="inline" style="margin-top:6px"><input type="checkbox" name="deep"> Thorough verification (full test, much slower)</label>
    <label style="margin-top:10px">Only the first N files (for testing, empty = all)<input name="limit" type="number" min="1" placeholder="e.g. 1" style="width:140px"></label>
  </div><div>
    <h4>Preview</h4><div id="cv-plan" class="muted">Calculating...</div>
    <h4 style="margin-top:14px">Original afterwards</h4>
    <label class="inline"><input type="radio" name="orig" value="backup" checked> move to the backup folder</label>
    <label style="margin:6px 0 0 22px">Backup folder (inside the library)<input name="bdir" value="${esc(st.backup_dir)}"></label>
    <label class="inline" style="margin-top:6px"><input type="radio" name="orig" value="delete"> <b style="color:var(--crit)">delete</b> after it passes verification</label>
    <label id="cv-confirm" class="hidden" style="margin:6px 0 0 22px">Type <b>DELETE</b> to confirm<input name="confirm" autocomplete="off"></label>
  </div></div>` });
  const root = m.el;
  const renderPlan = async () => {
    const box = $('#cv-plan', root); box.textContent = 'Calculating...';
    try {
      const lim = $('[name=limit]', root).value;
      const p = await post('/api/medialib/convert/plan', { mode, scope, limit: lim ? +lim : 0 });
      box.innerHTML = `<div><b>${p.files.toLocaleString('en-GB')}</b> file(s) · ${bytes(p.size)} · ${fmtDur(p.duration)} runtime<br>
        estimated saving: <b>${p.est_saving ? '~' + bytes(p.est_saving) : '–'}</b> <span class="muted small">${p.measured ? `(from ${p.samples} earlier conversions)` : '(rule of thumb)'}</span></div>
        ${p.repack ? `<div class="muted small">${p.repack} file(s) are MP4/AVI/... and will be repacked into an MKV container (extension .mkv).</div>` : ''}${p.not_convertible ? `<div class="muted small">${p.not_convertible} selected file(s) do not fit this type (e.g. already 720p/x265, not MKV, HDR) and are ignored.</div>` : ''}
        ${p.collisions ? `<div class="notice warn small" style="margin-top:6px">⚠ ${p.collisions} file(s) have a target name that already exists and will be skipped.</div>` : ''}
        <div class="muted small" style="margin-top:6px">Rough time needed: ${fmtDur(p.duration / 1.5)} (about 1.5× real time with preset "medium", faster with "fast")</div>
        ${p.preview.length ? `<div class="tbl-wrap" style="max-height:200px;overflow:auto;margin-top:8px"><table><tbody>${p.preview.map(x => `<tr><td class="wrap small mono">${esc(x.path.split('/').pop())}${x.new_name ? `<div style="color:var(--ok)">→ ${esc(x.new_name)}${x.collision ? ' <b style="color:var(--crit)">(exists!)</b>' : ''}</div>` : '<div class="muted">Name stays the same</div>'}</td></tr>`).join('')}</tbody></table></div>${p.files > p.preview.length ? `<div class="muted small">... and ${p.files - p.preview.length} more</div>` : ''}` : ''}`;
    } catch (e) { box.innerHTML = `<div class="notice crit small">${esc(e.message)}</div>`; }
  };
  root.addEventListener('change', e => {
    if (e.target.name === 'mode') { mode = e.target.value; renderPlan(); }
    if (e.target.name === 'orig') $('#cv-confirm', root).classList.toggle('hidden', e.target.value !== 'delete');
  });
  root.addEventListener('input', e => { if (e.target.name === 'limit') { clearTimeout(timer); timer = setTimeout(renderPlan, 500); } });
  renderPlan();
}

async function mdConvert() {
  const s = await api('/api/medialib/convert/status');
  const r = s.run, c = r.current, running = r.state === 'running';
  md.busy = running;
  const modeTxt = m => m === 'scale' ? '1080p → 720p + x265' : 'Codec → x265';
  let head;
  if (running) {
    head = `<div class="card"><div class="toolbar"><h3 style="margin:0">Conversion running</h3>${badge('info', modeTxt(r.mode))}<span class="muted small">File ${r.idx || 0} of ${r.total} · CRF ${r.opts.crf} · ${esc(r.opts.preset)} · ${r.opts.original === 'delete' ? 'originals are deleted' : 'originals are backed up'}</span><div class="grow"></div>${isAdmin() ? btn('cv-cancel', 'Cancel', {}, 'danger') : ''}</div>
      ${c ? `<div style="margin:12px 0 4px"><b>${esc(c.name)}</b> <span class="muted small">${c.width}×${c.height} ${esc(c.codec)} · ${bytes(c.size)} · ${fmtRt(c.duration)}</span><div style="color:var(--ok)" class="small">→ ${esc(c.new_name)}</div></div>
      ${bar((c.frac || 0) * 100, 101, 101)}<div class="muted small" style="margin:4px 0 12px">${c.phase === 'encoding' ? `${((c.frac || 0) * 100).toFixed(1)} % · ${c.fps ? c.fps.toFixed(1) + ' fps' : ''} · ${esc(c.speed || '')} · elapsed ${fmtRt(c.elapsed || 0)} · remaining ${c.eta != null ? fmtRt(c.eta) : '...'} · ${bytes(c.out_size || 0)}${c.est_size ? ' (~' + bytes(c.est_size) + ')' : ''}` : esc(c.phase) + '...'}</div>` : '<div class="muted" style="margin:12px 0">Analysing files...</div>'}
      <div class="muted small" style="margin-bottom:4px">Total: ${r.done || 0} done · ${r.failed || 0} errors · ${bytes(r.saved || 0)} saved · remaining ${r.overall_eta != null ? fmtDur(r.overall_eta) : '...'}</div>${bar((r.overall_frac || 0) * 100, 101, 101)}</div>`;
  } else if (r.state && r.state !== 'idle') {
    const cls = r.state === 'done' ? 'ok' : r.state === 'cancelled' ? 'warn' : 'crit';
    head = `<div class="notice ${cls}"><b>Last conversion: ${{ done: 'finished successfully', cancelled: 'cancelled', partial: 'finished with errors', failed: 'failed' }[r.state] || r.state}</b> (${modeTxt(r.mode)}) – ${r.done || 0} converted, ${r.failed || 0} errors, ${bytes(r.saved || 0)} saved${r.error ? '<br>' + esc(r.error) : ''}${s.stderr.length ? '<pre class="log" style="margin-top:8px">' + esc(s.stderr.join('\n')) + '</pre>' : ''}</div>`;
  } else head = `<div class="notice">No conversion is running. In the <a href="#" data-act="md-tab" data-tab="files">"Files"</a> tab, pick single files or all matches of a filter, or start a conversion for the whole library or an area in the <a href="#" data-act="md-tab" data-tab="stats">"Statistics"</a> tab.</div>`;
  const logHtml2 = s.log.length ? `<pre class="log" style="max-height:340px">${s.log.slice().reverse().map(l => `<span class="${l.kind === 'fail' ? 'l-err' : l.kind === 'ok' ? 'l-ok' : 'l-dim'}">${new Date(l.ts * 1000).toLocaleTimeString('en-GB')}  ${l.kind === 'ok' ? '✔' : l.kind === 'fail' ? '✖' : '·'} ${esc(l.text)}</span>`).join('\n')}</pre>` : '<div class="muted">No events yet.</div>';
  const act = s.actual || {};
  const avg = k => act[k] && act[k].old ? `${((1 - act[k].new / act[k].old) * 100).toFixed(0)} % (${act[k].n} files)` : 'no data yet';
  return `${head}<div class="grid g2"><div class="card"><h3>File history</h3>${logHtml2}</div>
    <div class="card"><h3>Earlier runs</h3>${table([{ h: 'Start', f: h => dt(h.started) }, { h: 'Type', f: h => modeTxt(h.mode) }, { h: 'Result', f: h => badge(h.state === 'done' ? 'ok' : h.state === 'cancelled' ? 'warn' : 'crit', { done: 'done', cancelled: 'cancelled', partial: 'errors', failed: 'failed' }[h.state] || h.state) }, { h: 'Files', cls: 'num', f: h => `${h.done}/${h.total}` }, { h: 'Saved', cls: 'num', f: h => bytes(h.saved) }], s.history, { empty: 'No runs yet' })}
      <div class="muted small" style="margin-top:10px">Saving measured so far: 1080p → 720p ${avg('scale')}, x264 → x265 ${avg('codec')}. These values improve the estimate in the preview.<br>Under the hood: <span class="mono">tools/convert_720p.py</span> (same logic as on the console). A console conversion running as root prevents a start here and vice versa. If the manager service is restarted, the file in progress is aborted (the original stays unchanged).</div></div></div>`;
}
A['cv-cancel'] = async () => { if (await confirmBox('Cancel the running conversion? The current file stays unchanged, files already finished stay converted.', { danger: true, ok: 'Cancel conversion' })) { await act(() => post('/api/medialib/convert/cancel'), 'Cancellation requested'); refreshPage(); } };
