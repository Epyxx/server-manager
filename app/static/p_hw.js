
'use strict';
const hwv = { days: 60 };

registerPage({ id: 'stability', title: 'Stability & heat', icon: '🌡', order: 12, section: 'System', auto: 60, async render(el) {
  const o = await api('/api/hw/overview?days=' + hwv.days);
  const thr = o.throttle, up = o.boot.since ? Date.now() / 1000 - o.boot.since : 0;
  const tcls = t => t == null ? '' : t >= o.temp_crit ? 'crit' : t >= o.temp_warn ? 'warn' : 'ok';
  const unclean = o.boots.filter(b => b.clean === 0);
  const banner = unclean.length && (Date.now() / 1000 - unclean[0].last) < 14 * 86400
    ? `<div class="banner warn"><span class="icon">⚠</span><div><div class="big">Unclean reboot in the last 14 days</div><div class="muted">Latest: ${esc(dt(unclean[0].last))}. The system went down without a regular shutdown (crash, power loss or hard reset).</div></div></div>`
    : `<div class="banner ok"><span class="icon">✔</span><div><div class="big">No recent crashes</div><div class="muted">${o.unclean_total} unclean reboot(s) in the stored history, ${o.unclean_30d} in the last 30 days.</div></div></div>`;
  const kpi = (l, v, s) => `<div class="card kpi"><div class="l">${l}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
  const kpis = `<div class="grid g4">
    ${kpi('CPU-Temperatur', o.temp == null ? '–' : `<span class="${tcls(o.temp)}">${o.temp.toFixed(0)} °C</span>`, `heute max. ${o.temp_max_today == null ? '–' : o.temp_max_today.toFixed(0) + ' °C'} · Warnung ab ${o.temp_warn} °C, kritisch ab ${o.temp_crit} °C`)}
    ${kpi('Throttled (since boot)', thr ? dur(thr.ms / 1000).replace(/^0m$/, '0 s') : '–', thr ? `${thr.count.toLocaleString('en-GB')} events · ${(thr.ms / 1000 / Math.max(up, 1) * 100).toFixed(2)} % of uptime` : 'not available')}
    ${kpi('Crashes (30 / 90 days)', `${o.unclean_30d} / ${o.unclean_90d}`, `${o.unclean_total} in total in the history`)}
    ${kpi('Uptime since boot', o.boot.since ? dur(up) : '–', o.boot.since ? 'since ' + dt(o.boot.since) : '')}
  </div>`;
  const rows = o.daily, lo = 30, hi = 100;
  const cpu = o.cpu || {}, ghz = m => m == null ? '–' : (m / 1000).toFixed(2).replace('.', ',') + ' GHz', watt = w => w == null ? '–' : Math.round(w) + ' W';
  const todayStr = new Date().toLocaleDateString('sv-SE'), td = rows.find(d => d.day === todayStr) || {};
  const belowSum = rows.reduce((a, d) => a + (d.below_base_s || 0), 0), belowDays = rows.filter(d => d.below_base_s > 0).length;
  const lastBusy = rows.filter(d => d.busy_n > 0).length;
  const kpis2 = `<div class="grid g4">
    ${kpi('Clock under load (now)', cpu.busy_mhz ? ghz(cpu.busy_mhz) : '<span class="muted">no load</span>', `Average of the busy cores${cpu.busy_n ? ' (' + cpu.busy_n + ')' : ''} · base clock ${ghz(cpu.base_mhz)}`)}
    ${kpi('Clock under load (today)', td.freq_busy_avg ? ghz(td.freq_busy_avg) : '–', td.busy_n ? `avg · minimum ${ghz(td.freq_busy_min)} · ${td.busy_n} samples under load` : 'no load phase measured today yet')}
    ${kpi('Below base clock under load', belowSum ? dur(belowSum) : (lastBusy ? '0 s' : '–'), lastBusy ? `${belowDays} of ${lastBusy} days with load measurements (clock < ${ghz(cpu.base_mhz)})` : 'measuring only for a short time')}
    ${kpi('Package-Leistung', cpu.power_w == null ? '–' : watt(cpu.power_w), `Limits PL1 ${watt(cpu.pl1_w)} / PL2 ${watt(cpu.pl2_w)} · heute Ø ${watt(td.pwr_avg)}, max ${watt(td.pwr_max)}`)}
  </div>`;
  const bars = rows.length ? `<div class="hwbars">${rows.map(d => {
    const t = d.temp_max, h = t == null ? 0 : Math.max(2, Math.min(100, (t - lo) / (hi - lo) * 100));
    const crash = o.boots.some(b => b.clean === 0 && new Date(b.last * 1000).toLocaleDateString('sv-SE') === d.day);
    const tip = `${d.day.split('-').reverse().join('.')}: max ${t == null ? '–' : t.toFixed(0) + ' °C'}, Ø ${d.temp_avg == null ? '–' : d.temp_avg.toFixed(0) + ' °C'}` +
      (d.hot_seconds ? `, ${dur(d.hot_seconds)} above ${o.temp_crit} °C` : '') + (d.throttle_ms ? `, ${(d.throttle_ms / 1000).toFixed(0)} s throttled` : '') +
      (d.busy_n ? `, clock under load avg ${ghz(d.freq_busy_avg)} (min ${ghz(d.freq_busy_min)})` + (d.below_base_s ? `, ${dur(d.below_base_s)} below base clock` : '') : '') + (d.pwr_n ? `, power avg ${watt(d.pwr_avg)} / max ${watt(d.pwr_max)}` : '') +
      (crash ? ' – ABSTURZ' : '') + (d.src === 'netdata' ? ' (Quelle: Netdata)' : '');
    return `<div class="hwbar ${crash ? 'crash' : ''}" title="${esc(tip)}"><i class="${t == null ? '' : t >= o.temp_crit ? 'crit' : t >= o.temp_warn ? 'warn' : ''}" style="height:${h}%"></i>${crash ? '<b>✖</b>' : ''}</div>`;
  }).join('')}</div>
    <div class="hwaxis"><span>${esc(rows[0].day.split('-').reverse().join('.'))}</span><span class="muted small">Daily maximum CPU temperature (${lo}–${hi} °C) · ✖ = crash on that day</span><span>${esc(rows[rows.length - 1].day.split('-').reverse().join('.'))}</span></div>`
    : empty('No daily values yet. "Load history from Netdata" imports the earlier history.');
  const rng = [30, 60, 90].map(r => `<button class="btn small ${hwv.days === r ? 'primary' : ''}" data-act="hwrange" data-d="${r}">${r} days</button>`).join('');
  const hot = rows.filter(d => d.temp_max >= o.temp_crit).length;
  const boots = table([
    { h: 'Start', f: b => esc(dt(b.first)) },
    { h: 'End (last log entry)', f: b => b.running ? '<span class="muted">running</span>' : esc(dt(b.last)) },
    { h: 'Uptime', cls: 'num', f: b => dur((b.running ? Date.now() / 1000 : b.last) - b.first) },
    { h: 'End', f: b => b.running ? badge('info', 'running') : b.clean ? badge('ok', 'ended normally') : badge('crit', 'UNCLEAN (crash / reset)') },
    { h: 'Downtime until the next boot', cls: 'num', f: b => b.gap != null && !b.clean ? dur(b.gap) : '–' },
  ], o.boots);
  const k = o.kernel;
  el.innerHTML = banner + kpis + kpis2 + `
  <div class="card"><div class="toolbar"><h3 style="margin:0">Temperature history</h3><div class="grow"></div>${rng}${isAdmin() ? btn('hwbackfill', 'Load history from Netdata') : ''}</div>
    ${bars}
    <div class="muted small" style="margin-top:8px">${hot ? `<b>${hot}</b> of ${rows.length} days reached ${o.temp_crit} °C or more.  ` : ''}The manager measures continuously (temperature, throttling, and since 17 Nov also clock under load and package power) and stores daily values; older days come from Netdata.</div></div>
  <div class="grid g2">
    <div class="card"><h3>Reboots & crashes</h3>${boots}
      <div class="muted small" style="margin-top:6px">A boot counts as <b>unclean</b> if the journal ends without "Shutting down", that is after a crash or freeze, power loss or hard reset. The list is kept even if the journal is cleaned up.  ${isAdmin() ? btn('hwrescan', 'Rescan', {}, 'ghost') : ''}</div></div>
    <div class="card"><h3>Kernel-Hardwaremeldungen (seit Start)</h3>
      ${k.hardware.length ? logHtml(k.hardware) : `<div class="notice ok">No hardware messages (MCE, thermal, PCIe/AER, NVMe/ATA errors, soft lockups...).</div>`}
      <div class="muted small" style="margin-top:6px">${k.total_warn} kernel warnings/errors since boot in total.  ${o.ecc ? 'ECC memory present.' : '<b>No ECC memory</b>: memory errors are not detected or reported.'}</div></div>
  </div>`;
} });
A.hwrange = d => { hwv.days = +d.d; refreshPage(); };
A.hwbackfill = async () => { toast('Loading history from Netdata...'); try { const r = await post('/api/hw/backfill', { days: 90 }); toast(r.days + ' days imported', 'ok'); } catch (e) { toast(e.message, 'err'); } refreshPage(); };
A.hwrescan = async () => { await post('/api/hw/rescan'); toast('Reboot history rescanned', 'ok'); refreshPage(); };
