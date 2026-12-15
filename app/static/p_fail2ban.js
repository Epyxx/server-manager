
'use strict';
const f2 = { tab: 'bans', jail: '', q: '', all: false, jails: [] };
const F2_PAGE = 100;

registerPage({ id: 'fail2ban', title: 'Fail2ban', icon: '🚫', order: 61, auto: 20, async render(el) {
  const [o, a] = await Promise.all([api('/api/f2b/'), api('/api/f2b/activity').catch(() => null)]);
  if (!o.running) { el.innerHTML = `<div class="banner crit"><span class="icon">✖</span><div><div class="big">Fail2ban is not running</div><div class="muted">${esc(o.error || '')}</div></div></div>`; return; }
  f2.jails = o.jails.map(j => j.name);
  const colorOf = n => `hsl(${(f2.jails.indexOf(n) * 67 + 205) % 360} 60% 52%)`;
  const uniq = new Set(o.bans.map(b => b.ip)).size;
  const me = o.me;

  const banner = me.banned_in.length
    ? `<div class="banner crit"><span class="icon">⛔</span><div><div class="big">Your IP ${esc(me.ip)} is banned (${me.banned_in.map(esc).join(', ')})</div><div class="muted">You can unban it right here.</div></div>${isAdmin() ? `<div style="margin-left:auto">${btn('f2-unban', 'Unban me',  { ip: me.ip, jail: '' }, 'primary')}</div>` : ''}</div>`
    : `<div class="banner ok"><span class="icon">✔</span><div><div class="big">Fail2ban is running: ${o.jails.length} jails active, ${uniq} IP${uniq === 1 ? '' : 's'} banned</div><div class="muted">Your IP ${esc(me.ip)} is not banned${me.ignored_in.length ? ` and is exempt from bans in ${me.ignored_in.length} of ${o.jails.length} jails (${me.ignored_in.map(esc).join(', ')})` : ' and is not exempt from bans in any jail'}.</div></div></div>`;

  const kpi = (l, v, s) => `<div class="card kpi"><div class="l">${l}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
  const kpis = `<div class="grid g4">
    ${kpi('Active jails', o.jails.length, `${o.inactive.length} more defined in the configuration but off`)}
    ${kpi('Currently banned', uniq, `${o.bans.length} bans in ${o.jails.filter(j => j.banned).length} jails`)}
    ${kpi('Failures (24 h)', a ? a.found24.toLocaleString('en-GB') : '–', a ? `${a.bans24} new bans in 24 h` : 'log not readable')}
    ${kpi('Last banned', a && a.history.find(h => h.kind === 'ban') ? ago(a.history.find(h => h.kind === 'ban').t) : '–', a && a.history.find(h => h.kind === 'ban') ? esc(a.history.find(h => h.kind === 'ban').ip) + ' · ' + esc(a.history.find(h => h.kind === 'ban').jail) : '')}
  </div>`;

  const chart = a ? f2Chart(a, colorOf) : '';
  const tabBar = tabs({ bans: `Banned (${o.bans.length})`, jails: `Rules &amp; jails (${o.jails.length})`, attempts: 'Failures', history: 'History' }, f2.tab, 'f2-tab');
  const body = { bans: () => f2Bans(o, colorOf), jails: () => f2Jails(o, a, colorOf), attempts: () => f2Attempts(a, o), history: () => f2History(a) }[f2.tab]();
  el.innerHTML = `${banner}${kpis}${chart}${tabBar}${body}
    <div class="muted small" style="margin-top:14px">In an emergency: if you are locked out of the web interface yourself (the Apache jails also ban http/https), use SSH:
      <code>sudo fail2ban-client unban &lt;IP&gt;</code> or <code>sudo fail2ban-client unban --all</code>. Addresses that should never be banned (yours) go into Settings → Admin IPs and into <code>/etc/fail2ban/jail.local</code> under <code>ignoreip</code>.
      ${a && a.covered_since ? `Failures and history come from <code>fail2ban.log</code> since ${esc(dt(a.covered_since))}.` : ''}</div>`;
} });

function f2Chart(a, colorOf) {
  const max = Math.max(1, ...a.series.map(s => Object.values(s.jails).reduce((x, y) => x + y, 0)));
  const names = Object.keys(a.per_jail).sort((x, y) => a.per_jail[y] - a.per_jail[x]);
  const cols = a.series.map(s => {
    const tot = Object.values(s.jails).reduce((x, y) => x + y, 0);
    const segs = names.filter(n => s.jails[n]).map(n => `<i style="display:block;height:${(s.jails[n] / max * 100).toFixed(1)}%;background:${colorOf(n)}" title="${esc(n)}: ${s.jails[n]}"></i>`).join('');
    return `<div style="flex:1;display:flex;flex-direction:column;justify-content:flex-end;height:100%" title="${tot} failures, ${s.h}–${s.h + 1} h ago">${segs}</div>`;
  }).join('');
  return `<div class="card"><h3>Failures per hour (last 24 h)</h3>
    <div style="display:flex;gap:2px;align-items:flex-end;height:90px;border-bottom:1px solid var(--border,#8884)">${cols}</div>
    <div class="muted small" style="display:flex;justify-content:space-between;margin-top:2px"><span>24 h ago</span><span>now</span></div>
    <div class="chart-legend" style="margin-top:6px">${names.map(n => `<span><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:${colorOf(n)};margin-right:4px"></i>${esc(n)}: ${a.per_jail[n].toLocaleString('en-GB')}</span>`).join('') || '<span>no failures</span>'}</div></div>`;
}

function f2Bans(o, colorOf) {
  const now = o.now;
  let rows = o.bans.slice().sort((x, y) => y.since - x.since);
  if (f2.jail) rows = rows.filter(b => b.jail === f2.jail);
  if (f2.q) rows = rows.filter(b => b.ip.includes(f2.q));
  const total = rows.length;
  if (!f2.all) rows = rows.slice(0, F2_PAGE);
  const chips = [['', `All (${o.bans.length})`], ...o.jails.map(j => [j.name, `${j.name} (${o.bans.filter(b => b.jail === j.name).length})`])]
    .map(([k, l]) => btn('f2-jail', esc(l), { j: k }, f2.jail === k ? 'primary' : 'ghost')).join(' ');
  const adm = isAdmin();
  const tools = `<div class="toolbar" style="flex-wrap:wrap;gap:6px">${chips}<div class="grow"></div>
    ${btn('f2-search', f2.q ? '🔍 ' + esc(f2.q) + ' ✕' : '🔍 Search IP', {}, 'ghost')}
    ${adm ? btn('f2-ban', '+ Ban IP', {}, 'primary') : ''}
    ${adm && f2.jail ? btn('f2-unban-all', `Unban all in "${esc(f2.jail)}"`, { j: f2.jail }, 'danger') : ''}
    ${adm && !f2.jail && o.bans.length ? btn('f2-unban-all', 'Unban all', { j: '' }, 'danger') : ''}</div>`;
  const tbl = table([
    { h: 'IP address', cls: 'mono', f: b => esc(b.ip) + (b.ip === o.me.ip ? ' ' + badge('info', 'you') : '') },
    { h: 'Jail', f: b => `<span class="badge info" style="border-left:3px solid ${colorOf(b.jail)}">${esc(b.jail)}</span>` },
    { h: 'Banned since', f: b => `${esc(dt(b.since))}<div class="muted small">${ago(b.since)}</div>` },
    { h: 'Expires', f: b => b.until > now ? `${esc(dt(b.until))}<div class="muted small">in ${dur(b.until - now)}</div>` : '<span class="muted">soon</span>' },
    { h: 'Ban length', cls: 'num', f: b => dur(b.duration) },
    { h: '', f: b => adm ? btn('f2-unban', 'Unban',  { ip: b.ip, jail: b.jail }) : '' },
  ], rows, { empty: f2.q || f2.jail ? 'No matching ban.' : 'No IP is banned right now.' });
  const more = !f2.all && total > F2_PAGE ? `<div style="margin-top:8px">${btn('f2-more', `Show all ${total}`, {}, 'ghost')}</div>` : f2.all && total > F2_PAGE ? `<div style="margin-top:8px">${btn('f2-more', 'Show only the newest', {}, 'ghost')}</div>` : '';
  return `<div class="card">${tools}${tbl}${more}</div>`;
}

function f2Jails(o, a, colorOf) {
  const list = (arr, n = 6) => arr.length ? `<details><summary>${arr.length} entries</summary><div class="mono small wrap">${arr.map(esc).join('<br>')}</div></details>` : '–';
  const cards = o.jails.map(j => `<div class="card" style="border-top:3px solid ${colorOf(j.name)}">
    <h3>${esc(j.name)} ${badge('ok', 'active')} <span class="muted small" style="margin-left:auto">${j.banned} banned · ${j.total_banned} in total</span></h3>
    <p style="margin:0 0 10px"><b>${j.maxretry}</b> failures within <b>${dur(j.findtime)}</b> → ban for <b>${dur(j.bantime)}</b>${j.increment ? ' <span class="muted small">(grows for repeat offenders)</span>' : ''}</p>
    ${kv({
      'Filter': `<code>${esc(j.filter)}</code> <span class="muted small">(${j.failregex} patterns${j.ignoreregex ? ', ' + j.ignoreregex + ' exceptions' : ''})</span>`,
      'Banned ports': j.port ? `<code>${esc(j.port)}</code>` : null,
      'Log files': list(j.logpath),
      'Actions': j.actions.map(x => `<code>${esc(x)}</code>`).join(' '),
      'Exempt IPs': list(j.ignoreip) + (o.admin_ips.length ? `<div class="muted small">+ admin IPs (${o.admin_ips.map(esc).join(', ')}) from the settings</div>` : ''),
      'Failures': `${j.failed} in the current window · ${j.total_failed.toLocaleString('en-GB')} since start${a && a.per_jail[j.name] ? ` · ${a.per_jail[j.name].toLocaleString('en-GB')} in 24 h` : ''}`,
    })}</div>`).join('');
  const inactive = o.inactive.length ? `<div class="card"><h3>More jails (defined in <code>jail.conf</code>, not active)</h3><div class="muted small" style="line-height:1.9">${o.inactive.map(n => `<span class="badge info" style="margin:0 4px 4px 0">${esc(n)}</span>`).join('')}</div>
    <p class="muted small" style="margin:8px 0 0">A jail is enabled with <code>enabled = true</code> in a file under <code>/etc/fail2ban/jail.d/</code> (page "Configs"). Then reload Fail2ban.</p></div>` : '';
  return `<div class="grid g2">${cards}</div>${inactive}`;
}

function f2Attempts(a, o) {
  if (!a) return '<div class="notice warn">fail2ban.log could not be read.</div>';
  const ban = ip => o.bans.some(b => b.ip === ip);
  const top = `<div class="card"><h3>Most frequent sources (24 h)</h3>${table([
    { h: 'IP address', cls: 'mono', f: t => esc(t.ip) },
    { h: 'Attempts', cls: 'num', f: t => t.n.toLocaleString('en-GB') },
    { h: 'Jails', f: t => t.jails.map(j => `<span class="badge info">${esc(j)}</span>`).join(' ') },
    { h: 'Users (SSH)', cls: 'wrap small', f: t => t.users.length ? t.users.map(esc).join(', ') : '<span class="muted">–</span>' },
    { h: 'Last', f: t => `${esc(dt(t.last))}<div class="muted small">${ago(t.last)}</div>` },
    { h: 'Status', f: t => ban(t.ip) ? badge('crit', 'banned') : badge('info', 'not banned') },
  ], a.top, { empty: 'No failures in the last 24 hours.' })}</div>`;
  const rec = `<div class="card"><h3>Latest failures</h3><p class="muted small" style="margin:0 0 8px">Each entry is a single failure detected by Fail2ban (e.g. a wrong login). A ban only happens once the jail limit is reached.</p>${table([
    { h: 'Time', f: r => `${esc(dt(r.t))}<div class="muted small">${ago(r.t)}</div>` },
    { h: 'Jail', f: r => `<span class="badge info">${esc(r.jail)}</span>` },
    { h: 'IP address', cls: 'mono', f: r => esc(r.ip) },
    { h: 'User', cls: 'small', f: r => r.users.length ? r.users.map(esc).join(', ') : '<span class="muted">–</span>' },
    { h: 'Status', f: r => r.banned ? badge('crit', 'banned') : badge('info', 'open') },
    { h: '', f: r => isAdmin() && r.banned ? btn('f2-unban', 'Unban',  { ip: r.ip, jail: r.jail }) : '' },
  ], a.recent, { empty: 'No failures in the log.' })}</div>`;
  return top + rec;
}

function f2History(a) {
  if (!a) return '<div class="notice warn">fail2ban.log could not be read.</div>';
  const K = { ban: ['crit', 'Banned'], unban: ['ok', 'Unbanned'], increase: ['warn', 'Ban extended'], restore: ['info', 'Restored'] };
  const detail = x => {
    const m = /^(\d+) # (.+?) -> (.*)$/.exec(x || '');
    return m ? `Repeat offender, ban no. ${esc(m[1])} · length ${esc(m[2])} · until ${esc(m[3])}` : esc(x || '');
  };
  return `<div class="card"><h3>Ban events</h3>${table([
    { h: 'Time', f: r => `${esc(dt(r.t))}<div class="muted small">${ago(r.t)}</div>` },
    { h: 'Event', f: r => badge(...K[r.kind]) },
    { h: 'Jail', f: r => `<span class="badge info">${esc(r.jail)}</span>` },
    { h: 'IP address', cls: 'mono', f: r => esc(r.ip) },
    { h: 'Details', cls: 'small muted', f: r => detail(r.extra) },
  ], a.history, { empty: 'No events in the log.' })}</div>`;
}

A['f2-tab'] = d => { f2.tab = d.tab; refreshPage(); };
A['f2-jail'] = d => { f2.jail = d.j || ''; f2.all = false; refreshPage(); };
A['f2-more'] = () => { f2.all = !f2.all; refreshPage(); };
A['f2-search'] = async () => {
  if (f2.q) { f2.q = ''; refreshPage(); return; }
  const v = await formBox('Search IP', [{ name: 'q', label: 'IP or part of it', placeholder: 'e.g. 80.94' }], 'Search');
  if (v) { f2.q = (v.q || '').trim(); f2.all = false; refreshPage(); }
};
A['f2-unban'] = async d => {
  const r = await act(() => post('/api/f2b/unban', { ip: d.ip, jail: d.jail || null }), 'Unbanned: ' + d.ip);
  if (r) refreshPage();
};
A['f2-unban-all'] = async d => {
  const what = d.j ? `in the jail <b>${esc(d.j)}</b>` : 'in <b>all jails</b>';
  if (!await confirmBox(`Really unban <b>all</b> banned IPs ${what}? Attackers can then try to log in again right away.`, { danger: true, ok: 'Unban all' })) return;
  const r = await act(() => post('/api/f2b/unban-all', { jail: d.j || null }), x => `${x.count} IP(s) unbanned`);
  if (r) refreshPage();
};
A['f2-ban'] = async () => {
  const v = await formBox('Ban an IP manually', [{ name: 'ip', label: 'IP address' }, { name: 'jail', label: 'Jail', type: 'select', options: f2.jails, value: f2.jail || f2.jails[0] }], 'Ban');
  if (!v) return;
  const r = await act(() => post('/api/f2b/ban', v), 'IP banned');
  if (r) refreshPage();
};

