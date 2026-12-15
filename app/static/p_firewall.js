'use strict';
const fw = { tab: 'exposure', chain: 'input' };

registerPage({ id: 'firewall', title: 'Firewall & Sicherheit', icon: '🛡', order: 60, auto: 15, async render(el) {
  const o = await api('/api/firewall/overview');
  const pend = o.pending.length ? `<div class="notice crit"><b>⚠ Unconfirmed rule change!</b> It is reverted automatically unless you confirm (protection against locking yourself out).${o.pending.map(p => `<div style="margin-top:8px">${badge(p.action === 'ACCEPT' ? 'ok' : 'crit', p.action)} <b>${esc(p.desc)}</b> - ${p.expires_in} s left ${p.persist ? '(will be saved permanently)' : '(until reboot only)'}  <span class="btns" style="display:inline-flex;margin-left:8px">${btn('fw-pend', 'Confirm, it still works',  { id: p.id, a: 'confirm' }, 'primary')}${btn('fw-pend', 'Revert',  { id: p.id, a: 'revert' })}</span></div>`).join('')}</div>` : '';
  const t = tabs({ exposure: 'Ports & exposure', rules: 'Rules', f2b: 'Fail2ban', nat: 'NAT / Docker ports' }, fw.tab, 'fw-tab');
  const body = { exposure: () => fwExposure(o), rules: () => fwRules(o), f2b: fwF2b, nat: () => fwNat(o) }[fw.tab];
  el.innerHTML = pend + t + await body();
} });
A['fw-tab'] = d => { fw.tab = d.tab; refreshPage(); };
A['fw-pend'] = async d => { await act(() => post(`/api/firewall/pending/${d.id}/${d.a}`), r => r.message); refreshPage(); pollHealth(); };

const VERD = { open: ['crit', 'open'], restricted: ['warn', 'restricted'], blocked: ['ok', 'blocked'], internal: ['info', 'internal'], local: ['info', 'local only'] };
function fwExposure(o) {
  const b = o.baseline, per = o.persistence;
  const pub = o.listeners.filter(l => ['open', 'restricted'].includes(l.verdict));
  return `
  <div class="grid g3">
    <div class="card kpi"><div class="l">Reachable from outside</div><div class="v">${pub.length}</div><div class="s">${o.listeners.filter(l => l.verdict === 'blocked').length} blocked · ${o.listeners.filter(l => l.verdict === 'local').length} local only</div></div>
    <div class="card kpi"><div class="l">Baseline</div><div class="v">${b.new.length ? '<span style="color:var(--warn)">' + b.new.length + ' new</span>' : '✔ unchanged'}</div><div class="s">confirmed ${dt(b.baseline.set_at)}${b.baseline.auto ? ' (automatic)' : ''}${b.new.length ? '<br>New: ' + b.new.map(esc).join(', ') : ''}${b.gone.length ? '<br>Gone: ' + b.gone.map(esc).join(', ') : ''}</div>${isAdmin() ? `<div style="margin-top:8px">${btn('fw-base', 'Confirm the current state as expected')}</div>` : ''}</div>
    <div class="card kpi"><div class="l">Rules saved?</div><div class="v">${per.error ? '?' : per.note ? 'ℹ' : per.only_live.length ? '<span style="color:var(--warn)">✖</span>' : '✔'}</div><div class="s">${per.error ? esc(per.error) : per.note ? esc(per.note) : per.only_live.length ? per.only_live.length + ' runtime rule(s) missing in rules.v4' : 'Runtime = ' + esc('rules.v4')}</div></div>
  </div>
  <div class="notice small">The classification is simulated from the ${esc({ iptables: 'iptables', ufw: 'ufw (iptables)', nftables: 'nftables' }[o.backend] || 'firewall')} rules for <b>${esc(o.public_iface || 'all interfaces')}</b> (input chain, or DOCKER-USER for container ports), for IPv4 and IPv6. Docker ports bypass INPUT, so DOCKER-USER is what counts here.</div>
  <div class="card"><h3>Listening services</h3>${table([
    { h: 'Port', cls: 'num', f: l => `<b>${l.port}</b>/${l.proto}` }, { h: 'Service', f: l => esc(l.service) },
    { h: 'Prozess', f: l => esc(l.process) }, { h: 'Bindung', cls: 'mono', f: l => esc(l.address) },
    { h: 'From outside', f: l => badge(...VERD[l.verdict]) }, { h: 'Details', cls: 'wrap muted small', f: l => esc(l.detail) },
  ], o.listeners)}</div>
  ${per.only_live?.length || per.only_saved?.length ? `<div class="card"><h3>Difference between runtime and rules.v4</h3>${per.only_live.length ? '<h4>Active only (not saved)</h4><pre class="log">' + per.only_live.map(esc).join('\n') + '</pre>' : ''}${per.only_saved.length ? '<h4>Saved only (not active)</h4><pre class="log">' + per.only_saved.map(esc).join('\n') + '</pre>' : ''}</div>` : ''}`;
}
A['fw-base'] = async () => { if (await confirmBox('Mark all currently reachable ports as expected and intentionally open?')) { await act(() => post('/api/firewall/baseline'), 'Baseline saved'); refreshPage(); pollHealth(); } };

function chainTable(ch, title) {
  if (!ch) return '';
  return `<div class="card"><h3>${esc(title)} <span class="badge info">Policy ${esc(ch.policy || '–')}</span><span class="muted small" style="margin-left:auto">${ch.count} rules · ${(ch.pkts || 0).toLocaleString('en-GB')} packets</span></h3>${table([
    { h: '#', cls: 'num', f: r => r.n }, { h: 'Rule', cls: 'mono wrap', f: r => esc(r.raw.replace(/-m comment --comment "?[^"]*"? ?/, '')) },
    { h: 'Ziel', f: r => badge(r.target === 'ACCEPT' ? 'ok' : /DROP|REJECT/.test(r.target) ? 'crit' : 'info', r.target) },
    { h: 'Pakete', cls: 'num', f: r => r.pkts == null ? '–' : r.pkts.toLocaleString('en-GB') }, { h: 'Bytes', cls: 'num', f: r => r.bytes == null ? '–' : bytes(r.bytes) },
    { h: '', cls: 'small muted', f: r => r.comment?.startsWith('sm:') ? 'Manager' : esc(r.comment || '') },
  ], ch.rules.map((r, i) => ({ ...r, n: r.n || i + 1 })))}</div>`;
}
function fwRules(o) {
  const man = o.managed.length ? `<div class="card"><h3>Rules created by the manager</h3>${table([{ h: 'Action', f: m => badge(m.action === 'ACCEPT' ? 'ok' : 'crit', m.action) }, { h: 'Description', f: m => esc(m.desc) }, { h: 'Rule', cls: 'mono wrap', f: m => esc(m.args.replace(/-m comment --comment \S+ /, '')) }, { h: '', f: m => isAdmin() ? btn('fw-del', 'Delete',  { id: m.id }, 'danger') : '' }], o.managed)}</div>` : '';
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Add a rule (${esc({ iptables: 'iptables INPUT', ufw: 'ufw', nftables: 'nftables input' }[o.backend] || '')}, interface ${esc(o.public_iface || 'all')})</h3><div class="grow"></div>${isAdmin() ? btn('fw-add', '+ Add rule', {}, 'primary') : ''}</div>
    <p class="muted small" style="margin:0">New rules become active immediately and must be confirmed within ${o.safe_seconds} s, otherwise they are removed automatically (protection against locking yourself out).  ${o.backend === 'iptables' ? 'Allow rules (ACCEPT) are inserted before the final DROP, block rules (DROP) at the very top.' : o.backend === 'ufw' ? 'The rule is inserted at the top of the ufw rules; ufw saves it permanently.' : 'The rule is inserted at the top of the input chain and lasts until reboot (maintain the nftables file yourself).'} Existing rules are not changed.</p></div>
  ${o.backend_text ? `<div class="card"><h3>ufw-Status</h3><pre class="log">${esc(o.backend_text)}</pre></div>` : ''}
  ${man}${chainTable(o.v4.input, 'IPv4 – INPUT')}${(o.v4.input_more || []).map((c, i) => chainTable(c, 'IPv4 – weitere Eingangs-Chain ' + (i + 2))).join('')}${chainTable(o.v4.docker_user, 'IPv4 – DOCKER-USER (Container-Ports)')}${chainTable(o.v4.forward, 'IPv4 – FORWARD')}${chainTable(o.v6.input, 'IPv6 – INPUT')}
  <div class="card"><h3>Fail2ban-Chains</h3>${table([{ h: 'Chain', f: c => esc(c.name) }, { h: 'Gesperrte IPs', cls: 'num', f: c => c.count }], o.f2b_chains)}</div>`;
}
A['fw-add'] = async () => {
  const o = await api('/api/firewall/overview');
  const v = await formBox('Add firewall rule', [
    { name: 'action', label: 'Action', type: 'select', options: [{ v: 'ACCEPT', t: 'Allow (ACCEPT)' }, { v: 'DROP', t: 'Block (DROP)' }] },
    { name: 'proto', label: 'Protokoll', type: 'select', options: ['tcp', 'udp'] },
    { name: 'port', label: 'Destination port (empty = all ports, then a source is required)', type: 'number' },
    { name: 'source', label: 'Source address / network (optional)', placeholder: '203.0.113.5 or 198.51.100.0/24' },
    { name: 'comment', label: 'Description', placeholder: 'e.g. access for the office' },
    ...(o.backend === 'iptables' ? [{ name: 'persist', label: 'Save permanently to rules.v4 after confirmation', type: 'checkbox', value: true }] : []),
  ], 'Activate rule');
  if (!v) return;
  const r = await act(() => post('/api/firewall/rules', { ...v, port: v.port || null }));
  if (r) { toast(r.message, 'ok'); refreshPage(); }
};
A['fw-del'] = async d => { if (await confirmBox('Remove the rule (runtime and rules.v4)?', { danger: true })) { await act(() => del('/api/firewall/rules/' + d.id), 'Rule removed'); refreshPage(); } };

async function fwF2b() {
  const f = await api('/api/firewall/fail2ban');
  if (!f.running) return `<div class="notice crit">Fail2ban is not running:  ${esc(f.error || '')}</div>`;
  return `<div class="grid g4">${f.jails.map(j => `<div class="card kpi"><div class="l">${esc(j.name)}</div><div class="v">${j.banned}</div><div class="s">banned · ${j.total_banned} total · ${j.failed} current failures</div><div class="s">${esc(j.maxretry)} attempts / ${esc(j.findtime)} s → ban ${esc(j.bantime)} s</div></div>`).join('')}</div>
  <div class="card"><div class="toolbar"><h3 style="margin:0">Banned IP addresses</h3><div class="grow"></div>${isAdmin() ? btn('f2b-ban', 'Ban an IP manually',  {}, 'primary') : ''}</div>${table([
    { h: 'IP', cls: 'mono', f: r => esc(r.ip) }, { h: 'Jail', f: r => badge('info', r.jail) },
    { h: '', f: r => isAdmin() ? btn('f2b-unban', 'Entsperren', { ip: r.ip, j: r.jail }) : '' },
  ], f.jails.flatMap(j => j.ips.map(ip => ({ ip, jail: j.name }))).slice(0, 200), { empty: 'No IPs banned' })}${f.jails.reduce((a, j) => a + j.ips.length, 0) > 200 ? '<div class="muted small" style="margin-top:6px">Only the first 200 of ' + f.jails.reduce((a, j) => a + j.ips.length, 0) + ' banned IPs are shown.</div>' : ''}</div>
  <div class="card"><h3>Latest ban events</h3><pre class="log">${f.events.map(esc).join('\n') || '(none)'}</pre></div>`;
}
A['f2b-ban'] = async () => {
  const f = await api('/api/firewall/fail2ban');
  const v = await formBox('Ban IP', [{ name: 'ip', label: 'IP address' }, { name: 'jail', label: 'Jail', type: 'select', options: f.jails.map(j => j.name) }], 'Ban');
  if (v) { await act(() => post('/api/firewall/fail2ban/ban', v), 'IP banned'); refreshPage(); }
};
A['f2b-ban-ip'] = async d => {
  const f = await api('/api/firewall/fail2ban');
  const jail = (f.jails.find(j => /sasl|postfix/.test(j.name)) || f.jails[0]).name;
  if (await confirmBox(`Ban the IP <b>${esc(d.ip)}</b> in the jail <b>${esc(jail)}</b>?`, { danger: true })) await act(() => post('/api/firewall/fail2ban/ban', { ip: d.ip, jail }), 'IP banned');
};
A['f2b-unban'] = async d => { await act(() => post('/api/firewall/fail2ban/unban', { ip: d.ip, jail: d.j }), 'Entsperrt'); refreshPage(); };

function fwNat(o) {
  return `<div class="card"><h3>NAT rules (Docker port forwards / PREROUTING)</h3>${table([{ h: 'Rule', cls: 'mono wrap', f: r => esc(r.raw) }, { h: 'Packets', cls: 'num', f: r => r.pkts == null ? '–' : r.pkts.toLocaleString('en-GB') }], o.nat)}</div>`;
}
