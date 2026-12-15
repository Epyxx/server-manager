'use strict';
const mail = { tab: 'overview' };

registerPage({ id: 'mail', title: 'Mail server', icon: '✉', order: 40, auto: 60, async render(el) {
  const t = tabs({ overview: 'Overview', boxes: 'Mailboxes', aliases: 'Aliases', queue: 'Queue', stats: 'Statistics (24 h)', dns: 'DNS check' }, mail.tab, 'mail-tab');
  const fn = { overview: mailOverview, boxes: mailBoxes, aliases: mailAliases, queue: mailQueue, stats: mailStats, dns: mailDns }[mail.tab];
  el.innerHTML = t + await fn();
} });
A['mail-tab'] = d => { mail.tab = d.tab; refreshPage(); };

async function mailOverview() {
  const o = await api('/api/mail/overview');
  const tls = (x, n) => x.error ? badge('crit', x.error) : `${badge(x.days_left < 21 ? 'warn' : (x.issuer in (x.domains || []) || x.days_left > 400) ? 'warn' : 'ok', x.days_left + ' days')} <span class="muted small">${esc(x.issuer)} · ${esc((x.domains || []).slice(0, 2).join(', '))}</span>`;
  const q = o.queue_summary;
  return `<div class="grid g3">
    <div class="card"><h3>Server</h3>${kv({ Hostname: esc(o.hostname), 'Max. message size': bytes(+o.message_size_limit), Domains: o.domains.map(esc).join(', ') })}</div>
    <div class="card"><h3>Ports</h3>${Object.entries(o.ports).map(([p, ok]) => `<div class="chk">${dot(ok ? 'ok' : (p == 143 || p == 465 ? 'info' : 'crit'))}<div class="n">${p}</div><div class="m">${{ 25: 'SMTP (incoming)', 587: 'Submission (STARTTLS)', 993: 'IMAPS', 143: 'IMAP (expected local only)', 465: 'SMTPS' }[p]} – ${ok ? 'open' : 'closed'}</div></div>`).join('')}</div>
    <div class="card"><h3>TLS & queue</h3>${kv({ 'SMTP certificate': tls(o.tls.smtp), 'IMAPS certificate': tls(o.tls.imaps), 'Queue': `${q.total} messages (${q.deferred || 0} deferred, ${q.active || 0} active)` })}
      ${o.tls.imaps && !o.tls.imaps.error && (o.tls.imaps.days_left > 400) ? '<div class="notice warn small" style="margin-top:8px">Dovecot uses a self-signed certificate, so mail clients have to trust it manually. Better: put the Let\'s Encrypt certificate of the mail hostname into <span class="mono">/etc/dovecot/conf.d/10-ssl.conf</span>.</div>' : ''}</div>
  </div>
  <div class="grid g2"><div class="card"><h3>Mailboxes (${o.mailboxes.length})</h3>${table([{ h: 'Address', f: m => `<b>${esc(m.address)}</b>` }, { h: 'Size', cls: 'num', f: m => bytes(m.size) }], o.mailboxes)}</div>
  <div class="card"><h3>Rspamd (since start)</h3>${o.rspamd.error ? esc(o.rspamd.error) : kv({ 'Scanned': o.rspamd.scanned, 'Spam': `${o.rspamd.spam} (${o.rspamd.scanned ? Math.round(o.rspamd.spam / o.rspamd.scanned * 100) : 0}%)`, 'Ham': o.rspamd.ham, 'Rejected': o.rspamd.reject, 'Greylisting': o.rspamd.greylist })}
    ${isAdmin() ? `<div class="toolbar" style="margin-top:12px">${btn('mail-test', 'Send test mail')}</div>` : ''}</div></div>`;
}

async function mailBoxes() {
  const o = await api('/api/mail/overview');
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Mailboxes</h3><div class="grow"></div>${isAdmin() ? btn('mb-new', '+ Add mailbox', {}, 'primary') : ''}</div>${table([
    { h: 'Address', f: m => `<b>${esc(m.address)}</b>${m.orphan ? ' ' + badge('warn', 'Dovecot only') : ''}` },
    { h: 'Domain', f: m => esc(m.domain) }, { h: 'Size', cls: 'num', f: m => bytes(m.size) },
    { h: 'Login', f: m => m.has_login ? dot('ok') : dot('crit') + ' missing' },
    { h: 'Aliases', cls: 'wrap', f: m => o.aliases.filter(a => a.targets.includes(m.address)).map(a => esc(a.source)).join(', ') || '<span class="muted">–</span>' },
    { h: '', f: m => isAdmin() ? `<div class="btns">${btn('mb-pw', 'Change password', { a: m.address })}${btn('mb-del', 'Delete', { a: m.address }, 'danger')}</div>` : '' },
  ], o.mailboxes)}</div>`;
}
A['mb-new'] = async () => {
  const o = await api('/api/mail/overview');
  const v = await formBox('Add mailbox', [{ name: 'local', label: 'Name (before the @)', placeholder: 'max' }, { name: 'domain', label: 'Domain', type: 'select', options: o.domains }, { name: 'password', label: 'Password (min. 10 characters)', type: 'password', autocomplete: 'new-password' }], 'Add');
  if (v) { await act(() => post('/api/mail/mailboxes', v), 'Mailbox added'); refreshPage(); }
};
A['mb-pw'] = async d => {
  const v = await formBox('Change password: ' + d.a, [{ name: 'password', label: 'New password (min. 10 characters)', type: 'password', autocomplete: 'new-password' }]);
  if (v) await act(() => post(`/api/mail/mailboxes/${encodeURIComponent(d.a)}/password`, v), 'Password changed');
};
A['mb-del'] = async d => {
  if (!await confirmBox(`Remove the mailbox <b>${esc(d.a)}</b>? The login and delivery are removed, the mail data stays on disk.`, { danger: true, ok: 'Remove' })) return;
  const r = await act(() => del(`/api/mail/mailboxes/${encodeURIComponent(d.a)}`));
  if (r) { toast(r.note + (r.dangling_aliases.length ? '\nWarning: aliases still point to it: ' + r.dangling_aliases.join(', ') : ''), 'ok'); refreshPage(); }
};
A['mail-test'] = async () => {
  const v = await formBox('Send test mail', [{ name: 'to', label: 'Recipient', type: 'email' }], 'Send');
  if (v) { const r = await act(() => post('/api/mail/test', v)); if (r) toast(r.output, 'ok'); }
};

async function mailAliases() {
  const o = await api('/api/mail/overview');
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Aliases & forwards (${o.aliases.length})</h3><div class="grow"></div>${isAdmin() ? btn('al-new', '+ Add alias', {}, 'primary') : ''}</div>${table([
    { h: 'Alias', f: a => `<b>${esc(a.source)}</b>${a.catch_all ? ' ' + badge('warn', 'Catch-all') : ''}` },
    { h: 'Target(s)', cls: 'wrap', f: a => a.targets.map(t => `${esc(t)}${o.domains.includes(t.split('@').pop()) ? '' : ' ' + badge('info', 'external')}`).join(', ') },
    { h: 'Domain', f: a => esc(a.domain) },
    { h: '', f: a => isAdmin() ? btn('al-del', 'Delete', { s: a.source }, 'danger') : '' },
  ], o.aliases)}</div>`;
}
A['al-new'] = async () => {
  const v = await formBox('Add alias', [{ name: 'source', label: 'Alias address (or @domain.tld for catch-all)', placeholder: 'info@example.com' }, { name: 'targets', label: 'Target(s), comma-separated', placeholder: 'inbox@example.com' }], 'Add');
  if (v) { await act(() => post('/api/mail/aliases', { source: v.source, targets: v.targets.split(',').map(x => x.trim()).filter(Boolean) }), 'Alias added'); refreshPage(); }
};
A['al-del'] = async d => { if (await confirmBox(`Delete the alias <b>${esc(d.s)}</b>?`, { danger: true })) { await act(() => del('/api/mail/aliases/' + encodeURIComponent(d.s)), 'Alias deleted'); refreshPage(); } };

async function mailQueue() {
  const m = (await api('/api/mail/queue')).messages;
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Mail queue (${m.length})</h3><div class="grow"></div>${isAdmin() ? `${btn('q-act', 'Process queue now', { a: 'flush' })}${m.length ? btn('q-act', 'Delete all deferred', { a: 'delete', id: 'ALL_DEFERRED' }, 'danger') : ''}` : ''}</div>
  ${m.some(x => x.sender === 'MAILER-DAEMON') ? '<div class="notice warn small">Many messages from MAILER-DAEMON to foreign addresses point to bounce backscatter (e.g. after spam to non-existent addresses). They can usually be deleted safely.</div>' : ''}
  ${table([
    { h: 'ID', cls: 'mono', f: x => esc(x.id) }, { h: 'Queue', f: x => badge(x.queue === 'deferred' ? 'warn' : 'info', x.queue) }, { h: 'Since', f: x => ago(x.arrival) },
    { h: 'From', cls: 'wrap', f: x => esc(x.sender) }, { h: 'To', cls: 'wrap', f: x => x.recipients.map(esc).join(', ') }, { h: 'Size', cls: 'num', f: x => bytes(x.size) },
    { h: 'Reason', cls: 'wrap muted small', f: x => esc(x.reason) },
    { h: '', f: x => `<div class="btns">${btn('q-view', 'View', { id: x.id })}${isAdmin() ? btn('q-act', 'Delete', { a: 'delete', id: x.id }, 'danger') : ''}</div>` },
  ], m, { empty: 'Queue is empty ✔' })}</div>`;
}
A['q-view'] = async d => showText('Message ' + d.id, (await api('/api/mail/queue/' + d.id)).text);
A['q-act'] = async d => {
  if (d.a === 'delete' && !await confirmBox(d.id === 'ALL_DEFERRED' ? '<b>Delete all deferred messages</b> permanently?' : `Delete message ${esc(d.id)}?`, { danger: true })) return;
  const r = await act(() => post('/api/mail/queue/' + d.a, { id: d.id }), 'Done'); refreshPage();
};

async function mailStats() {
  const s = await api('/api/mail/stats');
  if (s.error) return `<div class="notice crit">${esc(s.error)}</div>`;
  const pts = Array.from({ length: 24 }, (_, i) => ({ sent: s.per_hour.sent[i], deferred: s.per_hour.deferred[i], bounces: s.per_hour.bounced[i], rejected: s.per_hour.reject[i] }));
  return `<div class="grid g4">${[['Delivered', s.sent, 'ok'], ['Deferred', s.deferred, s.deferred > 100 ? 'warn' : 'info'], ['Bounces', s.bounced, s.bounced > 20 ? 'warn' : 'info'], ['Rejected (NOQUEUE)', s.reject, 'info'], ['SASL failures', s.sasl_fail, s.sasl_fail > 50 ? 'warn' : 'info']].map(([l, v, st]) => `<div class="card kpi"><div class="l">${l}</div><div class="v">${v}</div><div class="s">last 24 h</div></div>`).join('')}</div>
  <div class="grid g2"><div class="card"><h4>Delivered per hour</h4>${spark(pts, ['sent'], { fmt: v => Math.round(v) })}</div><div class="card"><h4>Deferred / bounces per hour</h4>${spark(pts, ['deferred', 'bounces'], { fmt: v => Math.round(v) })}</div></div>
  <div class="grid g2"><div class="card"><h3>Most frequent SASL failures (IP)</h3>${table([{ h: 'IP', cls: 'mono', f: r => esc(r[0]) }, { h: 'Attempts', cls: 'num', f: r => r[1] }, { h: '', f: r => isAdmin() ? btn('f2b-ban-ip', 'Ban', { ip: r[0] }, 'danger') : '' }], s.top_sasl_fail)}</div>
  <div class="card"><h3>Latest bounces</h3>${s.recent_bounces.length ? `<pre class="log">${s.recent_bounces.map(esc).join('\n')}</pre>` : empty('none')}</div></div>`;
}

async function mailDns() {
  const r = await api('/api/mail/dns');
  const ok = x => x ? badge('ok', '✔') : badge('warn', '✖');
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">DNS records for mail deliverability</h3><div class="grow"></div>${isAdmin() ? btn('dns-refresh', 'Query again') : ''}</div><p class="muted small">Server IP: ${r.server_ips.map(esc).join(', ')}</p>${table([
    { h: 'Domain', f: d => `<b>${esc(d.domain)}</b>` }, { h: 'MX', f: d => ok(d.mx_ok) + ' <span class="muted small">' + d.mx.map(esc).join(', ') + '</span>' },
    { h: 'SPF', cls: 'wrap', f: d => ok(d.spf_ok) + ' <span class="mono muted small">' + esc(d.spf || 'missing') + '</span>' },
    { h: 'DKIM', f: d => ok(d.dkim) + ' <span class="muted small">selector ' + esc(d.dkim_selector) + '</span>' },
    { h: 'DMARC', cls: 'wrap', f: d => ok(d.dmarc_ok) + ' <span class="mono muted small">' + esc((d.dmarc || 'missing').slice(0, 60)) + '</span>' },
  ], r.dns)}</div>`;
}
A['dns-refresh'] = async () => { toast('Querying DNS...'); await post('/api/mail/dns/refresh'); refreshPage(); };
