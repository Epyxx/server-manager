'use strict';
const st = { tab: 'values', det: null };

registerPage({ id: 'settings', title: 'Settings', icon: '⚙', order: 90, section: 'Tools', async render(el) {
  if (!isAdmin()) { el.innerHTML = '<div class="notice">Settings are only visible to administrators.</div>'; return; }
  const o = await api('/api/settings/');
  const t = tabs({ values: 'Paths &amp; values', secrets: 'Credentials', services: 'Services', features: 'Areas', detect: 'Detection', own: 'Own addresses', backup: 'Backup &amp; version' }, st.tab, 'st-tab');
  const body = { values: () => stValues(o), secrets: () => stSecrets(o), services: () => stServices(o), backup: () => stBackup(o), features: () => stFeatures(o), detect: () => stDetect(o), own: () => stOwn(o) }[st.tab]();
  const warn = o.config_error ? `<div class="notice crit">config.json is broken and is being ignored (the last valid values stay active): ${esc(o.config_error)}</div>` : '';
  const unk = (o.unknown || []).length ? `<div class="notice warn">Unknown keys in config.json (typo?): ${o.unknown.map(esc).join(', ')}</div>` : '';
  const rs = (o.restart_needed || []).length ? `<div class="notice warn">Restart needed for: ${o.restart_needed.map(esc).join(', ')} (<code>systemctl restart servermanager</code>)</div>` : '';
  const first = !o.detected_at ? '<div class="notice">Automatic detection has not run yet. See the "Detection" tab.</div>' : '';
  el.innerHTML = `${warn}${unk}${rs}${first}${t}${body}`;
} });
A['st-tab'] = d => { st.tab = d.tab; refreshPage(); };

function stInput(f) {
  const id = `st-${f.key}`, v = f.value;
  if (f.type === 'bool') return `<label class="inline"><input type="checkbox" data-key="${esc(f.key)}" data-type="bool" ${v ? 'checked' : ''}> ${esc(f.label)}</label>`;
  const hint = f.hint ? `<span class="muted small">${esc(f.hint)}</span>` : '';
  const ex = f.type === 'path' && v ? (f.exists ? '' : ' ' + badge('warn', 'not found')) : '';
  if (f.type === 'lines') return `<label>${esc(f.label)}<textarea rows="3" data-key="${esc(f.key)}" data-type="lines">${esc((v || []).join('\n'))}</textarea>${hint}</label>`;
  if (f.type === 'iface') return `<label>${esc(f.label)} <span class="muted small">(currently in effect: ${esc(f.effective || '–')})</span><select data-key="${esc(f.key)}" data-type="iface"><option value="">automatic</option>${f.options.map(n => `<option ${n === v ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select>${hint}</label>`;
  return `<label>${esc(f.label)}${ex}<input data-key="${esc(f.key)}" data-type="${f.type}" value="${esc(v ?? '')}" ${f.type === 'int' ? 'inputmode="numeric"' : ''} autocomplete="off">${hint}</label>`;
}
function stValues(o) {
  return Object.entries(o.groups).map(([g, fs]) => `<div class="card" data-grp="${esc(g)}"><div class="toolbar"><h3 style="margin:0">${esc(g)}</h3><div class="grow"></div>${btn('st-save', 'Save', { g }, 'primary')}</div>
    <div class="grid g2">${fs.map(stInput).map(h => `<div>${h}</div>`).join('')}</div></div>`).join('') +
    `<div class="muted small">Saved to <span class="mono">${esc(o.config_path)}</span>. Changes apply immediately, without a restart, except for the manager's address and port.</div>`;
}
A['st-save'] = async (d, b) => {
  const card = b.closest('.card'), values = {};
  card.querySelectorAll('[data-key]').forEach(i => {
    const t = i.dataset.type;
    values[i.dataset.key] = t === 'bool' ? i.checked : i.value;
  });
  const r = await act(() => post('/api/settings/config', { values }), 'Saved');
  if (r) refreshPage();
};

function stSecrets(o) {
  const adopt = o.secrets.some(x => x.adoptable) ? `<div class="notice warn">The Cloudflare token and/or account ID currently only exist in the Fail2ban action file. ${btn('st-adopt', 'Adopt into the secret store', {}, 'primary')}<div class="muted small" style="margin-top:6px">The values are copied without being shown. The Fail2ban file stays unchanged (Fail2ban still needs it).</div></div>` : '';
  return `<div class="notice small">Credentials are stored only in <span class="mono">${esc(o.secrets_path)}</span> (mode 0600, root only). They are <b>never shown</b> here, only set or deleted. They are not in config.json and not in the log.</div>
  <div class="card">${table([
    { h: 'Credential', f: s => `<b>${esc(s.label)}</b><div class="muted small">${esc(s.hint)}</div>` },
    { h: 'Status', f: s => s.set ? badge('ok', 'set') : s.adoptable ? badge('warn', 'only in Fail2ban file') : badge('info', 'not set') },
    { h: '', f: s => `<div class="btns">${btn('st-secret', s.set ? 'Replace' : 'Set', { n: s.name, l: s.label }, 'primary')}${s.set ? btn('st-secret-del', 'Delete', { n: s.name, l: s.label }, 'danger') : ''}</div>` },
  ], o.secrets)}</div>${adopt}`;
}
A['st-adopt'] = async () => {
  if (!await confirmBox('Copy the Cloudflare credentials from the Fail2ban file into <b>secrets.json</b>? They are not shown.', { ok: 'Adopt' })) return;
  const r = await act(() => post('/api/settings/adopt-cloudflare'), 'Adopted');
  if (r) refreshPage();
};
A['st-secret'] = async d => {
  const v = await formBox(`Set ${d.l}`, [{ name: 'value', label: 'Value', type: 'password', autocomplete: 'new-password' }], 'Save');
  if (!v || !v.value) return;
  const r = await act(() => post('/api/settings/secret', { name: d.n, value: v.value }), 'Saved');
  if (r) refreshPage();
};
A['st-secret-del'] = async d => {
  if (!await confirmBox(`Delete <b>${esc(d.l)}</b>? Features that need it stop working.`, { danger: true, ok: 'Delete' })) return;
  const r = await act(() => post('/api/settings/secret', { name: d.n, delete: true }), 'Deleted');
  if (r) refreshPage();
};

function stFeatures(o) {
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Active areas</h3><div class="grow"></div>${btn('st-feat-save', 'Save', {}, 'primary')}</div>
    <p class="muted small">Inactive areas disappear from the menu and from the health checks. Detection switches off areas whose software is not installed.</p>
    ${Object.entries(o.features).map(([k, f]) => `<label class="inline"><input type="checkbox" data-feat="${esc(k)}" ${f.enabled ? 'checked' : ''}> ${esc(f.label)}</label><br>`).join('')}</div>`;
}
A['st-feat-save'] = async () => {
  const features = {}; document.querySelectorAll('[data-feat]').forEach(i => features[i.dataset.feat] = i.checked);
  const r = await act(() => post('/api/settings/features', { features }), 'Saved, reloading the page');
  if (r) setTimeout(() => location.reload(), 600);
};

function stDetect(o) {
  const pl = (o.plugins || []).length ? `<div class="card"><h3>Plugins</h3>${table([{ h: 'Name', f: x => `<b>${esc(x.title)}</b> <span class="muted small">${esc(x.name)}</span>` }, { h: 'Status', f: x => x.error ? badge('crit', 'Error') + ' ' + esc(x.error) : badge('ok', 'loaded') }], o.plugins)}</div>` : '';
  const r = st.det;
  const rows = r ? table([
    { h: 'Area', f: x => `<b>${esc(x.area)}</b>` },
    { h: '', f: x => badge(x.status === 'ok' ? 'ok' : x.status === 'warn' ? 'warn' : 'info', x.status === 'ok' ? 'found' : x.status === 'warn' ? 'Note' : 'not present') },
    { h: 'Result', cls: 'wrap', f: x => esc(x.text) },
  ], r.report) : '';
  const ch = r && r.changed ? `<div class="muted small" style="margin-top:8px">${r.changed.length ? 'Would set/change: <span class="mono">' + r.changed.map(esc).join(', ') + '</span>' : 'No change needed.'}</div>` : '';
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Automatic detection</h3><div class="grow"></div>${btn('st-detect', 'Check now', {}, '')}${r ? ' ' + btn('st-detect-apply', 'Apply result', {}, 'primary') : ''}</div>
    <p class="muted small">Looks for installed software, paths and services. "Check now" changes nothing; "Apply result" writes to config.json without overwriting values you set by hand.${o.detected_at ? ' Last detection: ' + esc(dt(o.detected_at)) : ''}</p>${rows}${ch}</div>${pl}`;
}
A['st-detect'] = async () => { st.det = await act(() => post('/api/settings/detect', {})); refreshPage(); };
A['st-detect-apply'] = async () => {
  if (!await confirmBox('Write the detected values to config.json? Values changed by hand are kept.', { ok: 'Apply' })) return;
  const r = await act(() => post('/api/settings/detect', { apply: true }), 'Applied, reloading the page');
  if (r) setTimeout(() => location.reload(), 600);
};

function stOwn(o) {
  if (o.admin_ips_managed) return '<div class="notice">The admin addresses are managed by a plugin. See the "Admin IPs" page in the menu.</div>';
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Admin addresses (never banned)</h3><div class="grow"></div>${btn('st-ips-save', 'Save', {}, 'primary')}</div>
    <p class="muted small">Scanner detection and the Apache ban list never ban these addresses (in addition to this server's own addresses and private networks). One per line, IPv4/IPv6 or a network (max. /24 or /64). File: <span class="mono">/etc/fail2ban/admin-ips.list</span>. For Fail2ban itself, also add them to <span class="mono">jail.local</span> under <code>ignoreip</code>.</p>
    <textarea id="st-ips" rows="6" style="width:100%">${esc((o.admin_ips || []).join('\n'))}</textarea></div>`;
}
A['st-ips-save'] = async () => {
  const ips = document.getElementById('st-ips').value.split('\n').map(x => x.trim()).filter(Boolean);
  const r = await act(() => post('/api/settings/admin-ips', { ips }), 'Saved');
  if (r) refreshPage();
};

const SVC_FLAGS = { protected: 'protected (cannot be stopped)', oneshot: 'one-shot', timer: 'Timer' };
function stServices(o) {
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Monitored services</h3><div class="grow"></div>${btn('st-svc-add', '+ Service', {}, 'primary')}</div>
    <p class="muted small">These systemd units show up under "Services" and in the health checks. Detection adds the services it finds; here you can add more or remove them. Use the unit name as in <code>systemctl</code> (e.g. <code>nginx</code>, <code>backup.timer</code>, <code>postfix@-</code>).</p>
    ${table([
      { h: 'Unit', cls: 'mono', f: s => esc(s.unit) + (s.missing ? ' ' + badge('warn', 'not installed') : '') },
      { h: 'Display name', f: s => esc(s.label) }, { h: 'Group', f: s => badge('info', s.group) },
      { h: 'Properties', cls: 'small muted', f: s => esc(s.flags.map(x => SVC_FLAGS[x]).join(', ')) },
      { h: '', f: s => `<div class="btns">${btn('st-svc-edit', 'Edit', { u: s.unit })}${btn('st-svc-del', 'Remove', { u: s.unit }, 'danger')}</div>` },
    ], o.services)}</div>`;
}
async function stSvcSave(list) {
  const r = await act(() => post('/api/settings/services', { services: list.map(s => ({ unit: s.unit, label: s.label, group: s.group, alias: s.alias, flags: s.flags })) }), 'Saved');
  if (r) refreshPage();
}
async function stSvcForm(cur, o) {
  const v = await formBox(cur ? `Edit service ${cur.unit}` : 'Add service', [
    { name: 'unit', label: 'Unit name', value: cur?.unit || '', placeholder: 'e.g. nginx' },
    { name: 'label', label: 'Display name', value: cur?.label || '' },
    { name: 'group', label: 'Group', type: 'select', options: o.service_groups, value: cur?.group || 'other' },
    { name: 'alias', label: 'Alias (optional, short name for control)', value: cur?.alias || '' },
    ...Object.entries(SVC_FLAGS).map(([k, l]) => ({ name: 'f_' + k, label: l, type: 'checkbox', value: !!cur?.flags.includes(k) })),
  ], 'Save');
  if (!v || !v.unit?.trim()) return null;
  return { unit: v.unit.trim(), label: v.label?.trim() || v.unit.trim(), group: v.group, alias: v.alias?.trim() || '', flags: Object.keys(SVC_FLAGS).filter(k => v['f_' + k]) };
}
A['st-svc-add'] = async () => { const o = await api('/api/settings/'); const n = await stSvcForm(null, o); if (n) await stSvcSave([...o.services, n]); };
A['st-svc-edit'] = async d => { const o = await api('/api/settings/'); const n = await stSvcForm(o.services.find(s => s.unit === d.u), o); if (n) await stSvcSave(o.services.map(s => s.unit === d.u ? n : s)); };
A['st-svc-del'] = async d => {
  if (!await confirmBox(`Remove the service <b>${esc(d.u)}</b> from monitoring? The service itself is not changed.`, { danger: true, ok: 'Remove' })) return;
  const o = await api('/api/settings/'); await stSvcSave(o.services.filter(s => s.unit !== d.u));
};

function stBackup(o) {
  const v = o.version || {}, u = v.update || {};
  const badgeU = { current: ['ok', 'up to date'], new: ['warn', 'Update available'], ahead: ['info', 'newer than the repository'], diverged: ['warn', 'diverged'], off: ['info', 'check off'], unknown: ['info', 'unknown'] }[u.state] || ['info', '–'];
  return `<div class="card"><div class="toolbar"><h3 style="margin:0">Version</h3><div class="grow"></div>${btn('st-ver-check', 'Check now')}</div>
    <p>Current: <b class="mono">${esc(v.short || v.version || '?')}</b> ${v.date ? '(' + esc(v.date) + ')' : ''}${v.dirty ? ' ' + badge('warn', 'modified locally') : ''} ${badge(...badgeU)}</p>
    <p class="muted small">${esc(u.text || '')}${u.checked ? ' · checked ' + esc(dt(u.checked)) : ''}${v.repo ? ' · repository ' + esc(v.repo) : ''}</p>
    <p class="muted small">Updating is manual, nothing is installed automatically: run <code>git pull</code> in the install folder, then <code>sudo ./setup.sh --no-apt --no-detect</code>.</p></div>
  <div class="card"><div class="toolbar"><h3 style="margin:0">Data folder backup</h3><div class="grow"></div>${btn('st-backup', 'Download encrypted backup', {}, 'primary')}</div>
    <p class="muted small">Contains users (including 2FA), settings, credentials, the database, plugins and ban lists. It is encrypted with AES-256 using a password you choose when downloading (at least 10 characters, not stored). Not included: caches and the geo/CVE data (they are downloaded again).</p>
    <p class="muted small">Restoring only works on the command line (stop the service first): <code>systemctl stop servermanager &amp;&amp; ./manage.py restore FILE.smbk</code>. Existing files are kept as <span class="mono">*.pre-restore-…</span>.</p></div>`;
}
A['st-ver-check'] = async () => { await act(() => post('/api/settings/version/check'), 'Checked'); refreshPage(); };
A['st-backup'] = async () => {
  const v = await formBox('Encrypt the backup', [
    { name: 'pw', label: 'Password (at least 10 characters)', type: 'password', autocomplete: 'new-password' },
    { name: 'pw2', label: 'Repeat password', type: 'password', autocomplete: 'new-password' }], 'Download');
  if (!v) return;
  if (v.pw !== v.pw2) return toast('The passwords do not match', 'crit');
  try {
    const r = await fetch('/api/settings/backup', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': S.csrf }, body: JSON.stringify({ passphrase: v.pw }) });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || 'HTTP ' + r.status);
    const blob = await r.blob(), a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = (r.headers.get('Content-Disposition') || '').match(/filename="([^"]+)"/)?.[1] || 'server-manager.smbk';
    document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    toast('Backup downloaded', 'ok');
  } catch (e) { toast(e.message, 'crit'); }
};
