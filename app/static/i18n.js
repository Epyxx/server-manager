'use strict';
const LOCALES = { en: { name: 'English', tag: 'en-GB', dict: {} } };
let LANG = 'en';
let LTAG = 'en-GB';
let I18N_ON = false;
const I18N_MISS = new Set();
const I18N_MIXED = new Set();

function registerLocale(code, name, tag, dict) {
  const l = LOCALES[code] || (LOCALES[code] = { dict: {} });
  l.name = name; l.tag = tag;
  Object.assign(l.dict, dict || {});
}

function addTranslations(code, dict) {
  if (!LOCALES[code]) LOCALES[code] = { name: code, tag: code, dict: {} };
  Object.assign(LOCALES[code].dict, dict);
}

const i18n = (() => {
  let exact = new Map(), pats = [], sub = new Map();
  const cache = new Map();
  const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const isW = c => c !== undefined && /[A-Za-z0-9\u00c0-\u024f]/.test(c);
  const STOP = /\b(the|is|are|not|for|with|and|or|of|to|no|was|has|have|from)\b/;

  function compile(dict) {
    exact = new Map(); pats = []; sub = new Map(); cache.clear();
    const subs = [];
    for (const [k, v] of Object.entries(dict)) {
      const core = k.trim(), val = v.trim();
      if (!core) continue;
      if (core.includes('{}')) {
        const parts = core.split('{}');
        const lit = parts.reduce((a, b) => (b.length > a.length ? b : a), '');
        const body = parts.map(esc).join('([\\s\\S]+?)');
        const open = parts[0] && parts[parts.length - 1];
        pats.push({ re: new RegExp('^' + body + '$'), reG: open ? new RegExp(body, 'g') : null, to: val, lit, w: core.length - 2 * (parts.length - 1) });
        continue;
      }
      exact.set(core, val);
      const frag = k !== core || /^[^A-Za-z0-9]/.test(core);
      const kw = core.split(' ').length, vw = val.split(' ').length;
      if ((frag && vw <= 2 * kw + 1) || (kw > 1 && core.length >= 8)) subs.push(k === core ? [core, val] : [k, v]);
    }
    pats.sort((a, b) => b.w - a.w);
    subs.sort((a, b) => b[0].length - a[0].length);
    for (const [k, v] of subs) {
      const m = /^[A-Za-z0-9\u00c0-\u024f]+/.exec(k);
      const idx = m ? m[0] : k[0];
      const l = sub.get(idx) || [];
      l.push({ k, v });
      sub.set(idx, l);
    }
  }

  function fill(to, m) {
    let i = 0;
    return to.replace(/\{(\d*)\}/g, (_, n) => { const v = m[n ? +n : ++i]; return v === undefined ? '' : v; });
  }

  function lookup(key) {
    const r = exact.get(key);
    if (r !== undefined) return r;
    for (const p of pats) {
      if (!key.includes(p.lit)) continue;
      const m = p.re.exec(key);
      if (m) return fill(p.to, m);
    }
    return undefined;
  }

  function frag(s) {
    let out = s;
    for (const p of pats) {
      if (!p.reG || !out.includes(p.lit)) continue;
      out = out.replace(p.reG, (...m) => fill(p.to, m));
    }
    return out;
  }

  function subst(s) {
    let out = '', i = 0, changed = false;
    const n = s.length;
    while (i < n) {
      let hit = null;
      const c = s[i];
      if (isW(c)) {
        if (!isW(s[i - 1])) {
          let j = i + 1;
          while (j < n && isW(s[j])) j++;
          const cands = sub.get(s.slice(i, j));
          if (cands) for (const k of cands) {
            if (!s.startsWith(k.k, i)) continue;
            const e = i + k.k.length;
            if (isW(k.k[k.k.length - 1]) && isW(s[e])) continue;
            hit = k; break;
          }
        }
      } else {
        const cands = sub.get(c);
        if (cands) for (const k of cands) if (s.startsWith(k.k, i)) { hit = k; break; }
      }
      if (hit) { out += hit.v; i += hit.k.length; changed = true; } else out += s[i++];
    }
    return changed ? out : s;
  }

  function tr(s) {
    if (!I18N_ON || typeof s !== 'string') return s;
    const hit = cache.get(s);
    if (hit !== undefined) return hit;
    const key = s.trim();
    let out = s;
    if (key) {
      const flat = key.replace(/\s+/g, ' ');
      let r = lookup(flat);
      if (r === undefined) { r = subst(frag(' ' + flat + ' ')).trim(); if (r === flat) r = undefined; else if (STOP.test(r)) I18N_MISS.add(flat); }
      if (r !== undefined) out = s.replace(key, () => r);
      else if (/[A-Za-z]{3}/.test(key)) I18N_MISS.add(flat);
    }
    if (cache.size > 20000) cache.clear();
    cache.set(s, out);
    return out;
  }

  function trHtml(key) {
    const r = lookup(key);
    if (r !== undefined) return r;
    const f = frag(' ' + key + ' ');
    return f.trim() === key ? undefined : subst(f).trim();
  }

  return { compile, tr, lookup, trHtml };
})();

const t = s => i18n.tr(s);

(() => {
  const SKIP = /^(SCRIPT|STYLE|PRE|CODE|TEXTAREA|KBD|SAMP)$/;
  const INLINE = /^(B|I|EM|STRONG|CODE|SMALL|SPAN|A|KBD|BR|U)$/;
  const ATTRS = ['placeholder', 'title', 'aria-label'];
  const own = new WeakMap();
  const ownAttr = new WeakMap();

  function skipEl(e) {
    return SKIP.test(e.tagName) || e.getAttribute('translate') === 'no' || e.classList.contains('log');
  }

  function text(n) {
    const v = n.nodeValue;
    if (own.get(n) === v) return;
    const r = i18n.tr(v);
    if (r !== v) { n.nodeValue = r; own.set(n, r); }
  }

  function attr(el, a) {
    const v = el.getAttribute(a);
    if (!v) return;
    const m = ownAttr.get(el);
    if (m && m[a] === v) return;
    const r = i18n.tr(v);
    if (r !== v) {
      el.setAttribute(a, r);
      ownAttr.set(el, Object.assign(m || {}, { [a]: r }));
    }
  }

  function markDone(root) {
    const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let n = w.nextNode(); n; n = w.nextNode()) own.set(n, n.nodeValue);
  }

  function inlineMixed(e) {
    if (!e.firstElementChild) return false;
    for (const c of e.children) {
      if (!INLINE.test(c.tagName) || c.hasAttribute('data-act') || c.id) return false;
      for (const g of c.children) if (g.tagName !== 'BR') return false;
    }
    return /[A-Za-z]{3}/.test(e.textContent);
  }

  function node(n) {
    if (n.nodeType === 3) { text(n); return; }
    if (n.nodeType !== 1 || skipEl(n)) return;
    for (const a of ATTRS) attr(n, a);
    if (inlineMixed(n)) {
      const key = n.innerHTML.trim().replace(/\s+/g, ' ');
      const r = i18n.trHtml(key);
      if (r !== undefined) { n.innerHTML = r; markDone(n); return; }
      if (key.length > 30) I18N_MIXED.add(key);
    }
    for (let c = n.firstChild; c; c = c.nextSibling) node(c);
  }

  function underSkip(n) {
    for (let e = n.nodeType === 1 ? n : n.parentElement; e; e = e.parentElement) if (skipEl(e)) return true;
    return false;
  }

  window.i18nStart = function () {
    const saved = localStorage.getItem('sm_lang');
    let pick = saved && LOCALES[saved] && LOCALES[saved].name ? saved : null;
    if (!pick) {
      for (const l of navigator.languages || [navigator.language || 'en']) {
        const c = String(l).toLowerCase().split('-')[0];
        if (LOCALES[c] && LOCALES[c].name) { pick = c; break; }
      }
    }
    LANG = pick || 'en';
    LTAG = LOCALES[LANG].tag;
    document.documentElement.lang = LANG;
    I18N_ON = LANG !== 'en';
    document.querySelectorAll('.lang-select').forEach(sel => {
      sel.innerHTML = Object.keys(LOCALES).filter(c => LOCALES[c].name).map(c => `<option value="${c}" ${c === LANG ? 'selected' : ''}>${LOCALES[c].name}</option>`).join('');
      sel.hidden = Object.keys(LOCALES).length < 2;
      sel.addEventListener('change', () => { localStorage.setItem('sm_lang', sel.value); location.reload(); });
    });
    if (!I18N_ON) return;
    i18n.compile(LOCALES[LANG].dict);
    document.title = i18n.tr(document.title);
    node(document.body);
    new MutationObserver(recs => {
      for (const r of recs) {
        if (r.type === 'childList') r.addedNodes.forEach(n => { if (!underSkip(n)) node(n); });
        else if (r.type === 'characterData') { if (!underSkip(r.target)) text(r.target); }
        else if (r.type === 'attributes' && !underSkip(r.target)) attr(r.target, r.attributeName);
      }
    }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  };
})();

function i18nMissing() { return [...I18N_MISS].sort(); }
function i18nMixed() { return [...I18N_MIXED].sort(); }
