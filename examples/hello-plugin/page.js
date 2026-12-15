'use strict';
GROUP_OF.hello = ['Hello plugin'];

registerPage({ id: 'hello', title: 'Hello plugin', icon: '👋', order: 95, auto: 30, async render(el) {
  const d = await api('/api/hello/');
  el.innerHTML = `<div class="card"><h3>${esc(d.greeting)}</h3>
    <p class="muted">Load average (1/5/15 min): ${d.load.map(x => x.toFixed(2)).join(' · ')}</p>
    <div class="btns">${btn('hello-ping', 'Say hello')}</div></div>`;
} });
A['hello-ping'] = async () => { toast('Hello!', 'ok'); };
