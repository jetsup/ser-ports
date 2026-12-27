'use strict';

// themed replacement for window.confirm()
document.addEventListener('click', e => {
  const button = e.target.closest('[data-confirm]');
  if (!button) return;
  e.preventDefault();
  const dialog = document.createElement('dialog');
  dialog.className = 'card';
  dialog.innerHTML = '<form method="dialog"><p></p><div class="row">' +
    '<button class="ghost" value="">Cancel</button><button class="danger" value="yes">Delete</button></div></form>';
  dialog.querySelector('p').textContent = button.dataset.confirm;
  dialog.addEventListener('close', () => {
    if (dialog.returnValue === 'yes') button.form.requestSubmit(button);
    dialog.remove();
  });
  document.body.append(dialog);
  dialog.showModal();
});

// themed replacement for the browser's form validation bubbles
function clearError(field) {
  field.removeAttribute('aria-invalid');
  field.closest('label')?.querySelector('.field-error')?.remove();
}
document.addEventListener('invalid', e => {
  e.preventDefault();
  const field = e.target;
  clearError(field);
  field.setAttribute('aria-invalid', 'true');
  const note = document.createElement('span');
  note.className = 'field-error';
  note.setAttribute('role', 'alert');
  note.textContent = field.validity.patternMismatch && field.dataset.hint || field.validationMessage;
  (field.closest('label') || field.parentElement).append(note);
  if (field.form.querySelector(':invalid') === field) field.focus();
}, true);
document.addEventListener('input', e => clearError(e.target));

// themed tooltips for anything with data-tip
const tip = document.createElement('div');
tip.className = 'tip';
tip.setAttribute('role', 'tooltip');
tip.hidden = true;
document.body.append(tip);
const small = matchMedia('(max-width: 760px)');
const hideTip = () => { tip.hidden = true; };
function showTip(e) {
  const el = e.target.closest?.('[data-tip]');
  if (!el || !el.dataset.tip) return hideTip();
  // sidebar labels are already visible unless it is collapsed
  const side = el.hasAttribute('data-tip-mini');
  if (side && (small.matches || !document.body.classList.contains('mini'))) return hideTip();
  tip.textContent = el.dataset.tip;
  tip.hidden = false;
  const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect();
  const left = side ? r.right + 10 : r.left + (r.width - t.width) / 2;
  const top = side ? r.top + (r.height - t.height) / 2 : r.top - t.height - 8;
  tip.style.left = Math.max(8, Math.min(left, innerWidth - t.width - 8)) + 'px';
  tip.style.top = (top < 8 ? r.bottom + 8 : top) + 'px';
}
document.addEventListener('mouseover', showTip);
document.addEventListener('focusin', showTip);
document.addEventListener('focusout', hideTip);
document.addEventListener('click', hideTip);
document.addEventListener('scroll', hideTip, true);
document.addEventListener('keydown', e => { if (e.key === 'Escape') hideTip(); });

// accent colour presets and preview
const accent = document.querySelector('input[name=accent]');
if (accent) {
  const preview = () => {
    if (accent.validity.valid) document.querySelector('.swatch rect').setAttribute('fill', accent.value);
  };
  accent.addEventListener('input', preview);
  for (const b of document.querySelectorAll('[data-colour]')) {
    b.addEventListener('click', () => { accent.value = b.dataset.colour; clearError(accent); preview(); });
  }
}

// sidebar: collapse on wide screens, slide-in drawer on small ones
document.addEventListener('click', e => {
  const button = e.target.closest('[data-nav]');
  const action = button?.dataset.nav;
  if (action === 'toggle' && matchMedia('(max-width: 760px)').matches) {
    document.body.classList.add('nav-open');
  } else if (action === 'toggle') {
    const mini = document.body.classList.toggle('mini');
    button.setAttribute('aria-expanded', !mini);
    document.cookie = `sidebar=${mini ? 'collapsed' : 'open'}; path=/; max-age=31536000; samesite=strict`;
  } else if (action) {
    document.body.classList.remove('nav-open');
  }
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') document.body.classList.remove('nav-open');
});

// show/hide button on every password field
for (const input of document.querySelectorAll('input[type=password]')) {
  // keep the field's accessible name free of the button's label
  input.setAttribute('aria-label', input.parentElement.textContent.trim());
  const wrap = document.createElement('span');
  wrap.className = 'pw';
  const eye = document.createElement('button');
  eye.type = 'button';
  eye.className = 'eye';
  const set = show => {
    input.type = show ? 'text' : 'password';
    eye.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    eye.setAttribute('aria-pressed', show);
    eye.dataset.tip = eye.getAttribute('aria-label');
  };
  input.before(wrap);
  wrap.append(input, eye);
  set(false);
  eye.addEventListener('click', () => set(input.type === 'password'));
  // never leave it revealed when the form is sent
  input.form.addEventListener('submit', () => set(false));
}

(() => {
  const table = document.getElementById('ports');
  if (!table) return;
  const $ = id => document.getElementById(id);
  const body = table.tBodies[0];
  let ports = [], sortKey = 'port', dir = 1, page = 1;

  // the chosen page size is remembered in this browser
  const perPage = $('per-page');
  try {
    const saved = localStorage.getItem('perPage');
    if ([...perPage.options].some(o => o.value === saved)) perPage.value = saved;
  } catch { /* storage blocked: use the default */ }

  const badges = { docker: 'docker', likely: 'likely', port: 'by port', unknown: 'unknown' };
  const exposures = { public: 'All interfaces', network: 'One network', local: 'Local only' };
  const order = { public: 0, network: 1, local: 2 };

  const haystack = p => [p.port, p.service, p.process, p.command].join('\n').toLowerCase();

  function cell(tr, label, text, cls) {
    const td = tr.insertCell();
    td.dataset.label = label;
    if (cls) td.className = cls;
    td.textContent = text;
    return td;
  }

  function draw() {
    const terms = $('q').value.toLowerCase().split(/\s+/).filter(Boolean);
    const proto = $('f-proto').value, exposure = $('f-exposure').value;
    const value = p => sortKey === 'exposure' ? order[p.exposure] : p[sortKey];
    const blank = x => x === '' || x === 0 && sortKey === 'pid';
    const rows = ports
      .filter(p => (!proto || p.proto === proto) && (!exposure || p.exposure === exposure) &&
        terms.every(t => haystack(p).includes(t)))
      .sort((a, b) => {
        const x = value(a), y = value(b);
        if (blank(x) !== blank(y)) return blank(x) ? 1 : -1; // empty cells last
        const c = typeof x === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
        return c * dir || a.port - b.port;
      });

    hideTip();
    const size = Number(perPage.value) || rows.length || 1;
    const last = Math.max(1, Math.ceil(rows.length / size));
    page = Math.min(page, last); // a refresh may have removed the last page
    const start = (page - 1) * size;
    const shown = rows.slice(start, start + size);
    $('range').textContent = rows.length ? `${start + 1}–${start + shown.length} of ${rows.length}` : '';
    drawPages(last);

    body.textContent = '';
    for (const p of shown) {
      const tr = body.insertRow();
      cell(tr, 'Port', p.port, 'num strong');
      cell(tr, 'Proto', p.proto.toUpperCase());
      cell(tr, 'Service', p.service || '—');
      const app = cell(tr, 'App', p.process || '—');
      if (badges[p.source]) {
        const s = document.createElement('span');
        s.className = 'badge ' + p.source;
        s.textContent = badges[p.source];
        app.append(' ', s);
      }
      const cmd = cell(tr, 'Command', p.command || '—', 'cmd');
      cmd.dataset.tip = p.command;
      cmd.tabIndex = 0;
      cell(tr, 'User', p.user);
      cell(tr, 'PID', p.pid || '—', 'num');
      const on = cell(tr, 'Listening on', exposures[p.exposure]);
      on.dataset.tip = p.addresses.join(', ');
      on.dataset.exposure = p.exposure;
      cell(tr, 'Conns', p.connections, 'num');
      cell(tr, 'First seen', new Date(p.first_seen).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }));
    }
    $('empty').hidden = rows.length > 0;
  }

  // Previous, the first, last and neighbouring page numbers, Next
  function drawPages(last) {
    const nav = $('pages');
    const focused = nav.contains(document.activeElement) && document.activeElement.getAttribute('aria-label');
    nav.textContent = '';
    nav.hidden = last === 1;
    const add = (text, target, label) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'ghost';
      b.textContent = text;
      b.setAttribute('aria-label', label);
      if (target === page && text === String(target)) b.setAttribute('aria-current', 'page');
      b.disabled = target < 1 || target > last;
      b.addEventListener('click', () => {
        page = target;
        draw();
        if (table.getBoundingClientRect().top < 0) table.scrollIntoView();
      });
      nav.append(b);
    };
    add('‹', page - 1, 'Previous page');
    let previous = 0;
    for (let n = 1; n <= last; n++) {
      if (n !== 1 && n !== last && Math.abs(n - page) > 1) continue;
      if (n - previous > 1) nav.append('…');
      add(String(n), n, `Page ${n}`);
      previous = n;
    }
    add('›', page + 1, 'Next page');
    // redrawing must not drop keyboard focus
    if (focused) nav.querySelector(`[aria-label="${focused}"]:enabled`)?.focus();
  }

  function show(data) {
    ports = data.ports;
    $('s-total').textContent = ports.length;
    $('s-public').textContent = ports.filter(p => p.exposure === 'public').length;
    $('s-local').textContent = ports.filter(p => p.exposure === 'local').length;
    $('s-conns').textContent = ports.reduce((n, p) => n + p.connections, 0);
    $('status').textContent = data.last_scan
      ? `Last scan ${new Date(data.last_scan).toLocaleTimeString()} · every ${data.interval_minutes} min`
      : 'Waiting for the first scan…';
    draw();
  }

  async function load(url = '/api/ports', options) {
    try {
      const res = await fetch(url, options);
      if (res.status === 401) return location.assign('/login');
      if (!res.ok) throw new Error(res.status);
      show(await res.json());
    } catch {
      $('status').textContent = 'Could not reach the server.';
    }
  }

  table.tHead.addEventListener('click', e => {
    const th = e.target.closest('th');
    if (!th) return;
    dir = th.dataset.key === sortKey ? -dir : 1;
    sortKey = th.dataset.key;
    for (const h of th.parentElement.children) h.removeAttribute('aria-sort');
    th.setAttribute('aria-sort', dir > 0 ? 'ascending' : 'descending');
    page = 1;
    draw();
  });
  for (const id of ['q', 'f-proto', 'f-exposure']) {
    $(id).addEventListener('input', () => { page = 1; draw(); });
  }
  perPage.addEventListener('change', () => {
    page = 1;
    try { localStorage.setItem('perPage', perPage.value); } catch { /* not remembered */ }
    draw();
  });
  document.addEventListener('keydown', e => {
    if (e.key === '/' && document.activeElement !== $('q')) { e.preventDefault(); $('q').focus(); }
  });
  $('scan')?.addEventListener('click', async e => {
    e.target.disabled = true;
    $('status').textContent = 'Scanning…';
    await load('/api/scan', { method: 'POST' });
    e.target.disabled = false;
  });

  load();
  setInterval(() => { if (!document.hidden) load(); }, 60000);
})();
