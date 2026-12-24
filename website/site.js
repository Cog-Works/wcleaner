import { createChangelogChart } from './changelog-chart.js';

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const make = (tag, className, text) => {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
};
const count = (n) => `${n} ${n === 1 ? 'item' : 'items'}`;

/* ---- Light and dark ----
   The page follows the system until someone uses the button. index.html
   restores a saved choice before the first paint. */
{
  const button = $('#theme');
  const system = matchMedia('(prefers-color-scheme: dark)');
  const isDark = () => (document.documentElement.dataset.theme || (system.matches ? 'dark' : 'light')) === 'dark';
  const label = () => button.setAttribute('aria-label', isDark() ? 'Switch to light mode' : 'Switch to dark mode');
  button.addEventListener('click', () => {
    const theme = isDark() ? 'light' : 'dark';
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('theme', theme);
    } catch {
      // Storage can be blocked. The choice then lasts until the page closes.
    }
    label();
  });
  system.addEventListener('change', label);
  label();
  button.hidden = false;
}

/* ---- Example cleanup: choose, approve, apply, restore ---- */
{
  const items = $$('[data-item]');
  const next = $('#plan-next');
  const restore = $('#restore');
  const history = $('#history');
  const chosen = () => items.filter((item) => item.getAttribute('aria-checked') === 'true');
  let stage = 'review'; // review, approved or stored

  const plan = {
    review: (what) => [`Review ${what}`, 'Approving does not remove anything. Changing the selection cancels an approval.', 'Approve plan'],
    approved: (what) => [`${what} approved`, 'Still nothing has changed. Apply the plan when you are ready.', 'Move to quarantine'],
    stored: (what) => [`${what} in quarantine`, 'Nothing was permanently deleted. You can restore it below.', 'Done'],
  };

  const record = (event, detail) => {
    const row = make('li');
    row.append(make('span', '', event), make('span', 'number', detail));
    history.append(row);
    while (history.children.length > 5) history.firstElementChild.remove();
  };

  const render = () => {
    const selected = chosen();
    const what = count(selected.length);
    const size = selected.reduce((sum, item) => sum + Number(item.dataset.mib), 0);
    const [title, text, action] = selected.length
      ? plan[stage](what)
      : ['Nothing to review', 'Select an item to build a plan.', 'Approve plan'];
    $('#selected').textContent = selected.length ? `${what} selected, ${size.toFixed(1)} MiB` : 'Nothing selected';
    $('#plan-title').textContent = title;
    $('#plan-text').textContent = text;
    next.textContent = action;
    next.disabled = !selected.length || stage === 'stored';
    restore.disabled = stage !== 'stored';
    for (const item of items) {
      const row = $(`[data-stored="${item.dataset.item}"]`);
      const on = selected.includes(item);
      item.disabled = stage === 'stored';
      row.classList.toggle('stored', on && stage === 'stored');
      $('.number', row).textContent = !on ? 'Not selected' : stage === 'stored' ? 'Backed up' : 'Waiting';
    }
  };

  for (const item of items) {
    item.addEventListener('click', () => {
      item.setAttribute('aria-checked', String(item.getAttribute('aria-checked') !== 'true'));
      if (stage === 'approved') {
        stage = 'review';
        record('Approval cancelled', 'Selection changed');
      }
      render();
    });
  }
  next.addEventListener('click', () => {
    const approving = stage === 'review';
    stage = approving ? 'approved' : 'stored';
    record(approving ? 'Plan approved' : 'Moved to quarantine', count(chosen().length));
    render();
    // The button is now disabled, so hand keyboard users the next step.
    if (!approving) restore.focus({ preventScroll: true });
  });
  restore.addEventListener('click', () => {
    stage = 'review';
    record('Restored', count(chosen().length));
    render();
    next.focus({ preventScroll: true });
  });
  render();
}

/* ---- Keyboard ---- */
{
  const shortcuts = $$('.shortcut');
  const keys = $$('.keyboard span');
  const light = (shortcut) => {
    const wanted = shortcut.dataset.keys.split(' ');
    for (const other of shortcuts) other.setAttribute('aria-pressed', String(other === shortcut));
    for (const key of keys) key.classList.toggle('lit', wanted.includes(key.dataset.key));
  };
  for (const shortcut of shortcuts) {
    for (const event of ['pointerenter', 'focus', 'click']) shortcut.addEventListener(event, () => light(shortcut));
  }
}

/* ---- Changelog ----
   The chart and the panel below it read the list in index.html, which is what
   people see without JavaScript. To add an update, add it to that list. */
{
  const list = $('#update-list');
  const scrubber = $('#scrubber');
  const panel = $('#update');
  const label = $('.cursor-label', scrubber);
  const [older, newer] = $$('.steps button', panel);
  const updates = $$('li', list).map((item) => {
    const time = $('time', item);
    const link = $('a', item);
    return {
      time: Date.parse(time.dateTime),
      date: time.textContent,
      day: time.textContent.split(',')[0],
      title: link.textContent,
      href: link.href,
      text: $('p', item).textContent,
    };
  });
  const newest = updates.length - 1;
  let active = newest;

  list.hidden = true;
  scrubber.hidden = false;
  panel.hidden = false;

  const chart = createChangelogChart($('canvas', scrubber), updates, {
    onCursor(x, width) {
      const left = Math.max(0, Math.min(width - label.offsetWidth, x - label.offsetWidth / 2));
      label.style.transform = `translateX(${left}px)`;
    },
  });

  const show = (index) => {
    active = index;
    const update = updates[index];
    const link = $('h3 a', panel);
    $('time', panel).textContent = update.date;
    link.textContent = update.title;
    link.href = update.href;
    $('div > p', panel).textContent = update.text;
    $('b', label).textContent = update.day;
    $('span', label).textContent = `${chart.pace(index).toFixed(1)} updates a day`;
    // aria-disabled keeps keyboard focus when a button reaches the end.
    older.setAttribute('aria-disabled', String(index === 0));
    newer.setAttribute('aria-disabled', String(index === newest));
    scrubber.setAttribute('aria-valuemax', updates.length);
    scrubber.setAttribute('aria-valuenow', index + 1);
    scrubber.setAttribute('aria-valuetext', `${update.date}: ${update.title}`);
  };
  const pick = (index) => {
    show(Math.max(0, Math.min(newest, index)));
    chart.move(active);
  };

  let dragging = false;
  const scrub = (event) => {
    const at = chart.at(event.clientX);
    chart.move(at, true);
    show(Math.round(at));
  };
  scrubber.addEventListener('pointerdown', (event) => {
    if (event.button !== 0) return;
    scrubber.setPointerCapture(event.pointerId);
    dragging = true;
    scrub(event);
  });
  scrubber.addEventListener('pointermove', (event) => {
    if (dragging) scrub(event);
  });
  for (const name of ['pointerup', 'pointercancel']) {
    scrubber.addEventListener(name, () => {
      dragging = false;
      chart.move(active);
    });
  }
  scrubber.addEventListener('keydown', (event) => {
    const to = {
      ArrowLeft: active - 1, ArrowDown: active - 1, PageDown: active - 5,
      ArrowRight: active + 1, ArrowUp: active + 1, PageUp: active + 5,
      Home: 0, End: newest,
    }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    pick(to);
  });
  older.addEventListener('click', () => pick(active - 1));
  newer.addEventListener('click', () => pick(active + 1));
  $('#theme').addEventListener('click', chart.wake);
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', chart.wake);
  show(newest);
}
