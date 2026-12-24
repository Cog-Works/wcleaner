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

/* ---- Changelog chart ----
   Drawn from the table in index.html, which is what people see without
   JavaScript and what screen readers read. To update it, edit the table. */
{
  const table = $('#totals');
  const plot = $('#plot');
  const SVG = 'http://www.w3.org/2000/svg';
  const svg = (tag, attributes, parent) => {
    const element = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
    parent?.append(element);
    return element;
  };
  const days = $$('tbody tr', table).map((row) => {
    const [tests, commits] = $$('td', row).map((cell) => Number(cell.textContent.replace(',', '')));
    const time = $('time', row);
    return { time: Date.parse(time.dateTime), label: time.textContent, tests, commits };
  });
  const releases = $$('[data-release]').map((link) => ({
    time: Date.parse(link.dataset.release),
    version: link.dataset.version,
    href: link.href,
  }));
  const series = ['tests', 'commits'];
  const number = new Intl.NumberFormat('en-US');

  /* Monotone curve, so a running total never appears to dip between days. */
  const curve = (points) => {
    const slope = points.slice(1).map((p, i) => (p[1] - points[i][1]) / (p[0] - points[i][0]));
    const tangent = points.map((_, i) => {
      const [before, after] = [slope[i - 1], slope[i]];
      if (before === undefined) return after;
      if (after === undefined) return before;
      return before * after <= 0 ? 0 : (2 * before * after) / (before + after);
    });
    return points.slice(1).reduce((path, p, i) => {
      const from = points[i];
      const third = (p[0] - from[0]) / 3;
      return `${path}C${from[0] + third},${from[1] + third * tangent[i]} ${p[0] - third},${p[1] - third * tangent[i + 1]} ${p[0]},${p[1]}`;
    }, `M${points[0]}`);
  };

  let show = () => {};
  const draw = () => {
    const width = plot.clientWidth;
    const height = plot.clientHeight;
    const compact = width < 560;
    const edge = { left: 20, right: 20, top: 48, bottom: 40 };
    const first = days[0].time;
    const last = days.at(-1).time;
    const highest = Math.max(...days.flatMap((day) => [day.tests, day.commits]));
    const x = (time) => edge.left + ((time - first) / (last - first)) * (width - edge.left - edge.right);
    const y = (value) => height - edge.bottom - (value / highest) * (height - edge.top - edge.bottom);

    const chart = svg('svg', { class: 'lines', viewBox: `0 0 ${width} ${height}`, 'aria-hidden': 'true' });
    const defs = svg('defs', {}, chart);
    for (const name of series) {
      const fade = svg('linearGradient', { id: `fade-${name}`, gradientUnits: 'userSpaceOnUse', x1: edge.left, x2: edge.left + width * 0.15 }, defs);
      svg('stop', { 'stop-color': `var(--${name})`, 'stop-opacity': 0 }, fade);
      svg('stop', { 'stop-color': `var(--${name})`, offset: 1 }, fade);
    }
    for (let i = 0; i <= 4; i++) {
      const at = edge.top + ((height - edge.top - edge.bottom) * i) / 4;
      svg('line', { class: 'grid', x1: 0, x2: width, y1: at, y2: at }, chart);
    }
    const every = compact ? 4 : 2;
    days.forEach((day, i) => {
      if ((days.length - 1 - i) % every) return;
      const text = svg('text', { class: 'day', x: x(day.time), y: height - 12 }, chart);
      text.textContent = day.label;
      if (i === days.length - 1) text.style.textAnchor = 'end';
      else if (i === 0) text.style.textAnchor = 'start';
    });
    for (const name of series) {
      svg('path', { class: `line ${name}`, d: curve(days.map((day) => [x(day.time), y(day[name])])) }, chart);
    }

    const pointer = svg('g', { visibility: 'hidden' }, chart);
    const cross = svg('line', { class: 'cross', y1: edge.top, y2: height - edge.bottom }, pointer);
    const dots = series.map((name) => svg('circle', { class: name, r: 5 }, pointer));

    const step = compact ? 26 : 34;
    const markers = releases.map((release, i) => {
      const above = releases.slice(0, i).filter((other) => other.time === release.time).length;
      const link = make('a', 'release');
      link.href = release.href;
      link.setAttribute('aria-label', `Version ${release.version} on GitHub`);
      link.style.left = `${x(release.time)}px`;
      link.style.top = `${height - edge.bottom - step / 2 - above * step}px`;
      link.append($('#tag-icon').content.cloneNode(true));
      return link;
    });

    const tip = make('div', 'tip');
    tip.hidden = true;
    plot.replaceChildren(chart, ...markers, tip);

    show = (clientX) => {
      tip.hidden = clientX === undefined;
      pointer.setAttribute('visibility', tip.hidden ? 'hidden' : 'visible');
      if (tip.hidden) return;
      const at = clientX - plot.getBoundingClientRect().left;
      const day = days.reduce((best, other) => (Math.abs(x(other.time) - at) < Math.abs(x(best.time) - at) ? other : best));
      const left = x(day.time);
      cross.setAttribute('x1', left);
      cross.setAttribute('x2', left);
      dots.forEach((dot, i) => {
        dot.setAttribute('cx', left);
        dot.setAttribute('cy', y(day[series[i]]));
      });
      const rows = [[compact ? 'Tests' : 'Automated tests', day.tests], ['Commits', day.commits]].map(([name, value]) => {
        const row = make('div', '', name);
        row.append(make('b', '', number.format(value)));
        return row;
      });
      const shipped = releases.filter((release) => release.time === day.time).map((release) => release.version).reverse();
      tip.replaceChildren(make('strong', '', day.label), ...rows);
      if (shipped.length) tip.append(make('em', '', `Released ${shipped.join(' and ')}`));
      const room = width - tip.offsetWidth;
      tip.style.left = `${Math.max(0, Math.min(room, left + 16 > room ? left - tip.offsetWidth - 16 : left + 16))}px`;
    };
  };

  plot.hidden = false;
  table.classList.add('sr-only');
  new ResizeObserver(draw).observe(plot);
  plot.addEventListener('pointermove', (event) => show(event.clientX));
  plot.addEventListener('pointerdown', (event) => show(event.clientX));
  plot.addEventListener('pointerleave', () => show());
}
