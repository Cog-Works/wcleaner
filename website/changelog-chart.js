/*
 * The changelog chart from https://bklit.com/changelog, by Bklit UI.
 * Adapted from changelog-timeline.ts, changelog-scrubber.ts and
 * changelog-scene.ts in https://github.com/bklit/bklit-ui
 *
 * Changed for WCleaner: runs without React, measures updates a day instead of
 * posts a week, labels days instead of months, and leaves out the ruler that
 * Bklit's page turns into while scrolling.
 *
 * MIT License
 *
 * Copyright (c) 2026 uixmat
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

const DAY = 86_400_000;
/** Width of the hill one update makes, in days. */
const PACE_DAYS = 0.45;
const NORMAL = PACE_DAYS * Math.sqrt(2 * Math.PI);
const SAMPLES = 24;

const PARTICLES = 2600;
/** How far dust hangs from the line, and how far ahead it gathers. */
const SCATTER = 80;
const BAND = 270;
const DRIFT = 12;
const CONTOURS = 9;
const PAD = 12;
const ROOF = 64;

const clamp = (value, min = 0, max = 1) => Math.min(max, Math.max(min, value));
const mix = (from, to, t) => from + (to - from) * t;

/** Exponential approach: interruptible and frame-rate independent. */
function approach(from, to, rate, dt) {
  const next = from + (to - from) * (1 - Math.exp(-rate * dt));
  return Math.abs(to - next) < 0.0015 ? to : next;
}

/** Moving average: rounds the corners where several updates share a moment. */
function soften(values) {
  const reach = 14;
  return values.map((_, index) => {
    let sum = 0;
    for (let j = -reach; j <= reach; j++) sum += values[clamp(index + j, 0, values.length - 1)];
    return sum / (2 * reach + 1);
  });
}

/** Release pace as a line: busy days read as hills. `times` runs oldest first. */
function buildCurve(times) {
  const n = times.length;
  const days = times.map((time) => time / DAY);
  const day = (index) => days[clamp(index, 0, n - 1)];
  // Steps are wider after a longer wait.
  const steps = [0];
  for (let i = 1; i < n; i++) {
    const wait = Math.sqrt(day(i) - day(i - 1));
    steps.push(steps[i - 1] + 1 + Math.min(4, 0.75 * wait));
  }
  const span = steps.at(-1) || 1;
  const step = (index) => steps[clamp(index, 0, n - 1)] / span;
  const pace = (at) => days.reduce((sum, other) => sum + Math.exp(-(((at - other) / PACE_DAYS) ** 2) / 2), 0) / NORMAL;
  const table = soften(soften(
    Array.from({ length: Math.max(1, (n - 1) * SAMPLES + 1) }, (_, k) => {
      const i = Math.floor(k / SAMPLES);
      return pace(mix(day(i), day(i + 1), k / SAMPLES - i));
    }),
  ));
  const sample = (index) => table[clamp(index, 0, table.length - 1)];
  return {
    top: Math.max(...table),
    /** Fractional update, oldest first, to 0 to 1 along the axis. */
    along(t) {
      const i = clamp(Math.floor(t), 0, n - 1);
      return mix(step(i), step(i + 1), t - i);
    },
    inverse(x) {
      let i = 0;
      while (i < n - 2 && step(i + 1) < x) i++;
      const width = step(i + 1) - step(i);
      return width ? i + clamp((x - step(i)) / width) : i;
    },
    /** Updates a day around that update. */
    height(t) {
      const k = clamp(t, 0, n - 1) * SAMPLES;
      const i = Math.floor(k);
      return mix(sample(i), sample(i + 1), k - i);
    },
  };
}

/** Seeded, so the dust hangs the same way on every visit. */
function randomSource() {
  let seed = 7;
  return () => {
    seed = (seed * 16_807) % 2_147_483_647;
    return seed / 2_147_483_647;
  };
}

function buildDust(curve, count) {
  const random = randomSource();
  return Array.from({ length: PARTICLES }, (_, i) => {
    const ahead = i % 4 === 0; // a quarter hangs past the newest update
    const x = random();
    const lane = random();
    return {
      ahead,
      x: ahead ? x ** 1.5 : x,
      t: ahead ? count - 1 : curve.inverse(x),
      contour: lane < 0.55 ? 1 : Math.ceil(lane * CONTOURS) / CONTOURS,
      angle: random() * 2 * Math.PI,
      distance: random() ** 0.6,
      seed: random(),
    };
  });
}

function segment(ctx, x0, y0, x1, y1) {
  ctx.moveTo(x0, y0);
  ctx.lineTo(x1, y1);
}

/** Rules, and one tick per update. Each day is labelled at its first update. */
function drawScales({ ctx, w, h, base, position, X, labels }) {
  ctx.globalAlpha = 0.1;
  ctx.beginPath();
  for (let k = 0; k <= 3; k++) {
    const y = mix(base, ROOF, k / 3);
    segment(ctx, 0, y, w, y);
  }
  ctx.stroke();
  let last = -99;
  for (const [i, label] of labels.entries()) {
    const first = label !== labels[i - 1];
    const x = X(i);
    const near = Math.exp(-(((i - position) / 2) ** 2));
    ctx.globalAlpha = 0.28 + 0.6 * near;
    ctx.beginPath();
    segment(ctx, x, base + 4, x, base + (first ? 14 : 9) + 3 * near);
    ctx.stroke();
    if (first && x + 4 - last > 48) {
      ctx.globalAlpha = 0.65;
      ctx.fillText(label, x + 4, h - 4);
      last = x + 4;
    }
  }
}

/** The line as far as it has been drawn, lit just behind the cursor. */
function drawLine({ ctx, h, position, cursor, accent, X, Y }) {
  if (position <= 0) return;
  const samples = Math.ceil(position * 14);
  const stroke = (contour) => {
    ctx.beginPath();
    for (let i = 0; i <= samples; i++) {
      const t = (i / samples) * position;
      ctx.lineTo(X(t), Y(t, contour));
    }
    ctx.stroke();
  };
  const strokeAll = (inner, outer) => {
    ctx.globalAlpha = inner;
    for (let k = 1; k < CONTOURS; k++) stroke(k / CONTOURS);
    ctx.globalAlpha = outer;
    stroke(1);
  };
  strokeAll(0.2, 0.95);
  ctx.save();
  ctx.beginPath();
  ctx.rect(cursor - 170, 0, 171, h);
  ctx.clip();
  const light = ctx.createLinearGradient(cursor - 170, 0, cursor, 0);
  light.addColorStop(0, 'transparent');
  light.addColorStop(1, accent);
  ctx.strokeStyle = light;
  strokeAll(0.55, 1);
  ctx.restore();
}

/** Ahead of the cursor, dust hangs loose where the line has yet to go. */
function drawDust({ ctx, w, base, run, tail, cursor, time, reduced, kick, accent, ink, Y, dust }) {
  const count = Math.round(dust.length * clamp(w / 1300, 0.35, 1));
  const size = w < 640 ? 1.2 : 1.5;
  const drift = reduced ? 0 : DRIFT;
  for (const { ahead: past, x: along, t, contour, angle, distance, seed } of dust.slice(0, count)) {
    const x = PAD + (past ? run + along * tail : along * run);
    const ahead = x - cursor;
    if (ahead < 0) continue;
    const far = clamp(ahead / BAND);
    const beyond = past ? along : 0;
    const loose = (far ** 0.8 * SCATTER * distance + 2) * (1 + 0.5 * kick);
    const gx = x + Math.cos(angle) * loose * 0.7 + Math.sin(time * (0.5 + seed) + angle * 3) * drift * far;
    const gy = Y(t, contour) - beyond * 46 + Math.sin(angle) * loose * 0.62 + Math.cos(time * (0.4 + seed) + angle * 5) * drift * far;
    if (gy > base + 2) continue;
    const r = size * (0.6 + seed * 0.8);
    ctx.globalAlpha = clamp((0.3 + 0.65 * (1 - far) * seed + 0.3 * seed) * (1 - 0.8 * beyond));
    ctx.fillStyle = far < 0.5 && seed > far * 1.6 ? accent : ink;
    ctx.fillRect(gx - r / 2, gy - r / 2, r, r);
  }
}

function drawUpdates({ ctx, position, ink, bg, X, Y, labels }) {
  ctx.globalAlpha = 0.95;
  ctx.fillStyle = bg;
  ctx.strokeStyle = ink;
  for (let i = 0; i < labels.length && i <= position; i++) {
    ctx.beginPath();
    ctx.arc(X(i), Y(i), 2.6, 0, 7);
    ctx.fill();
    ctx.stroke();
  }
}

function drawCursor({ ctx, base, cursor, position, accent, Y }) {
  const y = Y(position);
  ctx.strokeStyle = accent;
  ctx.fillStyle = accent;
  ctx.globalAlpha = 0.6;
  ctx.beginPath();
  segment(ctx, cursor, ROOF - 30, cursor, y - 9);
  segment(ctx, cursor, y + 9, cursor, base + 16);
  ctx.stroke();
  ctx.globalAlpha = 1;
  ctx.beginPath();
  ctx.arc(cursor, y, 3.4, 0, 7);
  ctx.fill();
  ctx.globalAlpha = 0.7;
  ctx.beginPath();
  ctx.arc(cursor, y, 8.5, 0, 7);
  ctx.stroke();
}

/**
 * Draw the chart on `canvas`. `updates` runs oldest first: `{ time, day }`,
 * a timestamp and its label. Colors come from the canvas: `color` for the line,
 * `background-color` for the dots, and `--accent`.
 */
export function createChangelogChart(canvas, updates, { onCursor }) {
  const ctx = canvas.getContext('2d');
  const curve = buildCurve(updates.map((update) => update.time));
  const dust = buildDust(curve, updates.length);
  const labels = updates.map((update) => update.day);
  const calm = matchMedia('(prefers-reduced-motion: reduce)');
  const newest = updates.length - 1;
  const tailOf = (width) => Math.min(150, width * 0.13);

  let position = -1.5; // The line draws itself in the first time it is seen.
  let target = newest;
  let intro = true;
  let dragging = false;
  let kick = 0; // Recent speed, 0 to 1. It stirs the dust.
  let visible = false;
  let frame = 0;
  let last = 0;

  const tick = (now) => {
    frame = 0;
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    if (!(w && h)) return;
    const dpr = Math.min(devicePixelRatio, 2);
    const width = Math.round(w * dpr);
    const height = Math.round(h * dpr);
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width;
      canvas.height = height;
    }
    const dt = last ? Math.min(0.05, (now - last) / 1000) : 0.016;
    last = now;
    const reduced = calm.matches;
    const before = position;
    const rate = intro ? 2.6 : dragging ? 30 : 9;
    position = reduced ? target : approach(position, target, rate, dt);
    if (Math.abs(position - target) < 0.4) intro = false;
    kick = approach(kick, reduced ? 0 : clamp(Math.abs(position - before) / Math.max(dt, 0.001) / 14), 7, dt);

    const style = getComputedStyle(canvas);
    const base = h - 32;
    const tail = tailOf(w);
    const run = w - PAD - tail;
    const X = (t) => PAD + (t < 0 ? t * PAD : curve.along(t) * run);
    const Y = (t, contour = 1) => base - (curve.height(t) / curve.top) * (base - ROOF) * contour;
    const scene = {
      ctx, w, h, base, tail, run, X, Y, labels, dust, kick, reduced,
      time: now / 1000,
      ink: style.color,
      bg: style.backgroundColor,
      accent: style.getPropertyValue('--accent').trim() || style.color,
      position: Math.max(0, position),
      cursor: X(position),
    };
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    ctx.lineWidth = 1;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.font = `12px ${style.fontFamily}`;
    ctx.strokeStyle = scene.ink;
    ctx.fillStyle = scene.ink;
    drawScales(scene);
    drawLine(scene);
    drawDust(scene);
    drawUpdates(scene);
    drawCursor(scene);
    onCursor(scene.cursor, w);

    // Dust keeps drifting while the chart is on screen.
    if (!reduced && visible && !document.hidden) frame = requestAnimationFrame(tick);
    else last = 0;
  };
  const wake = () => {
    if (visible) frame ||= requestAnimationFrame(tick);
  };

  new ResizeObserver(wake).observe(canvas);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    wake();
  }, { threshold: 0.15 }).observe(canvas);
  document.addEventListener('visibilitychange', wake);
  calm.addEventListener('change', wake);

  return {
    wake,
    /** Updates a day around the update at `index`. */
    pace: (index) => curve.height(index),
    /** Pointer position on the page to a fractional update. */
    at(clientX) {
      const box = canvas.getBoundingClientRect();
      return curve.inverse(clamp((clientX - box.left - PAD) / (box.width - PAD - tailOf(box.width))));
    },
    move(to, drag = false) {
      target = to;
      dragging = drag;
      intro = false;
      wake();
    },
  };
}
