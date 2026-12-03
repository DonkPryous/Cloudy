// Lightweight inline SVG bar charts for one instance: bandwidth and uptime over 24 h, 7 d or 30 d.
// No chart library. Gaps (nothing was measured) stay gaps; they are never drawn as zero.

import { h } from './dom';
import type { VNode } from './dom';
import { formatPercent, formatPeriod, formatRate, formatTime } from './format';
import type { History, Range } from './types';

export const WINDOW_SECONDS: Record<Range, number> = { '24h': 86400, '7d': 7 * 86400, '30d': 30 * 86400 };
const COLUMNS = 96;
const W = 600;
const H = 160;

export interface Column {
  t: number;
  /** Average bytes per second over the column; null when no bucket fell in it. */
  up: number | null;
  down: number | null;
  /** Share of the observed time the instance ran; null when it was not observed. */
  frac: number | null;
}

/** Fold the API buckets into a fixed number of columns across the window ending at `now`. */
export function columns(history: History, range: Range, now: number, count = COLUMNS): Column[] {
  const span = WINDOW_SECONDS[range];
  const start = now - span;
  const width = span / count;
  const acc = Array.from({ length: count }, (_, i) => ({ t: start + i * width, up: 0, down: 0, hasBytes: false, fracSum: 0, fracN: 0 }));
  for (const p of history.points) {
    const col = acc[Math.floor((p.t - start) / width)];
    if (!col) continue;
    col.up += p.up_bytes;
    col.down += p.down_bytes;
    col.hasBytes = true;
    if (p.up_fraction !== null) {
      col.fracSum += p.up_fraction;
      col.fracN++;
    }
  }
  return acc.map((c) => ({ t: c.t, up: c.hasBytes ? c.up / width : null, down: c.hasBytes ? c.down / width : null, frac: c.fracN ? c.fracSum / c.fracN : null }));
}

const x = (i: number, n: number): number => (i + 0.5) * (W / n);

function frame(label: string, body: VNode[], start: number, now: number): VNode {
  const mid = (start + now) / 2;
  return h(
    'div',
    null,
    h('svg', { viewBox: `0 0 ${W} ${H}`, class: 'h-auto w-full rounded-lg bg-surface-2', role: 'img', 'aria-label': label }, h('title', null, label), h('line', { x1: 0, y1: H - 0.5, x2: W, y2: H - 0.5, class: 'stroke-line', 'stroke-width': 1 }), body),
    h('div', { class: 'mt-1 flex justify-between text-xs text-muted' }, h('span', null, formatTime(start)), h('span', null, formatTime(mid)), h('span', null, formatTime(now))),
  );
}

/** One column's share of the window, in seconds: the period each bar averages. */
export const periodSeconds = (range: Range): number => WINDOW_SECONDS[range] / COLUMNS;

export function bandwidthChart(history: History, range: Range, now: number): { chart: VNode; peak: string; period: string } {
  const cols = columns(history, range, now);
  const values = cols.flatMap((c) => [c.up ?? 0, c.down ?? 0]);
  const max = Math.max(1, ...values);
  const peak = formatRate(Math.max(0, ...values));
  const label = `Average bandwidth, upload and download, peak ${peak}`;
  const bw = W / cols.length;
  // Bars, not a line: a single observed column is still a visible bar (at least 2 px high). A gap has no bar.
  const bar = (i: number, side: number, v: number | null, cls: string) => {
    if (v === null) return [];
    const height = Math.max(2, (v / max) * (H - 8));
    return [h('rect', { x: (x(i, cols.length) - bw / 2 + 0.5 + side * (bw / 2 - 0.25)).toFixed(1), y: (H - 1 - height).toFixed(1), width: (bw / 2 - 0.75).toFixed(1), height: height.toFixed(1), class: cls })];
  };
  const bars = cols.flatMap((c, i) => [...bar(i, 0, c.down, 'fill-good'), ...bar(i, 1, c.up, 'fill-accent')]);
  return { chart: frame(label, bars, now - WINDOW_SECONDS[range], now), peak, period: formatPeriod(periodSeconds(range)) };
}

export function uptimeChart(history: History, range: Range, now: number): VNode {
  const cols = columns(history, range, now);
  const known = cols.filter((c) => c.frac !== null);
  const mean = known.length ? known.reduce((a, c) => a + (c.frac ?? 0), 0) / known.length : null;
  const label = `Uptime per period, average ${formatPercent(mean)}; gaps were not observed`;
  const bw = W / cols.length;
  // An observed column is a full-height bar: green for the share it ran, red for the share it did not.
  const bar = (i: number, y: number, height: number, cls: string) => h('rect', { x: (x(i, cols.length) - bw / 2 + 0.5).toFixed(1), y: y.toFixed(1), width: (bw - 1).toFixed(1), height: height.toFixed(1), class: cls });
  const bars = cols.flatMap((c, i) => (c.frac === null ? [] : [bar(i, 4, (1 - c.frac) * (H - 8), 'fill-bad/60'), bar(i, 4 + (1 - c.frac) * (H - 8), c.frac * (H - 8), 'fill-good')]));
  return frame(label, bars, now - WINDOW_SECONDS[range], now);
}
