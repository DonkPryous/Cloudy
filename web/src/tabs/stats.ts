import { bandwidthChart, periodSeconds, uptimeChart } from '../charts';
import { h } from '../dom';
import type { VNode } from '../dom';
import { formatBytes, formatPercent, formatPeriod, formatRate, NOT_MEASURABLE, reasonText } from '../format';
import { selectInstance, selectRange, state } from '../state';
import type { Range } from '../types';
import { card, measure, muted, row, selectField, stack } from '../ui';

const RANGES: [Range, string][] = [
  ['24h', '24 hours'],
  ['7d', '7 days'],
  ['30d', '30 days'],
];

/** A chart card; without data it says "not measurable" and why, never an empty chart or a zero line. */
function chartCard(title: string, id: string, chart: VNode | null, legend: VNode | null, reason: string | undefined): VNode {
  return card(title, chart ? stack(chart, legend) : stack(h('p', { class: 'font-semibold' }, NOT_MEASURABLE), muted(reasonText(reason) || 'No data for this period yet.')), { id });
}

const swatch = (cls: string, text: string): VNode => h('span', { class: cls }, text);

export function statsTab(): VNode {
  const { instance, range, summary: s, history } = state.stats;
  const now = Math.floor(Date.now() / 1000);
  const why = (key: string) => s?.unavailable[key];
  const data = history && history.points.length > 0 ? history : null;
  const bandwidth = data ? bandwidthChart(data, range, now) : null;
  return stack(
    card(
      'Statistics',
      stack(
        selectField(
          'stats-instance',
          'Show statistics for',
          instance,
          state.instances.map((i) => [i.id, `${i.kind === 'service' ? 'Service' : 'Entry path'}: ${i.label}`]),
          (v) => void selectInstance(v),
          'Figures are kept per service or entry path, on the phone, for up to 30 days.',
        ),
        row(
          ...RANGES.map(([r, label]) =>
            h(
              'button',
              {
                id: `range-${r}`,
                type: 'button',
                'aria-pressed': r === range ? 'true' : 'false',
                onclick: () => void selectRange(r),
                class: `min-h-11 rounded-lg border px-4 text-sm font-semibold ${r === range ? 'border-accent bg-accent text-accent-fg' : 'border-line bg-surface-2'}`,
              },
              label,
            ),
          ),
        ),
      ),
    ),
    !instance || !s
      ? card(null, muted('Loading…'))
      : card(
          'Last 30 days',
          h(
            'div',
            { id: 'summary', class: 'grid grid-cols-2 gap-3 lg:grid-cols-3' },
            measure('Uptime (30 days)', s.uptime_30d, formatPercent, why('uptime_30d'), 'stat-uptime'),
            measure('Average download', s.avg_bps_down_30d, formatRate, why('avg_bps_down_30d'), 'stat-avg-down'),
            measure('Average upload', s.avg_bps_up_30d, formatRate, why('avg_bps_up_30d'), 'stat-avg-up'),
            measure('Download now', s.current_bps_down, formatRate, why('current_bps_down'), 'stat-now-down'),
            measure('Upload now', s.current_bps_up, formatRate, why('current_bps_up'), 'stat-now-up'),
            measure('Downloaded (30 days)', s.traffic_30d_down, formatBytes, why('traffic_30d_down'), 'stat-30d-down'),
            measure('Uploaded (30 days)', s.traffic_30d_up, formatBytes, why('traffic_30d_up'), 'stat-30d-up'),
            measure('Downloaded in total', s.traffic_total_down, formatBytes, why('traffic_total_down'), 'stat-total-down'),
            measure('Uploaded in total', s.traffic_total_up, formatBytes, why('traffic_total_up'), 'stat-total-up'),
          ),
        ),
    chartCard(
      'Bandwidth',
      'chart-bandwidth',
      bandwidth?.chart ?? null,
      bandwidth && h('div', { class: 'flex flex-wrap gap-4 text-sm' }, swatch('text-accent', '▮ Upload'), swatch('text-good', '▮ Download'), swatch('text-muted', `Peak ${bandwidth.peak}, averaged per ${bandwidth.period}`)),
      history?.unavailable_reason,
    ),
    chartCard(
      'Uptime',
      'chart-uptime',
      data ? uptimeChart(data, range, now) : null,
      h('div', { class: 'flex flex-wrap gap-4 text-sm' }, swatch('text-good', '▮ Running'), swatch('text-bad', '▮ Not running'), swatch('text-muted', `Per ${formatPeriod(periodSeconds(range))}; empty: not observed`)),
      history?.unavailable_reason,
    ),
    muted('Measurements come from the phone engine: routed application bytes, without tunnel overhead. They are not SIM billing.'),
  );
}
