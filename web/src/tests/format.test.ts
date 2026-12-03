import assert from 'node:assert/strict';
import { test } from 'node:test';
import { columns, uptimeChart, bandwidthChart, periodSeconds, WINDOW_SECONDS } from '../charts';
import { findAll } from '../dom';
import { formatBytes, formatDuration, formatFingerprint, formatPercent, formatPeriod, formatRate, NOT_MEASURABLE, reasonText } from '../format';

test('missing or invalid values are "not measurable", never zero', () => {
  for (const v of [null, undefined]) {
    assert.equal(formatBytes(v), NOT_MEASURABLE);
    assert.equal(formatRate(v), NOT_MEASURABLE);
    assert.equal(formatPercent(v), NOT_MEASURABLE);
    assert.equal(formatDuration(v), NOT_MEASURABLE);
  }
  assert.equal(formatRate(-1), NOT_MEASURABLE);
  assert.equal(formatBytes('not a number'), NOT_MEASURABLE);
  assert.equal(formatRate(0), '0 B/s');
});

test('sizes, rates, percentages and durations', () => {
  assert.equal(formatBytes('9007199254740993'), '8.0 PiB');
  assert.equal(formatBytes(2048), '2.0 KiB');
  assert.equal(formatRate(2048), '2.0 KiB/s');
  assert.equal(formatPercent(0.9876), '98.8 %');
  assert.equal(formatPercent(1), '100 %');
  assert.equal(formatDuration(65), '1m 5s');
  assert.equal(formatDuration(90061), '1d 1h 1m');
  assert.equal(formatFingerprint('abcd01'), 'AB:CD:01');
  assert.equal(reasonText('no-samples'), 'Nothing has been recorded for this yet.');
  assert.equal(reasonText('some-new-code'), 'some new code');
});

test('chart columns keep gaps as gaps and average the buckets inside a column', () => {
  const now = 1_000_000;
  const start = now - WINDOW_SECONDS['24h'];
  const cols = columns({ instance: 'x', resolution_seconds: 60, points: [{ t: start + 10, up_bytes: 900, down_bytes: 1800, up_fraction: 1 }, { t: start + 20, up_bytes: 0, down_bytes: 0, up_fraction: 0 }] }, '24h', now, 96);
  assert.equal(cols.length, 96);
  assert.equal(cols[0]?.frac, 0.5);
  assert.equal(cols[0]?.up, 900 / (WINDOW_SECONDS['24h'] / 96));
  assert.equal(cols[1]?.up, null);
  assert.equal(cols[1]?.frac, null);
});

test('the uptime chart draws nothing for unobserved periods; the bandwidth bars leave gaps empty', () => {
  const now = 2_000_000;
  const start = now - WINDOW_SECONDS['7d'];
  const w = WINDOW_SECONDS['7d'] / 96;
  const points = [0, 1, 5, 6].map((i) => ({ t: start + i * w + 1, up_bytes: 100, down_bytes: 200, up_fraction: 1 }));
  const history = { instance: 'x', resolution_seconds: 3600, points };
  const rects = findAll(uptimeChart(history, '7d', now), (n) => n.tag === 'rect');
  assert.equal(rects.length, 8, 'two rects (down share, up share) per observed column only');
  const bars = findAll(bandwidthChart(history, '7d', now).chart, (n) => n.tag === 'rect');
  assert.equal(bars.length, 8, 'a download and an upload bar per observed column, none for gaps');
});

test('a single recent bucket is still a visible bar and the caption names the averaging period', () => {
  const now = 3_000_000;
  const history = { instance: 'x', resolution_seconds: 60, points: [{ t: now - 30, up_bytes: 1, down_bytes: 0, up_fraction: 1 }] };
  const { chart, period } = bandwidthChart(history, '24h', now);
  const bars = findAll(chart, (n) => n.tag === 'rect');
  assert.equal(bars.length, 2);
  assert.ok(bars.every((b) => Number(b.props.height) >= 2 && Number(b.props.width) > 1), 'minimum visible size even for a tiny value');
  assert.equal(period, '15 min');
  assert.equal(periodSeconds('24h'), 900);
});

test('averaging periods read as minutes or hours', () => {
  assert.equal(formatPeriod(900), '15 min');
  assert.equal(formatPeriod(WINDOW_SECONDS['7d'] / 96), '105 min');
  assert.equal(formatPeriod(WINDOW_SECONDS['30d'] / 96), '7.5 h');
});
