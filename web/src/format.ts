// Number and time formatting. Every function says "not measurable" for a missing value instead of showing zero.

export const NOT_MEASURABLE = 'Not measurable';

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];

/** Bytes as a binary size. Strings are exact decimal counters (uint64), so BigInt keeps them exact. */
export function formatBytes(value: number | string | null | undefined): string {
  if (value === null || value === undefined) return NOT_MEASURABLE;
  try {
    const n = typeof value === 'number' ? BigInt(Math.round(value)) : BigInt(value);
    if (n < 0n) return NOT_MEASURABLE;
    let scale = 1n;
    let unit = 0;
    while (n >= scale * 1024n && unit < BYTE_UNITS.length - 1) {
      scale *= 1024n;
      unit++;
    }
    const tenths = (n * 10n) / scale;
    return `${unit === 0 ? n.toString() : `${tenths / 10n}.${tenths % 10n}`} ${BYTE_UNITS[unit]}`;
  } catch {
    return NOT_MEASURABLE;
  }
}

export function formatRate(bytesPerSecond: number | null | undefined): string {
  if (typeof bytesPerSecond !== 'number' || !Number.isFinite(bytesPerSecond) || bytesPerSecond < 0) return NOT_MEASURABLE;
  const units = ['B/s', 'KiB/s', 'MiB/s', 'GiB/s', 'TiB/s'];
  let v = bytesPerSecond;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function formatPercent(fraction: number | null | undefined): string {
  if (typeof fraction !== 'number' || !Number.isFinite(fraction)) return NOT_MEASURABLE;
  return `${(fraction * 100).toFixed(fraction >= 0.9995 || fraction === 0 ? 0 : 1)} %`;
}

export function formatDuration(seconds: number | null | undefined): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds < 0) return NOT_MEASURABLE;
  const s = Math.floor(seconds);
  const parts: string[] = [];
  const d = Math.floor(s / 86400);
  const hrs = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d) parts.push(`${d}d`);
  if (hrs) parts.push(`${hrs}h`);
  if (m) parts.push(`${m}m`);
  if (!d && !hrs) parts.push(`${s % 60}s`);
  return parts.join(' ');
}

/** A SHA-256 as the colon-separated upper-case pairs browsers show in their certificate viewer. */
export function formatFingerprint(hex: string | undefined): string {
  return hex ? (hex.toUpperCase().match(/.{1,2}/g) ?? []).join(':') : '';
}

/** A span for a caption: whole minutes up to two hours, then hours ("15 min", "7.5 h"). */
export function formatPeriod(seconds: number): string {
  return seconds < 7200 ? `${Math.round(seconds / 60)} min` : `${Number((seconds / 3600).toFixed(1))} h`;
}

/** Day/month and time of a chart axis label. */
export function formatTime(epochSeconds: number): string {
  const d = new Date(epochSeconds * 1000);
  return `${d.getDate()}.${d.getMonth() + 1}. ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

/** "no samples" for the machine code no-samples; the code stays recognisable for anything unknown. */
export const humanCode = (code: string): string => code.replace(/-/g, ' ');

/** Why a figure is not measurable: the API's reason codes in words. */
const REASON: Record<string, string> = {
  'no-samples': 'Nothing has been recorded for this yet.',
  'never-running-in-window': 'It was not running at any time in the last 30 days.',
  'not-running-now': 'It is not running right now.',
  'transport-state-not-observed': 'Cloudy does not observe whether this path is reachable from outside.',
  'transport-counters-unavailable': 'This path has no byte counters of its own; traffic is counted per service.',
  'measuring-rates': 'Rates need two measurements after the engine (re)starts.',
  'sample-expired': 'The last measurement is too old to show.',
  'connection-source-unverifiable': 'The engine does not report open connections on this device.',
  'private-counter-source-not-connected': 'The engine counters are not connected.',
};
export const reasonText = (code: string | undefined): string => (code ? (REASON[code] ?? humanCode(code)) : '');
