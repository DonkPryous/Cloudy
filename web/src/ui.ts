// The shared component layer: every view is built from these, so the look lives in one place.

import { h } from './dom';
import type { Child, Handler, VNode } from './dom';
import { NOT_MEASURABLE, reasonText } from './format';
import { rerender } from './state';
import type { Tone } from './model';

const TONE: Record<Tone, string> = {
  good: 'bg-good-bg text-good',
  info: 'bg-info-bg text-info',
  warn: 'bg-warn-bg text-warn',
  bad: 'bg-bad-bg text-bad',
  mute: 'bg-surface-2 text-muted',
};
const BUTTON = {
  primary: 'bg-accent text-accent-fg hover:opacity-90',
  secondary: 'border border-line bg-surface-2 text-fg hover:bg-line',
  danger: 'bg-bad-bg text-bad border border-bad hover:opacity-80',
};
const FIELD = 'min-h-11 w-full rounded-lg border border-line bg-surface px-3 text-base text-fg placeholder:text-muted';

export const badge = (text: string, tone: Tone): VNode => h('span', { class: `inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold ${TONE[tone]}` }, text);

export interface ButtonOptions {
  id?: string;
  kind?: keyof typeof BUTTON;
  onclick?: Handler;
  disabled?: boolean;
  type?: 'button' | 'submit';
  label?: string;
}
export const button = (text: Child, o: ButtonOptions = {}): VNode =>
  h(
    'button',
    {
      id: o.id,
      type: o.type ?? 'button',
      class: `inline-flex min-h-11 items-center justify-center gap-2 whitespace-nowrap rounded-lg px-4 text-sm font-semibold disabled:cursor-not-allowed disabled:opacity-50 ${BUTTON[o.kind ?? 'secondary']}`,
      onclick: o.onclick,
      disabled: o.disabled,
      'aria-label': o.label,
    },
    text,
  );

export const card = (title: string | null, body: Child, options: { id?: string; action?: Child } = {}): VNode =>
  h(
    'section',
    { id: options.id, class: 'rounded-xl border border-line bg-surface p-4 shadow-sm' },
    (title || options.action) && h('div', { class: 'mb-3 flex flex-wrap items-center justify-between gap-2' }, title && h('h2', { class: 'text-lg font-semibold' }, title), options.action),
    body,
  );

export const alertBox = (tone: Tone, text: Child, title?: string): VNode =>
  h('div', { role: tone === 'bad' ? 'alert' : 'status', class: `rounded-lg border border-line p-3 text-sm ${TONE[tone]}` }, title && h('p', { class: 'font-semibold' }, title), h('p', null, text));

export const muted = (...text: Child[]): VNode => h('p', { class: 'text-sm text-muted' }, ...text);
export const stack = (...kids: Child[]): VNode => h('div', { class: 'flex flex-col gap-4' }, ...kids);
export const row = (...kids: Child[]): VNode => h('div', { class: 'flex flex-wrap items-center gap-2' }, ...kids);

/** A labelled value in a definition list. */
export const facts = (items: [string, Child][]): VNode =>
  h('dl', { class: 'grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2' }, items.map(([k, v]) => h('div', null, h('dt', { class: 'text-sm text-muted' }, k), h('dd', { class: 'break-words font-medium' }, v))));

export function stat(label: string, value: string, note?: string, id?: string): VNode {
  return h('div', { id, class: 'rounded-lg bg-surface-2 p-3' }, h('p', { class: 'text-sm text-muted' }, label), h('p', { class: 'text-xl font-semibold' }, value), note && h('p', { class: 'text-sm text-muted' }, note));
}

/** A figure tile. A missing value says "not measurable" and why; it is never shown as zero. */
export function measure<T extends number | string>(label: string, value: T | null | undefined, fmt: (v: T) => string, reason?: string, id?: string): VNode {
  return value === null || value === undefined ? stat(label, NOT_MEASURABLE, reasonText(reason) || 'There is no source for this figure.', id) : stat(label, fmt(value), undefined, id);
}

// ---- form controls (labels are always real <label for>)

function wrap(id: string, label: string, control: VNode, hint?: string): VNode {
  return h('div', null, h('label', { for: id, class: 'mb-1 block text-sm font-medium' }, label), control, hint && h('p', { id: id + '-hint', class: 'mt-1 text-sm text-muted' }, hint));
}

export interface InputOptions {
  type?: 'text' | 'password' | 'number';
  hint?: string;
  placeholder?: string;
  inputmode?: 'numeric' | 'text';
  autocomplete?: string;
  autofocus?: boolean;
}
/** A text field. Typing only updates the draft; nothing is redrawn under the cursor. */
export const textField = (id: string, label: string, value: string, set: (v: string) => void, o: InputOptions = {}): VNode =>
  wrap(
    id,
    label,
    h('input', {
      id,
      type: o.type ?? 'text',
      class: FIELD,
      value,
      placeholder: o.placeholder,
      inputmode: o.inputmode,
      autofocus: o.autofocus,
      autocomplete: o.autocomplete ?? 'off',
      autocapitalize: 'off',
      spellcheck: 'false',
      'aria-describedby': o.hint ? id + '-hint' : undefined,
      oninput: (e) => set((e.target as HTMLInputElement).value),
    }),
    o.hint,
  );

export const selectField = (id: string, label: string, value: string, options: [string, string][], set: (v: string) => void, hint?: string): VNode =>
  wrap(
    id,
    label,
    h(
      'select',
      {
        id,
        class: FIELD,
        value,
        'aria-describedby': hint ? id + '-hint' : undefined,
        onchange: (e) => {
          set((e.target as HTMLSelectElement).value);
          rerender();
        },
      },
      options.map(([v, text]) => h('option', { value: v, selected: v === value }, text)),
    ),
    hint,
  );

export const checkField = (id: string, label: string, checked: boolean, set: (v: boolean) => void, hint?: string, disabled?: boolean): VNode =>
  h(
    'div',
    { class: 'flex min-h-11 items-start gap-3' },
    h('input', {
      id,
      type: 'checkbox',
      class: 'mt-1 size-5 shrink-0 accent-accent',
      checked,
      disabled,
      'aria-describedby': hint ? id + '-hint' : undefined,
      onchange: (e) => {
        set((e.target as HTMLInputElement).checked);
        rerender();
      },
    }),
    h('div', null, h('label', { for: id, class: 'font-medium' }, label), hint && h('p', { id: id + '-hint', class: 'text-sm text-muted' }, hint)),
  );

/** An on/off switch with its state spelled out (colour is never the only signal). */
export const toggle = (id: string, label: string, on: boolean, onclick: Handler, disabled?: boolean): VNode =>
  h(
    'button',
    {
      id,
      type: 'button',
      role: 'switch',
      'aria-checked': on ? 'true' : 'false',
      'aria-label': label,
      disabled,
      onclick,
      class: 'inline-flex min-h-11 items-center gap-2 rounded-lg px-2 text-sm font-semibold disabled:opacity-50',
    },
    h('span', { class: `relative inline-block h-6 w-11 rounded-full ${on ? 'bg-good' : 'bg-line'}` }, h('span', { class: `absolute top-0.5 size-5 rounded-full bg-surface ${on ? 'left-5' : 'left-0.5'}` })),
    on ? 'On' : 'Off',
  );

const ICONS = {
  status: 'M3 12h4l3-8 4 16 3-8h4',
  services: 'M4 6h16M4 12h16M4 18h16',
  transports: 'M4 12h14M13 6l6 6-6 6',
  clients: 'M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0',
  stats: 'M5 20V10M12 20V4M19 20v-7',
  settings: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
  debug: 'M8 7l-5 5 5 5M16 7l5 5-5 5',
};
export const icon = (name: keyof typeof ICONS): VNode =>
  h('svg', { viewBox: '0 0 24 24', class: 'size-6 fill-none stroke-current', 'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, h('path', { d: ICONS[name] }));
