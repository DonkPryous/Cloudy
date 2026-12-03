import { h } from '../dom';
import type { VNode } from '../dom';
import { applyRawConfig, go, state } from '../state';
import { button, card, muted, row, stack } from '../ui';

/** Only offered when the panel was started with --debug-panel: raw JSON, diagnostics and the event log. */
export function debugTab(): VNode {
  const events = state.status?.controller.events ?? [];
  return stack(
    muted('Debug view (the panel was started with --debug-panel). It changes how the panel presents itself, never a security rule.'),
    card('Event log', events.length === 0 ? muted('No recent events.') : h('ul', { id: 'events', class: 'flex flex-col gap-1 font-mono text-sm' }, events.map((e) => h('li', null, `${e.at} ${e.code}`)))),
    card(
      'Raw configuration',
      stack(
        h('label', { for: 'debug-config', class: 'text-sm font-medium' }, 'Stored configuration (JSON). Validate and apply interrupts forwarding.'),
        h('textarea', {
          id: 'debug-config',
          rows: 14,
          class: 'w-full rounded-lg border border-line bg-surface p-3 font-mono text-sm',
          spellcheck: 'false',
          value: state.debug.config,
          oninput: (e) => (state.debug.config = (e.target as HTMLTextAreaElement).value),
        }),
        row(
          button('Validate and apply', { id: 'apply-config', kind: 'primary', onclick: () => void applyRawConfig(), disabled: state.busy > 0 }),
          button('Reload', { id: 'debug-reload', onclick: () => void go('debug') }),
        ),
      ),
    ),
    card(
      'Raw API responses',
      stack(
        Object.entries(state.debug.raw).map(([name, value]) =>
          h('details', { class: 'rounded-lg bg-surface-2 p-3' }, h('summary', { class: 'cursor-pointer font-medium' }, `/api/v1/${name}`), h('pre', { class: 'mt-2 overflow-x-auto text-xs' }, JSON.stringify(value, null, 2))),
        ),
      ),
    ),
  );
}
