import { h } from '../dom';
import type { VNode } from '../dom';
import { ERROR_TEXT } from '../errors';
import { formatDuration, formatRate, humanCode, NOT_MEASURABLE, reasonText } from '../format';
import { live, SERVICES, TRANSPORTS, whyOff } from '../model';
import { checkEgress, startAll, state, stopAll } from '../state';
import { alertBox, badge, button, card, facts, muted, row, stack } from '../ui';
import type { Tone } from '../model';

const OBSERVED: Record<string, [string, Tone]> = {
  running: ['Running', 'good'],
  stopped: ['Stopped', 'mute'],
  starting: ['Starting', 'info'],
  stopping: ['Stopping', 'info'],
  failed: ['Failed', 'bad'],
};
const EGRESS_SOURCE: Record<string, string> = {
  'engine-http-loopback': 'through the engine HTTP proxy inbound',
  'engine-socks-loopback': 'through the engine SOCKS inbound',
  'controller-direct': 'directly from the controller (phone-direct only, not the engine path)',
};
const COMPARISON: Record<string, string> = { first: 'first check', same: 'same address as the previous check', changed: 'a different address than the previous check' };

/** The text of a rejected stored configuration. */
export function configProblem(): VNode | null {
  const issue = state.status?.config_error ?? state.status?.controller.config_error;
  return issue ? alertBox('bad', ERROR_TEXT[issue.code] ?? issue.message, 'Forwarding is stopped: the saved configuration is invalid') : null;
}

/** Start/stop of all forwarding, shown on the Status and Services tabs. */
export function forwardingControl(): VNode {
  const s = state.status;
  const [text, tone] = OBSERVED[s?.controller.observed ?? ''] ?? [humanCode(s?.controller.observed ?? 'unknown'), 'warn' as Tone];
  const blocked = !!configProblem();
  const stopped = s?.controller.observed === 'stopped';
  return row(
    badge(blocked ? 'Invalid configuration' : text, blocked ? 'bad' : tone),
    stopped
      ? button('Start forwarding', { id: 'start-all', kind: 'primary', onclick: startAll, disabled: blocked || state.busy > 0 })
      : button('Stop all forwarding', { id: 'stop-all', kind: 'danger', onclick: stopAll, disabled: state.busy > 0 }),
  );
}

function egress(): VNode {
  const s = state.status;
  const e = s?.last_verified_egress;
  const check = s?.egress_check;
  let text: string;
  if (e) {
    text = `${e.stale ? 'Egress check is stale' : 'Egress check passed'}: ${EGRESS_SOURCE[e.source] ?? 'unknown path'}, ${e.address_family === 'ipv6' ? 'IPv6' : 'IPv4'}, ${formatDuration(e.age_seconds)} ago, ${COMPARISON[e.comparison_to_previous] ?? 'no comparison'}. ${s?.egress_reason ?? ''} Remote reachability is still unverified.`;
  } else if (check?.state === 'failed') text = `Phone exit not verified: the last egress check failed (${humanCode(check.reason_code ?? 'unknown')}).`;
  else text = `Phone exit not verified. ${s?.egress_reason ?? 'Run an egress check.'}`;
  const wait = check?.next_allowed_in_seconds ?? 0;
  return card(
    'Egress check',
    stack(
      h('p', { id: 'egress-text' }, text),
      muted('Sends one test request through the phone and records only a fingerprint, never an address. It does not prove that the Cloudflare path works from outside.'),
      row(button(wait > 0 ? `Check again in ${wait} s` : 'Check egress', { id: 'egress-check', onclick: checkEgress, disabled: state.busy > 0 || wait > 0 })),
    ),
  );
}

export function statusTab(): VNode {
  const s = state.status;
  const cfg = state.config;
  const ctx = cfg ? { config: cfg, cloudflare: state.cloudflare, running: s?.controller.observed === 'running' } : null;
  const engineUp = s?.controller.engine_uptime_seconds;
  return stack(
    configProblem(),
    s?.controller.last_error && !configProblem() ? alertBox('warn', humanCode(s.controller.last_error), 'Last error') : null,
    card(
      'Forwarding',
      stack(
        forwardingControl(),
        facts([
          ['Engine uptime', engineUp === null || engineUp === undefined ? 'Not running' : formatDuration(engineUp)],
          ['Controller uptime', formatDuration(s?.controller_uptime_seconds)],
          ['Recent engine failures', String(s?.controller_failures_recent ?? 0)],
          ['Entry paths', s?.transport.label ?? NOT_MEASURABLE],
        ]),
        s && muted(s.transport.reason),
      ),
      { id: 'forwarding' },
    ),
    card(
      'Entry paths',
      h(
        'ul',
        { class: 'flex flex-col gap-2' },
        TRANSPORTS.map((t) => {
          const inst = state.instances.find((i) => i.id === t.id);
          return h(
            'li',
            { id: `path-${t.id}`, class: 'flex flex-col gap-1' },
            row(h('strong', null, inst?.label ?? t.label), inst?.enabled ? badge(inst.state === 'unverified' ? 'On, not verified' : humanCode(inst.state), 'info') : badge('Off', 'mute')),
            inst?.enabled ? null : muted(ctx ? whyOff(ctx, t.id) : ''),
          );
        }),
      ),
    ),
    card(
      'Services',
      h(
        'ul',
        { class: 'flex flex-col gap-3' },
        SERVICES.map((svc) => {
          const on = !!cfg?.services.find((c) => c.id === svc.id)?.enabled;
          const l = live(state.samples.find((x) => x.service_id === svc.id));
          return h(
            'li',
            { id: `svc-${svc.id}`, class: 'flex flex-col gap-1' },
            row(h('strong', null, svc.label), badge(on ? 'On' : 'Off', on ? 'good' : 'mute')),
            on
              ? muted(l.up === null && l.down === null ? `Bandwidth: ${NOT_MEASURABLE}. ${reasonText(l.reason)}` : `Download ${formatRate(l.down)} · Upload ${formatRate(l.up)}`, l.connections === null ? ` · Connections: ${NOT_MEASURABLE}` : ` · ${l.connections} open connections`)
              : null,
          );
        }),
      ),
    ),
    egress(),
  );
}
