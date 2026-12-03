import { h } from '../dom';
import type { VNode } from '../dom';
import { formatRate, NOT_MEASURABLE, reasonText } from '../format';
import { cell, live, SERVICES, TRANSPORTS } from '../model';
import type { ServiceInfo } from '../model';
import { enableService, setService, state } from '../state';
import { badge, button, card, muted, row, stack, textField, toggle } from '../ui';
import { configProblem, forwardingControl } from './status';

function serviceCard(info: ServiceInfo): VNode {
  const cfg = state.config;
  const svc = cfg?.services.find((s) => s.id === info.id);
  const on = !!svc?.enabled;
  const draft = state.ports[info.id] ?? String(svc?.port ?? info.port);
  const l = live(state.samples.find((x) => x.service_id === info.id));
  const ctx = cfg ? { config: cfg, cloudflare: state.cloudflare, running: state.status?.controller.observed === 'running' } : null;
  const clients = state.clients.filter((c) => c.service === info.id).length;
  const busy = state.busy > 0;
  return card(
    info.label,
    stack(
      muted(info.about),
      row(
        toggle(`toggle-${info.id}`, `${info.label} on or off`, on, () => (on ? setService(info.id, { enabled: false }) : enableService(info.id)), busy || !svc),
        badge(clients === 1 ? '1 client' : `${clients} clients`, clients ? 'info' : 'warn'),
        !on && clients === 0 ? muted('Add a client first (Clients tab).') : null,
      ),
      h(
        'div',
        { class: 'flex items-end gap-2' },
        h('div', { class: 'grow' }, textField(`port-${info.id}`, `Port (${info.network.toUpperCase()}, 1024 to 65535)`, draft, (v) => (state.ports[info.id] = v), { inputmode: 'numeric' })),
        button('Save port', { id: `save-port-${info.id}`, onclick: () => setService(info.id, { port: draft }), disabled: busy || !svc || draft.trim() === String(svc.port) }),
      ),
      on
        ? muted(
            l.up === null && l.down === null ? `Bandwidth: ${NOT_MEASURABLE}. ${reasonText(l.reason)}` : `Download ${formatRate(l.down)} · Upload ${formatRate(l.up)}`,
            l.connections === null ? ` · Connections: ${NOT_MEASURABLE}` : ` · ${l.connections} open connections`,
          )
        : null,
      ctx &&
        h(
          'div',
          { class: 'flex flex-col gap-1' },
          h(
            'ul',
            { class: 'flex flex-wrap gap-2', 'aria-label': 'Entry paths' },
            TRANSPORTS.map((t) => {
              const c = cell(ctx, info.id, t.id);
              return h('li', null, badge(`${t.label}: ${c.state}`, c.tone));
            }),
          ),
          muted('The Transports tab explains each state.'),
        ),
    ),
    { id: `svc-card-${info.id}` },
  );
}

export function servicesTab(): VNode {
  return stack(
    configProblem(),
    card('Forwarding', stack(forwardingControl(), muted('Changing a service interrupts all managed forwarding sessions. This panel stays available.'))),
    SERVICES.map(serviceCard),
  );
}
