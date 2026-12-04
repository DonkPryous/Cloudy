import { ACK } from '../ack';
import type { Ack } from '../ack';
import { h } from '../dom';
import type { VNode } from '../dom';
import { cloudflareHelp, matrix, needs, needsAction, SERVICES, serviceInfo, TRANSPORTS, transportLabel } from '../model';
import type { MatrixContext } from '../model';
import { askYes, disableTransport, openTransport, rerender, saveTransport, state } from '../state';
import type { TransportId } from '../types';
import { alertBox, badge, button, card, checkField, muted, row, selectField, stack, textField } from '../ui';
import { configProblem } from './status';

/** A typed-yes statement: the flag changes only after the owner confirmed it. */
function ackRow(id: string, ack: Ack, value: boolean, set: (v: boolean) => void): VNode {
  const apply = (v: boolean) => () => {
    set(v);
    rerender();
  };
  return h(
    'div',
    { id, class: 'flex flex-col gap-2 rounded-lg bg-surface-2 p-3' },
    h('p', { class: 'font-medium' }, ack.title),
    ...ack.body.map((p) => muted(p)),
    row(
      badge(value ? 'Confirmed' : 'Not confirmed', value ? 'good' : 'warn'),
      value ? button('Withdraw', { id: id + '-withdraw', onclick: apply(false) }) : button('Review and confirm', { id: id + '-review', onclick: () => askYes(ack, apply(true)) }),
    ),
  );
}

function tokenField(id: string, value: string, stored: boolean, set: (v: string) => void): VNode {
  return textField(id, 'Tunnel connector token', value, set, {
    type: 'password',
    placeholder: stored ? 'Stored on the phone' : '',
    hint: stored ? 'A token is stored on the phone. Leave this empty to keep it, or paste a new one to replace it.' : 'Paste the token. It is stored on the phone and never shown again.',
  });
}

function formButtons(id: TransportId): VNode {
  return row(button('Save and apply', { id: `save-${id}`, kind: 'primary', onclick: () => saveTransport(id), disabled: state.busy > 0 }), button('Cancel', { id: `cancel-${id}`, onclick: () => openTransport(null) }));
}

function privateForm(): VNode {
  const f = state.forms.private;
  const stored = !!state.cloudflare.find((c) => c.id === 'private')?.token_stored;
  return stack(
    muted(cloudflareHelp),
    tokenField('private-token', f.token, stored, (v) => (f.token = v)),
    textField('private-vip', 'Virtual IP (private IPv4, the address WARP clients connect to)', f.virtualIp, (v) => (f.virtualIp = v), { inputmode: 'numeric' }),
    ackRow('private-policy', ACK.policy, f.policy, (v) => (f.policy = v)),
  );
}

function publicForm(): VNode {
  const f = state.forms.publicWss;
  const stored = !!state.cloudflare.find((c) => c.id === 'public-wss')?.token_stored;
  return stack(
    muted(cloudflareHelp),
    tokenField('public-token', f.token, stored, (v) => (f.token = v)),
    textField('public-host', 'Public hostname', f.hostname, (v) => (f.hostname = v), { hint: 'A hostname on your Cloudflare domain, for example cloudy.example.com.' }),
    textField('public-port', 'Origin port', f.carrierPort, (v) => (f.carrierPort = v), {
      inputmode: 'numeric',
      hint: `In the tunnel's public hostname settings, point the hostname at http://127.0.0.1:${f.carrierPort || 'PORT'}.`,
    }),
    selectField(
      'public-inner',
      'Inner protection',
      f.inner,
      [
        ['tls', 'TLS with private CA (recommended)'],
        ['http', 'Plain HTTP proxy (NOT secure)'],
      ],
      (v) => {
        if (v === 'tls') f.inner = 'tls';
        else if (f.insecure) f.inner = 'http';
        else
          askYes(ACK.plainWss, () => {
            f.inner = 'http';
            f.insecure = true;
            rerender();
          });
      },
      'TLS: clients use the HTTPS proxy through the GOST helper. Plain: one GOST command, gost -L http://127.0.0.1:1083 -F "wss://USER:PASS@HOST:443?path=/ws", but Cloudflare can read the credentials and traffic.',
    ),
    f.inner === 'http' ? ackRow('public-insecure', ACK.plainWss, f.insecure, (v) => (f.insecure = v)) : null,
    ackRow('public-policy', ACK.policy, f.policy, (v) => (f.policy = v)),
  );
}

function directForm(): VNode {
  const f = state.forms.direct;
  const offer = (id: string, on: boolean) => {
    f.services = on ? [...f.services, id] : f.services.filter((s) => s !== id);
  };
  const cleartext = f.services.some((id) => serviceInfo(id).cleartext);
  return stack(
    selectField(
      'direct-variant',
      'How clients reach the phone',
      f.variant,
      [
        ['lan', 'Router / LAN'],
        ['vps-relay', 'VPS relay'],
      ],
      (v) => (f.variant = v as 'lan'),
      'Router / LAN: your router forwards ports to the phone. VPS relay: the phone keeps a tunnel to your own VPS, which forwards the ports.',
    ),
    f.variant === 'lan'
      ? textField('direct-listen', 'Phone LAN address to listen on', f.listen, (v) => (f.listen = v), {
          inputmode: 'numeric',
          hint: 'One specific address of this phone, such as 192.168.1.20. Your router forwards the public ports to it.',
        })
      : stack(
          textField('relay-endpoint', 'VPS WireGuard endpoint (host:port)', f.relayEndpoint, (v) => (f.relayEndpoint = v)),
          textField('relay-key', 'VPS WireGuard public key', f.relayKey, (v) => (f.relayKey = v)),
          textField('relay-address', 'Phone tunnel address with prefix', f.relayAddress, (v) => (f.relayAddress = v), {
            hint: 'For example 10.99.0.2/24. Cloudy creates the phone key; run cloudy direct snippet on the phone for the VPS peer and forwarding rules.',
          }),
          textField('relay-keepalive', 'Keepalive seconds (optional)', f.keepalive, (v) => (f.keepalive = v), { inputmode: 'numeric' }),
          textField('relay-mtu', 'Tunnel MTU (optional)', f.mtu, (v) => (f.mtu = v), { inputmode: 'numeric' }),
        ),
    textField('direct-advertise', 'Advertised host or IP', f.advertise, (v) => (f.advertise = v), { hint: 'What clients connect to: your public IP or DNS name. It is written into client profiles.' }),
    h(
      'fieldset',
      { class: 'flex flex-col gap-1' },
      h('legend', { class: 'mb-1 text-sm font-medium' }, 'Services offered on direct'),
      SERVICES.map((s) =>
        checkField(
          `direct-svc-${s.id}`,
          s.label,
          f.services.includes(s.id),
          (on) => {
            if (on && s.cleartext && !f.cleartext) {
              askYes(ACK.cleartext, () => {
                f.cleartext = true;
                offer(s.id, true);
                rerender();
              });
            } else offer(s.id, on);
          },
          s.cleartext ? 'Credentials travel unencrypted; needs the cleartext confirmation.' : undefined,
        ),
      ),
    ),
    SERVICES.filter((s) => f.services.includes(s.id)).map((s) =>
      textField(`direct-port-${s.id}`, `Public port of ${s.label}`, f.ports[s.id] ?? '', (v) => (f.ports[s.id] = v), {
        inputmode: 'numeric',
        placeholder: `Same as the service port (${state.config?.services.find((c) => c.id === s.id)?.port ?? s.port})`,
      }),
    ),
    ackRow('direct-exposure', ACK.exposure, f.exposure, (v) => (f.exposure = v)),
    cleartext ? ackRow('direct-cleartext', ACK.cleartext, f.cleartext, (v) => (f.cleartext = v)) : null,
  );
}

function summaryLine(id: TransportId): string {
  const t = state.config?.transports;
  if (id === 'private') return t?.private?.enabled ? `Virtual IP ${t.private.virtual_ip}` : '';
  if (id === 'public-wss')
    return t?.public_wss?.enabled
      ? `${t.public_wss.inner === 'http' ? `wss://${t.public_wss.hostname}/ws, plain HTTP proxy (NOT secure)` : `https://${t.public_wss.hostname}`}, origin port ${t.public_wss.carrier_port || 18081}`
      : '';
  const d = t?.direct;
  if (!d?.enabled) return '';
  return `${d.variant === 'vps-relay' ? `VPS relay ${d.relay?.endpoint ?? ''}` : `Router/LAN, listening on ${d.listen}`}, advertised as ${d.advertise}`;
}

function transportCard(id: TransportId, ctx: MatrixContext): VNode {
  const inst = state.instances.find((i) => i.id === id);
  const on = !!inst?.enabled;
  const form = id === 'private' ? privateForm : id === 'public-wss' ? publicForm : directForm;
  const checklist = h(
    'ul',
    { class: 'flex flex-col gap-1', 'aria-label': 'What this path needs' },
    needs(ctx, id).map((n) =>
      h('li', { class: 'flex gap-2 text-sm' }, h('span', { class: n.ok ? 'text-good' : 'text-warn', 'aria-hidden': 'true' }, n.ok ? '✓' : '○'), h('span', null, n.ok ? 'Done: ' : 'Needed: ', n.text)),
    ),
  );
  const actions =
    state.openTransport === id
      ? stack(form(), state.formError ? alertBox('bad', state.formError) : null, formButtons(id))
      : row(
          button(on ? 'Change settings' : 'Set up and turn on', { id: `open-${id}`, kind: on ? 'secondary' : 'primary', onclick: () => openTransport(id) }),
          on ? button('Turn off', { id: `off-${id}`, kind: 'danger', onclick: () => disableTransport(id), disabled: state.busy > 0 }) : null,
        );
  return card(inst?.label ?? id, stack(row(badge(on ? 'On' : 'Off', on ? 'good' : 'mute'), on ? muted(summaryLine(id)) : null), checklist, actions), { id: `transport-${id}` });
}

/** Compact grid: one row per service, one state badge per transport, readable aloud as "service on path: state". */
function matrixSummary(rows: ReturnType<typeof matrix>): VNode {
  return h(
    'table',
    { id: 'matrix-summary', class: 'w-full text-left text-sm' },
    h('thead', null, h('tr', null, h('th', { scope: 'col', class: 'pb-2 font-semibold' }, 'Service'), TRANSPORTS.map((t) => h('th', { scope: 'col', class: 'pb-2 font-semibold' }, t.label)))),
    h(
      'tbody',
      { class: 'divide-y divide-line' },
      rows.map(({ service, cells }) =>
        h(
          'tr',
          { id: `summary-${service.id}` },
          h('th', { scope: 'row', class: 'py-2 pr-2 font-medium' }, service.label),
          cells.map((c) => h('td', { class: 'py-2 pr-1' }, h('span', { role: 'img', 'aria-label': `${service.label} on ${transportLabel(c.transport)}: ${c.state}` }, badge(c.state, c.tone)))),
        ),
      ),
    ),
  );
}

function matrixCard(ctx: MatrixContext): VNode {
  const rows = matrix(ctx);
  return card(
    'Services and entry paths',
    stack(
      muted('Every service lives on the phone once; transports are the paths that reach it. Each cell says whether the path carries the service and, when it does not, why.'),
      matrixSummary(rows),
      h(
        'div',
        { class: 'flex flex-col gap-2', id: 'matrix' },
        rows.map(({ service, cells }) =>
          h(
            'details',
            {
              id: `matrix-${service.id}`,
              class: 'rounded-lg bg-surface-2 p-3',
              open: state.openServices[service.id] ?? cells.some(needsAction),
              ontoggle: (e) => (state.openServices[service.id] = (e.target as HTMLDetailsElement).open),
            },
            h('summary', { class: 'cursor-pointer font-semibold' }, service.label),
            h(
              'div',
              { class: 'mt-2 flex flex-col gap-3' },
              cells.map((c) =>
                h(
                  'div',
                  { class: 'flex flex-col gap-1' },
                  row(h('span', { class: 'text-sm font-medium' }, transportLabel(c.transport)), badge(c.state, c.tone)),
                  muted(c.why),
                  c.needs ? h('p', { class: 'text-sm' }, c.needs) : null,
                ),
              ),
            ),
          ),
        ),
      ),
    ),
    { id: 'matrix-card' },
  );
}

export function transportsTab(): VNode {
  const ctx: MatrixContext = { config: state.config ?? { version: 2, services: [], transports: {} }, cloudflare: state.cloudflare, running: state.status?.controller.observed === 'running' };
  return stack(configProblem(), muted('Changing a transport interrupts all managed forwarding sessions. This panel stays available.'), matrixCard(ctx), TRANSPORTS.map((t) => transportCard(t.id, ctx)));
}
