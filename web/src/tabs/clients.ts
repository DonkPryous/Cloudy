import { h } from '../dom';
import type { VNode } from '../dom';
import { SERVICES, serviceInfo, TRANSPORTS } from '../model';
import { addClient, askClient, state } from '../state';
import { badge, button, card, muted, row, selectField, stack, textField } from '../ui';

export function clientsTab(): VNode {
  const n = state.newClient;
  const busy = state.busy > 0;
  return stack(
    card(
      'Add a client',
      h(
        'form',
        {
          id: 'client-form',
          class: 'flex flex-col gap-3',
          onsubmit: (e) => {
            e.preventDefault();
            void addClient();
          },
        },
        textField('client-name', 'Client name', n.name, (v) => (n.name = v), { hint: '1 to 13 characters: a-z, 0-9 and -, starting with a letter. Names are never reused after a revocation.' }),
        selectField(
          'client-service',
          'Service',
          n.service,
          SERVICES.map((s) => [s.id, s.label]),
          (v) => (n.service = v),
        ),
        row(button('Add client', { id: 'add-client', kind: 'primary', type: 'submit', disabled: busy })),
      ),
    ),
    card(
      'Clients',
      stack(
        muted('A profile holds the client credentials. Exporting asks for the owner password again and downloads a file; Cloudy never shows the credentials on screen. Keep the file private. Revoking removes the client and stops all forwarding.'),
        state.clients.length === 0
          ? muted('No clients yet.')
          : h(
              'ul',
              { class: 'divide-y divide-line', id: 'client-list' },
              state.clients.map((c) =>
                h(
                  'li',
                  { id: `client-${c.id}`, class: 'flex flex-col gap-2 py-3' },
                  row(h('strong', null, c.id), muted(serviceInfo(c.service).label)),
                  c.transports.length === 0
                    ? muted('No enabled transport offers this service yet, so no profile can be exported.')
                    : row(...c.transports.map((t) => badge(TRANSPORTS.find((x) => x.id === t)?.label ?? t, 'info'))),
                  row(
                    button('Export profile', { id: `export-${c.id}`, onclick: () => askClient('export', c), disabled: busy || c.transports.length === 0 }),
                    button('Revoke', { id: `revoke-${c.id}`, kind: 'danger', onclick: () => askClient('revoke', c), disabled: busy }),
                  ),
                ),
              ),
            ),
      ),
    ),
  );
}
