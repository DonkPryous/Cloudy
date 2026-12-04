import { h } from './dom';
import type { VNode } from './dom';
import { serviceInfo, TRANSPORTS } from './model';
import { closeDialog, confirmDialog, offersWarpProfile, rerender, runClient, state, typedYes } from './state';
import { alertBox, button, muted, row, selectField, stack, textField } from './ui';

/** The content of the modal <dialog>, or null when none is open. */
export function dialogView(): VNode | null {
  const d = state.dialog;
  if (!d) return null;
  const busy = state.busy > 0;
  if (d.kind === 'confirm') {
    const ok = d.typed === null || typedYes(d.typed);
    return h(
      'form',
      {
        id: 'dialog-form',
        class: 'flex flex-col gap-4',
        onsubmit: (e) => {
          e.preventDefault();
          confirmDialog();
        },
      },
      h('h2', { id: 'dialog-title', class: 'text-lg font-semibold' }, d.title),
      ...d.body.map((p) => muted(p)),
      d.typed === null
        ? null
        : textField(
            'dialog-typed',
            'Type yes to confirm',
            d.typed,
            (v) => {
              d.typed = v;
              rerender();
            },
            { autofocus: true },
          ),
      row(button(d.confirm, { id: 'dialog-confirm', kind: d.danger ? 'danger' : 'primary', type: 'submit', disabled: !ok || busy }), button('Cancel', { id: 'dialog-cancel', onclick: closeDialog })),
    );
  }
  const exporting = d.op === 'export';
  return h(
    'form',
    {
      id: 'dialog-form',
      class: 'flex flex-col gap-4',
      onsubmit: (e) => {
        e.preventDefault();
        void runClient();
      },
    },
    h('h2', { id: 'dialog-title', class: 'text-lg font-semibold' }, exporting ? `Export profile of ${d.client.id}` : `Revoke ${d.client.id}`),
    muted(
      exporting
        ? `Downloads the ${serviceInfo(d.client.service).label} credentials of this client as a file. Keep the file private.`
        : 'Removes this client and its credentials for good. Forwarding may restart briefly while Cloudy applies the change.',
    ),
    exporting && d.client.transports.length > 1
      ? selectField(
          'dialog-transport',
          'Transport the profile should use',
          d.transport,
          [['', 'Choose…'], ...d.client.transports.map((t): [string, string] => [t, TRANSPORTS.find((x) => x.id === t)?.label ?? t])],
          (v) => { d.transport = v; d.format = ''; rerender(); },
        )
      : null,
    exporting && offersWarpProfile(d.client, d.transport)
      ? selectField('dialog-format', 'Profile format', d.format,
          [['', 'Cloudy JSON'], ['warp-native', 'Import into VPN client (WARP)']], (v) => { d.format = v; })
      : null,
    textField('client-password', 'Owner password (asked again for every export or revocation)', d.password, (v) => (d.password = v), { type: 'password', autocomplete: 'current-password', autofocus: true }),
    d.error ? alertBox('bad', d.error) : null,
    stack(row(button(exporting ? 'Download profile' : 'Revoke client', { id: 'dialog-confirm', kind: exporting ? 'primary' : 'danger', type: 'submit', disabled: busy }), button('Cancel', { id: 'dialog-cancel', onclick: closeDialog }))),
  );
}
