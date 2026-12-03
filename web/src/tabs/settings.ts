import { h } from '../dom';
import type { VNode } from '../dom';
import { formatFingerprint } from '../format';
import { signOut, state } from '../state';
import { button, card, facts, muted, row, stack } from '../ui';

function fingerprint(id: string, label: string, hex: string | undefined, note: string): VNode {
  return h('div', null, h('p', { class: 'text-sm text-muted' }, label), h('p', { id, class: 'select-all break-all font-mono text-sm' }, formatFingerprint(hex) || 'Not available'), muted(note));
}

export function settingsTab(): VNode {
  const p = state.panel;
  return stack(
    card(
      'Connection security',
      p?.tls
        ? stack(
            muted('This panel is served over TLS. Compare the server certificate fingerprint with what your browser shows for this page; install the CA certificate only after checking its fingerprint.'),
            fingerprint('fp-server', 'Server certificate SHA-256 (what the browser shows)', p.server_cert_sha256, 'Identifies the certificate this page was served with.'),
            fingerprint('fp-ca', 'CA certificate SHA-256', p.ca_sha256, 'Identifies the private CA that issued it.'),
          )
        : muted('This panel is only reachable from the phone itself (loopback), without TLS. Nothing else on the network can open it.'),
    ),
    card(
      'This panel',
      facts([
        ['Version', p?.version || 'Unknown'],
        ['Transport', p?.tls ? 'HTTPS (TLS 1.3, private CA)' : 'HTTP on phone loopback'],
        ['Session', 'Signed in on this device. A session ends after 7 days without use, or 30 days at most; the cookie is HttpOnly and same-site. The page keeps its session secret in memory only, so reloading the page asks for the password again.'],
      ]),
    ),
    card('Session', row(button('Sign out', { id: 'sign-out', kind: 'danger', onclick: () => void signOut() }), muted('Ends this device’s session only.'))),
  );
}
