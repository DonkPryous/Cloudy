import { h } from './dom';
import type { VNode } from './dom';
import { signIn, state, TABS } from './state';
import type { TabId } from './state';
import { clientsTab } from './tabs/clients';
import { debugTab } from './tabs/debug';
import { servicesTab } from './tabs/services';
import { settingsTab } from './tabs/settings';
import { statsTab } from './tabs/stats';
import { statusTab } from './tabs/status';
import { transportsTab } from './tabs/transports';
import { alertBox, badge, button, card, icon, stack, textField } from './ui';

const TAB_LABEL: Record<TabId, [string, Parameters<typeof icon>[0], string]> = {
  status: ['Status', 'status', 'Status'],
  services: ['Services', 'services', 'Services'],
  transports: ['Transports', 'transports', 'Transports'],
  clients: ['Clients', 'clients', 'Clients'],
  stats: ['Stats', 'stats', 'Statistics'],
  settings: ['Settings', 'settings', 'Settings'],
  debug: ['Debug', 'debug', 'Debug'],
};
const VIEW: Record<TabId, () => VNode> = { status: statusTab, services: servicesTab, transports: transportsTab, clients: clientsTab, stats: statsTab, settings: settingsTab, debug: debugTab };

function nav(): VNode {
  const tabs: TabId[] = state.panel?.debug ? [...TABS, 'debug'] : [...TABS];
  return h(
    'nav',
    { 'aria-label': 'Sections', class: 'fixed inset-x-0 bottom-0 z-10 flex border-t border-line bg-surface md:static md:border-b md:border-t-0 md:px-4' },
    tabs.map((t) => {
      const [short, ic, long] = TAB_LABEL[t];
      return h(
        'button',
        {
          id: `tab-${t}`,
          type: 'button',
          'aria-current': t === state.tab ? 'page' : undefined,
          'aria-label': long,
          onclick: () => (location.hash = t),
          class: 'flex min-h-14 flex-1 flex-col items-center justify-center gap-0.5 px-1 text-[11px] text-muted aria-[current=page]:font-semibold aria-[current=page]:text-accent md:flex-none md:flex-row md:gap-2 md:px-4 md:text-sm md:aria-[current=page]:border-b-2 md:aria-[current=page]:border-accent',
        },
        icon(ic),
        short,
      );
    }),
  );
}

function loginView(): VNode {
  return h(
    'main',
    { class: 'mx-auto flex min-h-dvh max-w-md flex-col justify-center gap-4 p-4' },
    h('h1', { class: 'text-2xl font-bold' }, 'Cloudy'),
    card(
      'Owner access',
      h(
        'form',
        {
          id: 'login-form',
          class: 'flex flex-col gap-3',
          onsubmit: (e) => {
            e.preventDefault();
            void signIn();
          },
        },
        textField('password', 'Owner password', state.login.password, (v) => (state.login.password = v), { type: 'password', autocomplete: 'current-password', autofocus: true }),
        state.login.error ? alertBox('bad', state.login.error) : null,
        button('Unlock panel', { id: 'unlock', kind: 'primary', type: 'submit', disabled: state.busy > 0 }),
      ),
    ),
  );
}

/** After a tab change: back to the top of the page, keyboard focus on the tab's own area. */
export function enterTab(win: { scrollTo(x: number, y: number): void }, doc: { getElementById(id: string): { focus(o: FocusOptions): void } | null }): void {
  win.scrollTo(0, 0);
  doc.getElementById('main')?.focus({ preventScroll: true });
}

export function app(): VNode {
  if (state.phase === 'loading') return h('p', { class: 'p-4 text-muted' }, 'Loading…');
  if (state.phase === 'login') return loginView();
  const forwarding = state.status?.controller.observed;
  return h(
    'div',
    { class: 'flex min-h-dvh flex-col pb-16 md:pb-0' },
    h(
      'header',
      { class: 'flex items-center justify-between gap-2 border-b border-line bg-surface px-4 py-3' },
      h('h1', { class: 'text-lg font-bold' }, 'Cloudy'),
      state.status ? badge(`Forwarding: ${forwarding === 'running' ? 'running' : (forwarding ?? 'unknown')}`, forwarding === 'running' ? 'good' : 'mute') : null,
    ),
    nav(),
    h(
      'main',
      { id: 'main', tabindex: '-1', 'aria-label': TAB_LABEL[state.tab][2], class: 'mx-auto w-full max-w-4xl p-4 focus:outline-none' },
      h('div', { 'aria-live': 'polite', class: 'mb-4 empty:hidden' }, state.notice ? alertBox(state.notice.tone === 'bad' ? 'bad' : 'good', state.notice.text) : null),
      stack(VIEW[state.tab]()),
    ),
  );
}
