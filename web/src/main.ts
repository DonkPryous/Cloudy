import { dialogView } from './dialog';
import { mount } from './dom';
import { app, enterTab } from './shell';
import { boot, closeDialog, go, onChange, onPoll, poll, state, TABS } from './state';
import type { TabId } from './state';

let entered = false;

function render(): void {
  const root = document.getElementById('app');
  const dialog = document.getElementById('dialog') as HTMLDialogElement | null;
  if (!root || !dialog) return;
  mount(root, app());
  mount(dialog, dialogView());
  if (state.dialog && !dialog.open) dialog.showModal();
  if (!state.dialog && dialog.open) dialog.close();
  // After signing in, open the tab the address names.
  if (state.phase === 'ready' && !entered) {
    entered = true;
    if (location.hash) route();
  }
}

/** True while a text field has the keyboard: a background refresh must not replace it. */
const typing = (): boolean =>
  document.activeElement instanceof HTMLTextAreaElement || document.activeElement instanceof HTMLSelectElement || (document.activeElement instanceof HTMLInputElement && document.activeElement.type !== 'checkbox');

function route(): void {
  const wanted = location.hash.slice(1) as TabId;
  const known = wanted === 'debug' ? !!state.panel?.debug : (TABS as readonly string[]).includes(wanted);
  void go(known ? wanted : 'status').then(() => enterTab(window, document));
}

function start(): void {
  onChange(render);
  onPoll(() => {
    if (!typing() && state.tab !== 'debug') render();
  });
  document.getElementById('dialog')?.addEventListener('close', () => state.dialog && closeDialog());
  addEventListener('hashchange', route);
  boot();
  const tick = (): void => {
    void poll().finally(() => setTimeout(tick, document.hidden ? 10000 : state.tab === 'stats' ? 5000 : 2000));
  };
  setTimeout(tick, 2000);
  render();
}

start();
