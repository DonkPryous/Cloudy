import assert from 'node:assert/strict';
import { test } from 'node:test';
import { dialogView } from '../dialog';
import { byId, findAll, textOf } from '../dom';
import type { VNode } from '../dom';
import { app, enterTab } from '../shell';
import { addClient, askClient, boot, closeDialog, confirmDialog, enableService, go, openTransport, runClient, saveTransport, selectInstance, setService, signIn, signOut, state, stopAll } from '../state';
import { clientsTab } from '../tabs/clients';
import { servicesTab } from '../tabs/services';
import { settingsTab } from '../tabs/settings';
import { statsTab } from '../tabs/stats';
import { statusTab } from '../tabs/status';
import { transportsTab } from '../tabs/transports';
import { config, install, mutations, signedIn, status } from './fixtures';

const click = (root: VNode | VNode[] | null, id: string) => {
  const node = byId(root, id);
  assert.ok(node, `no element ${id}`);
  assert.ok(typeof node.props.onclick === 'function', `${id} has no click handler`);
  return (node.props.onclick as () => unknown)();
};
const type = (root: VNode | null, id: string, value: string) => {
  const node = byId(root, id);
  assert.ok(node, `no input ${id}`);
  (node.props.oninput as (e: unknown) => void)({ target: { value } });
};

test('a fresh page asks the controller nothing and shows the login form; signing in posts the password once, forgets it and loads every tab data source', async () => {
  const { calls } = install();
  boot();
  assert.equal(state.phase, 'login');
  assert.ok(byId(app(), 'login-form'));
  assert.equal(calls.length, 0, 'a reload has no session secret, so it must not probe with the cookie');
  state.login.password = 'owner-fixture-password';
  await signIn();
  const login = calls.find((c) => c.method === 'POST' && c.path === '/session');
  assert.deepEqual(login?.body, { password: 'owner-fixture-password' });
  assert.equal(state.login.password, '');
  assert.equal(state.phase, 'ready');
  assert.doesNotMatch(textOf(app()), /owner-fixture-password/);
  assert.deepEqual(
    [...new Set(calls.map((c) => c.path.split('?')[0]))].sort(),
    ['/clients', '/cloudflare', '/config', '/instances', '/metrics', '/panel', '/services', '/session', '/status'],
  );
  assert.ok(calls.filter((c) => c.path !== '/session').every((c) => c.headers['X-CSRF-Token'] === 'csrf-1'), 'every call after login carries the session secret');
  assert.equal(state.config?.services.length, 6);
});

test('a wrong password is explained and the panel stays locked', async () => {
  install({ 'POST /session': { status: 401, body: { code: 'invalid-credentials' } } });
  boot();
  state.login.password = 'wrong';
  await signIn();
  assert.equal(state.phase, 'login');
  assert.match(textOf(app()), /owner password is wrong/);
});

test('a session that ends mid-use returns to the login form; other errors keep the owner signed in', async () => {
  install({ 'POST /services/stop-all': { status: 500, body: { code: 'stop-failed' } } });
  await signedIn();
  await stopAll();
  assert.equal(state.phase, 'ready');
  assert.match(textOf(app()), /could not be stopped/);
  for (const code of ['authentication-required', 'csrf-denied']) {
    install({ 'POST /services/stop-all': { status: code === 'csrf-denied' ? 403 : 401, body: { code } } });
    await signedIn();
    await stopAll();
    assert.equal(state.phase, 'login', code);
  }
});
test('the default panel has six tabs, no Debug tab and no raw JSON', async () => {
  install();
  await signedIn();
  const tabs = findAll(app(), (n) => typeof n.props.id === 'string' && n.props.id.startsWith('tab-')).map((n) => n.props.id);
  assert.deepEqual(tabs, ['tab-status', 'tab-services', 'tab-transports', 'tab-clients', 'tab-stats', 'tab-settings']);
  for (const tab of ['status', 'services', 'transports', 'clients', 'stats', 'settings'] as const) {
    await go(tab);
    const html = textOf(app());
    assert.doesNotMatch(html, /\/api\/v1|"controller"|\{"/, `${tab} shows technical output`);
  }
});

test('the debug tab and raw views exist only when the panel reports debug', async () => {
  install({ 'GET /panel': { body: { tls: false, debug: true, version: '0.3.4' } }, 'GET /events': { body: [] }, 'GET /capabilities': { body: {} }, 'GET /diagnostics': { body: { engine_logs: 'disabled' } } });
  await signedIn();
  assert.ok(byId(app(), 'tab-debug'));
  await go('debug');
  assert.match(textOf(app()), /--debug-panel/);
  assert.ok(byId(app(), 'debug-config'));
  assert.match(textOf(app()), /engine-started/);
});

test('status says the exit is not verified and never claims remote reachability', async () => {
  install();
  await signedIn();
  const text = textOf(statusTab());
  assert.match(text, /Phone exit not verified/);
  assert.match(text, /Running/);
  assert.match(text, /1m 5s/);
  assert.match(textOf(byId(statusTab(), 'path-public-wss')), /Needs Cloudflare/);
});

test('rejected stored configuration is explained and blocks starting', async () => {
  install({ 'GET /status': { body: { ...status(), controller: { ...status().controller, observed: 'stopped', config_error: { code: 'wireguard-wildcard-udp-bind-unacknowledged', message: 'x' } }, config_error: { code: 'wireguard-wildcard-udp-bind-unacknowledged', message: 'x' } } } });
  await signedIn();
  const view = statusTab();
  assert.match(textOf(view), /saved configuration is invalid/);
  assert.match(textOf(view), /confirm that exposure/);
  assert.equal(byId(view, 'start-all')?.props.disabled, true);
});

test('start and stop post the global actions', async () => {
  const stopped = { ...status(), controller: { ...status().controller, observed: 'stopped', desired_running: false } };
  const { calls } = install({ 'GET /status': { body: stopped }, 'POST /services/start-all': { body: { completed: true } } });
  await signedIn();
  await click(statusTab(), 'start-all');
  assert.ok(mutations(calls).some((c) => c.path === '/services/start-all'));
  assert.equal(byId(statusTab(), 'stop-all'), undefined);
});

test('services: switching one off is a PUT with the switch; the port is saved only when valid', async () => {
  const { calls } = install({ 'PUT /services/https': { body: { completed: true } } });
  await signedIn();
  await click(servicesTab(), 'toggle-https');
  assert.deepEqual(mutations(calls).at(-1)?.body, { enabled: false });
  const before = mutations(calls).length;
  await setService('http', { port: '80' });
  assert.equal(mutations(calls).length, before, 'an invalid port is not sent');
  assert.match(state.notice?.text ?? '', /1024 to 65535/);
  await setService('http', { port: '18090' });
  assert.deepEqual(mutations(calls).at(-1)?.body, { enabled: false, port: 18090 });
});

test('enabling WireGuard first asks for a typed yes; nothing is sent and the flag is not set until then', async () => {
  const { calls } = install({ 'PUT /services/wireguard': { body: { completed: true } } });
  await signedIn();
  enableService('wireguard');
  assert.equal(mutations(calls).length, 0);
  const dialog = dialogView();
  assert.match(textOf(dialog), /every network interface/);
  assert.equal(byId(dialog, 'dialog-confirm')?.props.disabled, true);
  type(dialog, 'dialog-typed', 'ye');
  assert.equal(byId(dialogView(), 'dialog-confirm')?.props.disabled, true);
  confirmDialog();
  assert.equal(mutations(calls).length, 0, 'a half-typed yes does nothing');
  type(dialogView(), 'dialog-typed', ' YES ');
  assert.equal(byId(dialogView(), 'dialog-confirm')?.props.disabled, false);
  confirmDialog();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(mutations(calls).at(-1)?.body, { enabled: true, wildcard_udp_bind_accepted: true });
  assert.equal(state.dialog, null);
});

test('cancelling a typed-yes dialog leaves everything unchanged', async () => {
  const { calls } = install();
  await signedIn();
  enableService('wireguard');
  closeDialog();
  assert.equal(mutations(calls).length, 0);
  assert.equal(state.dialog, null);
});

test('a transport change that re-issued the HTTPS certificate tells the owner to export the profiles again', async () => {
  install({ 'PUT /transports/private': { body: { completed: true, https_certificate_generated: true, reissue_required: ['alice'] } } });
  await signedIn();
  openTransport('private');
  state.forms.private.token = 'connector-token-fixture';
  state.forms.private.policy = true;
  await saveTransport('private');
  assert.match(state.notice?.text ?? '', /Transport saved and applied\. A new HTTPS certificate was created: export the HTTPS client profiles again\. Export again: alice\./);
});
test('private transport: the token is sent once, never shown, and the policy flag needs the typed yes', async () => {
  const { calls } = install({ 'PUT /transports/private': { body: { completed: true } } });
  await signedIn();
  openTransport('private');
  const form = transportsTab();
  const tokenField = byId(form, 'private-token');
  assert.equal(tokenField?.props.type, 'password');
  type(form, 'private-token', 'connector-token-fixture');
  state.forms.private.policy = false;
  await saveTransport('private');
  assert.equal(mutations(calls).length, 0, 'saving without the policy confirmation is refused locally');
  assert.match(state.formError, /Confirm that you verified/);
  click(transportsTab(), 'private-policy-review');
  assert.equal(state.forms.private.policy, false, 'the flag stays false until yes is typed');
  type(dialogView(), 'dialog-typed', 'yes');
  confirmDialog();
  assert.equal(state.forms.private.policy, true);
  await saveTransport('private');
  const put = mutations(calls).at(-1);
  assert.equal(put?.path, '/transports/private');
  assert.deepEqual(put?.body, { token: 'connector-token-fixture', virtual_ip: '172.30.255.254', policy_verified: true });
  assert.equal(state.forms.private.token, '', 'the token is gone from the page after saving');
  assert.doesNotMatch(textOf(app()), /connector-token-fixture/);
});

test('direct: choosing HTTP asks for the cleartext yes first, and exposure needs its own yes', async () => {
  const { calls } = install({ 'PUT /transports/direct': { body: { completed: true, relay_key_created: false } } });
  await signedIn();
  openTransport('direct');
  const f = state.forms.direct;
  f.advertise = 'home.example.com';
  f.listen = '192.168.1.20';
  const check = byId(transportsTab(), 'direct-svc-http');
  (check?.props.onchange as (e: unknown) => void)({ target: { checked: true } });
  assert.ok(!f.services.includes('http'), 'not offered before the confirmation');
  assert.match(textOf(dialogView()), /unencrypted/);
  type(dialogView(), 'dialog-typed', 'yes');
  confirmDialog();
  assert.ok(f.services.includes('http'));
  assert.equal(f.cleartext, true);
  await saveTransport('direct');
  assert.match(state.formError, /exposure/);
  click(transportsTab(), 'direct-exposure-review');
  type(dialogView(), 'dialog-typed', 'yes');
  confirmDialog();
  await saveTransport('direct');
  const body = mutations(calls).at(-1)?.body as Record<string, unknown>;
  assert.equal(body.exposure_accepted, true);
  assert.equal(body.cleartext_accepted, true);
  assert.equal(body.variant, 'lan');
});

test('public-wss: choosing the plain HTTP proxy asks for the typed yes before anything changes', async () => {
  const { calls } = install({ 'PUT /transports/public-wss': { body: { completed: true } } });
  await signedIn();
  openTransport('public-wss');
  const f = state.forms.publicWss;
  f.token = 'connector-token-fixture';
  f.hostname = 'cloudy.example.com';
  f.policy = true;
  const choose = () => (byId(transportsTab(), 'public-inner')?.props.onchange as (e: unknown) => void)({ target: { value: 'http' } });
  choose();
  assert.equal(f.inner, 'tls', 'not switched before the confirmation');
  assert.match(textOf(dialogView()), /NOT secure/);
  assert.match(textOf(dialogView()), /username and password, the CONNECT targets/);
  closeDialog();
  assert.equal(f.inner, 'tls');
  choose();
  type(dialogView(), 'dialog-typed', 'yes');
  confirmDialog();
  assert.equal(f.inner, 'http');
  assert.equal(f.insecure, true);
  assert.ok(byId(transportsTab(), 'public-insecure'), 'the confirmed statement stays visible and can be withdrawn');
  await saveTransport('public-wss');
  const put = mutations(calls).at(-1);
  assert.equal(put?.path, '/transports/public-wss');
  assert.deepEqual(put?.body, { token: 'connector-token-fixture', hostname: 'cloudy.example.com', carrier_port: 18081, policy_verified: true, inner: 'http', insecure_accepted: true });
});

test('the transports tab shows the service x transport matrix with the reason a path is off', async () => {
  install();
  await signedIn();
  const view = transportsTab();
  const socks = textOf(byId(view, 'matrix-socks'));
  assert.match(socks, /Service off/);
  assert.match(socks, /public-wss carries HTTPS only/);
  assert.match(socks, /Direct is not set up/);
  const https = textOf(byId(view, 'matrix-https'));
  assert.match(https, /Active/);
  assert.match(https, /Needs Cloudflare: add the tunnel connector token/);
  assert.match(textOf(byId(view, 'transport-public-wss')), /Needed: Cloudflare connector token/);
});

test('the matrix opens with a compact grid; detail stays one tap away and opens by default only where action is needed', async () => {
  install();
  await signedIn();
  const view = transportsTab();
  const grid = byId(view, 'matrix-summary');
  assert.ok(grid, 'summary grid');
  assert.deepEqual(findAll(grid, (n) => n.tag === 'th' && n.props.scope === 'col').map(textOf), ['Service', 'Private', 'Public WSS', 'Direct']);
  assert.equal(findAll(byId(view, 'summary-socks'), (n) => n.tag === 'td').length, 3);
  const labels = findAll(byId(view, 'summary-socks'), (n) => n.props.role === 'img').map((n) => n.props['aria-label']);
  assert.deepEqual(labels, ['SOCKS5 proxy on Private: Service off', 'SOCKS5 proxy on Public WSS: Not offered', 'SOCKS5 proxy on Direct: Off']);
  const socks = byId(view, 'matrix-socks');
  const https = byId(view, 'matrix-https');
  assert.equal(socks?.tag, 'details');
  assert.equal(socks?.props.open, true, 'the service is off: action needed, so open');
  assert.equal(https?.props.open, false, 'nothing to do: closed');
  assert.match(textOf(socks), /Direct is not set up/, 'every reason text stays available');
  state.openServices.socks = false;
  assert.equal(byId(transportsTab(), 'matrix-socks')?.props.open, false, 'the owner choice survives a re-render');
});

test('entering a tab scrolls to the top and focuses the tab area without scrolling', () => {
  const calls: string[] = [];
  const win = { scrollTo: (x: number, y: number) => calls.push(`scroll ${x},${y}`) };
  const doc = { getElementById: (id: string) => ({ focus: (o: unknown) => calls.push(`focus ${id} ${JSON.stringify(o)}`) }) };
  enterTab(win, doc);
  assert.deepEqual(calls, ['scroll 0,0', 'focus main {"preventScroll":true}']);
});

test('clients: export asks for the password, downloads only the returned profile and shows no secret', async () => {
  const profile = { id: 'alice', service: 'https', material: { password: 'client-only-fixture' } };
  const { calls, saved } = install({ 'POST /clients/alice/export': { body: profile } });
  await signedIn();
  await click(clientsTab(), 'export-alice');
  assert.equal(state.dialog?.kind, 'client');
  const dialog = dialogView();
  type(dialog, 'client-password', 'owner-password-fixture');
  await runClient();
  const call = mutations(calls).at(-1);
  assert.equal(call?.path, '/clients/alice/export?transport=private');
  assert.deepEqual(call?.body, { password: 'owner-password-fixture' });
  assert.equal(call?.headers['X-CSRF-Token'], 'csrf-1');
  assert.ok(call?.headers['Idempotency-Key']);
  assert.equal(saved.length, 1);
  assert.equal(saved[0]?.name, 'cloudy-client-alice.json');
  assert.deepEqual(JSON.parse(saved[0]?.text ?? ''), profile);
  assert.equal(state.dialog, null);
  assert.doesNotMatch(textOf(app()), /client-only-fixture|owner-password-fixture/);
});

test('export with several transports needs a choice; a wrong password stays in the dialog with an explanation', async () => {
  const { calls } = install({ 'GET /clients': { body: { clients: [{ id: 'bob', service: 'https', transports: ['private', 'direct'] }] } }, 'POST /clients/bob/export': { status: 401, body: { code: 'fresh-owner-authentication-required' } } });
  await signedIn();
  askClient('export', state.clients[0]!);
  type(dialogView(), 'client-password', 'nope');
  await runClient();
  assert.equal(mutations(calls).length, 0, 'no request without a chosen transport');
  assert.match(textOf(dialogView()), /Choose the transport/);
  (byId(dialogView(), 'dialog-transport')?.props.onchange as (e: unknown) => void)({ target: { value: 'direct' } });
  type(dialogView(), 'client-password', 'nope');
  await runClient();
  assert.equal(mutations(calls).at(-1)?.path, '/clients/bob/export?transport=direct');
  assert.equal(state.phase, 'ready', 'a wrong password is not a lost session');
  assert.match(textOf(dialogView()), /password is wrong/);
  assert.equal((state.dialog as { password: string }).password, '', 'the password is not kept');
});

test('native WARP export is offered only for private VPN profiles', async () => {
  const profile = '# Cloudy private WARP profile\n';
  const { calls, saved } = install({
    'GET /clients': { body: { clients: [{ id: 'laptop-client', service: 'wireguard', transports: ['private', 'direct'] }] } },
    'POST /clients/laptop-client/export': { body: { extension: '.conf', profile } },
  });
  await signedIn();
  askClient('export', state.clients[0]!);
  const choose = (id: string, value: string) =>
    (byId(dialogView(), id)?.props.onchange as (e: unknown) => void)({ target: { value } });
  choose('dialog-transport', 'private');
  choose('dialog-format', 'warp-native');
  choose('dialog-transport', 'direct');
  assert.equal(byId(dialogView(), 'dialog-format'), undefined);
  choose('dialog-transport', 'private');
  choose('dialog-format', 'warp-native');
  type(dialogView(), 'client-password', 'fresh-owner-fixture');
  await runClient();
  assert.equal(mutations(calls).at(-1)?.path, '/clients/laptop-client/export?transport=private&format=warp-native');
  assert.equal(saved[0]?.name, 'c-laptop-client.conf');
  assert.equal(saved[0]?.text, profile);
});

test('revoking a client posts the password-verified endpoint and reloads', async () => {
  const { calls } = install({ 'POST /clients/alice/revoke': { body: { completed: true } } });
  await signedIn();
  await click(clientsTab(), 'revoke-alice');
  assert.match(textOf(dialogView()), /may restart/);
  type(dialogView(), 'client-password', 'fresh-owner-fixture');
  await runClient();
  assert.equal(mutations(calls).at(-1)?.path, '/clients/alice/revoke');
  assert.match(state.notice?.text ?? '', /Client revoked\. Forwarding is running/);
});

test('adding a client validates the name locally and posts name and service', async () => {
  const { calls } = install({ 'POST /clients': { body: { completed: true, reissue_required: [] } } });
  await signedIn();
  state.newClient = { name: 'Bad Name', service: 'socks' };
  await addClient();
  assert.equal(mutations(calls).length, 0);
  state.newClient = { name: 'bob', service: 'socks' };
  await addClient();
  assert.deepEqual(mutations(calls).at(-1)?.body, { name: 'bob', service: 'socks', endpoint: '' });
});

test('statistics of a transport say "not measurable" with the reason, never zero', async () => {
  install();
  await signedIn();
  await go('stats');
  await selectInstance('private');
  const view = statsTab();
  const summary = textOf(byId(view, 'summary'));
  assert.match(summary, /Not measurable/);
  assert.match(summary, /no byte counters of its own/);
  assert.match(summary, /does not observe whether this path is reachable/);
  assert.doesNotMatch(summary, /\b0 (B|KiB)|0 %|0\.0/);
  const chart = textOf(byId(view, 'chart-bandwidth'));
  assert.match(chart, /Not measurable/);
  assert.equal(findAll(view, (n) => n.tag === 'svg').length, 0, 'no empty chart is drawn');
});

test('statistics of a service show real figures and draw charts only for the selected instance', async () => {
  const summary = { instance: 'https', since: 1, uptime_30d: 0.9995, avg_bps_up_30d: 1024, avg_bps_down_30d: 2048, current_bps_up: null, current_bps_down: null, traffic_30d_up: 5, traffic_30d_down: 2097152, traffic_total_up: 5, traffic_total_down: 2097152, unavailable: { current_bps_up: 'not-running-now', current_bps_down: 'not-running-now' } };
  const now = Math.floor(Date.now() / 1000);
  const history = { instance: 'https', resolution_seconds: 3600, points: [{ t: now - 7200, up_bytes: 3600, down_bytes: 7200, up_fraction: 1 }, { t: now - 3600, up_bytes: 0, down_bytes: 0, up_fraction: 0 }] };
  const { calls } = install({ 'GET /metrics/summary': { body: summary }, 'GET /metrics/history': { body: history } });
  await signedIn();
  await go('stats');
  const view = statsTab();
  assert.match(textOf(byId(view, 'stat-uptime')), /100 %/);
  assert.match(textOf(byId(view, 'stat-avg-down')), /2\.0 KiB\/s/);
  assert.match(textOf(byId(view, 'stat-30d-down')), /2\.0 MiB/);
  assert.match(textOf(byId(view, 'stat-now-down')), /Not measurable.*not running right now/);
  assert.equal(findAll(byId(view, 'chart-bandwidth'), (n) => n.tag === 'svg').length, 1);
  assert.equal(findAll(byId(view, 'chart-uptime'), (n) => n.tag === 'svg').length, 1);
  assert.match(textOf(byId(view, 'chart-bandwidth')), /averaged per 15 min/);
  const stats = calls.filter((c) => c.path.startsWith('/metrics/'));
  assert.ok(stats.every((c) => c.path.includes('instance=https')), 'only the selected instance is requested');
});

test('settings shows both TLS fingerprints, the version and sign-out; plain loopback says so', async () => {
  install({ 'GET /panel': { body: { tls: true, debug: false, version: '0.3.4', server_cert_sha256: 'ab'.repeat(32), ca_sha256: 'cd'.repeat(32) } } });
  await signedIn();
  const view = settingsTab();
  assert.match(textOf(byId(view, 'fp-server')), /^AB:AB:AB/);
  assert.match(textOf(byId(view, 'fp-ca')), /^CD:CD:CD/);
  assert.match(textOf(view), /0\.3\.4/);
  assert.ok(byId(view, 'sign-out'));
  install();
  await signedIn();
  assert.match(textOf(settingsTab()), /only reachable from the phone itself/);
});

test('sign-out ends the session and returns to the login form', async () => {
  const { calls } = install({ 'DELETE /session': { body: { signed_out: true } } });
  await signedIn();
  await signOut();
  assert.equal(state.phase, 'login');
  assert.ok(mutations(calls).some((c) => c.method === 'DELETE' && c.path === '/session'));
  assert.equal(state.panel, null);
});

test('sign-out can be retried when the controller cannot persist it', async () => {
  install({ 'DELETE /session': { status: 500, body: { code: 'session-revocation-write-failed' } } });
  await signedIn();
  await signOut();
  assert.equal(state.phase, 'ready');
  assert.match(state.notice?.text ?? '', /could not save the sign-out/);
});

test('the shell exposes landmarks and marks the current tab for assistive technology', async () => {
  install();
  await signedIn();
  const view = app();
  assert.ok(findAll(view, (n) => n.tag === 'nav' && n.props['aria-label'] === 'Sections').length === 1);
  assert.equal(byId(view, 'tab-status')?.props['aria-current'], 'page');
  assert.equal(byId(view, 'tab-services')?.props['aria-current'], undefined);
  const inputs = findAll(view, (n) => n.tag === 'input' || n.tag === 'select');
  for (const input of inputs) assert.ok(findAll(view, (n) => n.tag === 'label' && n.props.for === input.props.id).length === 1, `${String(input.props.id)} has a label`);
  assert.ok(config().services.length > 0);
});
