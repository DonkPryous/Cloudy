// The panel's state and everything that changes it. Views read `state` and call these actions; nothing
// here touches the DOM (main.ts redraws on change), so the whole flow is testable.

import { ACK } from './ack';
import type { Ack } from './ack';
import { forgetSession, get, login, net, request } from './api';
import { ApiError, describeError } from './errors';
import { directProblem, formsFrom, privateBody, privateProblem, publicBody, publicProblem, directBody, serviceInfo, servicePortProblem, validClientName } from './model';
import type { Forms } from './model';
import type { CloudflareItem, ClientRow, Config, History, Instance, MutationResult, PanelInfo, Range, Sample, Status, Summary, TransportId } from './types';

export const TABS = ['status', 'services', 'transports', 'clients', 'stats', 'settings'] as const;
export type TabId = (typeof TABS)[number] | 'debug';

export type Dialog =
  | { kind: 'confirm'; title: string; body: string[]; confirm: string; danger: boolean; typed: string | null; run: () => unknown }
  | { kind: 'client'; op: 'export' | 'revoke'; client: ClientRow; transport: string; format: string; password: string; error: string };

export function offersWarpProfile(client: ClientRow, transport: string): boolean {
  return transport === 'private' && ['wireguard', 'openvpn-tcp', 'openvpn-udp'].includes(client.service);
}

export interface State {
  phase: 'loading' | 'login' | 'ready';
  tab: TabId;
  busy: number;
  notice: { tone: 'good' | 'bad'; text: string } | null;
  dialog: Dialog | null;
  login: { password: string; error: string };
  panel: PanelInfo | null;
  status: Status | null;
  config: Config | null;
  cloudflare: CloudflareItem[];
  instances: Instance[];
  clients: ClientRow[];
  samples: Sample[];
  forms: Forms;
  openTransport: TransportId | null;
  /** Services whose explanation the owner opened or closed by hand (otherwise open only when action is needed). */
  openServices: Record<string, boolean>;
  formError: string;
  ports: Record<string, string>;
  newClient: { name: string; service: string };
  stats: { instance: string; range: Range; summary: Summary | null; history: History | null };
  debug: { raw: Record<string, unknown>; config: string; etag: string };
}

const fresh = (): State => ({
  phase: 'loading',
  tab: 'status',
  busy: 0,
  notice: null,
  dialog: null,
  login: { password: '', error: '' },
  panel: null,
  status: null,
  config: null,
  cloudflare: [],
  instances: [],
  clients: [],
  samples: [],
  forms: formsFrom(null),
  openTransport: null,
  openServices: {},
  formError: '',
  ports: {},
  newClient: { name: '', service: 'https' },
  stats: { instance: '', range: '24h', summary: null, history: null },
  debug: { raw: {}, config: '', etag: '' },
});

export const state: State = fresh();
export const resetState = (): void => {
  forgetSession();
  Object.assign(state, fresh());
};

let listener: () => void = () => {};
export const onChange = (fn: () => void): void => {
  listener = fn;
};
/** Background refreshes redraw through this hook so the page can skip them while the owner is typing. */
let pollListener: () => void = () => {};
export const onPoll = (fn: () => void): void => {
  pollListener = fn;
};
const changed = (): void => listener();
/** Redraw now (form controls that change what is shown). */
export const rerender = changed;

export const say = (tone: 'good' | 'bad', text: string): void => {
  state.notice = { tone, text };
  changed();
};

function signedOut(): void {
  forgetSession();
  state.phase = 'login';
  state.dialog = null;
  state.login.password = '';
}

/** Runs an API action: busy flag, error text, and a sign-in screen when the session ended. */
async function guard<T>(fn: () => Promise<T>): Promise<T | undefined> {
  state.busy++;
  changed();
  try {
    return await fn();
  } catch (error) {
    if (error instanceof ApiError && (error.code === 'authentication-required' || error.code === 'csrf-denied')) signedOut();
    else say('bad', describeError(error));
  } finally {
    state.busy--;
    changed();
  }
  return undefined;
}

// ---- loading

async function loadStatus(): Promise<void> {
  const [status, metrics] = await Promise.all([get<Status>('/status'), get<{ samples?: Sample[] }>('/metrics')]);
  state.status = status;
  state.samples = metrics.samples ?? [];
}

/** The configuration: services from /services (always readable), transports from /config when it parses. */
async function loadConfig(): Promise<void> {
  const [services, stored] = await Promise.all([get<{ services: Config['services'] | null }>('/services'), request<Partial<Config> | undefined>('GET', '/config')]);
  const transports = stored.data && typeof stored.data === 'object' ? (stored.data.transports ?? {}) : {};
  state.config = { version: 2, services: services.services ?? [], transports };
  state.debug.etag = stored.headers.get('ETag') ?? '';
  state.forms = formsFrom(state.config);
  state.ports = Object.fromEntries(state.config.services.map((s) => [s.id, String(s.port)]));
}

export async function reload(): Promise<void> {
  const [instances, clients, cloudflare] = await Promise.all([get<{ instances: Instance[] }>('/instances'), get<{ clients: ClientRow[] }>('/clients'), get<{ transports: CloudflareItem[] }>('/cloudflare')]);
  await Promise.all([loadStatus(), loadConfig()]);
  state.instances = instances.instances;
  state.clients = clients.clients;
  state.cloudflare = cloudflare.transports;
  if (!state.stats.instance) state.stats.instance = state.instances.find((i) => i.kind === 'service' && i.enabled)?.id ?? state.instances[0]?.id ?? '';
  if (state.tab === 'debug') await loadDebug();
  changed();
}

/** The frequent refresh: status, rates and (on the statistics tab) the selected instance. */
export async function poll(): Promise<void> {
  if (state.phase !== 'ready') return;
  try {
    await loadStatus();
    if (state.tab === 'stats') await loadStats();
  } catch (error) {
    if (error instanceof ApiError && (error.code === 'authentication-required' || error.code === 'csrf-denied')) signedOut();
    else state.notice = { tone: 'bad', text: 'Update unavailable: ' + describeError(error) };
  }
  pollListener();
}

export async function loadStats(): Promise<void> {
  const { instance, range } = state.stats;
  if (!instance) return;
  const q = `?instance=${encodeURIComponent(instance)}`;
  const [summary, history] = await Promise.all([get<Summary>('/metrics/summary' + q), get<History>(`/metrics/history${q}&range=${range}`)]);
  if (instance === state.stats.instance && range === state.stats.range) Object.assign(state.stats, { summary, history });
}

export async function loadDebug(): Promise<void> {
  const raw: Record<string, unknown> = {};
  for (const path of ['status', 'services', 'instances', 'capabilities', 'diagnostics', 'events', 'cloudflare', 'clients']) raw[path] = await get('/' + path);
  const config = await request<unknown>('GET', '/config');
  state.debug = { raw, config: JSON.stringify(config.data, null, 2), etag: config.headers.get('ETag') ?? '' };
}

// ---- session

/**
 * A page always starts at the sign-in form. The session secret that proves a signed-in page lives in memory only
 * (see api.ts), so a reload loses it and the owner signs in again; the cookie alone is refused by the controller.
 */
export function boot(): void {
  state.phase = 'login';
  changed();
}

async function ready(): Promise<void> {
  state.panel = await get<PanelInfo>('/panel');
  state.phase = 'ready';
  await reload();
}

export async function signIn(): Promise<void> {
  const password = state.login.password;
  state.login = { password: '', error: '' };
  state.busy++;
  changed();
  try {
    await login(password);
    await ready();
  } catch (error) {
    state.login.error = describeError(error);
  } finally {
    state.busy--;
    changed();
  }
}

export async function signOut(): Promise<void> {
  try {
    await request('DELETE', '/session', {});
  } catch (error) {
    if (!(error instanceof ApiError && (error.code === 'authentication-required' || error.code === 'csrf-denied'))) {
      say('bad', describeError(error));
      return;
    }
  }
  resetState();
  state.phase = 'login';
  changed();
}

export async function go(tab: TabId): Promise<void> {
  state.tab = tab;
  state.notice = null;
  changed();
  if (tab === 'stats') await guard(loadStats);
  if (tab === 'debug') await guard(loadDebug);
}

export const selectInstance = (id: string): Promise<void> => {
  Object.assign(state.stats, { instance: id, summary: null, history: null });
  return guard(loadStats).then(() => undefined);
};
export const selectRange = (range: Range): Promise<void> => {
  Object.assign(state.stats, { range, history: null });
  return guard(loadStats).then(() => undefined);
};

// ---- dialogs

export const closeDialog = (): void => {
  state.dialog = null;
  changed();
};

/** Ask the owner to type yes; `apply` runs only after that. */
export function askYes(ack: Ack, apply: () => unknown): void {
  state.dialog = { kind: 'confirm', title: ack.title, body: ack.body, confirm: 'Confirm', danger: false, typed: '', run: apply };
  changed();
}
export function askConfirm(title: string, body: string[], confirm: string, run: () => unknown): void {
  state.dialog = { kind: 'confirm', title, body, confirm, danger: true, typed: null, run };
  changed();
}
export const typedYes = (text: string | null): boolean => text !== null && text.trim().toLowerCase() === 'yes';

export function confirmDialog(): void {
  const d = state.dialog;
  if (d?.kind !== 'confirm' || (d.typed !== null && !typedYes(d.typed))) return;
  state.dialog = null;
  changed();
  void d.run();
}

// ---- changes (each one restarts forwarding on the phone, as the controller reports)

async function mutate(method: string, path: string, body: unknown, ok: string | ((result: MutationResult) => string)): Promise<MutationResult | undefined> {
  const result = await guard(async () => {
    const res = (await request<MutationResult>(method, path, body)).data;
    await reload();
    return res;
  });
  if (result) say('good', typeof ok === 'string' ? ok : ok(result));
  return result;
}

export const startAll = (): Promise<unknown> => mutate('POST', '/services/start-all', {}, 'Forwarding started for all enabled services.');
export const stopAll = (): Promise<unknown> => mutate('POST', '/services/stop-all', {}, 'All forwarding stopped.');

export async function setService(id: string, patch: { enabled?: boolean; port?: string; wildcard?: boolean }): Promise<void> {
  const svc = state.config?.services.find((s) => s.id === id);
  if (!svc || !state.config) return;
  if (patch.port !== undefined) {
    const problem = servicePortProblem(state.config, id, patch.port);
    if (problem) return say('bad', problem);
  }
  const body: Record<string, unknown> = { enabled: patch.enabled ?? svc.enabled };
  if (patch.port !== undefined) body.port = Number(patch.port);
  if (patch.wildcard) body.wildcard_udp_bind_accepted = true;
  const what = patch.enabled === false ? 'switched off' : patch.port !== undefined ? 'port saved' : 'switched on';
  await mutate('PUT', `/services/${id}`, body, (r) => {
    const notes = [`${serviceInfo(id).label} ${what}.`, ...generatedNotes(r)];
    if (patch.enabled && !state.status?.controller.desired_running) notes.push('Forwarding is stopped: start it from the Status tab.');
    return notes.join(' ');
  });
}

/** What a change created or re-issued, for the owner to act on (clients must export again). */
function generatedNotes(r: MutationResult): string[] {
  const notes: string[] = [];
  if (r.https_certificate_generated) notes.push('A new HTTPS certificate was created: export the HTTPS client profiles again.');
  if (r.openvpn_pki_generated) notes.push('OpenVPN certificates were created.');
  if (r.reissue_required?.length) notes.push(`Export again: ${r.reissue_required.join(', ')}.`);
  return notes;
}

export function enableService(id: string): void {
  const svc = state.config?.services.find((s) => s.id === id);
  if (id === 'wireguard' && !svc?.wildcard_udp_bind_accepted) {
    askYes(ACK.wildcard, () => setService(id, { enabled: true, wildcard: true }));
    return;
  }
  void setService(id, { enabled: true });
}
export function openTransport(id: TransportId | null): void {
  state.openTransport = id;
  state.formError = '';
  state.forms = formsFrom(state.config);
  changed();
}

export async function saveTransport(id: TransportId): Promise<void> {
  const f = state.forms;
  const stored = !!state.cloudflare.find((c) => c.id === id)?.token_stored;
  const problem = id === 'private' ? privateProblem(f.private, stored) : id === 'public-wss' ? publicProblem(f.publicWss, stored) : directProblem(f.direct);
  state.formError = problem;
  if (problem) return changed();
  const body = id === 'private' ? privateBody(f.private) : id === 'public-wss' ? publicBody(f.publicWss) : directBody(f.direct);
  const result = await mutate('PUT', `/transports/${id}`, body, (r) =>
    [r.relay_key_created ? 'Transport saved. The phone created its relay key: run cloudy direct snippet on the phone to get the VPS peer and forwarding rules.' : 'Transport saved and applied.', ...generatedNotes(r)].join(' '),
  );
  if (result) state.openTransport = null;
}

export function disableTransport(id: TransportId): void {
  askConfirm('Turn this transport off?', ['Services stay configured, but this entry path stops working. Changing a transport interrupts all managed forwarding sessions.'], 'Turn off', async () => {
    await mutate('DELETE', `/transports/${id}`, undefined, 'Transport turned off.');
  });
}

export async function addClient(): Promise<void> {
  const { name, service } = state.newClient;
  if (!validClientName(name)) return say('bad', 'A client name has 1 to 13 characters: a-z, 0-9 and -, starting with a letter.');
  const result = await mutate('POST', '/clients', { name, service, endpoint: '' }, (r) => `Client ${name} added.${r.reissue_required?.length ? ` Export again: ${r.reissue_required.join(', ')}.` : ''}`);
  if (result) state.newClient.name = '';
}

export function askClient(op: 'export' | 'revoke', client: ClientRow): void {
  state.dialog = { kind: 'client', op, client, transport: client.transports.length === 1 ? (client.transports[0] ?? '') : '', format: '', password: '', error: '' };
  changed();
}

export async function runClient(): Promise<void> {
  const d = state.dialog;
  if (d?.kind !== 'client') return;
  const { op, client, password, transport } = d;
  d.password = '';
  d.error = '';
  const missing = !password ? 'Enter the owner password.' : op === 'export' && client.transports.length > 1 && !transport ? 'Choose the transport the profile should use.' : '';
  if (missing) {
    d.error = missing;
    return changed();
  }
  state.busy++;
  changed();
  try {
    const params = new URLSearchParams();
    const native = op === 'export' && d.format === 'warp-native' && offersWarpProfile(client, transport);
    if (op === 'export' && transport) params.set('transport', transport);
    if (native) params.set('format', 'warp-native');
    const query = params.size ? `?${params}` : '';
    const res = await request('POST', `/clients/${encodeURIComponent(client.id)}/${op}${query}`, { password });
    if (op === 'export') {
      if (native) {
        const ext = client.service === 'wireguard' ? '.conf' : '.ovpn';
        if (res.data.extension !== ext || typeof res.data.profile !== 'string') throw new ApiError(422, 'client-profile-unavailable');
        let filename = `cloudy-${client.id}${ext}`;
        if (ext === '.conf') {
          let hash = 2166136261;
          for (const char of client.id) hash = Math.imul(hash ^ char.charCodeAt(0), 16777619);
          // wg-quick uses the basename as a Linux interface name (15 bytes maximum).
          filename = client.id.length <= 13 ? `c-${client.id}.conf`
            : `c-${client.id.slice(0, 5)}-${(hash >>> 0).toString(36)}.conf`;
        }
        net.save(filename, res.data.profile);
      } else {
        net.save(`cloudy-client-${client.id}.json`, JSON.stringify(res.data, null, 2));
      }
      say('good', 'Client profile downloaded. Keep the file private.');
    } else {
      await reload();
      const observed = state.status?.controller.observed;
      const forwarding = observed === 'running' ? 'Forwarding is running.' : observed === 'stopped' ? 'Forwarding is stopped.' : 'See the Status tab for forwarding state.';
      say('good', `Client revoked. ${forwarding}`);
    }
    state.dialog = null;
  } catch (error) {
    if (error instanceof ApiError && (error.code === 'authentication-required' || error.code === 'csrf-denied')) signedOut();
    else d.error = describeError(error);
  } finally {
    state.busy--;
    changed();
  }
}

export async function checkEgress(): Promise<void> {
  const done = await guard(() => request('POST', '/egress-check', {}).then(() => reload()).then(() => true));
  if (done) say('good', 'Egress check finished. This is local evidence only.');
}

export async function applyRawConfig(): Promise<void> {
  let doc: unknown;
  try {
    doc = JSON.parse(state.debug.config);
  } catch {
    return say('bad', 'The text is not valid JSON.');
  }
  const done = await guard(async () => {
    await request('POST', '/config/validate', doc);
    await request('PUT', '/config', doc, { 'If-Match': state.debug.etag });
    await reload();
    return true;
  });
  if (done) say('good', 'Configuration applied. Forwarding sessions were interrupted.');
}
