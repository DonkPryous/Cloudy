// A fake controller for the tests: a router behind net.fetch that records every request.

import { net } from '../api';
import { boot, resetState, signIn, state } from '../state';
import type { Config } from '../types';

export interface Call {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: unknown;
}
export type Reply = { status?: number; body?: unknown; headers?: Record<string, string> };
type Route = Reply | ((call: Call) => Reply);

export const config = (): Config => ({
  version: 2,
  services: [
    { id: 'http', enabled: false, port: 18080 },
    { id: 'https', enabled: true, port: 18443, users: [{ id: 'alice' }] },
    { id: 'socks', enabled: false, port: 11080 },
    { id: 'wireguard', enabled: false, port: 51821 },
    { id: 'openvpn-udp', enabled: false, port: 11194 },
    { id: 'openvpn-tcp', enabled: false, port: 11195 },
  ],
  transports: { private: { enabled: true, virtual_ip: '172.30.255.254', policy_verified: true, token_ref: 'cf-private-token' } },
});

export const status = () => ({
  controller: { desired_running: true, observed: 'running', engine_uptime_seconds: 65, events: [{ at: '2026-12-02T10:00:00Z', code: 'engine-started' }] },
  controller_uptime_seconds: 120,
  controller_failures_recent: 0,
  transport: { label: 'Cloudflare private routing', state: 'unverified', reason: 'Engine is running. Connector connectivity has not been verified.', endpoint: '172.30.255.254' },
  last_verified_egress: null,
  egress_check: { state: 'never' },
  egress_reason: 'No owner-triggered egress check has succeeded since the controller started.',
  config_error: null,
});

const nullSummary = (reason: string) => ({
  since: null,
  uptime_30d: null,
  avg_bps_up_30d: null,
  avg_bps_down_30d: null,
  current_bps_up: null,
  current_bps_down: null,
  traffic_30d_up: null,
  traffic_30d_down: null,
  traffic_total_up: null,
  traffic_total_down: null,
  unavailable: Object.fromEntries(['uptime_30d', 'avg_bps_up_30d', 'avg_bps_down_30d', 'current_bps_up', 'current_bps_down', 'traffic_30d_up', 'traffic_30d_down', 'traffic_total_up', 'traffic_total_down'].map((k) => [k, k === 'uptime_30d' ? 'transport-state-not-observed' : reason])),
});

export function routes(): Record<string, Route> {
  const c = config();
  return {
    'POST /session': { body: { csrf_token: 'csrf-1' } },
    'GET /panel': { body: { tls: false, debug: false, version: '0.3.4' } },
    'GET /status': { body: status() },
    'GET /metrics': { body: { samples: [{ service_id: 'https', upload_bytes: '2048', download_bytes: '9007199254740993', upload_bytes_per_second: 1024, download_bytes_per_second: 2048, active_connections: null, complete: true, stale: false }] } },
    'GET /services': { body: { services: c.services, runtime: {} } },
    'GET /config': { body: { version: 2, services: c.services, transports: c.transports }, headers: { ETag: '"7"' } },
    'GET /instances': {
      body: {
        instances: [
          { id: 'https', kind: 'service', label: 'HTTPS proxy (TLS to proxy)', enabled: true, state: 'running' },
          { id: 'private', kind: 'transport', label: 'Cloudflare private routing', enabled: true, state: 'unverified' },
        ],
      },
    },
    'GET /clients': { body: { clients: [{ id: 'alice', service: 'https', transports: ['private'] }] } },
    'GET /cloudflare': {
      body: {
        transports: [
          { id: 'private', needs_cloudflare: true, enabled: true, token_stored: true, policy_verified: true },
          { id: 'public-wss', needs_cloudflare: true, enabled: false },
          { id: 'direct', needs_cloudflare: false, enabled: false },
        ],
      },
    },
    'GET /metrics/summary': (call) => ({ body: { instance: call.path.split('instance=')[1], ...nullSummary('transport-counters-unavailable') } }),
    'GET /metrics/history': { body: { instance: 'private', resolution_seconds: 3600, points: [], unavailable_reason: 'transport-counters-unavailable' } },
  };
}

/** Installs a fake controller; returns the recorded calls and the route table to override. */
export function install(overrides: Record<string, Route> = {}) {
  const table = { ...routes(), ...overrides };
  const calls: Call[] = [];
  const saved: { name: string; text: string }[] = [];
  let n = 0;
  net.uuid = () => `key-${String(++n).padStart(14, '0')}`;
  net.save = (name, text) => void saved.push({ name, text });
  net.fetch = async (url, init) => {
    const [path = ''] = url.replace('/api/v1', '').split('?');
    const call: Call = { method: init.method ?? 'GET', path: url.replace('/api/v1', ''), headers: (init.headers ?? {}) as Record<string, string>, body: init.body ? JSON.parse(String(init.body)) : undefined };
    calls.push(call);
    const key = `${call.method} ${path}`;
    const route = table[key];
    if (!route) return new Response(JSON.stringify({ code: 'not-found' }), { status: 404 });
    const reply = typeof route === 'function' ? route(call) : route;
    return new Response(JSON.stringify(reply.body ?? {}), { status: reply.status ?? 200, headers: reply.headers });
  };
  resetState();
  return { calls, saved, table };
}

/** The panel as the owner sees it: a fresh page, signed in with the password (a reload would lose the session secret). */
export async function signedIn(): Promise<void> {
  boot();
  state.login.password = 'owner-fixture-password';
  await signIn();
}

/** The changes a test made, not the sign-in that every test starts with. */
export const mutations = (calls: Call[]): Call[] => calls.filter((c) => c.method !== 'GET' && !(c.method === 'POST' && c.path === '/session'));
