import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cell, directBody, directProblem, formsFrom, live, matrix, needs, needsAction, privateProblem, publicBody, publicProblem, servicePortProblem } from '../model';
import type { MatrixContext } from '../model';
import type { CloudflareItem, Config } from '../types';
import { config } from './fixtures';

const cloudflare = (over: Partial<CloudflareItem>[] = []): CloudflareItem[] =>
  (['private', 'public-wss', 'direct'] as const).map((id, i) => ({ id, needs_cloudflare: id !== 'direct', enabled: false, ...over[i] }));
const ctx = (cfg: Config, cf: CloudflareItem[] = cloudflare(), running = true): MatrixContext => ({ config: cfg, cloudflare: cf, running });

test('private carries every service and says why a switched-off service is not active', () => {
  const c = ctx(config());
  assert.equal(cell(c, 'https', 'private').state, 'Active');
  assert.match(cell(c, 'https', 'private').why, /172\.30\.255\.254:18443/);
  const off = cell(c, 'http', 'private');
  assert.equal(off.state, 'Service off');
  assert.match(off.why, /Services tab/);
  assert.equal(cell(ctx(config(), cloudflare(), false), 'https', 'private').state, 'Ready');
});

test('a transport without a Cloudflare token says it needs Cloudflare; with a token it asks for the policy', () => {
  const cfg = config();
  cfg.transports = {};
  assert.match(cell(ctx(cfg), 'https', 'private').why, /Needs Cloudflare: add the tunnel connector token/);
  const stored = cloudflare([{ token_stored: true, policy_verified: false }]);
  assert.match(cell(ctx(cfg, stored), 'https', 'private').why, /access policy was verified/);
  const ready = cloudflare([{ token_stored: true, policy_verified: true }]);
  assert.match(cell(ctx(cfg, ready), 'https', 'private').why, /switched off/);
});

test('public-wss carries HTTPS only', () => {
  const cfg = config();
  cfg.transports.public_wss = { enabled: true, hostname: 'cloudy.example.com', policy_verified: true };
  assert.equal(cell(ctx(cfg), 'socks', 'public-wss').state, 'Not offered');
  assert.match(cell(ctx(cfg), 'socks', 'public-wss').why, /carries HTTPS only/);
  assert.match(cell(ctx(cfg), 'https', 'public-wss').why, /https:\/\/cloudy\.example\.com/);
});

test('public-wss in the plain inner mode carries only HTTP and every cell says it is not secure', () => {
  const cfg = config();
  cfg.transports.public_wss = { enabled: true, hostname: 'cloudy.example.com', policy_verified: true, inner: 'http', insecure_accepted: true };
  assert.equal(cell(ctx(cfg), 'https', 'public-wss').state, 'Not offered');
  assert.match(cell(ctx(cfg), 'https', 'public-wss').why, /plain HTTP proxy/);
  assert.equal(cell(ctx(cfg), 'http', 'public-wss').state, 'Service off', 'a switched-off service is not labelled active');
  cfg.services.find((s) => s.id === 'http')!.enabled = true;
  const http = cell(ctx(cfg), 'http', 'public-wss');
  assert.equal(http.state, 'Active (not secure)');
  assert.equal(http.tone, 'warn');
  assert.match(http.why, /wss:\/\/cloudy\.example\.com:443\/ws/);
  assert.match(http.why, /Cloudflare terminates the outer TLS/);
  assert.equal(cell(ctx(cfg, cloudflare(), false), 'http', 'public-wss').state, 'Ready (not secure)');
  const f = formsFrom(cfg).publicWss;
  assert.equal(f.inner, 'http');
  assert.equal(f.insecure, true);
  assert.deepEqual(publicBody({ ...f, token: 't' }), { token: 't', hostname: 'cloudy.example.com', carrier_port: 18081, policy_verified: true, inner: 'http', insecure_accepted: true });
  assert.match(publicProblem({ ...f, token: 't', insecure: false }, false), /plain HTTP proxy statement/);
  assert.equal('inner' in publicBody({ ...f, inner: 'tls' }), false, 'the TLS mode sends no inner field');
});

test('direct: http needs the cleartext acknowledgement, and each variant lists what the owner must do', () => {
  const cfg = config();
  cfg.transports.direct = { enabled: true, variant: 'lan', listen: '192.168.1.20', advertise: 'home.example.com', exposure_accepted: true, services: ['https', 'wireguard'] };
  assert.match(cell(ctx(cfg), 'http', 'direct').why, /needs the cleartext acknowledgement/);
  const lan = cell(ctx(cfg), 'https', 'direct');
  assert.match(lan.needs ?? '', /Router: forward TCP 18443 to 192\.168\.1\.20:18443/);
  cfg.transports.direct = { ...cfg.transports.direct, variant: 'vps-relay', listen: undefined, relay: { endpoint: 'vps.example.com:51820' }, public_ports: { https: 443 } };
  assert.match(cell(ctx(cfg), 'https', 'direct').needs ?? '', /VPS: forward TCP 443 into the tunnel/);
  cfg.transports.direct = { ...cfg.transports.direct, services: ['https', 'http'] };
  assert.equal(cell(ctx(cfg), 'http', 'direct').state, 'Blocked');
});

test('the matrix has one row per service and one cell per transport', () => {
  const rows = matrix(ctx(config()));
  assert.equal(rows.length, 6);
  assert.ok(rows.every((r) => r.cells.length === 3));
});

test('only blocked cells and cells of a switched-off service need action', () => {
  const rows = matrix(ctx(config()));
  const socks = rows.find((r) => r.service.id === 'socks')?.cells ?? [];
  assert.ok(socks.some(needsAction), 'socks is off, so its cells ask for action');
  assert.equal(needsAction({ transport: 'direct', tone: 'mute', state: 'Off', why: '' }), false);
  assert.equal(needsAction({ transport: 'direct', tone: 'bad', state: 'Blocked', why: '' }), true);
});

test('needs lists Cloudflare token and policy first, and what direct needs outside Cloudy', () => {
  const cfg = config();
  assert.deepEqual(needs(ctx(cfg, cloudflare([{ token_stored: true, policy_verified: false }])), 'private').slice(0, 2).map((n) => n.ok), [true, false]);
  assert.match(needs(ctx(cfg), 'direct').map((n) => n.text).join(' '), /Router port forwards/);
});

test('forms start from the stored configuration and never contain a token', () => {
  const f = formsFrom(config());
  assert.equal(f.private.token, '');
  assert.equal(f.private.virtualIp, '172.30.255.254');
  assert.equal(f.private.policy, true);
  assert.deepEqual(f.direct.services, ['https', 'openvpn-udp', 'openvpn-tcp', 'wireguard']);
  assert.equal(formsFrom(null).publicWss.carrierPort, '18081');
});

test('validation explains what is missing before anything is sent', () => {
  const f = formsFrom(null);
  assert.match(privateProblem(f.private, false), /connector token/);
  assert.match(privateProblem({ ...f.private, token: 't' }, false), /Confirm that you verified/);
  assert.equal(privateProblem({ ...f.private, token: 't', policy: true }, false), '');
  assert.equal(privateProblem({ ...f.private, policy: true }, true), '');
  assert.match(privateProblem({ ...f.private, token: 't', virtualIp: '8.8.8.8' }, false), /private IPv4/);
  assert.match(publicProblem({ ...f.publicWss, token: 't', hostname: 'nodots' }, false), /public hostname/);
  assert.match(directProblem(f.direct), /host name or IP/);
  const lan = { ...f.direct, advertise: 'home.example.com', listen: '0.0.0.0' };
  assert.match(directProblem(lan), /LAN address/);
  assert.match(directProblem({ ...lan, listen: '192.168.1.20' }), /exposure/);
  assert.equal(directProblem({ ...lan, listen: '192.168.1.20', exposure: true }), '');
  assert.match(directProblem({ ...lan, listen: '192.168.1.20', exposure: true, services: ['https', 'http'] }), /cleartext/);
});

test('request bodies hold only what the variant needs and set acknowledgements only when given', () => {
  const f = formsFrom(null).direct;
  const lan = directBody({ ...f, advertise: 'h.example.com', listen: '192.168.1.20', exposure: true, ports: { https: '8443', wireguard: '' } });
  assert.deepEqual(lan, { enabled: true, variant: 'lan', advertise: 'h.example.com', services: ['https', 'wireguard', 'openvpn-udp', 'openvpn-tcp'], exposure_accepted: true, public_ports: { https: 8443 }, listen: '192.168.1.20' });
  const vps = directBody({ ...f, variant: 'vps-relay', advertise: 'h.example.com', exposure: true, services: ['http'], cleartext: true, relayEndpoint: 'vps:51820', relayKey: 'k', relayAddress: '10.99.0.2/24', keepalive: '25' });
  assert.equal(vps.cleartext_accepted, true);
  assert.equal(vps.listen, undefined);
  assert.deepEqual(vps.relay, { endpoint: 'vps:51820', server_public_key: 'k', address: '10.99.0.2/24', persistent_keepalive: 25 });
});

test('a new service port is checked against the other services and the reserved range', () => {
  const cfg = config();
  assert.match(servicePortProblem(cfg, 'http', '80'), /1024/);
  assert.match(servicePortProblem(cfg, 'http', '18890'), /reserved/);
  assert.match(servicePortProblem(cfg, 'http', '18443'), /already uses/);
  assert.equal(servicePortProblem(cfg, 'http', '18444'), '');
});

test('live figures say why they are missing instead of reporting zero', () => {
  assert.equal(live(undefined).reason, 'no-samples');
  const sample = { service_id: 'https', upload_bytes: '1', download_bytes: '1', upload_bytes_per_second: 5, download_bytes_per_second: 6, active_connections: null, complete: true, stale: true };
  assert.equal(live(sample).up, null);
  assert.equal(live(sample).reason, 'sample-expired');
  assert.equal(live({ ...sample, stale: false }).up, 5);
  assert.equal(live({ ...sample, stale: false, complete: false }).reason, 'measuring-rates');
});
