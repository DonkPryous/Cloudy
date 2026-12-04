// Pure panel logic with no DOM: the catalogue of services and transports, the service x transport
// matrix (state and the reason for it), what each transport needs, and the forms with their
// validation and request bodies. Everything here is unit tested.

import type { CloudflareItem, Config, DirectCfg, Sample, ServiceCfg, TransportId } from './types';

export interface ServiceInfo {
  id: string;
  label: string;
  about: string;
  port: number;
  network: 'tcp' | 'udp';
  /** Sends proxy credentials unencrypted. */
  cleartext?: boolean;
}
export const SERVICES: ServiceInfo[] = [
  { id: 'http', label: 'HTTP proxy', about: 'A plain HTTP proxy. Its username and password travel unencrypted. Public WSS carries it only in its insecure plain mode.', port: 18080, network: 'tcp', cleartext: true },
  { id: 'https', label: 'HTTPS proxy', about: 'A proxy reached over TLS. The service the public WSS path carries by default.', port: 18443, network: 'tcp' },
  { id: 'socks', label: 'SOCKS5 proxy', about: 'A SOCKS5 proxy over TCP. Its username and password travel unencrypted.', port: 11080, network: 'tcp', cleartext: true },
  { id: 'wireguard', label: 'WireGuard VPN', about: 'A WireGuard VPN over UDP. Its port is bound on every phone network, which you confirm when you switch it on.', port: 51821, network: 'udp' },
  { id: 'openvpn-udp', label: 'OpenVPN over UDP', about: 'An OpenVPN server over UDP with certificates and a per-client password.', port: 11194, network: 'udp' },
  { id: 'openvpn-tcp', label: 'OpenVPN over TCP', about: 'An OpenVPN server over TCP with certificates and a per-client password.', port: 11195, network: 'tcp' },
];
export const serviceInfo = (id: string): ServiceInfo => SERVICES.find((s) => s.id === id) ?? { id, label: id, about: '', port: 0, network: 'tcp' };

export const TRANSPORTS: { id: TransportId; label: string }[] = [
  { id: 'private', label: 'Private' },
  { id: 'public-wss', label: 'Public WSS' },
  { id: 'direct', label: 'Direct' },
];
export const transportLabel = (id: TransportId): string => TRANSPORTS.find((t) => t.id === id)?.label ?? id;
export const DEFAULT_VIRTUAL_IP = '172.30.255.254';
export const DEFAULT_CARRIER_PORT = 18081;
/** What direct offers while its service list is empty (the credential-encrypting services). */
export const DIRECT_DEFAULT_SERVICES = ['https', 'openvpn-udp', 'openvpn-tcp', 'wireguard'];

export const cloudflareHelp = 'Cloudy has no Cloudflare login. In the Cloudflare dashboard open Networks > Tunnels, choose your tunnel and copy its connector token.';

export const serviceOf = (cfg: Config, id: string): ServiceCfg | undefined => cfg.services.find((s) => s.id === id);
export const directExposes = (d: DirectCfg | undefined): string[] => (d?.services && d.services.length > 0 ? d.services : DIRECT_DEFAULT_SERVICES);
export const directPort = (d: DirectCfg | undefined, svc: ServiceCfg): number => d?.public_ports?.[svc.id] || svc.port;
export const carrierPort = (cfg: Config): number => cfg.transports.public_wss?.carrier_port || DEFAULT_CARRIER_PORT;
/** The one service public-wss carries: https, or http in the insecure inner http mode. */
export const publicService = (cfg: Config): string => (cfg.transports.public_wss?.inner === 'http' ? 'http' : 'https');
export const PLAIN_WSS_WHY = 'Not secure: Cloudflare terminates the outer TLS and can read the proxy credentials, the CONNECT targets and any traffic that is not itself TLS.';

export type Tone = 'good' | 'info' | 'warn' | 'bad' | 'mute';
export interface Cell {
  transport: TransportId;
  tone: Tone;
  state: string;
  why: string;
  /** What the owner still has to do outside Cloudy for this path (router forward, VPS rule). */
  needs?: string;
}
export interface MatrixContext {
  config: Config;
  cloudflare: CloudflareItem[];
  running: boolean;
}

/** Why a transport is off. */
export function whyOff(ctx: MatrixContext, id: TransportId): string {
  if (id === 'direct') return 'Direct is not set up (router/LAN or your own VPS).';
  const item = ctx.cloudflare.find((c) => c.id === id);
  if (!item?.token_stored) return 'Needs Cloudflare: add the tunnel connector token (Cloudflare dashboard > Networks > Tunnels).';
  if (!item.policy_verified) return 'Needs your confirmation that the Cloudflare access policy was verified.';
  return 'The transport is switched off.';
}

/** State of one service on one transport, with the reason. */
export function cell(ctx: MatrixContext, id: string, transport: TransportId): Cell {
  const svc = serviceOf(ctx.config, id);
  const info = serviceInfo(id);
  const t = ctx.config.transports;
  const reachable = (where: string, needs?: string): Cell => {
    if (!svc?.enabled) return { transport, tone: 'warn', state: 'Service off', why: `Switch ${info.label} on in the Services tab to use it ${where}.`, needs };
    if (!ctx.running) return { transport, tone: 'info', state: 'Ready', why: `Configured ${where}. Start forwarding to use it.`, needs };
    return { transport, tone: 'good', state: 'Active', why: `Reachable ${where}.`, needs };
  };
  const off = (why: string): Cell => ({ transport, tone: 'mute', state: 'Off', why });
  const port = svc?.port ?? info.port;
  switch (transport) {
    case 'private':
      return t.private?.enabled ? reachable(`through WARP at ${t.private.virtual_ip}:${port}`) : off(whyOff(ctx, 'private'));
    case 'public-wss': {
      const carried = publicService(ctx.config);
      if (id !== carried) return { transport, tone: 'mute', state: 'Not offered', why: carried === 'http' ? 'public-wss carries only the plain HTTP proxy (insecure inner mode).' : 'public-wss carries HTTPS only.' };
      if (!t.public_wss?.enabled) return off(whyOff(ctx, 'public-wss'));
      if (carried === 'https') return reachable(`at https://${t.public_wss.hostname} (port 443)`);
      const c = reachable(`at wss://${t.public_wss.hostname}:443/ws as a plain HTTP proxy`);
      return svc?.enabled ? { ...c, tone: 'warn', state: `${c.state} (not secure)`, why: `${c.why} ${PLAIN_WSS_WHY}` } : c;
    }
    default: {
      const d = t.direct;
      if (!d?.enabled) return off(whyOff(ctx, 'direct'));
      if (!directExposes(d).includes(id)) {
        return {
          transport,
          tone: 'mute',
          state: 'Not offered',
          why: info.cleartext ? `${info.label} on direct needs the cleartext acknowledgement (its credentials travel unencrypted); add it in the direct settings.` : `Add ${info.label} to the services offered on direct.`,
        };
      }
      if (info.cleartext && !d.cleartext_accepted) return { transport, tone: 'bad', state: 'Blocked', why: `${info.label} on direct needs the cleartext acknowledgement.` };
      const pub = directPort(d, svc ?? { id, enabled: false, port: info.port });
      const needs = d.variant === 'vps-relay' ? `VPS: forward ${info.network.toUpperCase()} ${pub} into the tunnel (run cloudy direct snippet).` : `Router: forward ${info.network.toUpperCase()} ${pub} to ${d.listen}:${port}.`;
      return reachable(`at ${d.advertise}:${pub}`, needs);
    }
  }
}

/** A cell needs the owner's attention when it is blocked or the service behind it is off. */
export const needsAction = (c: Cell): boolean => c.tone === 'warn' || c.tone === 'bad';

export const matrix = (ctx: MatrixContext): { service: ServiceInfo; cells: Cell[] }[] =>
  SERVICES.map((service) => ({ service, cells: TRANSPORTS.map((t) => cell(ctx, service.id, t.id)) }));

export interface Need {
  ok: boolean;
  text: string;
}
/** What a transport needs before it can carry traffic, each with whether it is met. */
export function needs(ctx: MatrixContext, id: TransportId): Need[] {
  const t = ctx.config.transports;
  const item = ctx.cloudflare.find((c) => c.id === id);
  const cf: Need[] = [
    { ok: !!item?.token_stored, text: 'Cloudflare connector token stored on the phone' },
    { ok: !!item?.policy_verified, text: 'Cloudflare access policy confirmed' },
  ];
  if (id === 'private') return [...cf, { ok: !!t.private?.virtual_ip, text: 'WARP clients enrolled in your Cloudflare One account' }];
  if (id === 'public-wss') {
    const host = t.public_wss?.hostname;
    return [...cf, { ok: !!host, text: host ? `Public hostname ${host} points at http://127.0.0.1:${carrierPort(ctx.config)}` : 'A public hostname on your Cloudflare domain' }];
  }
  const d = t.direct;
  const list: Need[] = [{ ok: !!d?.exposure_accepted, text: 'Exposure outside Cloudflare confirmed' }];
  if (d?.variant === 'vps-relay') return [...list, { ok: !!d.relay?.endpoint, text: 'Your VPS WireGuard server (endpoint and public key)' }, { ok: false, text: 'VPS peer and forwarding rules: run cloudy direct snippet on the phone' }];
  return [...list, { ok: !!d?.listen, text: 'A phone LAN address to listen on' }, { ok: false, text: 'Router port forwards to that address (listed in the matrix)' }];
}

// ---- forms

export interface PrivateForm {
  token: string;
  virtualIp: string;
  policy: boolean;
}
export interface PublicForm {
  token: string;
  hostname: string;
  carrierPort: string;
  policy: boolean;
  inner: 'tls' | 'http';
  insecure: boolean;
}
export interface DirectForm {
  variant: 'lan' | 'vps-relay';
  listen: string;
  advertise: string;
  services: string[];
  ports: Record<string, string>;
  exposure: boolean;
  cleartext: boolean;
  relayEndpoint: string;
  relayKey: string;
  relayAddress: string;
  keepalive: string;
  mtu: string;
}
export interface Forms {
  private: PrivateForm;
  publicWss: PublicForm;
  direct: DirectForm;
}

/** Form drafts start from the stored configuration. A token is never read back: it stays empty. */
export function formsFrom(cfg: Config | null): Forms {
  const t = cfg?.transports ?? {};
  const d = t.direct;
  const ports: Record<string, string> = {};
  for (const [id, port] of Object.entries(d?.public_ports ?? {})) ports[id] = String(port);
  return {
    private: { token: '', virtualIp: t.private?.virtual_ip || DEFAULT_VIRTUAL_IP, policy: !!t.private?.policy_verified },
    publicWss: { token: '', hostname: t.public_wss?.hostname ?? '', carrierPort: String(t.public_wss?.carrier_port || DEFAULT_CARRIER_PORT),
      policy: !!t.public_wss?.policy_verified,
      inner: t.public_wss?.inner === 'http' ? 'http' : 'tls',
      insecure: !!t.public_wss?.insecure_accepted,
    },
    direct: {
      variant: d?.variant ?? 'lan',
      listen: d?.listen ?? '',
      advertise: d?.advertise ?? '',
      services: [...directExposes(d)],
      ports,
      exposure: !!d?.exposure_accepted,
      cleartext: !!d?.cleartext_accepted,
      relayEndpoint: d?.relay?.endpoint ?? '',
      relayKey: d?.relay?.server_public_key ?? '',
      relayAddress: d?.relay?.address ?? '',
      keepalive: d?.relay?.persistent_keepalive ? String(d.relay.persistent_keepalive) : '',
      mtu: d?.relay?.mtu ? String(d.relay.mtu) : '',
    },
  };
}

const isPort = (v: string): boolean => /^\d+$/.test(v.trim()) && Number(v.trim()) >= 1024 && Number(v.trim()) <= 65535;
const isHost = (v: string): boolean => /^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(v) && !v.includes('..');
export function privateIPv4(v: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(v);
  if (!m) return false;
  const [a = 0, b = 0, c = 0, d = 0] = m.slice(1).map(Number);
  return [a, b, c, d].every((n) => n <= 255) && (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
}
const isIPv4 = (v: string): boolean => /^(\d{1,3}\.){3}\d{1,3}$/.test(v) && v.split('.').every((n) => Number(n) <= 255);

export function privateProblem(f: PrivateForm, tokenStored: boolean): string {
  if (!f.token.trim() && !tokenStored) return 'Paste the tunnel connector token.';
  if (!privateIPv4(f.virtualIp.trim())) return 'The virtual IP must be a private IPv4 address such as 172.30.255.254.';
  return f.policy ? '' : 'Confirm that you verified the Cloudflare access policy.';
}
export function publicProblem(f: PublicForm, tokenStored: boolean): string {
  if (!f.token.trim() && !tokenStored) return 'Paste the tunnel connector token.';
  if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63}$/i.test(f.hostname.trim())) return 'Enter the public hostname, for example cloudy.example.com.';
  if (!isPort(f.carrierPort)) return 'The origin port must be a number from 1024 to 65535.';
  if (f.inner === 'http' && !f.insecure) return 'Confirm the plain HTTP proxy statement, or choose the TLS proxy.';
  return f.policy ? '' : 'Confirm that you verified the Cloudflare access policy.';
}
export function directProblem(f: DirectForm): string {
  if (!isHost(f.advertise.trim())) return 'Enter the host name or IP address clients will connect to.';
  if (f.services.length === 0) return 'Choose at least one service to offer on direct.';
  for (const id of f.services) {
    const p = f.ports[id]?.trim();
    if (p && !isPort(p)) return `The public port of ${serviceInfo(id).label} must be 1024 to 65535 (or empty to use the service port).`;
  }
  if (f.variant === 'lan') {
    if (!isIPv4(f.listen.trim()) || f.listen.trim() === '0.0.0.0' || f.listen.startsWith('127.')) return 'Enter the phone LAN address to listen on (one specific address, not 0.0.0.0).';
  } else {
    if (!/^[^:\s]+:\d{1,5}$/.test(f.relayEndpoint.trim())) return 'Enter the VPS WireGuard endpoint as host:port.';
    if (!/^[A-Za-z0-9+/]{43}=$/.test(f.relayKey.trim())) return 'Enter the VPS WireGuard public key (44 characters, base64).';
    if (!/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(f.relayAddress.trim())) return 'Enter the phone tunnel address with its prefix, for example 10.99.0.2/24.';
  }
  if (!f.exposure) return 'Confirm the exposure statement.';
  return f.services.some((id) => serviceInfo(id).cleartext) && !f.cleartext ? 'Confirm the cleartext statement for HTTP/SOCKS5, or remove them.' : '';
}

export const privateBody = (f: PrivateForm) => ({ token: f.token.trim(), virtual_ip: f.virtualIp.trim(), policy_verified: f.policy });
export const publicBody = (f: PublicForm) => ({
  token: f.token.trim(),
  hostname: f.hostname.trim().toLowerCase(),
  carrier_port: Number(f.carrierPort),
  policy_verified: f.policy,
  ...(f.inner === 'http' ? { inner: 'http', insecure_accepted: f.insecure } : {}),
});
export function directBody(f: DirectForm): Record<string, unknown> {
  const services = SERVICES.map((s) => s.id).filter((id) => f.services.includes(id));
  const public_ports: Record<string, number> = {};
  for (const id of services) if (f.ports[id]?.trim()) public_ports[id] = Number(f.ports[id]);
  const body: Record<string, unknown> = { enabled: true, variant: f.variant, advertise: f.advertise.trim(), services, exposure_accepted: f.exposure };
  if (Object.keys(public_ports).length > 0) body.public_ports = public_ports;
  if (services.some((id) => serviceInfo(id).cleartext)) body.cleartext_accepted = f.cleartext;
  if (f.variant === 'lan') body.listen = f.listen.trim();
  else {
    const relay: Record<string, unknown> = { endpoint: f.relayEndpoint.trim(), server_public_key: f.relayKey.trim(), address: f.relayAddress.trim() };
    if (f.keepalive.trim()) relay.persistent_keepalive = Number(f.keepalive);
    if (f.mtu.trim()) relay.mtu = Number(f.mtu);
    body.relay = relay;
  }
  return body;
}

/** Why a new port for a service cannot work, or ''. The controller checks again. */
export function servicePortProblem(cfg: Config, id: string, value: string): string {
  if (!isPort(value)) return 'The port must be a number from 1024 to 65535.';
  const port = Number(value);
  if (port >= 18888 && port <= 18899) return 'Ports 18888 to 18899 are reserved for the panel and the engine.';
  const net = serviceInfo(id).network;
  const clash = cfg.services.find((s) => s.id !== id && s.port === port && serviceInfo(s.id).network === net);
  if (clash) return `${serviceInfo(clash.id).label} already uses ${net.toUpperCase()} port ${port}.`;
  return net === 'tcp' && cfg.transports.public_wss?.enabled && carrierPort(cfg) === port ? 'That is the public-wss origin port.' : '';
}

export const validClientName = (v: string): boolean => /^[a-z][a-z0-9-]{0,12}$/.test(v);

// ---- live figures of one service (from /metrics samples)

export interface Live {
  up: number | null;
  down: number | null;
  /** Why up and down are null. */
  reason: string;
  connections: number | null;
  connectionsReason: string;
}
export function live(sample: Sample | undefined): Live {
  const none = (reason: string): Live => ({ up: null, down: null, reason, connections: null, connectionsReason: 'connection-source-unverifiable' });
  if (!sample) return none('no-samples');
  const connections = { connections: sample.active_connections, connectionsReason: sample.connections_unavailable_reason || 'connection-source-unverifiable' };
  if (sample.stale) return { ...none('sample-expired'), ...connections };
  const reason = sample.unavailable_reason || (sample.complete ? '' : 'measuring-rates');
  return { up: sample.upload_bytes_per_second, down: sample.download_bytes_per_second, reason, ...connections };
}
