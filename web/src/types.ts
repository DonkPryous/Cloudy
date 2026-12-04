// The shapes of the owner API (internal/localapi) that the panel reads. Fields the panel never uses are omitted.

export type TransportId = 'private' | 'public-wss' | 'direct';

export interface ServiceCfg {
  id: string;
  enabled: boolean;
  port: number;
  users?: { id: string }[];
  peers?: { id?: string }[];
  wildcard_udp_bind_accepted?: boolean;
}
export interface Tunnel {
  enabled: boolean;
  token_ref?: string;
  policy_verified: boolean;
}
export interface Relay {
  endpoint?: string;
  server_public_key?: string;
  address?: string;
  persistent_keepalive?: number;
  mtu?: number;
}
export interface DirectCfg {
  enabled: boolean;
  variant?: 'lan' | 'vps-relay';
  listen?: string;
  advertise?: string;
  public_ports?: Record<string, number>;
  services?: string[];
  exposure_accepted?: boolean;
  cleartext_accepted?: boolean;
  relay?: Relay;
}
export interface Config {
  version: number;
  services: ServiceCfg[];
  transports: {
    private?: Tunnel & { virtual_ip?: string };
    public_wss?: Tunnel & { hostname?: string; carrier_port?: number; inner?: 'tls' | 'http'; insecure_accepted?: boolean };
    direct?: DirectCfg;
  };
}

export interface ConfigError {
  code: string;
  message: string;
}
export interface Snapshot {
  desired_running: boolean;
  observed: string;
  last_error?: string;
  config_error?: ConfigError;
  events?: { at: string; code: string }[];
  engine_uptime_seconds: number | null;
}
export interface Egress {
  observed_at: string;
  address_family: string;
  comparison_to_previous: string;
  source: string;
  age_seconds: number;
  stale: boolean;
  stale_reason?: string;
}
export interface Status {
  controller: Snapshot;
  controller_uptime_seconds: number;
  controller_failures_recent: number;
  transport: { label: string; state: string; reason: string; endpoint: string };
  last_verified_egress: Egress | null;
  egress_check: { state: string; reason_code?: string; next_allowed_in_seconds?: number };
  egress_reason: string;
  config_error: ConfigError | null;
}
export interface Sample {
  service_id: string;
  upload_bytes: string | null;
  download_bytes: string | null;
  upload_bytes_per_second: number | null;
  download_bytes_per_second: number | null;
  active_connections: number | null;
  connections_unavailable_reason?: string;
  complete: boolean;
  stale: boolean;
  unavailable_reason?: string;
}
export interface Instance {
  id: string;
  kind: 'service' | 'transport';
  label: string;
  enabled: boolean;
  state: string;
}
export interface CloudflareItem {
  id: string;
  needs_cloudflare: boolean;
  enabled: boolean;
  token_stored?: boolean;
  policy_verified?: boolean;
  account_hint?: string;
  tunnel_hint?: string;
}
export interface ClientRow {
  id: string;
  service: string;
  transports: string[];
}
export interface PanelInfo {
  tls: boolean;
  debug: boolean;
  version: string;
  server_cert_sha256?: string;
  ca_sha256?: string;
}

export type Figure = number | null;
export interface Summary {
  instance: string;
  since: Figure;
  uptime_30d: Figure;
  avg_bps_up_30d: Figure;
  avg_bps_down_30d: Figure;
  current_bps_up: Figure;
  current_bps_down: Figure;
  traffic_30d_up: Figure;
  traffic_30d_down: Figure;
  traffic_total_up: Figure;
  traffic_total_down: Figure;
  unavailable: Record<string, string>;
}
export interface Point {
  t: number;
  up_bytes: number;
  down_bytes: number;
  up_fraction: number | null;
}
export interface History {
  instance: string;
  resolution_seconds: number;
  points: Point[];
  unavailable_reason?: string;
}
export type Range = '24h' | '7d' | '30d';

/** What the panel keeps of the last successful mutation response. */
export interface MutationResult {
  relay_key_created?: boolean;
  https_certificate_generated?: boolean;
  openvpn_pki_generated?: boolean;
  reissue_required?: string[];
}
