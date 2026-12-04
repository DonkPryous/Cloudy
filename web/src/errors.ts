// Every machine code the API answers with, as a sentence the owner can act on.

export const ERROR_TEXT: Record<string, string> = {
  'wireguard-wildcard-udp-bind-unacknowledged':
    'WireGuard cannot be enabled yet: its UDP port is bound on every network interface of the phone (Wi-Fi, mobile, LAN), not only on loopback. Enable it from the Services tab and confirm that exposure.',
  'transport-missing': 'A service is enabled but no transport is. Turn on a transport in the Transports tab, or switch the service off.',
  'service-unreachable':
    'No enabled transport offers this service: public-wss carries one proxy (HTTPS, or HTTP in its insecure plain mode) and direct carries only the services chosen for it. Enable another transport or switch the service off.',
  'cloudflare-tunnel-shared': 'The private and public-wss transports use the same tunnel. Each needs its own tunnel and connector token.',
  'cloudflare-policy-unverified': 'Confirm that you verified the Cloudflare access policy before the transport is enabled.',
  'cloudflare-target-incomplete': 'The Cloudflare transport needs a valid connector token. Paste the token of the tunnel again.',
  'public-wss-insecure-unacknowledged': 'The plain HTTP proxy behind public WSS is not secure. Confirm that statement, or choose the TLS proxy.',
  'public-wss-inner-invalid': 'The inner protection of public WSS must be the TLS proxy or the plain HTTP proxy.',
  'direct-exposure-unacknowledged': 'Direct publishes services outside Cloudflare. Confirm the exposure statement to enable it.',
  'direct-cleartext-unacknowledged': 'HTTP and SOCKS5 send their proxy credentials unencrypted on direct. Confirm that, or remove them from direct.',
  'direct-target-incomplete':
    'The direct settings are incomplete: it needs an advertised host, a valid listen address (router/LAN) or relay details (VPS), and distinct public ports.',
  'client-required': 'This service has no client yet. Add a client in the Clients tab, then enable the service.',
  'required-secret-unavailable': 'An enabled service refers to a secret that is not stored on the phone. Re-run the setup on the phone.',
  'tailscale-removed': 'The saved configuration still enables the removed Tailscale option. Reset the configuration from the command line.',
  'invalid-configuration-json': 'The saved configuration is not valid, so forwarding is stopped. Run cloudy configure --reset on the phone to start from defaults (secrets are kept).',
  'stored-config-invalid': 'The saved configuration is invalid, so forwarding is stopped. Repair it from the command line.',
  'configuration-invalid': 'The configuration was refused. Nothing was changed.',
  'configuration-validation-failed': 'The configuration was not accepted. Nothing was changed.',
  'configuration-apply-failed': 'The configuration could not be applied. Nothing was changed.',
  'revision-conflict': 'The configuration changed since this page loaded. The page was refreshed; apply your change again.',
  'if-match-required': 'The configuration revision is missing. Reload the page and try again.',
  'connector-token-invalid': 'That is not a Cloudflare connector token. Copy the token of the tunnel from the Cloudflare dashboard (Networks > Tunnels).',
  'connector-token-required': 'A Cloudflare connector token is required.',
  'virtual-ip-invalid': 'The virtual IP must be a private IPv4 address such as 172.30.255.254.',
  'public-hostname-invalid': 'The hostname must be a DNS name such as cloudy.example.com.',
  'carrier-port-invalid': 'The origin port must be a number from 1024 to 65535: the port of http://127.0.0.1:PORT in the tunnel public hostname.',
  'port-invalid': 'The port must be a number from 1024 to 65535.',
  'service-not-found': 'Unknown service.',
  'transport-not-found': 'Unknown transport.',
  'invalid-request': 'The request was not understood. Reload the page and try again.',
  'private-store-unavailable': 'The phone secret store is not available, so nothing was changed.',
  'private-store-write-failed': 'The phone secret store could not be written, so nothing was changed.',
  'client-name-invalid': 'A client name has 1 to 13 characters: a-z, 0-9 and -, starting with a letter.',
  'client-name-in-use': 'That client name is already used.',
  'client-name-revoked': 'That client name was revoked; choose a new one.',
  'client-limit-reached': 'This service already has the maximum number of clients.',
  'client-not-found': 'That client does not exist (any more).',
  'client-profile-unavailable': 'No profile can be exported for this client right now.',
  'transport-required': 'Several transports offer this client. Choose one.',
  'transport-unavailable': 'That transport is not enabled or does not offer this client’s service.',
  'fresh-owner-authentication-required': 'The owner password is wrong.',
  'revocation-stop-failed': 'Forwarding could not be stopped, so nothing was revoked.',
  'revocation-pending-forwarding-stopped': 'Revocation is pending and forwarding is stopped. Try again.',
  'revocation-persistence-failed-forwarding-stopped': 'The revocation could not be saved and forwarding is stopped. Try again.',
  'revoked-secret-cleanup-pending': 'The client was revoked; cleanup of its secrets is pending.',
  'revoked-forwarding-restart-failed': 'The client was revoked, but forwarding did not restart. Start it again from the Status tab.',
  'service-stopped': 'The service is not running.',
  'service-transition-failed': 'Forwarding could not be started. Check the Status tab.',
  'stop-failed': 'Forwarding could not be stopped.',
  'egress-check-failed': 'The egress check failed.',
  'egress-check-in-progress': 'An egress check is already running.',
  'egress-check-rate-limited': 'Egress checks are rate limited. Try again shortly.',
  'invalid-credentials': 'The owner password is wrong.',
  'login-rate-limited': 'Too many attempts. Wait a moment and try again.',
  'authentication-required': 'Your session ended. Sign in again.',
  'csrf-denied': 'The page session secret was refused. Sign in again.',
  'session-revocation-write-failed': 'Cloudy could not save the sign-out. Check the phone’s storage and try again.',
  'local-origin-required': 'This panel only answers on its own address.',
  'origin-denied': 'The request origin was refused.',
  'instance-not-found': 'Unknown instance.',
};

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    public detail: Record<string, unknown> = {},
  ) {
    super(code);
  }
}

/** The text for any error thrown while talking to the API. */
export function describeError(error: unknown): string {
  if (!(error instanceof ApiError)) return 'The phone did not answer. Check the connection and try again.';
  if (error.code === 'egress-check-failed') return `The egress check failed: ${String(error.detail.reason ?? 'unknown').replace(/-/g, ' ')}.`;
  if (error.code === 'login-rate-limited' && typeof error.detail.retryAfter === 'number') return `Too many attempts. Try again in ${error.detail.retryAfter} s.`;
  return ERROR_TEXT[error.code] ?? (error.code ? `Request failed (${error.code}).` : 'Request failed.');
}
