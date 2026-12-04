// The statements the owner must confirm by typing the word yes. The matching boolean is set only after that.

export interface Ack {
  title: string;
  body: string[];
}

export const ACK = {
  policy: {
    title: 'Confirm the Cloudflare access policy',
    body: [
      'Cloudflare decides who may reach this transport. Cloudy cannot check that policy for you.',
      'Confirm only after you verified in the Cloudflare dashboard that your Access and WARP policy lets in exactly the people and devices you intend.',
    ],
  },
  exposure: {
    title: 'Publish services outside Cloudflare',
    body: [
      'Direct makes the selected services reachable from outside Cloudflare: through your router (router/LAN) or your own VPS (VPS relay).',
      'Anyone who can reach that address can try the credentials. Your router or VPS firewall is part of the security boundary, and the traffic is not protected by Cloudflare.',
    ],
  },
  cleartext: {
    title: 'Send proxy credentials unencrypted',
    body: [
      'HTTP and SOCKS5 proxies send their username and password unencrypted. On direct, anyone on the path between client and phone can read them.',
      'HTTPS, OpenVPN and WireGuard encrypt the credentials. Confirm only if you accept this for HTTP and SOCKS5.',
    ],
  },
  plainWss: {
    title: 'Use the plain HTTP proxy behind public WSS (NOT secure)',
    body: [
      'Cloudflare terminates the outer TLS and can see the proxy username and password, the CONNECT targets and any traffic that is not itself TLS. With ws:// on port 80 everything is plaintext on the Internet.',
      'The public hostname is reachable by anyone, so use a long random password. The recommended TLS proxy with the private CA keeps all of this away from Cloudflare.',
    ],
  },
  wildcard: {
    title: 'WireGuard listens on every network',
    body: [
      'The WireGuard engine has no listen-address setting: its UDP port is bound on every network interface of the phone (Wi-Fi, mobile and LAN), not only on loopback.',
      'Peers still need their private key, but the port is visible to every network the phone joins. Confirm to accept that exposure.',
    ],
  },
} satisfies Record<string, Ack>;
