---
title: "TLS"
description: TLS listeners, client wrappers, and SNI-based targets.
---

**Complete example:** [https.yaml](/examples/https/). Adapt addresses and secrets before deployment.

REALITY and ShadowTLS server targets are configured inside this TLS listener;
their outbound settings are on the [REALITY](/protocols/reality/) and
[ShadowTLS](/protocols/shadowtls/) pages. See [TLS key exchange](/security/tls-key-exchange/)
for supported groups.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

```yaml
protocol:
  type: tls

  # Standard TLS targets (by SNI)
  tls_targets:                 # Aliases: sni_targets, targets
    "example.com":
      cert: string             # Certificate (path or named PEM)
      key: string              # Private key (path or named PEM)
      alpn_protocols: [string] # Optional ALPN
      client_ca_certs: [string] # Optional client CA certs
      client_fingerprints: [string] # Optional client cert fingerprints
      vision: false            # Enable Vision (requires VLESS inner protocol)
      key_exchange_groups: [X25519MLKEM768] # Optional; see TLS key exchange
      protocol: ServerProxyConfig
      override_rules: [RuleConfig] # Optional rule override

  # Default TLS target (for unmatched/no SNI)
  default_tls_target:          # Aliases: default_target
    cert: string
    key: string
    # ... same fields as tls_targets

  # Reality targets (by SNI)
  reality_targets:
    "www.cloudflare.com":
      private_key: string      # X25519 private key (base64url)
      mldsa65_seed: string?     # Optional 32-byte ML-DSA-65 seed (unpadded base64url)
      short_ids: [string]      # Valid client IDs (hex, 0-16 chars)
      dest: string             # Fallback destination (e.g., "example.com:443")
      dest_client_chain: ClientChain?  # Optional proxy chain for reaching dest
      max_time_diff: 60000     # Max timestamp diff in ms (default: 60000)
      min_client_version: [1, 8, 0]  # Optional [major, minor, patch]
      max_client_version: [2, 0, 0]  # Optional [major, minor, patch]
      cipher_suites: [string]  # Optional TLS 1.3 cipher suites
      vision: false            # Enable Vision (requires VLESS inner protocol)
      protocol: ServerProxyConfig
      override_rules: [RuleConfig]

  # ShadowTLS v3 targets (by SNI)
  shadowtls_targets:
    "example.com":
      password: string
      handshake:
        # Local handshake (with own certificate):
        cert: string
        key: string
        alpn_protocols: [string]
        client_ca_certs: [string]
        client_fingerprints: [string]
        # OR Remote handshake (proxy to real server):
        address: string        # e.g., "google.com:443"
        client_chain: ClientChain? # Optional proxy chain for handshake
      protocol: ServerProxyConfig
      override_rules: [RuleConfig]

  # Buffer size for TLS (optional, min 16384)
  tls_buffer_size: int
```


## Client

Client DNS identities normalize one trailing dot before certificate verification
and wire SNI. Names with a hexadecimal numeric final label, such as
`example.0x1f`, are invalid; `0x1f.example` remains valid. Explicit
`sni_hostname: null` still suppresses wire SNI without disabling verification of
the hop identity. Raw REALITY/ShadowTLS target dispatch is unchanged.

```yaml
protocol:
  type: tls
  verify: true                 # Default: true
  server_fingerprints: [string]
  sni_hostname: string
  alpn_protocols: [string]
  tls_buffer_size: int
  cert: string                 # Client certificate for mTLS
  key: string                  # Client key for mTLS
  vision: false                # Enable Vision (requires VLESS inner protocol)
  key_exchange_groups: [X25519MLKEM768] # Optional; see TLS key exchange
  client_hello: rustls         # ClientHello to send: rustls (default), chrome or firefox
  protocol: ClientProxyConfig
```

### ClientHello

`client_hello` selects how the handshake looks to an observer. It covers what
the wrapper carries, such as WebSocket, XHTTP and AnyTLS. It does not apply to
QUIC or ShadowTLS clients.

- `rustls` sends the TLS library's own ClientHello. It is the default.
- `chrome` sends the ClientHello of a current desktop Chrome.
- `firefox` sends the ClientHello of a current desktop Firefox.

```yaml
protocol:
  type: tls
  client_hello: chrome
  alpn_protocols: [h2, http/1.1]
  protocol: ClientProxyConfig
```

Only the ClientHello and the handshake messages it requires imitate a browser.
HTTP headers and traffic do not. A server or CDN that compares them with the
hello may treat such a client differently from either.

**ALPN** is taken from `alpn_protocols`. Browsers always send it, so a client
without it stands out, and shoes logs a warning. Use `[h2, http/1.1]` where the
server accepts either, and `[http/1.1]` for WebSocket. XHTTP sets ALPN itself:
over HTTP/2 a browser profile offers `[h2, http/1.1]`, as browsers do, and the
connection fails if the server picks `http/1.1`. Chrome offers ALPS only together
with `h2`.

Browsers list fixed key exchange groups, so combining `chrome` or `firefox`
with `key_exchange_groups` is an error.

A browser profile also has these limits:

- Sessions are not resumed: every connection is a full handshake.
- The hello offers some things shoes cannot do. A TLS 1.2 server that picks a
  CBC or RSA key exchange suite fails the handshake. So does a server that asks
  for P-521, which only `firefox` offers.
- Servers with an Ed25519 certificate fail the handshake, because browsers do not
  accept Ed25519 signatures. This includes self-signed certificates that are pinned
  with `server_fingerprints` or used with `verify: false`. Use an ECDSA or RSA
  certificate, or `client_hello: rustls`.
- `firefox` also offers record size limits and delegated credentials, which are
  not implemented. A server that asks for smaller records, or signs with a
  delegated credential, fails the connection; use `chrome` or `rustls` for it.

The profiles follow current browser versions in shoes releases.
