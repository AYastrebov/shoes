---
title: "Reality"
description: shoes reality configuration.
---

**Complete example:** [reality_basic.yaml](/examples/reality_basic/). Adapt addresses and secrets before deployment.

The field sketches below contain placeholders, not runnable values. Use a complete example when configuring a deployment.

## Server

Configure a `type: tls` server with `reality_targets`. See the
[TLS server reference](/protocols/tls/#server) for target selection, credentials,
and inner protocol settings.

Choose a TLS 1.3 target that accepts an initial `X25519MLKEM768` or `X25519`
share from your clients. A target that prefers P-384 may send a
HelloRetryRequest to a client offering only an X25519 share. In that case
shoes forwards the connection to the target and REALITY authentication fails.

## Client

See the [basic client](/examples/reality_client/) and
[Vision client](/examples/reality_vision_client/) examples for complete files.

```yaml
protocol:
  type: reality
  public_key: string           # Server's X25519 public key (base64url)
  mldsa65_verify: string?      # Optional pinned 1952-byte ML-DSA-65 key (unpadded base64url)
  short_id: string             # Your client ID (hex, 0-16 chars)
  sni_hostname: string         # SNI to send (must match server's reality_targets key)
  cipher_suites: [string]      # Optional TLS 1.3 cipher suites
  client_hello: chrome         # ClientHello to send: chrome (default), firefox or rustls
  vision: false                # Enable Vision (requires VLESS inner protocol)
  protocol: ClientProxyConfig  # Inner protocol (typically VLESS)
```

**Reality cipher suites:** Valid values are `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`. If not specified, all three are offered/supported.

**ClientHello:** `client_hello` selects how the handshake looks to an observer.

- `chrome` sends the ClientHello of a current desktop Chrome, including its
  cipher list, extension order and GREASE values. It is the default.
- `firefox` sends the ClientHello of a current desktop Firefox.
- `rustls` sends the TLS library's own ClientHello, which shoes used before this
  setting existed.

The browser profiles follow current versions in shoes releases, so there are no
versioned names.

Browsers have fixed cipher lists. A client that sets `cipher_suites` without
`client_hello` sends the `rustls` hello and logs a warning. Setting
`cipher_suites` together with a browser is an error.

Browsers also offer groups that REALITY cannot use: `chrome` lists P-256 and
P-384, and `firefox` also lists P-521 and sends a P-256 key. A target that prefers
one of those over X25519 does not work. The client reports either that the server
asked for a key exchange group without a key share, or that the server's
certificate is not a REALITY one. Choose another target, or set
`client_hello: rustls`. A target without TLS 1.3 never works, whatever
`client_hello` is.

Only the ClientHello imitates a browser. Traffic after the handshake does not.

Reality offers `X25519MLKEM768` first, with X25519 fallback. Servers follow the camouflage target's selected group; choose a PQ-preferring TLS 1.3 target to negotiate hybrid key exchange. Legacy X25519 clients remain supported. Debug logs report the authenticated connection's `negotiated_group`.

For Xray servers, use v25.5.16 or newer. Xray v25.4.30 and earlier cannot synthesize a hybrid-selected target handshake: when a PQ-capable target selects `X25519MLKEM768`, those servers forward to the real target and shoes rejects its certificate. X25519 fallback does not prevent this failure because the target has already selected the hybrid group.

`mldsa65_seed` enables optional server signing. Clients with `mldsa65_verify` require a matching signature and reject unsigned or incorrectly signed connections. These fields correspond to Xray's `mldsa65Seed` and `mldsa65Verify`; neither replaces the existing X25519 key. Omit the fields to disable this extra authentication; empty or incorrectly sized values are invalid.

Enable server signing before distributing verification keys. The camouflage certificate flight must have room for the extra 3309-byte signature and DER overhead; insufficient capacity falls back to the real target instead of silently removing the signature. Removing signing later requires coordinating clients that already pin its key. Vision's direct mode relies on the inner TLS connection for payload encryption, not the outer Reality hybrid exchange.
