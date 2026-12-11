---
title: "OpenConnect"
description: shoes OpenConnect client configuration.
---

Connects to an OpenConnect or Cisco AnyConnect server, such as ocserv or a Keenetic router. Client only, on Unix platforms.

**Complete example:** [openconnect_client.yaml](/examples/openconnect_client/). Adapt addresses and secrets before deployment.

## Client

```yaml
address: vpn.example.com:443
protocol:
  type: openconnect
  username: string
  password: string
  group: string                # Optional; defaults to the first group offered
  path: /                      # Default; where the login is posted
  mtu: 1280                    # Default; 576..1500, and the server can lower it
  camouflage_secret: string    # Optional; the part after '?' in a camouflage address
  session_dns_alias: 192.0.2.53  # Optional; stands for the server's DNS servers on port 53
  tls:
    verify: true               # Default; false requires server_fingerprints
    server_fingerprints: []    # SHA-256 pins, checked in addition to verify
    sni_hostname: string       # Defaults to the address; "" sends none
```

The client carries TCP and UDP, to IPv6 destinations only if the server assigns an IPv6 address. Placement, session sharing, routing and `session_dns_alias` follow the [SSTP client](/protocols/sstp/#client). A reconnect presents the session cookie, and logs in again only if the server refuses it.

Login is by username and password. One-time codes, client certificates and single sign-on are not supported, nor are DTLS and compression.
