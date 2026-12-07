---
title: "SSTP"
description: shoes SSTP client configuration.
---

Connects to a Microsoft SSTP server, such as Windows RRAS, MikroTik, SoftEther, accel-ppp or a Keenetic router. Client only, on Unix platforms.

**Complete example:** [sstp_client.yaml](/examples/sstp_client/). Adapt addresses and secrets before deployment.

## Client

```yaml
address: vpn.example.com:443
protocol:
  type: sstp
  username: string             # ASCII; DOMAIN\user is accepted
  password: string
  auth: [mschapv2]             # Default; add pap only if the server requires it
  mtu: 1280                    # Default; 576..1500
  camouflage_secret: string    # Optional; the part after '?' in a Keenetic camouflage address
  tls:
    verify: true               # Default; false requires server_fingerprints
    server_fingerprints: []    # SHA-256 pins, checked in addition to verify
    sni_hostname: string       # Defaults to the address; "" sends none
```

The client carries TCP and UDP to IPv4 destinations and needs `transport: tcp`. It can be any hop of a [chain](/routing/chains/) but not the inner protocol of `tls` or another wrapper, as it does its own TLS.

The session is opened by the first connection. Rules that use the same first-hop settings share it. After a failed login, connections fail for three seconds before another is tried.

EAP, IPv6 and the server's DNS and routes are not used: names are resolved by the [DNS configuration](/dns/configuration/), and traffic is routed by the rules. Packets above the negotiated MTU and ICMP are dropped.
