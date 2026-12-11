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
  session_dns_alias: 192.0.2.53  # Optional; stands for the server's DNS servers on port 53
  tls:
    verify: true               # Default; false requires server_fingerprints
    server_fingerprints: []    # SHA-256 pins, checked in addition to verify
    sni_hostname: string       # Defaults to the address; "" sends none
```

The client carries TCP and UDP to IPv4 destinations and needs `transport: tcp`. It can be any hop of a [chain](/routing/chains/) but not the inner protocol of `tls` or another wrapper, as it does its own TLS.

The session is opened by the first connection. Rules that use the same first-hop settings share it. After a failed login, connections fail for three seconds before another is tried.

EAP, IPv6 and the server's routes are not used: traffic is routed by the rules. Packets above the negotiated MTU and ICMP are dropped.

Names are resolved by the [DNS configuration](/dns/configuration/). It can ask the DNS servers the server gives through `session_dns_alias`: a TCP connection through the session to that address on port 53 goes to them, and UDP to the first. If the server gave none, the connection fails at once, and a DNS group goes on to its next server. A DNS server at the alias, whose `client_chain` uses the same first hop, then asks the server's DNS. Its URL is `tcp://`, as a chained DNS server does not use UDP:

```yaml
- dns_group: server
  dns_servers:
    - url: tcp://192.0.2.53:53
      client_chain: vpn
```

The alias hides whatever is at that address on port 53, so choose one that is not in use.
