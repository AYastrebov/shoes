---
title: "SSTP"
description: "shoes SSTP 客户端配置。"
---

连接到 Microsoft SSTP 服务器，例如 Windows RRAS、MikroTik、SoftEther、accel-ppp 或 Keenetic 路由器。仅支持客户端，且仅限 Unix 平台。

**完整示例：** [sstp_client.yaml](/zh-cn/examples/sstp_client/)。在部署之前调整地址和机密。

<a id="client"></a>
## 客户端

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

客户端承载到 IPv4 目标的 TCP 和 UDP，并要求 `transport: tcp`。它可以是[链](/zh-cn/routing/chains/)中的任意一跳，但不能作为 `tls` 或其他封装的内层协议，因为它自行处理 TLS。

会话由第一个连接打开。使用相同首跳设置的规则共享该会话。登录失败后，三秒内的连接会直接失败，之后才会再次尝试。

不使用 EAP、IPv6 以及服务器下发的路由：流量由规则路由。超过协商 MTU 的数据包和 ICMP 会被丢弃。

名称由 [DNS 配置](/zh-cn/dns/configuration/)解析。它可以通过 `session_dns_alias` 询问服务器下发的 DNS 服务器：经会话发往该地址 53 端口的 TCP 连接会转到这些服务器，UDP 则转到第一个。如果服务器没有下发 DNS 服务器，连接会立即失败，DNS 组会继续尝试下一个服务器。位于该别名、且 `client_chain` 使用相同首跳的 DNS 服务器，就会询问服务器的 DNS。其 URL 为 `tcp://`，因为经链路的 DNS 服务器不使用 UDP：

```yaml
- dns_group: server
  dns_servers:
    - url: tcp://192.0.2.53:53
      client_chain: vpn
```

该别名会遮蔽该地址 53 端口上原有的服务，因此请选择一个未被使用的地址。
