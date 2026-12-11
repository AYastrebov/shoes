---
title: "OpenConnect"
description: "shoes OpenConnect 客户端配置。"
---

连接到 OpenConnect 或 Cisco AnyConnect 服务器，例如 ocserv 或 Keenetic 路由器。仅支持客户端，且仅限 Unix 平台。

**完整示例：** [openconnect_client.yaml](/zh-cn/examples/openconnect_client/)。在部署之前调整地址和机密。

<a id="client"></a>
## 客户端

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

客户端承载 TCP 和 UDP；仅当服务器分配 IPv6 地址时才支持 IPv6 目标。位置、会话共享、路由和 `session_dns_alias` 遵循 [SSTP 客户端](/zh-cn/protocols/sstp/#client)。重新连接时会出示会话 cookie，仅在服务器拒绝时才重新登录。

使用用户名和密码登录。不支持一次性代码、客户端证书和单点登录，也不支持 DTLS 和压缩。
