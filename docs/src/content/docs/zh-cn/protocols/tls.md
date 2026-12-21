---
title: "TLS"
description: "TLS 监听器、客户端包装器和基于 SNI 的目标。"
---

**完整示例：** [https.yaml](/zh-cn/examples/https/)。在部署之前调整地址和机密。

REALITY 和 ShadowTLS 服务器目标在此 TLS 监听器内配置；它们的出站设置位于 [REALITY](/zh-cn/protocols/reality/) 和 [ShadowTLS](/zh-cn/protocols/shadowtls/) 页面。请参阅 [TLS 密钥交换](/zh-cn/security/tls-key-exchange/) 了解受支持的组。

下面的字段草图包含占位符，而不是可运行的值。配置部署时使用完整的示例。

<a id="server"></a>
## 服务端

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


<a id="client"></a>
## 客户端

客户端 DNS 身份在证书验证和发送 SNI 前会移除一个末尾句点。
最后一个标签为十六进制数的名称（如 `example.0x1f`）无效；
`0x1f.example` 仍然有效。显式设置 `sni_hostname: null` 仍会关闭线路上的
SNI，但不会关闭对该跳身份的证书验证。REALITY/ShadowTLS 原始目标分派保持不变。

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

`client_hello` 决定观察者看到的握手特征。它适用于该包装器承载的协议，例如 WebSocket、XHTTP 和 AnyTLS，不适用于 QUIC 或 ShadowTLS 客户端。

- `rustls` 发送 TLS 库自身的 ClientHello。这是默认值。
- `chrome` 发送当前桌面版 Chrome 的 ClientHello。
- `firefox` 发送当前桌面版 Firefox 的 ClientHello。

```yaml
protocol:
  type: tls
  client_hello: chrome
  alpn_protocols: [h2, http/1.1]
  protocol: ClientProxyConfig
```

只有 ClientHello 及其要求的握手消息模仿浏览器，HTTP 头和后续流量并不模仿。比较两者的服务器或 CDN 可能会区别对待此类客户端。

**ALPN** 取自 `alpn_protocols`。浏览器总是发送 ALPN，因此不发送它的客户端很显眼，shoes 会记录警告。服务器两者都接受时使用 `[h2, http/1.1]`，WebSocket 使用 `[http/1.1]`。XHTTP 自行设置 ALPN：使用 HTTP/2 时，浏览器配置与浏览器一样提供 `[h2, http/1.1]`；如果服务器选择 `http/1.1`，连接会失败。Chrome 仅在提供 `h2` 时提供 ALPS。

浏览器列出的密钥交换组是固定的，因此 `chrome` 或 `firefox` 与 `key_exchange_groups` 同时使用会报错。

浏览器配置还有以下限制：

- 不恢复会话：每个连接都是完整握手。
- ClientHello 提供了一些 shoes 无法实现的内容。选择 CBC 或 RSA 密钥交换套件的 TLS 1.2 服务器会导致握手失败。要求 P-521（仅 `firefox` 提供）的服务器也一样。
- 使用 Ed25519 证书的服务器会导致握手失败，因为浏览器不接受 Ed25519 签名。通过 `server_fingerprints` 固定或配合 `verify: false` 使用的自签名证书也不例外。请改用 ECDSA 或 RSA 证书，或使用 `client_hello: rustls`。
- `firefox` 还提供记录大小限制和委托凭证（delegated credentials），但均未实现。要求更小记录或使用委托凭证签名的服务器会导致连接失败；请对其使用 `chrome` 或 `rustls`。

浏览器配置随 shoes 版本跟进当前的浏览器版本。
