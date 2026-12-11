//! The configurations KVN writes, one per protocol. A rebase that breaks one of these breaks the
//! app, which generates them from code that upstream does not know about.

const KEY: &str = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=";
const PEER: &str = "F9firNML9eGdhhroCYjRf66PZi9dgLAFP2zHPNqx0mQ=";

/// What KVN puts around a protocol. `chain` is for settings beside it.
fn config(protocol: &str, chain: &str) -> String {
    format!(
        r#"
- device_fd: 0
  address: "10.0.0.2"
  netmask: "255.255.255.0"
  mtu: 9000
  tcp_enabled: true
  udp_enabled: true
  dns:
    servers:
      - url: "https://1.1.1.1/dns-query"
        server_name: "one.one.one.one"
        ip_strategy: ipv4_then_ipv6
        timeout_secs: 5
  rules:
    - masks: ["10.0.0.0/8", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"]
      action: block
    - masks: ["0.0.0.0/1", "128.0.0.0/1"]
      action: allow
      client_chain:
        address: "192.0.2.1:443"
        {chain}
        protocol: {protocol}
    - masks: "::/0"
      action: block
"#
    )
}

async fn check(name: &str, protocol: &str, chain: &str) {
    check_yaml(name, &config(protocol, chain)).await;
}

async fn check_yaml(name: &str, yaml: &str) {
    let configs =
        crate::config::load_config_str(yaml).unwrap_or_else(|error| panic!("{name}: {error}"));
    let validated = crate::config::compile_configs(configs)
        .await
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    validated.validate_ffi_support().unwrap();
}

#[tokio::test]
async fn proxies() {
    let vless =
        r#"{type: vless, user_id: "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4", udp_enabled: true}"#;
    check("vless", vless, "").await;
    for id in ["01890a5d-ac96-774b-bcce-b302099a8057", "TMG_74317ba5f91"] {
        let vless = format!("{{type: vless, user_id: {id}}}");
        check(id, &vless, "").await;
        let tls =
            format!("{{type: tls, sni_hostname: example.com, vision: true, protocol: {vless}}}");
        check(id, &tls, "").await;
    }
    let tls = format!(
        "{{type: tls, sni_hostname: example.com, verify: true, vision: true, protocol: {vless}}}"
    );
    check("vless over tls", &tls, "").await;
    let reality = format!(
        "{{type: reality, public_key: Vtsxi8eh7gbNn7HHnKJVjl_t2nF6FZfCjG0aXKKxIHc, short_id: '0123456789abcdef', sni_hostname: example.com, vision: true, protocol: {vless}}}"
    );
    check("vless over reality", &reality, "").await;
    check(
        "shadowsocks",
        r#"{type: shadowsocks, cipher: chacha20-ietf-poly1305, password: secret}"#,
        "",
    )
    .await;
    check(
        "naiveproxy",
        r#"{type: tls, sni_hostname: example.com, verify: true, alpn_protocols: [h2], protocol: {type: naiveproxy, username: user, password: secret}}"#,
        "",
    )
    .await;
    check(
        "hysteria2",
        r#"{type: hysteria2, password: secret, udp_enabled: false, obfs: {type: salamander, password: secret}, hopping: {ports: "443,20000-30000"}}"#,
        "quic_settings: {sni_hostname: example.com, verify: false}",
    )
    .await;
}

#[tokio::test]
async fn wireguard() {
    let wireguard = |more: &str| {
        format!(
            r#"{{type: wireguard, private_key: "{KEY}", public_key: "{PEER}", pre_shared_key: "{KEY}", addresses: ["10.8.0.2/32", "fd00::2/128"], allowed_ips: ["0.0.0.0/0", "::/0"], persistent_keepalive: 25, mtu: 1280, {more}}}"#
        )
    };
    check("wireguard", &wireguard(""), "").await;
    check(
        "phobos",
        &wireguard(r#"phobos: {key: secret, masking: stun, max_dummy: 4}"#),
        "",
    )
    .await;
    check(
        "amneziawg 2.0",
        &wireguard(
            r#"amnezia: {jc: 4, jmin: 40, jmax: 70, s1: 15, s2: 18, s3: 20, s4: 23, h1: "100-200", h2: "300-400", h3: "500-600", h4: "700-800", i1: "<b 0xc0ffee><r 16>"}"#,
        ),
        "",
    )
    .await;
    check(
        "amneziawg 3.1",
        &wireguard(
            r#"amnezia: {jc: 4, jmin: 40, jmax: 70, s1: 15, s2: 18, s3: 20, s4: 23, header_protection_key: "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a", content_padding_addition: "0-32", rekey_after_time: "110-130", rekey_timeout: "4-6", reject_after_time: "170-190", keepalive_timeout: "8-12", max_handshake_attempts: "15-20", random_trailers: true, disable_cookies: true}"#,
        ),
        "",
    )
    .await;
}

#[tokio::test]
async fn vpns() {
    let tls = format!(
        "tls: {{sni_hostname: example.com, verify: false, server_fingerprints: ['{}']}}",
        "0d".repeat(32)
    );
    for protocol in [
        "sstp, auth: [mschapv2, pap]",
        "openconnect, group: Route, path: /login",
    ] {
        check(
            protocol,
            &format!("{{type: {protocol}, username: user, password: secret, camouflage_secret: abc, {tls}}}"),
            "",
        )
        .await;
    }
}

/// An SSTP or OpenConnect server with the DNS left alone: every query answered through the
/// server's own DNS, at the alias, through the rule's hop. As KVN's `ServerDnsTest` writes it.
#[tokio::test]
async fn server_dns() {
    for protocol in ["openconnect", "sstp"] {
        let hop = |indent: &str| {
            [
                "address: \"203.0.113.9:443\"",
                "protocol:",
                &format!("  type: {protocol}"),
                "  username: \"u\"",
                "  password: \"p\"",
                "  camouflage_secret: \"abc\"",
                "  session_dns_alias: \"192.0.2.53\"",
                "  tls:",
                "    sni_hostname: \"router.example\"",
            ]
            .map(|line| format!("{indent}{line}"))
            .join("\n")
        };
        let yaml = format!(
            r#"
- device_fd: 0
  address: "10.0.0.2"
  netmask: "255.255.255.0"
  mtu: 9000
  tcp_enabled: true
  udp_enabled: true
  dns_hijack: true
  dns:
    servers:
      - url: "tcp://192.0.2.53:53"
        client_chain:
{}
        ip_strategy: ipv4_then_ipv6
        timeout_secs: 5
  rules:
    - masks: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7"]
      action: block
    - masks: ["0.0.0.0/1", "128.0.0.0/1"]
      action: allow
      client_chain:
{}
    - masks: "::/0"
      action: block
"#,
            hop("          "),
            hop("        ")
        );
        check_yaml(protocol, &yaml).await;
    }
}
