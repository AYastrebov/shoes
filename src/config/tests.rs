use super::{compile_configs, convert_cert_paths, load_configs, parse_config_yaml};

#[tokio::test]
async fn nested_parse_errors_include_source_and_field_context_without_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("nested.yaml");
    let prefix = r#"- clash_api_address: '127.0.0.1:9090'
  secret: CONTROLLER_SECRET_SENTINEL
- pem: private
  data: |
    -----BEGIN PRIVATE KEY-----
    PEM_SECRET_SENTINEL
    -----END PRIVATE KEY-----
"#;
    for (entry, context) in [
        (
            r#"- rule_source_group: imported
  rules:
    - path: [VALUE_SECRET_SENTINEL]
"#,
            "rules[0]",
        ),
        (
            r#"- rule_source_group: imported
  rules:
    - first.srs
    - path: second.srs
      unsupported_policy: VALUE_SECRET_SENTINEL
"#,
            "rules[1]",
        ),
        (
            r#"- rule_source_group: imported
  rules:
    path: second.srs
    unsupported_policy: VALUE_SECRET_SENTINEL
"#,
            "rules:",
        ),
        (
            r#"- rule_group: policy
  rules:
    - masks: example.com
    - action: [VALUE_SECRET_SENTINEL]
"#,
            "rules[1]",
        ),
        (
            r#"- rule_group: policy
  rules:
    action: [VALUE_SECRET_SENTINEL]
"#,
            "rules:",
        ),
        (
            r#"- global_settings:
    unsupported_policy: VALUE_SECRET_SENTINEL
"#,
            "unknown field `unsupported_policy`",
        ),
        (
            r#"- address: '127.0.0.1:1080'
  protocol: {type: socks, password: PASSWORD_SECRET_SENTINEL}
  tcp_settings:
    no_delay: [VALUE_SECRET_SENTINEL]
"#,
            "tcp_settings",
        ),
        (
            r#"- address: '127.0.0.1:1080'
  protocol: {type: socks, password: PASSWORD_SECRET_SENTINEL}
  tcp_settings:
    unsupported_policy: VALUE_SECRET_SENTINEL
"#,
            "unknown field `unsupported_policy`",
        ),
    ] {
        std::fs::write(&path, format!("{prefix}{entry}")).unwrap();
        let Err(error) = load_configs(&[path.to_str().unwrap().into()]).await else {
            panic!("invalid configuration must reject");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        let diagnostic = error.to_string();
        assert!(diagnostic.contains(path.to_str().unwrap()), "{diagnostic}");
        assert!(diagnostic.contains(context), "{diagnostic}");
        assert!(diagnostic.contains("config[2]"), "{diagnostic}");
        assert!(!diagnostic.contains("SECRET_SENTINEL"), "{diagnostic}");
        assert!(!diagnostic.contains("BEGIN PRIVATE KEY"), "{diagnostic}");
    }
}

#[test]
fn loader_preserves_strict_document_structure() {
    for invalid in [
        r#"address: '127.0.0.1:1080'
protocol: {type: socks}"#,
        r#"[]
---
[]"#,
        "- 42",
        r#"- global_settings: {}
  global_settings: {}"#,
        r#"- pem: private
  data: SECRET_SENTINEL
  unsupported_policy: true"#,
        r#"- pem: private
  path: private.pem
  unsupported_policy: true"#,
    ] {
        let Err(error) = parse_config_yaml(invalid) else {
            panic!("invalid document must reject");
        };
        let error = error.to_string();
        assert!(!error.contains("SECRET_SENTINEL"), "{error}");
    }
    assert!(parse_config_yaml("[]").unwrap().is_empty());
}

#[test]
fn loader_preserves_yaml_error_locations() {
    for prefix in ["# lead\n", "---\n", "\n", ""] {
        for invalid in [
            "- address: '127.0.0.1:1080'\n  tcp_settings: [\n",
            "- global_settings: {}\n  global_settings: {}\n",
            "- global_settings: {}\n- global_settings: {}\n  global_settings: {}\n",
        ] {
            let yaml = format!("{prefix}{invalid}");
            let Err(expected) = serde_yaml::from_str::<Vec<super::Config>>(&yaml) else {
                panic!("invalid YAML must reject");
            };
            let Err(error) = parse_config_yaml(&yaml) else {
                panic!("invalid YAML must reject");
            };
            assert_eq!(error.to_string(), expected.to_string());
            let expected = expected.location().unwrap();
            let actual = error.location().unwrap();
            assert_eq!(actual.line(), expected.line());
            assert_eq!(actual.column(), expected.column());
        }
    }
}

#[test]
fn loader_reports_first_invalid_entry_before_decoding_later_entries() {
    let yaml = r#"- global_settings: {unsupported_policy: true}
- global_settings: {}
  global_settings: {}
"#;
    let Err(error) = parse_config_yaml(yaml) else {
        panic!("invalid configuration must reject");
    };
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("config[0]"), "{diagnostic}");
    assert!(
        diagnostic.contains("unknown field `unsupported_policy`"),
        "{diagnostic}"
    );
}

#[test]
fn tcp_settings_reject_unknown_fields_for_servers_and_clients() {
    for yaml in [
        r#"- address: '127.0.0.1:1080'
  protocol: {type: socks}
  tcp_settings: {unsupported_policy: true}"#,
        r#"- client_group: proxy
  client_chains:
    address: '127.0.0.1:1080'
    protocol: {type: socks}
    tcp_settings: {unsupported_policy: true}"#,
    ] {
        assert!(parse_config_yaml(yaml).is_err());
        assert!(parse_config_yaml(&yaml.replace("unsupported_policy", "no_delay")).is_ok());
    }
}

#[tokio::test]
async fn representative_examples_pass_native_validation() {
    for example in [
        "quickstart_socks.yaml",
        "socks_basic.yaml",
        "snell.yaml",
        "snell_forward_rules.yaml",
        "http_through_socks.yaml",
        "multi_hop_chain.yaml",
        "chain_groups.yaml",
        "clash_api.yaml",
        "url_test.yaml",
        "fallback.yaml",
        "rule_sources.yaml",
        "rule_conditions.yaml",
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join(example);
        let configs = load_configs(&[path.to_str().unwrap().into()])
            .await
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        let (configs, _) = convert_cert_paths(configs)
            .await
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        let validated = compile_configs(configs)
            .await
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        if validated.catalog.is_some() {
            crate::control::validation::validate_resources(&validated)
                .unwrap_or_else(|error| panic!("{example}: {error}"));
        }
        assert!(!validated.configs.is_empty(), "{example}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn path_permissions_loader_preserves_leading_zero_octal_modes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let paths = [path.to_str().unwrap().to_owned()];
    for mode in ["0600", "\"0600\"", "600", "0o600"] {
        std::fs::write(&path, format!(
            "- path: listener.sock\n  protocol: {{type: socks}}\n  path_permissions: {{mode: {mode}}}\n"
        )).unwrap();
        let configs = load_configs(&paths).await;
        if matches!(mode, "600" | "0o600") {
            assert!(configs.is_err(), "{mode}");
            continue;
        }
        let validated = compile_configs(configs.unwrap()).await.unwrap();
        let super::ResolvedConfig::Server(server) = &validated.configs[0] else {
            panic!()
        };
        assert_eq!(server.path_permissions.unwrap().mode.unwrap().0, 0o600);
    }
}

#[tokio::test]
async fn tls_client_hello_refuses_what_a_browser_cannot_send() {
    let load = |protocol: &str, fields: &str| {
        let yaml = format!(
            r#"- address: 127.0.0.1:1080
  protocol: {{type: socks}}
  rules:
    - masks: 0.0.0.0/0
      action: allow
      client_chain:
        address: example.com:443
        protocol:
          type: {protocol}
{fields}          protocol: {{type: socks}}
"#
        );
        async move { compile_configs(parse_config_yaml(&yaml).map_err(std::io::Error::other)?).await }
    };
    let groups = "          key_exchange_groups: [X25519]\n";
    let chrome = "          client_hello: chrome\n";
    let firefox = "          client_hello: firefox\n";
    let rustls = "          client_hello: rustls\n";
    let h2 = "          alpn_protocols: [h2, http/1.1]\n";
    for fields in [
        String::new(),
        chrome.into(),
        format!("{chrome}{h2}"),
        firefox.into(),
        rustls.into(),
        groups.into(),
        format!("{groups}{rustls}"),
    ] {
        load("tls", &fields)
            .await
            .unwrap_or_else(|e| panic!("{fields}: {e}"));
    }
    for browser in [chrome, firefox] {
        let error = load("tls", &format!("{groups}{browser}"))
            .await
            .err()
            .unwrap();
        for field in ["client_hello", "key_exchange_groups"] {
            assert!(error.to_string().contains(field), "{error}");
        }
        // Ordinary TLS has no cipher_suites field to combine a browser with.
        let ciphers = "          cipher_suites: [TLS_AES_128_GCM_SHA256]\n";
        assert!(load("tls", &format!("{ciphers}{browser}")).await.is_err());
        let shadowtls = "          shadowtls_password: secret\n";
        assert!(load("tls", &format!("{shadowtls}{browser}")).await.is_err());
        let password = "          password: secret\n";
        assert!(
            load("shadowtls", &format!("{password}{browser}"))
                .await
                .is_err()
        );
    }
    assert!(
        load("tls", "          client_hello: chrome_155\n")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn reality_client_hello_is_selected_with_cipher_suites() {
    let load = |fields: &str| {
        let yaml = format!(
            r#"- address: 127.0.0.1:1080
  protocol: {{type: socks}}
  rules:
    - masks: 0.0.0.0/0
      action: allow
      client_chain:
        address: 192.0.2.1:443
        protocol:
          type: reality
          public_key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
          short_id: "01"
          sni_hostname: cover.test
{fields}          protocol: {{type: socks}}
"#
        );
        async move { compile_configs(parse_config_yaml(&yaml).map_err(std::io::Error::other)?).await }
    };
    let ciphers = "          cipher_suites: [TLS_AES_128_GCM_SHA256]\n";
    let chrome = "          client_hello: chrome\n";
    let firefox = "          client_hello: firefox\n";
    let rustls = "          client_hello: rustls\n";
    for fields in [
        String::new(),
        chrome.into(),
        firefox.into(),
        rustls.into(),
        ciphers.into(),
        format!("{ciphers}{rustls}"),
    ] {
        load(&fields)
            .await
            .unwrap_or_else(|e| panic!("{fields}: {e}"));
    }
    for browser in [chrome, firefox] {
        let error = load(&format!("{ciphers}{browser}")).await.err().unwrap();
        for field in ["client_hello", "cipher_suites"] {
            assert!(error.to_string().contains(field), "{error}");
        }
    }
    assert!(load("          client_hello: chrome_155\n").await.is_err());
    // Inline rule clients go through an untagged enum, which hides this message.
    let error = serde_json::from_value::<super::ClientConfig>(serde_json::json!({
        "address": "192.0.2.1:443",
        "protocol": {"type": "reality", "public_key": "", "client_hello": "chrome_155",
            "protocol": {"type": "socks"}}
    }))
    .unwrap_err();
    for name in ["chrome_155", "`chrome`", "`firefox`", "`rustls`"] {
        assert!(error.to_string().contains(name), "{error}");
    }
}
