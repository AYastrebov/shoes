//! YAML settings of the SSTP and OpenConnect clients.

use std::{collections::HashSet, fmt, io, net::IpAddr};

use serde::{Deserialize, Serialize};

use super::invalid;
use crate::option_util::{NoneOrOne, NoneOrSome};

/// A secret that serializes as itself and never prints.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Redacted(String);

impl Redacted {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl From<String> for Redacted {
    fn from(value: String) -> Self {
        Self(value)
    }
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

/// IPv6's minimum MTU, which every path must carry. A server whose own uplink is a tunnel may
/// offer more than its far side carries, and the IP stack does no path MTU discovery.
const DEFAULT_MTU: u16 = 1280;

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

fn is_default_mtu(mtu: &u16) -> bool {
    *mtu == DEFAULT_MTU
}

/// The VPN's own TLS session; names and meanings follow the `tls` client protocol.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VpnTlsConfig {
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub verify: bool,
    #[serde(
        alias = "server_fingerprint",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub server_fingerprints: NoneOrSome<String>,
    #[serde(default, skip_serializing_if = "NoneOrOne::is_unspecified")]
    pub sni_hostname: NoneOrOne<String>,
}

impl Default for VpnTlsConfig {
    fn default() -> Self {
        Self {
            verify: true,
            server_fingerprints: NoneOrSome::Unspecified,
            sni_hostname: NoneOrOne::Unspecified,
        }
    }
}

impl VpnTlsConfig {
    fn is_default(&self) -> bool {
        self.verify
            && self.server_fingerprints.is_unspecified()
            && self.sni_hostname.is_unspecified()
    }

    fn validate(&self, label: &str) -> io::Result<()> {
        let pins = self.server_fingerprints.clone().into_vec();
        if pins.iter().any(|pin| pin == "any") || (!self.verify && pins.is_empty()) {
            return Err(invalid(format!(
                "{label} would send your credentials to any server that answers; pin its certificate with tls.server_fingerprints or leave tls.verify on"
            )));
        }
        crate::rustls_config_util::process_fingerprints(&pins)?;
        Ok(())
    }
}

fn validate_common(
    label: &str,
    mtu: u16,
    secret: Option<&Redacted>,
    session_dns_alias: Option<IpAddr>,
) -> io::Result<()> {
    if let Some(alias) = session_dns_alias
        && (alias.is_unspecified() || alias.is_multicast() || alias.is_loopback())
    {
        return Err(invalid(format!(
            "{label} session_dns_alias must be an address a connection can be made to, not {alias}"
        )));
    }
    // Above 1500 gains nothing; 576 is IPv4's minimum reassembly size.
    if !(576..=1500).contains(&mtu) {
        return Err(invalid(format!(
            "{label} mtu must be between 576 and 1500, not {mtu}"
        )));
    }
    // The secret goes on the request line, so it is limited to RFC 3986's unreserved characters.
    if let Some(secret) = secret.map(Redacted::expose)
        && (secret.is_empty()
            || !secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)))
    {
        return Err(invalid(format!(
            "{label} camouflage_secret must be the part after '?' in the address the server shows: letters, digits, '-', '.', '_' or '~'"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SstpAuthMethod {
    Mschapv2,
    Pap,
}

fn default_sstp_auth() -> Vec<SstpAuthMethod> {
    vec![SstpAuthMethod::Mschapv2]
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SstpClientConfig {
    /// Sent as configured; a `DOMAIN\user` name leaves its domain out of the MS-CHAPv2 hash.
    pub username: String,
    pub password: Redacted,
    /// Accepted methods, preferred first. PAP sends the password in the clear inside TLS.
    #[serde(default = "default_sstp_auth")]
    pub auth: Vec<SstpAuthMethod>,
    /// The MRU proposed to the server, and the cap on what this side sends.
    #[serde(default = "default_mtu", skip_serializing_if = "is_default_mtu")]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "VpnTlsConfig::is_default")]
    pub tls: VpnTlsConfig,
    /// Keenetic's camouflage mode: the query string the SSTP URI must carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camouflage_secret: Option<Redacted>,
    /// Stands for the DNS servers the session was given: a connection to this address on port 53,
    /// TCP or UDP, goes to them instead. Lets a DNS server entry use the server's resolver, whose
    /// address is unknown until the session is up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_dns_alias: Option<IpAddr>,
}

impl SstpClientConfig {
    pub(super) fn validate(&self) -> io::Result<()> {
        // RFC 2759 section 4 bounds both credentials at 256 characters.
        if self.username.is_empty()
            || self.username.len() > 256
            || !self.username.is_ascii()
            || self.username.contains('\0')
        {
            return Err(invalid(
                "SSTP username must be 1 to 256 ASCII characters, without NUL",
            ));
        }
        let password = self.password.expose();
        if password.is_empty() || password.encode_utf16().count() > 256 {
            return Err(invalid("SSTP password must be 1 to 256 characters"));
        }
        // PAP carries each credential behind a one-byte length.
        if self.auth.contains(&SstpAuthMethod::Pap)
            && (self.username.len() > 255 || password.len() > 255)
        {
            return Err(invalid(
                "SSTP with pap in auth needs a username and password of at most 255 bytes each",
            ));
        }
        let mut seen = HashSet::new();
        if self.auth.is_empty() || !self.auth.iter().all(|method| seen.insert(*method)) {
            return Err(invalid(
                "SSTP auth must list at least one of mschapv2 and pap, each at most once",
            ));
        }
        validate_common(
            "SSTP",
            self.mtu,
            self.camouflage_secret.as_ref(),
            self.session_dns_alias,
        )?;
        self.tls.validate("SSTP")
    }
}

fn default_openconnect_path() -> String {
    "/".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenConnectClientConfig {
    pub username: String,
    pub password: Redacted,
    /// The group to select when the server offers a choice; unset picks the server's first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// The path the login is posted to; ocserv can read another path as a group name.
    #[serde(default = "default_openconnect_path")]
    pub path: String,
    /// The tunnel MTU proposed to the server, which can lower it.
    #[serde(default = "default_mtu", skip_serializing_if = "is_default_mtu")]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "VpnTlsConfig::is_default")]
    pub tls: VpnTlsConfig,
    /// Camouflage mode of ocserv and Keenetic: the query string the login URI must carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camouflage_secret: Option<Redacted>,
    /// Stands for the DNS servers the session was given: a connection to this address on port 53,
    /// TCP or UDP, goes to them instead. Lets a DNS server entry use the server's resolver, whose
    /// address is unknown until the session is up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_dns_alias: Option<IpAddr>,
}

impl OpenConnectClientConfig {
    pub(super) fn validate(&self) -> io::Result<()> {
        for (field, value) in [
            ("username", self.username.as_str()),
            ("password", self.password.expose()),
            ("group", self.group.as_deref().unwrap_or("unset")),
        ] {
            if value.is_empty() || value.len() > 256 || value.contains('\0') {
                return Err(invalid(format!(
                    "OpenConnect {field} must be 1 to 256 bytes, without NUL"
                )));
            }
        }
        // The path goes on the request line, where the camouflage secret is the query.
        if !self.path.starts_with('/')
            || self.path.len() > 256
            || self
                .path
                .bytes()
                .any(|b| b <= b' ' || b >= 0x7f || b == b'?' || b == b'#')
        {
            return Err(invalid(
                "OpenConnect path must be an absolute path such as \"/\" or \"/group\", without a query or spaces",
            ));
        }
        validate_common(
            "OpenConnect",
            self.mtu,
            self.camouflage_secret.as_ref(),
            self.session_dns_alias,
        )?;
        self.tls.validate("OpenConnect")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    const PIN: &str = "0d4c2a9f6b1e3d5c7a8b9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d";

    fn load(kind: &str, pointer: &str, value: Value) -> std::io::Result<()> {
        let mut client = json!({
            "address": "vpn.example.com:443",
            "protocol": {
                "type": kind, "username": "alice", "password": "s3cret", "tls": {"verify": true}
            }
        });
        if !pointer.is_empty() {
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            client.pointer_mut(parent).unwrap()[key] = value;
        }
        let yaml = serde_json::to_string(&json!([{
            "address": "127.0.0.1:0",
            "protocol": {"type": "socks"},
            "rules": [{"mask": "0.0.0.0/0", "action": "allow", "client_chain": [client]}]
        }]))
        .unwrap();
        let configs = serde_yaml::from_str(&yaml).map_err(std::io::Error::other)?;
        crate::config::create_server_configs(configs).map(drop)
    }

    #[test]
    fn unusable_settings_are_refused() {
        for kind in ["sstp", "openconnect"] {
            load(kind, "", Value::Null).unwrap();
            for (pointer, value) in [
                ("/protocol/username", json!("")),
                ("/protocol/password", json!("")),
                ("/protocol/mtu", json!(575)),
                ("/protocol/mtu", json!(1501)),
                ("/protocol/camouflage_secret", json!("a b")),
                ("/protocol/camouflage_secret", json!("")),
                ("/protocol/unknown", json!(1)),
                ("/protocol/tls/verify", json!(false)),
                ("/protocol/tls/server_fingerprints", json!("any")),
                ("/protocol/tls/server_fingerprints", json!("zz")),
                ("/protocol/tls/sni_hostname", json!("not a name")),
                ("/protocol/session_dns_alias", json!("0.0.0.0")),
                ("/protocol/session_dns_alias", json!("127.0.0.1")),
                ("/protocol/session_dns_alias", json!("ff02::1")),
                ("/protocol/session_dns_alias", json!("dns.example.com")),
                ("/transport", json!("quic")),
                ("/address", json!(":443")),
            ] {
                assert!(
                    load(kind, pointer, value.clone()).is_err(),
                    "{kind} {pointer}={value}"
                );
            }
            load(
                kind,
                "/protocol/tls",
                json!({"verify": false, "server_fingerprints": [PIN]}),
            )
            .unwrap();
            load(kind, "/protocol/session_dns_alias", json!("10.0.0.1")).unwrap();
            for outer in ["tls", "websocket"] {
                let inner = json!({"type": kind, "username": "alice", "password": "s3cret"});
                let error =
                    load(kind, "/protocol", json!({"type": outer, "protocol": inner})).unwrap_err();
                assert!(error.to_string().contains("inner proxy"), "{error}");
            }
        }
        for (pointer, value) in [
            ("/protocol/auth", json!([])),
            ("/protocol/auth", json!(["pap", "pap"])),
            ("/protocol/auth", json!(["eap"])),
            ("/protocol/username", json!("\u{e9}")),
        ] {
            assert!(load("sstp", pointer, value).is_err(), "{pointer}");
        }
        for path in ["", "group", "/a b", "/a?b"] {
            assert!(load("openconnect", "/protocol/path", json!(path)).is_err());
        }
    }

    #[test]
    fn secrets_do_not_print_and_survive_serialization() {
        for kind in ["sstp", "openconnect"] {
            let config: crate::config::ClientProxyConfig = serde_json::from_value(json!({
                "type": kind, "username": "alice", "password": "s3cret", "camouflage_secret": "hidden"
            }))
            .unwrap();
            let debug = format!("{config:?}");
            assert!(
                !debug.contains("s3cret") && !debug.contains("hidden"),
                "{debug}"
            );
            let value = serde_json::to_value(&config).unwrap();
            assert_eq!(value["type"], kind);
            assert_eq!(value["password"], "s3cret");
        }
    }

    #[test]
    fn examples_validate() {
        for yaml in [
            include_str!("../../examples/sstp_client.yaml"),
            include_str!("../../examples/openconnect_client.yaml"),
        ] {
            let configs = serde_yaml::from_str(yaml).unwrap();
            crate::config::create_server_configs(configs).unwrap();
        }
    }
}
