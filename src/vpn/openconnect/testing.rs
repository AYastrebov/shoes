//! An OpenConnect server in miniature, for the end-to-end tests: ocserv's
//! half of the exchange. The auth forms are ocserv's templates
//! (`worker-auth.c:51-106`), the `CONNECT` reply its headers
//! (`worker-vpn.c:2260-2760`), the frames its rules (`worker-vpn.c:2837-3040`).
//! The IP packets the client sends go into a smoltcp interface at
//! [`SERVER_IP`] (and [`SERVER_IP6`]) that echoes TCP and UDP on
//! [`ECHO_PORT`], so the client's whole data path runs.
//!
//! ocserv reads one TLS record per frame and fails a session whose record
//! holds other than one (`worker-vpn.c:1836-1843`, `:3005-3030`). This
//! double cannot see record boundaries through the TLS library, so it
//! counts the client's application-data records on the raw socket and the
//! client's frames after `CONNECT`; a test asserts they match.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use smoltcp::wire::{IpAddress, IpCidr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};

use super::cstp::{self, kind};
use super::xml;
pub use crate::vpn::testing::ECHO_PORT;
use crate::vpn::testing::{RecordCounter, certificate, far_side};

pub const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 1, 1);
pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 1, 7);
pub const SERVER_IP6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x99, 0, 0, 0, 0, 0, 1);
pub const CLIENT_IP6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x99, 0, 0, 0, 0, 0, 7);

#[derive(Clone)]
pub struct Options {
    /// ocserv's camouflage: the first request of a connection must carry
    /// this as its query string, else the answer is a web server's 404.
    pub camouflage_secret: Option<&'static str>,
    /// With camouflage: answer the secretless request with ocserv's
    /// `camouflage_realm` 401 instead of the 404.
    pub camouflage_realm: bool,
    pub username: &'static str,
    pub password: &'static str,
    /// The groups offered in a `<select>`; none means no select.
    pub groups: Vec<&'static str>,
    /// Ask for a second password in a second form, as ocserv with two
    /// passwords configured does.
    pub second_password: bool,
    /// Echo the submitted username and password in the 401's reason and in
    /// a second form's label, as a careless gateway might; the client's
    /// error must not repeat them.
    pub echo_credentials: bool,
    /// After a correct login, ask for the password again in a form, as a
    /// challenge or one-time-code server does -- and as ocserv does after
    /// a wrong password, with a different message.
    pub ask_password_again: bool,
    /// The `<message>` of that second form.
    pub password_again_message: &'static str,
    /// Assign an IPv6 address too.
    pub ipv6: bool,
    /// Give [`SERVER_IP`] as the DNS server.
    pub dns: bool,
    /// `X-CSTP-DPD` and `X-CSTP-Keepalive`, in seconds; 0 omits the header.
    pub dpd: u32,
    pub keepalive: u32,
    /// The link MTU, from which `X-CSTP-MTU` is derived as ocserv does.
    pub link_mtu: u16,
    /// Shrink the accepted socket's receive buffer to this, so a stalled
    /// server backs the client up within a few kilobytes instead of the
    /// megabytes loopback otherwise absorbs.
    pub receive_buffer: Option<usize>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            camouflage_secret: None,
            camouflage_realm: false,
            username: "alice",
            password: "correct horse",
            groups: vec![],
            second_password: false,
            echo_credentials: false,
            ask_password_again: false,
            password_again_message: "Enter the next token",
            ipv6: false,
            dns: true,
            dpd: 90,
            keepalive: 32400,
            link_mtu: 1434,
            receive_buffer: None,
        }
    }
}

#[derive(Default)]
pub struct Stats {
    /// Successful authentications.
    pub logins: AtomicUsize,
    /// `CONNECT`s accepted.
    pub sessions: AtomicUsize,
    /// TLS records of application data the client sent, on every
    /// connection.
    pub client_records: Arc<AtomicUsize>,
    /// CSTP frames the client sent after `CONNECT`, of every type.
    pub client_frames: AtomicUsize,
    /// IP packets among them.
    pub client_packets: AtomicUsize,
    /// DPD requests the client sent.
    pub client_dpd_requests: AtomicUsize,
    /// DPD responses the client sent to this server's requests.
    pub client_dpd_responses: AtomicUsize,
    /// Keepalives the client sent.
    pub client_keepalives: AtomicUsize,
    /// DISCONNECT frames the client sent, with the user-disconnect reason.
    pub byes: AtomicUsize,
    /// The groups the client selected, in order.
    pub groups_selected: Mutex<Vec<String>>,
    /// Make the next `CONNECT` refuse its cookie with a 401, once.
    pub refuse_next_cookie: AtomicBool,
    /// Stop answering DPD requests and sending anything: a dead peer.
    pub mute: AtomicBool,
    /// Milliseconds the tunnel stops reading the client for, once: the
    /// client's socket fills, and its TLS layer with it.
    pub stall_ms: AtomicU64,
    /// Rung to make every live session send DISCONNECT.
    pub disconnect: Notify,
    /// Rung to make every live session send TERMINATE.
    pub terminate: Notify,
    /// Rung to make every live session send a DPD request with a payload.
    pub dpd: Notify,
    /// Rung to make every live session send a DPD request whose echo would
    /// not fit one TLS record.
    pub big_dpd: Notify,
    /// Rung to make every live session send a frame of an unknown type and
    /// then a data packet.
    pub unknown_frame: Notify,
    /// Cookies issued, which `CONNECT` must present one of.
    cookies: Mutex<HashSet<String>>,
}

pub struct TestServer {
    pub address: SocketAddr,
    /// SHA-256 of the certificate, as `server_fingerprints` takes it.
    pub fingerprint: String,
    pub stats: Arc<Stats>,
}

pub async fn start(options: Options) -> TestServer {
    let (config, _, fingerprint) = certificate();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stats = Arc::new(Stats::default());
    let server_stats = stats.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (config, options, stats) = (config.clone(), options.clone(), server_stats.clone());
            tokio::spawn(async move {
                let _ = serve(tcp, config, options, stats).await;
            });
        }
    });

    TestServer {
        address,
        fingerprint,
        stats,
    }
}

struct RequestHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl RequestHead {
    fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn cookie(&self, name: &str) -> Option<&str> {
        self.get("cookie")?
            .split(';')
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }
}

/// One request's head and body; `Ok(None)` when the client went away.
async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<(RequestHead, Vec<u8>, usize)>> {
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let text = String::from_utf8_lossy(&buf[..end]).to_string();
    let mut lines = text.split("\r\n");
    let mut words = lines.next().unwrap_or_default().split(' ');
    let head = RequestHead {
        method: words.next().unwrap_or_default().to_string(),
        target: words.next().unwrap_or_default().to_string(),
        headers: lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect(),
    };
    buf.drain(..end);
    let len: usize = head
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body: Vec<u8> = buf.drain(..len).collect();
    Ok(Some((head, body, end + len)))
}

const FORM_HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
    <config-auth client=\"vpn\" type=\"auth-request\">\n<version who=\"sg\">0.1(1)</version>\n";

fn login_form(options: &Options, message: &str, second: bool) -> String {
    let mut doc = format!(
        "{FORM_HEAD}<auth id=\"main\">\n<message>{message}</message>\n<form method=\"post\" action=\"/auth\">\n"
    );
    if second {
        let label = if options.echo_credentials {
            format!("Password2 ({}):", options.password)
        } else {
            "Password2:".to_string()
        };
        doc.push_str(&format!(
            "<input type=\"password\" name=\"secondary_password\" label=\"{label}\" />\n",
        ));
    } else {
        doc.push_str("<input type=\"text\" name=\"username\" label=\"Username:\" />\n");
        doc.push_str("<input type=\"password\" name=\"password\" label=\"Password:\" />\n");
        if !options.groups.is_empty() {
            doc.push_str("<select name=\"group_list\" label=\"Group:\">\n");
            for group in &options.groups {
                doc.push_str(&format!("<option>{group}</option>\n"));
            }
            doc.push_str("</select>\n");
        }
    }
    doc.push_str("</form></auth>\n</config-auth>");
    doc
}

const SUCCESS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
    <config-auth client=\"vpn\" type=\"complete\">\n<version who=\"sg\">0.1(1)</version>\n\
    <auth id=\"success\">\n<title>SSL VPN Service</title></auth></config-auth>\n";

async fn respond<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    extra_headers: &[String],
    body: &str,
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for h in extra_headers {
        out.push_str(h);
        out.push_str("\r\n");
    }
    out.push_str(&format!(
        "Content-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\nX-Transcend-Version: 1\r\n\r\n{body}",
        body.len()
    ));
    stream.write_all(out.as_bytes()).await?;
    stream.flush().await
}

async fn serve(
    tcp: TcpStream,
    config: Arc<rustls::ServerConfig>,
    options: Options,
    stats: Arc<Stats>,
) -> std::io::Result<()> {
    if let Some(size) = options.receive_buffer {
        socket2::SockRef::from(&tcp)
            .set_recv_buffer_size(size)
            .unwrap();
    }
    let counted = RecordCounter::new(tcp, stats.client_records.clone());
    let mut tls = tokio_rustls::TlsAcceptor::from(config)
        .accept(counted)
        .await?;
    let mut buf = Vec::new();
    let mut camouflage_passed = options.camouflage_secret.is_none();
    let mut auth_state = AuthState::Inactive;
    let context: String = (0..8)
        .map(|_| format!("{:02x}", rand::random::<u8>()))
        .collect();

    loop {
        let Some((head, body, request_len)) = read_request(&mut tls, &mut buf).await? else {
            return Ok(());
        };
        // ocserv checks the secret on GET and POST until it has passed once
        // on the connection (`worker-vpn.c:1060-1073`), and strips it from
        // the URL only then: a query on any other request stays in the URL
        // and matches no handler, a 404 (`worker-vpn.c:1076-1082`).
        let checked_before = camouflage_passed;
        if head.target.contains('?') && (checked_before || head.method == "CONNECT") {
            tls.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        }
        if !camouflage_passed && head.method != "CONNECT" {
            let secret = options.camouflage_secret.unwrap();
            match head.target.split_once('?') {
                Some((_, query)) if query == secret || query.starts_with(&format!("{secret}&")) => {
                    camouflage_passed = true;
                }
                _ => {
                    // `worker-vpn.c:1066-1069`: a 401 with the realm when
                    // one is configured, else a 404.
                    if options.camouflage_realm {
                        tls.write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"intranet\"\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await?;
                    } else {
                        tls.write_all(
                            b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await?;
                    }
                    return Ok(());
                }
            }
        }
        let path = head
            .target
            .split('?')
            .next()
            .unwrap_or_default()
            .to_string();
        let agent = head.get("user-agent").unwrap_or_default();
        assert!(
            agent.starts_with("AnyConnect-compatible OpenConnect"),
            "the user agent selects ocserv's modern forms: {agent}"
        );
        match head.method.as_str() {
            "POST" => {
                assert_eq!(head.get("x-aggregate-auth"), Some("1"));
                assert!(head.get("x-pad").is_some(), "the request is padded");
                assert_eq!(
                    request_len % 64,
                    0,
                    "the padded request is a multiple of 64 bytes, not {request_len}"
                );
                let doc = xml::parse(&String::from_utf8_lossy(&body)).unwrap();
                assert_eq!(doc.name, "config-auth");
                let kind = doc.attribute("type").unwrap_or_default().to_string();
                let set_context =
                    format!("Set-Cookie: webvpncontext={context}; Max-Age=300; Secure; HttpOnly");
                match (kind.as_str(), &auth_state) {
                    ("init", _) => {
                        assert_eq!(path, "/");
                        assert_eq!(doc.child("version").unwrap().attribute("who"), Some("vpn"));
                        assert!(doc.child("device-id").is_some());
                        assert!(
                            doc.child("group-access")
                                .unwrap()
                                .text()
                                .starts_with("https://"),
                            "group-access is the URL"
                        );
                        auth_state = AuthState::Asked;
                        respond(
                            &mut tls,
                            "200 OK",
                            &[set_context],
                            &login_form(
                                &options,
                                "Please enter your username and password.",
                                false,
                            ),
                        )
                        .await?;
                    }
                    ("auth-reply", AuthState::Asked) => {
                        assert_eq!(path, "/auth");
                        assert_eq!(head.cookie("webvpncontext"), Some(context.as_str()));
                        let auth = doc.child("auth").unwrap();
                        let username = auth.child("username").map(xml::Element::text);
                        let password = auth.child("password").map(xml::Element::text);
                        if let Some(group) = doc.child("group-select") {
                            let group = group.text();
                            assert!(options.groups.contains(&group.as_str()), "{group}");
                            stats.groups_selected.lock().unwrap().push(group);
                        } else {
                            assert!(
                                options.groups.is_empty(),
                                "a group was offered and none chosen"
                            );
                        }
                        let ok = username.as_deref() == Some(options.username)
                            && password.as_deref() == Some(options.password);
                        if !ok {
                            // `worker-auth.c:2287-2297`.
                            let reason = if options.echo_credentials {
                                format!(
                                    "Authentication failed for {}:{}",
                                    username.unwrap_or_default(),
                                    password.unwrap_or_default()
                                )
                            } else {
                                "Authentication failed".to_string()
                            };
                            tls.write_all(
                                format!("HTTP/1.1 401 {reason}\r\nContent-Length: 0\r\n\r\n")
                                    .as_bytes(),
                            )
                            .await?;
                            return Ok(());
                        }
                        if options.second_password {
                            auth_state = AuthState::AskedSecond;
                            respond(
                                &mut tls,
                                "200 OK",
                                &[set_context],
                                &login_form(&options, "Please enter your password.", true),
                            )
                            .await?;
                            continue;
                        }
                        if options.ask_password_again {
                            auth_state = AuthState::AskedSecond;
                            let challenge = format!(
                                "{FORM_HEAD}<auth id=\"main\">\n<message>{}</message>\n\
                                 <form method=\"post\" action=\"/auth\">\n\
                                 <input type=\"password\" name=\"password\" label=\"Challenge:\" />\n\
                                 </form></auth>\n</config-auth>",
                                options.password_again_message
                            );
                            respond(&mut tls, "200 OK", &[set_context], &challenge).await?;
                            continue;
                        }
                        auth_state = AuthState::Done;
                        let cookie: String = (0..16)
                            .map(|_| format!("{:02x}", rand::random::<u8>()))
                            .collect();
                        stats.cookies.lock().unwrap().insert(cookie.clone());
                        stats.logins.fetch_add(1, Ordering::SeqCst);
                        respond(
                            &mut tls,
                            "200 OK",
                            &[
                                "Connection: Keep-Alive".to_string(),
                                format!("Set-Cookie: webvpncontext={context}; Secure; HttpOnly"),
                                format!("Set-Cookie: webvpn={cookie}; Secure; HttpOnly"),
                                "Set-Cookie: webvpnc=; expires=Thu, 01 Jan 1970 22:00:00 GMT; path=/; Secure; HttpOnly".to_string(),
                            ],
                            SUCCESS,
                        )
                        .await?;
                    }
                    ("auth-reply", AuthState::AskedSecond) => {
                        panic!(
                            "the client answered a second-factor form: {}",
                            String::from_utf8_lossy(&body)
                        );
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
            "CONNECT" => {
                assert_eq!(path, "/CSCOSSLC/tunnel");
                let presented = head.cookie("webvpn").map(str::to_string);
                let known = presented
                    .as_ref()
                    .is_some_and(|c| stats.cookies.lock().unwrap().contains(c));
                if !known || stats.refuse_next_cookie.swap(false, Ordering::SeqCst) {
                    // `worker-auth.c:1296-1312`: 405 under camouflage
                    // before the check passed, else 401.
                    let status = if options.camouflage_secret.is_some() && !camouflage_passed {
                        "405 Method Not Allowed"
                    } else {
                        "401 Cookie is not acceptable"
                    };
                    tls.write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
                        .await?;
                    return Ok(());
                }
                assert_eq!(head.get("x-cstp-version"), Some("1"));
                assert!(head.get("x-cstp-mtu").is_some());
                assert!(head.get("x-cstp-base-mtu").is_some());
                assert!(
                    head.get("x-cstp-address-type")
                        .is_some_and(|t| t.contains("IPv4"))
                );
                stats.sessions.fetch_add(1, Ordering::SeqCst);
                let link_mtu: u16 = head
                    .get("x-cstp-base-mtu")
                    .and_then(|v| v.parse().ok())
                    .map(|v: u16| v.min(options.link_mtu))
                    .unwrap_or(options.link_mtu);
                // `worker-vpn.c:2724-2728`, `worker.h:219`: the data MTU
                // is the link MTU less the IP and UDP headers.
                let data_mtu = link_mtu - 28;
                let mut reply = String::from(
                    "HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\nX-CSTP-Server-Name: ocserv\r\n",
                );
                if options.dpd > 0 {
                    reply.push_str(&format!("X-CSTP-DPD: {}\r\n", options.dpd));
                }
                reply.push_str(&format!(
                    "X-CSTP-Address: {CLIENT_IP}\r\nX-CSTP-Netmask: 255.255.255.0\r\n"
                ));
                if options.ipv6 {
                    reply.push_str(&format!(
                        "X-CSTP-Address-IP6: {CLIENT_IP6}/64\r\nX-CSTP-Netmask: {CLIENT_IP6}/64\r\n"
                    ));
                }
                if options.dns {
                    reply.push_str(&format!("X-CSTP-DNS: {SERVER_IP}\r\n"));
                }
                if options.keepalive > 0 {
                    reply.push_str(&format!("X-CSTP-Keepalive: {}\r\n", options.keepalive));
                }
                reply.push_str(&format!(
                    "X-CSTP-Idle-Timeout: none\r\nX-CSTP-Smartcard-Removal-Disconnect: true\r\n\
                     X-CSTP-Rekey-Time: 172800\r\nX-CSTP-Rekey-Method: ssl\r\n\
                     X-CSTP-Session-Timeout: none\r\nX-CSTP-Disconnected-Timeout: none\r\n\
                     X-CSTP-Keep: true\r\nX-CSTP-TCP-Keepalive: true\r\nX-CSTP-License: accept\r\n\
                     X-CSTP-Base-MTU: {link_mtu}\r\nX-CSTP-MTU: {data_mtu}\r\n\r\n"
                ));
                tls.write_all(reply.as_bytes()).await?;
                tls.flush().await?;
                return tunnel(tls, buf, options, stats).await;
            }
            other => panic!("unexpected method {other}"),
        }
    }
}

#[derive(Debug)]
enum AuthState {
    Inactive,
    Asked,
    AskedSecond,
    Done,
}

async fn tunnel(
    tls: tokio_rustls::server::TlsStream<RecordCounter>,
    mut buf: Vec<u8>,
    options: Options,
    stats: Arc<Stats>,
) -> std::io::Result<()> {
    let (mut read, mut write) = tokio::io::split(tls);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        // One frame per write, as ocserv sends them.
        while let Some(bytes) = out_rx.recv().await {
            if write.write_all(&bytes).await.is_err() || write.flush().await.is_err() {
                return;
            }
        }
    });
    let (ip_tx, ip_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let mut addresses = vec![IpCidr::new(IpAddress::Ipv4(SERVER_IP), 24)];
    if options.ipv6 {
        addresses.push(IpCidr::new(IpAddress::Ipv6(SERVER_IP6), 64));
    }
    let far_out = out_tx.clone();
    tokio::spawn(far_side(ip_rx, addresses, move |ip| {
        let mut frame = Vec::with_capacity(cstp::HEADER_LEN + ip.len());
        cstp::encode(&mut frame, kind::DATA, ip);
        let _ = far_out.send(frame);
    }));
    let send = |kind: u8, payload: &[u8]| {
        let mut frame = Vec::new();
        cstp::encode(&mut frame, kind, payload);
        let _ = out_tx.send(frame);
    };

    let mut chunk = [0u8; 4096];
    loop {
        let stall = stats.stall_ms.swap(0, Ordering::SeqCst);
        if stall > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(stall)).await;
        }
        while let Some(len) = cstp::frame_len(&buf)? {
            if buf.len() < len {
                break;
            }
            let frame: Vec<u8> = buf.drain(..len).collect();
            stats.client_frames.fetch_add(1, Ordering::SeqCst);
            let (kind, payload) = cstp::parse(&frame);
            match kind {
                kind::DATA => {
                    stats.client_packets.fetch_add(1, Ordering::SeqCst);
                    let _ = ip_tx.send(payload.to_vec());
                }
                kind::DPD_REQUEST => {
                    stats.client_dpd_requests.fetch_add(1, Ordering::SeqCst);
                    if !stats.mute.load(Ordering::SeqCst) {
                        send(kind::DPD_RESPONSE, payload);
                    }
                }
                kind::DPD_RESPONSE => {
                    assert!(
                        payload == b"probe" || payload.is_empty(),
                        "the response carries the request's contents, or nothing for a request too big to echo"
                    );
                    stats.client_dpd_responses.fetch_add(1, Ordering::SeqCst);
                }
                kind::KEEPALIVE => {
                    stats.client_keepalives.fetch_add(1, Ordering::SeqCst);
                }
                kind::DISCONNECT => {
                    assert_eq!(payload.first(), Some(&cstp::BYE_USER_DISCONNECT));
                    stats.byes.fetch_add(1, Ordering::SeqCst);
                    return Ok(());
                }
                other => panic!("the client sent a frame of type {other}"),
            }
        }
        tokio::select! {
            read = read.read(&mut chunk) => {
                let n = read?;
                if n == 0 {
                    return Ok(());
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            _ = stats.disconnect.notified() => {
                send(kind::DISCONNECT, &[cstp::BYE_USER_DISCONNECT]);
                return Ok(());
            }
            _ = stats.terminate.notified() => {
                send(kind::TERMINATE, &[]);
                return Ok(());
            }
            _ = stats.dpd.notified() => send(kind::DPD_REQUEST, b"probe"),
            _ = stats.big_dpd.notified() => send(kind::DPD_REQUEST, &[0x41; cstp::MAX_PAYLOAD]),
            _ = stats.unknown_frame.notified() => {
                send(42, b"what is this");
                send(kind::KEEPALIVE, &[]);
            }
        }
    }
}
