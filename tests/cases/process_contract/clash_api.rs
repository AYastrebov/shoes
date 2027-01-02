use super::{Process, available_address, reserve_address};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

const SECRET: &str = "controller-test-secret";

#[tokio::test]
async fn controller_accept_recovers_after_descriptor_exhaustion() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let address = available_address();
    let socket = directory.path().join("api.sock");
    let config = directory.path().join("config.yaml");
    std::fs::write(
        &config,
        serde_yaml::to_string(&json!([
            {"clash_api_address":format!("0.0.0.0:{}",address.port()),"secret":SECRET},
            {"clash_api_path":socket,"secret":SECRET}
        ]))
        .unwrap(),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_shoes"));
    command
        .args(["-t", "1", "--no-reload"])
        .arg(&config)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 48,
                rlim_max: 48,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut process = Process::from_child(command.spawn().unwrap());
    process
        .wait_for(&format!(
            "Starting Clash API controller at 0.0.0.0:{}",
            address.port()
        ))
        .await;
    process
        .wait_for(&format!(
            "Starting Clash API controller at {}",
            socket.display()
        ))
        .await;
    process.wait_for("Servers ready").await;
    let mut tcp = Vec::new();
    for _ in 0..64 {
        tcp.push(TcpStream::connect(address).await.unwrap());
    }
    process.wait_for("Clash API TCP accept failed").await;
    let unix = tokio::net::UnixStream::connect(&socket).await.unwrap();
    process.wait_for("Clash API Unix accept failed").await;
    drop(tcp);
    drop(unix);
    assert_eq!(api(address, "GET", "/version", Value::Null).await.0, 200);
    let (status, _, _) = request_io(
        tokio::net::UnixStream::connect(&socket).await.unwrap(),
        "GET",
        "/version",
        Value::Null,
        &[("Authorization", &format!("Bearer {SECRET}"))],
    )
    .await;
    assert_eq!(status, 200);
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

async fn request_io<T>(
    stream: T,
    method: &str,
    path: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> (u16, hyper::HeaderMap, Value)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    timeout(Duration::from_secs(5), async {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "localhost");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = sender
            .send_request(
                request
                    .body(Full::new(Bytes::from(if body.is_null() {
                        Vec::new()
                    } else {
                        serde_json::to_vec(&body).unwrap()
                    })))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            headers,
            if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            },
        )
    })
    .await
    .unwrap()
}

async fn api(address: SocketAddr, method: &str, path: &str, body: Value) -> (u16, Value) {
    let stream = TcpStream::connect(address).await.unwrap();
    let (status, _, value) = request_io(
        stream,
        method,
        path,
        body,
        &[("Authorization", &format!("Bearer {SECRET}"))],
    )
    .await;
    (status, value)
}

async fn websocket(address: SocketAddr) -> hyper_tungstenite::WebSocketStream<TcpStream> {
    websocket_path(address, "/connections?interval=250").await
}

async fn websocket_path(
    address: SocketAddr,
    path: &str,
) -> hyper_tungstenite::WebSocketStream<TcpStream> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let separator = if path.contains('?') { '&' } else { '?' };
    stream.write_all(format!("GET {path}{separator}token={SECRET} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    hyper_tungstenite::WebSocketStream::from_raw_socket(
        stream,
        hyper_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await
}

async fn frame(ws: &mut hyper_tungstenite::WebSocketStream<TcpStream>) -> Value {
    let message = timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    serde_json::from_str(message.to_text().unwrap()).unwrap()
}

async fn egress(marker: u8) -> (SocketAddr, AbortOnDropHandle<()>) {
    egress_on_port(marker, 0).await
}

async fn egress_on_port(marker: u8, port: u16) -> (SocketAddr, AbortOnDropHandle<()>) {
    let listener = TcpListener::bind(("0.0.0.0", port)).await.unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut socket, _) = accepted.unwrap();
                    sessions.spawn(async move {
                        let mut greeting = [0; 3];
                        socket.read_exact(&mut greeting).await?;
                        assert_eq!(greeting, [5, 1, 0]);
                        socket.write_all(&[5, 0]).await?;
                        let mut header = [0; 4];
                        socket.read_exact(&mut header).await?;
                        let length = match header[3] { 1 => 4, 4 => 16, 3 => socket.read_u8().await? as usize, _ => panic!("invalid address") };
                        socket.read_exact(&mut vec![0; length + 2]).await?;
                        socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                        let mut first = true;
                        let mut buffer = [0; 4096];
                        loop {
                            let count = socket.read(&mut buffer).await?;
                            if count == 0 { break; }
                            if first && buffer[..count].starts_with(b"HEAD ") {
                                socket.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await?;
                                break;
                            }
                            first = false;
                            buffer[0] = marker;
                            socket.write_all(&buffer[..count]).await?;
                        }
                        Ok::<_, std::io::Error>(())
                    });
                }
                _ = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
    });
    (address, AbortOnDropHandle::new(task))
}

async fn flow(entry: SocketAddr, marker: u8) -> TcpStream {
    let mut stream =
        shoes_test_support::wireguard::connect(entry.port(), "192.0.2.100:80".parse().unwrap())
            .await
            .unwrap();
    check_flow(&mut stream, marker).await;
    stream
}

async fn check_flow(stream: &mut TcpStream, marker: u8) {
    stream.write_all(b"ping").await.unwrap();
    let mut bytes = [0; 4];
    timeout(Duration::from_secs(3), stream.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes, [marker, b'i', b'n', b'g']);
}

struct Fixture {
    directory: tempfile::TempDir,
    config: Value,
    api: SocketAddr,
    entry: SocketAddr,
    reservations: Option<[std::net::TcpListener; 2]>,
    _egress: Vec<AbortOnDropHandle<()>>,
}

impl Fixture {
    fn outbound_mut(&mut self) -> &mut Value {
        self.config
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["client_group"] == "outbound")
            .unwrap()
    }

    fn tcp_controller_mut(&mut self) -> &mut Value {
        self.config
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry.get("clash_api_address").is_some())
            .unwrap()
    }

    async fn new() -> Self {
        let (east, east_task) = egress(b'E').await;
        let (west, west_task) = egress(b'W').await;
        let directory = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (api_listener, api) = reserve_address();
        let (entry_listener, entry) = reserve_address();
        let config = json!([
            {"clash_api_address":format!("0.0.0.0:{}", api.port()), "secret":SECRET, "cors_origins":["https://dashboard.example"]},
            {"clash_api_path":directory.path().join("api.sock"), "secret":SECRET},
            {"cache_file_path":directory.path().join("cache.db")},
            {"client_group":"outbound", "type":"selector", "default":"east", "client_chains":[
                {"chain": [{"name":"east", "address":east.to_string(), "protocol":{"type":"socks"}}]},
                {"chain": [{"name":"west", "address":west.to_string(), "protocol":{"type":"socks"}}]}
            ]},
            {"name":"local-socks", "address":format!("0.0.0.0:{}", entry.port()), "protocol":{"type":"socks"}, "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":"outbound"}]}
        ]);
        Self {
            directory,
            config,
            api,
            entry,
            reservations: Some([api_listener, entry_listener]),
            _egress: vec![east_task, west_task],
        }
    }
    fn write(&self) {
        std::fs::write(
            self.directory.path().join("config.yaml"),
            serde_yaml::to_string(&self.config).unwrap(),
        )
        .unwrap();
    }
    async fn start(&mut self) -> Process {
        self.write();
        drop(self.reservations.take());
        let mut process =
            Process::start(&self.directory.path().join("config.yaml"), &["--no-reload"]);
        process.wait_for("Servers ready").await;
        process
    }
    async fn stop(&self, process: &mut Process) {
        process.signal(libc::SIGTERM);
        assert!(process.exit().await.success());
    }
    async fn selected(&self) -> Value {
        api(self.api, "GET", "/proxies/outbound", Value::Null)
            .await
            .1["now"]
            .clone()
    }
    async fn wait_selected(&self, name: &str) {
        timeout(Duration::from_secs(10), async {
            while self.selected().await != name {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }
    async fn select(&self, name: &str) {
        assert_eq!(
            api(self.api, "PUT", "/proxies/outbound", json!({"name":name}))
                .await
                .0,
            204
        );
    }
}

#[tokio::test]
async fn fixture_reserves_distinct_listener_ports_until_startup() {
    let mut fixture = Fixture::new().await;
    assert_ne!(fixture.api.port(), fixture.entry.port());
    for address in [fixture.api, fixture.entry] {
        assert_eq!(
            std::net::TcpListener::bind(("0.0.0.0", address.port()))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AddrInUse
        );
    }
    for _ in 0..2 {
        let mut process = fixture.start().await;
        assert!(fixture.reservations.is_none());
        assert_eq!(
            api(fixture.api, "GET", "/version", Value::Null).await.0,
            200
        );
        drop(flow(fixture.entry, b'E').await);
        fixture.stop(&mut process).await;
    }
}

#[tokio::test]
async fn url_test_routes_without_controller_and_can_be_removed_on_reload() {
    let mut fixture = Fixture::new().await;
    fixture
        .config
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry.get("client_group").is_some() || entry.get("rules").is_some());
    let group = fixture.outbound_mut();
    group.as_object_mut().unwrap().remove("default");
    group["type"] = json!("url-test");
    group["url"] = json!("http://probe.invalid/");
    group["interval"] = json!(1);
    group["timeout"] = json!(500);
    group["client_chains"][0]["chain"][0]["address"] = json!(available_address().to_string());
    let mut process = fixture.start().await;
    timeout(Duration::from_secs(5), async {
        loop {
            let result = shoes_test_support::wireguard::connect(
                fixture.entry.port(),
                "192.0.2.100:80".parse().unwrap(),
            )
            .await;
            if let Ok(mut stream) = result {
                check_flow(&mut stream, b'W').await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!fixture.directory.path().join("cache.db").exists());
    let west = fixture.outbound_mut()["client_chains"][1]["chain"][0].clone();
    *fixture.outbound_mut() = json!({
        "client_group":"outbound", "type":"round-robin", "client_chains":[west]
    });
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    let _flow = flow(fixture.entry, b'W').await;
    fixture.stop(&mut process).await;
    std::net::TcpListener::bind(fixture.entry).unwrap();
}

#[tokio::test]
async fn background_url_test_rounds_fill_member_history() {
    let mut fixture = Fixture::new().await;
    let group = fixture.outbound_mut();
    group.as_object_mut().unwrap().remove("default");
    group["type"] = json!("url-test");
    group["url"] = json!("http://probe.invalid/");
    group["interval"] = json!(1);
    group["timeout"] = json!(500);
    group["client_chains"][0]["chain"][0]["address"] = json!(available_address().to_string());
    let mut process = fixture.start().await;
    let proxies = timeout(Duration::from_secs(5), async {
        loop {
            let proxies =
                api(fixture.api, "GET", "/proxies", Value::Null).await.1["proxies"].take();
            if ["east", "west"]
                .iter()
                .all(|name| !proxies[name]["history"].as_array().unwrap().is_empty())
            {
                return proxies;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(proxies["east"]["history"][0]["delay"], 0);
    assert!(proxies["west"]["history"][0]["delay"].as_u64().unwrap() > 0);
    assert_eq!(proxies["outbound"]["now"], "west");
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn fallback_follows_the_first_healthy_member_and_returns_to_it() {
    let mut fixture = Fixture::new().await;
    let group = fixture.outbound_mut();
    group.as_object_mut().unwrap().remove("default");
    group["type"] = json!("fallback");
    group["url"] = json!("http://probe.invalid/");
    group["interval"] = json!(1);
    group["timeout"] = json!(500);
    group["lazy"] = json!(false);
    let east: SocketAddr = group["client_chains"][0]["chain"][0]["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut process = fixture.start().await;
    fixture.wait_selected("east").await;
    let _preferred = flow(fixture.entry, b'E').await;

    drop(fixture._egress.remove(0));
    fixture.wait_selected("west").await;
    let mut moved = flow(fixture.entry, b'W').await;
    let proxies = api(fixture.api, "GET", "/proxies", Value::Null).await.1["proxies"].take();
    let group = &proxies["outbound"];
    assert_eq!(group["type"], "Fallback");
    assert_eq!(group["all"], json!(["east", "west"]));
    let last = |name: &str| {
        proxies[name]["history"].as_array().unwrap().last().unwrap()["delay"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(last("east"), 0);
    assert!(last("west") > 0);
    let (status, _) = api(
        fixture.api,
        "PUT",
        "/proxies/outbound",
        json!({"name":"east"}),
    )
    .await;
    assert_eq!(status, 400);

    let (_, revived) = egress_on_port(b'E', east.port()).await;
    fixture._egress.push(revived);
    fixture.wait_selected("east").await;
    let _returned = flow(fixture.entry, b'E').await;
    // The open flow stays on the member it started on.
    check_flow(&mut moved, b'W').await;
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn delay_tests_beyond_the_probe_limit_wait_instead_of_failing() {
    let stalled = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let mut fixture = Fixture::new().await;
    fixture.outbound_mut()["client_chains"][0]["chain"][0]["address"] = json!(format!(
        "127.0.0.1:{}",
        stalled.local_addr().unwrap().port()
    ));
    let mut process = fixture.start().await;
    let delay = |name: &'static str, timeout: u32| {
        let path =
            format!("/proxies/{name}/delay?url=http%3A%2F%2F192.0.2.100%2F&timeout={timeout}");
        async move { api(fixture.api, "GET", &path, Value::Null).await }
    };
    let slow = futures::future::join_all((0..16).map(|_| delay("east", 1000)));
    let queued = async {
        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(stalled.accept().await.unwrap());
        }
        // Keep the sockets open: closing them would end the last stalled probes early.
        (delay("west", 5000).await, held)
    };
    let (slow, ((status, body), _held)) =
        timeout(Duration::from_secs(10), futures::future::join(slow, queued))
            .await
            .unwrap();
    assert!(slow.iter().all(|(status, _)| *status == 504));
    assert_eq!(status, 200, "{body}");
    // The wait is not part of the measured delay.
    assert!(body["delay"].as_u64().unwrap() < 500, "{body}");
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn failed_activation_restores_control_generation_and_selection() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut old = flow(fixture.entry, b'E').await;
    let generation = api(fixture.api, "GET", "/connections", Value::Null).await.1["connections"][0]
        ["shoesGeneration"]
        .clone();
    let live = fixture.config.clone();
    fixture.outbound_mut()["default"] = json!("west");
    let partial = available_address();
    fixture.config.as_array_mut().unwrap().extend([
        json!({"address":partial.to_string(), "protocol":{"type":"socks"}}),
        json!({"path":fixture.directory.path().join("missing/listener.sock"), "protocol":{"type":"socks"}}),
    ]);
    fixture.write();
    process.signal(libc::SIGHUP);
    process
        .wait_for("Reload rejected; previous servers restored")
        .await;
    assert_eq!(fixture.selected().await, "east");
    check_flow(&mut old, b'E').await;
    let mut restored = flow(fixture.entry, b'E').await;
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    assert!(
        snapshot["connections"]
            .as_array()
            .unwrap()
            .iter()
            .all(|flow| flow["shoesGeneration"] == generation)
    );
    drop(std::net::TcpListener::bind(partial).unwrap());
    fixture.select("west").await;
    check_flow(&mut restored, b'E').await;
    flow(fixture.entry, b'W').await;

    fixture.config = live;
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    assert_eq!(fixture.selected().await, "west");
    flow(fixture.entry, b'W').await;
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn configs_report_which_files_a_reload_applied_or_refused() {
    fn sha256(path: &std::path::Path) -> Value {
        let digest =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &std::fs::read(path).unwrap());
        let hex: String = digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        json!([hex])
    }
    async fn status(address: SocketAddr, attempts: u64) -> Value {
        timeout(Duration::from_secs(10), async {
            loop {
                let (code, configs) = api(address, "GET", "/configs", Value::Null).await;
                assert_eq!(code, 200);
                if configs["shoesReload"]["attempts"] == attempts {
                    return configs["shoesReload"].clone();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap()
    }

    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let path = fixture.directory.path().join("config.yaml");
    let live = fixture.config.clone();

    let initial = status(fixture.api, 0).await;
    assert_eq!(initial["configSha256"], sha256(&path));
    assert_eq!(initial["last"], Value::Null);

    fixture.outbound_mut()["default"] = json!("west");
    fixture.write();
    process.signal(libc::SIGHUP);
    let applied = status(fixture.api, 1).await;
    let accepted = sha256(&path);
    assert!(applied["generation"].as_u64() > initial["generation"].as_u64());
    assert_eq!(applied["configSha256"], accepted);
    assert_eq!(
        applied["last"],
        json!({"applied":true,"configSha256":accepted,"error":null})
    );

    // Every refusal keeps the accepted files and reports no message text.
    let mut attempts = 1;
    let mut refused = async |process: &mut Process, stage: &str, kind: &str, sha: Value| {
        process.signal(libc::SIGHUP);
        attempts += 1;
        let report = status(fixture.api, attempts).await;
        assert_eq!(report["generation"], applied["generation"], "{stage}");
        assert_eq!(report["configSha256"], accepted, "{stage}");
        assert_eq!(
            report["last"],
            json!({"applied":false,"configSha256":sha,"error":{"stage":stage,"kind":kind}})
        );
    };

    std::fs::write(
        &path,
        "- address: LEAKED-SECRET\n  protocol: LEAKED-SECRET\n",
    )
    .unwrap();
    refused(&mut process, "parse", "invalid_input", sha256(&path)).await;

    let mut changed = live.clone();
    changed[0]["secret"] = json!("LEAKED-SECRET");
    std::fs::write(&path, serde_yaml::to_string(&changed).unwrap()).unwrap();
    refused(&mut process, "prepare", "invalid_input", sha256(&path)).await;

    let mut broken = live.clone();
    broken.as_array_mut().unwrap().push(json!({
        "path":fixture.directory.path().join("missing/listener.sock"), "protocol":{"type":"socks"}
    }));
    std::fs::write(&path, serde_yaml::to_string(&broken).unwrap()).unwrap();
    refused(&mut process, "activate", "not_found", sha256(&path)).await;

    std::fs::remove_file(&path).unwrap();
    refused(&mut process, "read", "invalid_input", Value::Null).await;

    fixture.config = live;
    fixture.write();
    process.signal(libc::SIGHUP);
    let repaired = status(fixture.api, 6).await;
    assert_eq!(repaired["configSha256"], sha256(&path));
    assert_eq!(repaired["last"]["applied"], true);
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn reload_status_is_stored_before_the_refusal_is_printed() {
    use std::io::{BufRead, Read};
    use std::process::{Command, Stdio};
    const MARKER: &[u8] = b"current servers retained: ";
    const PADDING: usize = 1 << 20;

    let mut fixture = Fixture::new().await;
    fixture.write();
    drop(fixture.reservations.take());
    let path = fixture.directory.path().join("config.yaml");
    // Two workers: the reload loop blocks on stderr while the controller serves.
    let mut child = Command::new(env!("CARGO_BIN_EXE_shoes"))
        .args(["-t", "2", "--no-reload"])
        .arg(&path)
        .env("RUST_LOG", "error")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut process = Process {
        child,
        lines: tokio::sync::mpsc::unbounded_channel().1,
    };
    let ready = tokio::task::spawn_blocking(move || {
        let mut lines = std::io::BufReader::new(stdout).lines();
        lines.any(|line| line.unwrap() == "Servers ready")
    });
    assert!(
        timeout(Duration::from_secs(8), ready)
            .await
            .unwrap()
            .unwrap()
    );

    // The error quotes this name, so the line cannot fit in the pipe and the
    // process stays inside the print until the rest is read.
    let rules = fixture.config.as_array_mut().unwrap().last_mut().unwrap();
    rules["rules"][0]["client_chain"] = json!("x".repeat(PADDING));
    fixture.write();
    process.signal(libc::SIGHUP);
    let announced = tokio::task::spawn_blocking(move || {
        let (mut seen, mut byte) = (Vec::new(), [0]);
        while !seen.ends_with(MARKER) {
            stderr.read_exact(&mut byte).unwrap();
            seen.push(byte[0]);
        }
        stderr
    });
    let stderr = timeout(Duration::from_secs(8), announced)
        .await
        .unwrap()
        .unwrap();

    let (status, configs) = api(fixture.api, "GET", "/configs", Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(configs["shoesReload"]["attempts"], 1);
    assert_eq!(configs["shoesReload"]["last"]["applied"], false);

    let rest = tokio::task::spawn_blocking(move || {
        let mut line = String::new();
        std::io::BufReader::new(stderr)
            .read_line(&mut line)
            .unwrap();
        line.len()
    });
    let length = timeout(Duration::from_secs(8), rest)
        .await
        .unwrap()
        .unwrap();
    assert!(
        length > PADDING,
        "the line must not fit in a pipe: {length}"
    );
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn selectors_change_real_traffic_and_restore_after_restart() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    assert_eq!(fixture.selected().await, "east");
    let mut old = flow(fixture.entry, b'E').await;
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    assert_eq!(snapshot["connections"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot["uploadTotal"], 4);
    assert_eq!(snapshot["downloadTotal"], 4);
    let id = snapshot["connections"][0]["id"].as_str().unwrap();
    assert_eq!(
        snapshot["connections"][0]["metadata"]["sourceIP"],
        "127.0.0.1"
    );
    assert_eq!(
        snapshot["connections"][0]["metadata"]["sourcePort"],
        old.local_addr().unwrap().port().to_string()
    );
    assert_eq!(
        snapshot["connections"][0]["chains"],
        json!(["east", "outbound"])
    );
    let rules = api(fixture.api, "GET", "/rules", Value::Null).await.1;
    let rule = snapshot["connections"][0]["rule"].as_str().unwrap();
    assert!(rule.contains("0.0.0.0/0") && rule.ends_with(" => outbound"));
    assert_eq!(rule, rules["rules"][0]["type"]);
    assert_eq!(
        snapshot["connections"][0]["rulePayload"],
        rules["rules"][0]["payload"]
    );
    fixture.select("west").await;
    let mut new = flow(fixture.entry, b'W').await;
    check_flow(&mut old, b'E').await;
    let socket = tokio::net::UnixStream::connect(fixture.directory.path().join("api.sock"))
        .await
        .unwrap();
    let (_, _, proxy) = request_io(
        socket,
        "GET",
        "/proxies/outbound",
        Value::Null,
        &[("Authorization", &format!("Bearer {SECRET}"))],
    )
    .await;
    assert_eq!(proxy["now"], "west");
    assert_eq!(
        api(
            fixture.api,
            "DELETE",
            &format!("/connections/{id}"),
            Value::Null
        )
        .await
        .0,
        204
    );
    assert!(!matches!(
        timeout(Duration::from_secs(3), old.read_u8()).await,
        Err(_) | Ok(Ok(_))
    ));
    check_flow(&mut new, b'W').await;
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let source_port = new.local_addr().unwrap().port().to_string();
    let before_reload = snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["metadata"]["sourcePort"] == source_port)
        .unwrap()
        .clone();
    let mut ws = websocket(fixture.api).await;
    frame(&mut ws).await;
    assert_eq!(fixture.outbound_mut()["default"], "east");
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    assert_eq!(fixture.selected().await, "west");
    check_flow(&mut new, b'W').await;
    let mut reopened = flow(fixture.entry, b'W').await;
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let connections = snapshot["connections"].as_array().unwrap();
    let retained = connections
        .iter()
        .find(|entry| entry["id"] == before_reload["id"])
        .unwrap();
    assert_eq!(
        retained["shoesGeneration"],
        before_reload["shoesGeneration"]
    );
    let reopened_port = reopened.local_addr().unwrap().port().to_string();
    let after_reload = connections
        .iter()
        .find(|entry| entry["metadata"]["sourcePort"] == reopened_port)
        .unwrap();
    assert!(
        after_reload["shoesGeneration"].as_u64().unwrap()
            > before_reload["shoesGeneration"].as_u64().unwrap()
    );
    let retained_id = before_reload["id"].as_str().unwrap();
    assert_eq!(
        api(
            fixture.api,
            "DELETE",
            &format!("/connections/{retained_id}"),
            Value::Null
        )
        .await
        .0,
        204
    );
    assert!(
        timeout(Duration::from_secs(3), new.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
            if snapshot["connections"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["id"] != retained_id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    check_flow(&mut reopened, b'W').await;
    frame(&mut ws).await;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.directory.path().join("cache.db.lock"))
        .unwrap();
    assert!(lock.try_lock().is_err());
    assert!(
        api(fixture.api, "GET", "/connections", Value::Null).await.1["uploadTotal"]
            .as_u64()
            .unwrap()
            >= 16
    );
    fixture.stop(&mut process).await;
    assert!(!fixture.directory.path().join("api.sock").exists());
    let mut process = fixture.start().await;
    assert_eq!(fixture.selected().await, "west");
    flow(fixture.entry, b'W').await;
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn chain_choices_route_probe_and_restore_as_whole_paths() {
    let mut fixture = Fixture::new().await;
    let (reservation, prefix) = reserve_address();
    let west = fixture.outbound_mut()["client_chains"][1]["chain"][0].clone();
    fixture.outbound_mut()["client_chains"][1] = json!({"name":"via-west","chain":["prefix",west]});
    fixture.config.as_array_mut().unwrap().extend([
        json!({"client_group":"prefix","client_chains":[{"name":"prefix-client","address":prefix.to_string(),"protocol":{"type":"socks"}}]}),
        json!({"name":"prefix-server","address":format!("0.0.0.0:{}", prefix.port()),"protocol":{"type":"socks"}}),
    ]);
    drop(reservation);
    let mut process = fixture.start().await;
    let mut old = flow(fixture.entry, b'E').await;
    let node = api(fixture.api, "GET", "/proxies/via-west", Value::Null)
        .await
        .1;
    assert_eq!(node["type"], "Relay");
    assert_eq!(node["all"], json!(["prefix", "west"]));
    assert_eq!(node["udp"], false);
    let probe = api(
        fixture.api,
        "GET",
        "/proxies/via-west/delay?url=http%3A%2F%2F192.0.2.1%2F&timeout=2000",
        Value::Null,
    )
    .await;
    assert_eq!(probe.0, 200, "{}", probe.1);
    assert_eq!(fixture.selected().await, "east");
    fixture.select("via-west").await;
    let mut chained = flow(fixture.entry, b'W').await;
    check_flow(&mut old, b'E').await;
    fixture.select("east").await;
    check_flow(&mut chained, b'W').await;
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let source_port = chained.local_addr().unwrap().port().to_string();
    let retained = snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| {
            entry["metadata"]["sourcePort"] == source_port
                && entry["metadata"]["destinationIP"] == "192.0.2.100"
        })
        .unwrap();
    assert_eq!(
        retained["chains"],
        json!(["west", "prefix-client", "prefix", "outbound"])
    );
    fixture.select("via-west").await;
    fixture.stop(&mut process).await;

    let mut process = fixture.start().await;
    assert_eq!(fixture.selected().await, "via-west");
    let mut retained = flow(fixture.entry, b'W').await;
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let retained_port = retained.local_addr().unwrap().port().to_string();
    let before = snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connection| connection["metadata"]["sourcePort"] == retained_port)
        .unwrap();
    let generation = before["shoesGeneration"].as_u64().unwrap();
    let live = fixture.config.clone();
    fixture.outbound_mut()["client_chains"][1]["name"] = json!("via-west-candidate");
    let partial = available_address();
    fixture.config.as_array_mut().unwrap().extend([
        json!({"address":partial.to_string(), "protocol":{"type":"socks"}}),
        json!({"path":fixture.directory.path().join("missing/listener.sock"), "protocol":{"type":"socks"}}),
    ]);
    fixture.write();
    process.signal(libc::SIGHUP);
    process
        .wait_for("Reload rejected; previous servers restored")
        .await;
    assert_eq!(fixture.selected().await, "via-west");
    check_flow(&mut retained, b'W').await;
    let mut restored = flow(fixture.entry, b'W').await;
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let connections = snapshot["connections"].as_array().unwrap();
    for port in [
        retained_port,
        restored.local_addr().unwrap().port().to_string(),
    ] {
        let connection = connections
            .iter()
            .find(|connection| connection["metadata"]["sourcePort"] == port)
            .unwrap();
        assert_eq!(connection["shoesGeneration"].as_u64().unwrap(), generation);
        assert_eq!(
            connection["chains"],
            json!(["west", "prefix-client", "prefix", "outbound"])
        );
    }
    assert!(
        connections
            .iter()
            .any(|connection| connection["id"] == before["id"])
    );
    drop(std::net::TcpListener::bind(partial).unwrap());
    let probe = api(
        fixture.api,
        "GET",
        "/proxies/via-west/delay?url=http%3A%2F%2F192.0.2.1%2F&timeout=2000",
        Value::Null,
    )
    .await;
    assert_eq!(probe.0, 200, "{}", probe.1);

    fixture.config = live;
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    assert_eq!(fixture.selected().await, "via-west");
    check_flow(&mut retained, b'W').await;
    check_flow(&mut restored, b'W').await;
    flow(fixture.entry, b'W').await;
    fixture
        .config
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["name"] != "prefix-server");
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    let mut failed = timeout(
        Duration::from_secs(3),
        shoes_test_support::wireguard::connect(
            fixture.entry.port(),
            "192.0.2.100:80".parse().unwrap(),
        ),
    )
    .await
    .unwrap();
    if let Ok(stream) = &mut failed {
        let _ = stream.write_all(b"ping").await;
        assert!(
            timeout(Duration::from_secs(3), stream.read_u8())
                .await
                .unwrap()
                .is_err()
        );
    }
    assert_eq!(fixture.selected().await, "via-west");
    let unavailable_probe = api(
        fixture.api,
        "GET",
        "/proxies/via-west/delay?url=http%3A%2F%2F192.0.2.1%2F&timeout=2000",
        Value::Null,
    )
    .await;
    assert_eq!(unavailable_probe.0, 503, "{}", unavailable_probe.1);
    let unavailable_node = api(fixture.api, "GET", "/proxies/via-west", Value::Null)
        .await
        .1;
    assert_eq!(
        unavailable_node["history"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["delay"],
        0
    );
    fixture.select("east").await;
    flow(fixture.entry, b'E').await;
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn rule_level_chains_rotate_udp_payloads_over_only_eligible_paths() {
    use shoes_test_support::{
        socks5::Socks5UdpAssociation, test_servers::start_udp_echo_server_with_suffix,
    };
    timeout(Duration::from_secs(30), async {
        let mut fixture = Fixture::new().await;
        let direct = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"direct")
            .await
            .unwrap();
        let relay = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"relay")
            .await
            .unwrap();
        let target = SocketAddr::from(([127, 0, 0, 1], direct.local_addr().port()));
        let trap = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let (prefix_reservation, prefix) = reserve_address();
        let (last_reservation, last) = reserve_address();
        let protocol =
            json!({"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000","udp_enabled":true});
        let entry = fixture
            .config
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["name"] == "local-socks")
            .unwrap();
        entry["rules"][0]
            .as_object_mut()
            .unwrap()
            .remove("client_chain");
        entry["rules"][0]["client_chains"] = json!([
            ["direct"],
            [{"address":format!("127.0.0.1:{}", trap.local_addr().unwrap().port()),"protocol":{"type":"http"}}],
            [{"address":prefix.to_string(),"protocol":{"type":"socks"}},
             {"address":last.to_string(),"protocol":protocol}]
        ]);
        fixture.config.as_array_mut().unwrap().extend([
            json!({"address":format!("0.0.0.0:{}",prefix.port()),"protocol":{"type":"socks"}}),
            json!({"address":format!("0.0.0.0:{}",last.port()),"protocol":protocol,"rules":[
                {"mask":"0.0.0.0/0","action":"allow","override_address":format!("127.0.0.1:{}",relay.local_addr().port())}
            ]}),
        ]);
        drop((prefix_reservation, last_reservation));
        let mut process = fixture.start().await;
        let mut retained = Vec::new();
        for suffix in [b"direct".as_slice(), b"relay", b"direct", b"relay"] {
            let association = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
                .await
                .unwrap();
            assert_eq!(
                association.send_to(target, b"new-").await.unwrap(),
                [b"new-".as_slice(), suffix].concat()
            );
            retained.push((association, suffix));
        }
        for (association, suffix) in retained.into_iter().rev() {
            assert_eq!(
                association.send_to(target, b"pinned-").await.unwrap(),
                [b"pinned-".as_slice(), suffix].concat()
            );
        }
        assert!(
            timeout(Duration::from_millis(20), trap.accept())
                .await
                .is_err()
        );
        fixture.stop(&mut process).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn variable_length_udp_choices_pin_associations_and_fail_closed() {
    use shoes_test_support::{
        socks5::Socks5UdpAssociation, test_servers::start_udp_response_server,
    };
    use std::sync::{Arc, Mutex};

    let mut fixture = Fixture::new().await;
    let received = Arc::new(Mutex::new(Vec::new()));
    let endpoint = |name: &'static str| {
        let received = received.clone();
        start_udp_response_server("0.0.0.0", 0, move |payload, _| {
            received.lock().unwrap().push((name, payload.to_vec()));
            [payload, name.as_bytes()].concat()
        })
    };
    let direct = endpoint("direct").await.unwrap();
    let relay = endpoint("relay").await.unwrap();
    let target = SocketAddr::from(([127, 0, 0, 1], direct.local_addr().port()));
    let (prefix_reservation, prefix) = reserve_address();
    let (last_reservation, last) = reserve_address();
    let protocol =
        json!({"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000","udp_enabled":true});
    fixture.outbound_mut()["client_chains"] = json!([
        {"name":"east","chain":[
            {"name":"udp-prefix","address":prefix.to_string(),"protocol":{"type":"socks"}},
            {"name":"udp-exit","address":last.to_string(),"protocol":protocol}
        ]},
        {"name":"west","protocol":{"type":"direct"}},
        {"name":"tcp-only","address":"192.0.2.1:80","protocol":{"type":"http"}}
    ]);
    fixture.config.as_array_mut().unwrap().extend([
        json!({"address":format!("0.0.0.0:{}",prefix.port()),"protocol":{"type":"socks"}}),
        json!({"address":format!("0.0.0.0:{}",last.port()),"protocol":protocol,"rules":[
            {"mask":"0.0.0.0/0","action":"allow","override_address":format!("127.0.0.1:{}",relay.local_addr().port())}
        ]}),
    ]);
    drop((prefix_reservation, last_reservation));
    let mut process = fixture.start().await;
    let chained = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
        .await
        .unwrap();
    assert_eq!(chained.send_to(target, b"one").await.unwrap(), b"onerelay");
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let source_port = chained.socket().local_addr().unwrap().port().to_string();
    let flow = snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|flow| {
            flow["metadata"]["network"] == "udp"
                && flow["metadata"]["sourcePort"] == source_port
                && flow["metadata"]["inboundName"] == "local-socks"
        })
        .unwrap();
    assert_eq!(
        flow["chains"],
        json!(["udp-exit", "udp-prefix", "outbound"])
    );
    let chained_id = flow["id"].clone();
    fixture.select("west").await;
    let direct = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
        .await
        .unwrap();
    assert_eq!(direct.send_to(target, b"two").await.unwrap(), b"twodirect");
    assert_eq!(
        chained.send_to(target, b"three").await.unwrap(),
        b"threerelay"
    );
    fixture.select("tcp-only").await;
    assert_eq!(
        api(fixture.api, "GET", "/proxies/outbound", Value::Null)
            .await
            .1["udp"],
        false
    );
    let rejected = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
        .await
        .unwrap();
    assert!(
        rejected
            .send_to_with_timeout(
                shoes_test_support::socks5::SocksDestination::Ip(target),
                b"fail-closed",
                Duration::from_millis(300),
            )
            .await
            .is_err()
    );
    assert_eq!(
        direct.send_to(target, b"four").await.unwrap(),
        b"fourdirect"
    );
    assert_eq!(
        chained.send_to(target, b"five").await.unwrap(),
        b"fiverelay"
    );
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let flows = snapshot["connections"].as_array().unwrap();
    let retained = flows.iter().find(|flow| flow["id"] == chained_id).unwrap();
    assert_eq!(
        retained["chains"],
        json!(["udp-exit", "udp-prefix", "outbound"])
    );
    let source_port = direct.socket().local_addr().unwrap().port().to_string();
    let native = flows
        .iter()
        .find(|flow| {
            flow["metadata"]["network"] == "udp"
                && flow["metadata"]["sourcePort"] == source_port
                && flow["metadata"]["inboundName"] == "local-socks"
        })
        .unwrap();
    assert_eq!(native["chains"], json!(["west", "outbound"]));
    fixture.stop(&mut process).await;
    assert_eq!(
        *received.lock().unwrap(),
        [
            ("relay", b"one".to_vec()),
            ("direct", b"two".to_vec()),
            ("relay", b"three".to_vec()),
            ("direct", b"four".to_vec()),
            ("relay", b"five".to_vec()),
        ]
    );
}

#[tokio::test]
async fn auth_errors_rules_providers_and_outbound_probes() {
    let mut fixture = Fixture::new().await;
    let mut unused = super::wireguard_support::client(51820);
    unused["client_chains"][0]["name"] = json!("inactive-wireguard");
    unused["client_chains"][0]["address"] = json!("unresolvable.invalid:51820");
    fixture.config.as_array_mut().unwrap().push(unused);
    let mut process = fixture.start().await;
    assert_eq!(
        api(
            fixture.api,
            "GET",
            "/proxies/inactive-wireguard/delay?url=http%3A%2F%2F192.0.2.1%2F&timeout=1000",
            Value::Null
        )
        .await
        .0,
        503
    );
    for path in [
        "/",
        "/proxies",
        "/connections?token=controller-test-secret",
        "/restart",
    ] {
        let (status, headers, body) = request_io(
            TcpStream::connect(fixture.api).await.unwrap(),
            "GET",
            path,
            Value::Null,
            &[("Origin", "https://dashboard.example")],
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(
            headers["access-control-allow-origin"],
            "https://dashboard.example"
        );
        assert_eq!(body["message"], "Unauthorized");
    }
    let (status, headers, _) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "GET",
        "/version",
        Value::Null,
        &[
            ("Authorization", &format!("Bearer {SECRET}")),
            ("Origin", "null"),
        ],
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(headers["connection"], "close");
    assert!(headers.get("access-control-allow-origin").is_none());
    let (status, version) = api(fixture.api, "GET", "/version", Value::Null).await;
    assert_eq!(status, 200);
    let version = version["version"].as_str().unwrap();
    assert_eq!(version, concat!("shoes ", env!("CARGO_PKG_VERSION")));
    assert!(version.contains("-awgm."), "{version}");
    assert_eq!(
        api(fixture.api, "POST", "/restart", Value::Null).await.0,
        501
    );
    assert_eq!(
        api(fixture.api, "GET", "/missing", Value::Null).await.0,
        404
    );
    assert_eq!(
        api(fixture.api, "PUT", "/proxies/east", json!({"name":"west"}))
            .await
            .0,
        400
    );
    assert_eq!(
        api(
            fixture.api,
            "PUT",
            "/proxies/outbound",
            json!({"name":"missing"})
        )
        .await
        .0,
        400
    );
    for path in ["/providers/proxies", "/providers/rules"] {
        assert_eq!(
            api(fixture.api, "GET", path, Value::Null).await.1,
            json!({"providers":{}})
        );
    }
    let rules = api(fixture.api, "GET", "/rules", Value::Null).await.1;
    assert!(!rules["rules"].as_array().unwrap().is_empty());
    for rule in rules["rules"].as_array().unwrap() {
        assert!(!rule["proxy"].as_str().unwrap().is_empty());
        assert!(rule.get("uuid").is_none() && rule.get("extra").is_none());
    }
    let (status, delay) = api(
        fixture.api,
        "GET",
        "/proxies/outbound/delay?url=http%3A%2F%2F192.0.2.100%2F&timeout=1000",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{delay}");
    assert!(delay["delay"].as_u64().unwrap() > 0);
    assert_eq!(
        api(fixture.api, "GET", "/proxies/outbound", Value::Null)
            .await
            .1["history"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let (status, delays) = api(
        fixture.api,
        "GET",
        "/group/outbound/delay?url=http%3A%2F%2Fproxy-only.invalid%2F&timeout=1000",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{delays}");
    assert_eq!(delays.as_object().unwrap().len(), 2);
    assert_eq!(
        api(fixture.api, "GET", "/connections", Value::Null).await.1["uploadTotal"],
        0
    );
    let url = "http://192.0.2.100/";
    let (status, delay) = api(
        fixture.api,
        "GET",
        "/proxies/east/delay?url=http%3A%2F%2F192.0.2.100%2F&timeout=1000&expected=200",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{delay}");
    assert!(delay["delay"].as_u64().unwrap() > 0);
    let proxy = api(fixture.api, "GET", "/proxies/east", Value::Null)
        .await
        .1;
    assert_eq!(proxy["alive"], true);
    assert_eq!(
        proxy["history"].as_array().unwrap().last().unwrap()["delay"],
        delay["delay"]
    );
    assert_eq!(proxy["extra"][url]["alive"], false);
    assert_eq!(
        proxy["extra"][url]["history"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["delay"],
        0
    );
    assert_eq!(
        api(
            fixture.api,
            "GET",
            "/proxies/east/delay?url=http%3A%2F%2F127.0.0.1%2F&timeout=1000",
            Value::Null
        )
        .await
        .0,
        503
    );
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn controller_dispatch_preserves_preflight_and_error_ordering() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let origin = "https://dashboard.example";
    for (method, status) in [("PUT", 204), ("TRACE", 403)] {
        let (actual, headers, _) = request_io(
            TcpStream::connect(fixture.api).await.unwrap(),
            "OPTIONS",
            "/proxies/outbound",
            Value::Null,
            &[
                ("Origin", origin),
                ("Access-Control-Request-Method", method),
            ],
        )
        .await;
        assert_eq!(actual, status);
        assert_eq!(headers["access-control-allow-origin"], origin);
        assert_eq!(headers["connection"], "close");
        if status == 204 {
            assert_eq!(
                headers["access-control-allow-methods"],
                "GET, POST, PUT, PATCH, DELETE"
            );
            assert_eq!(
                headers["access-control-allow-headers"],
                "Authorization, Content-Type"
            );
            assert_eq!(headers["access-control-max-age"], "300");
        }
    }

    let authorization = format!("Bearer {SECRET}");
    for (path, authenticated, status, message) in [
        ("/%FF", false, 401, "Unauthorized"),
        ("/%FF", true, 400, "invalid path encoding"),
        (
            "/version?token=controller-test-secret",
            false,
            401,
            "Unauthorized",
        ),
        (
            "/traffic?interval=invalid",
            true,
            400,
            "invalid stream parameters",
        ),
    ] {
        let mut headers = vec![("Origin", origin)];
        if authenticated {
            headers.push(("Authorization", authorization.as_str()));
        }
        let (actual, headers, body) = request_io(
            TcpStream::connect(fixture.api).await.unwrap(),
            "GET",
            path,
            Value::Null,
            &headers,
        )
        .await;
        assert_eq!(actual, status, "{path}");
        assert_eq!(body["message"], message);
        assert_eq!(headers["access-control-allow-origin"], origin);
        assert_eq!(headers["connection"], "close");
    }

    let (status, headers, body) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "PUT",
        "/%FF",
        json!({"name": "x".repeat(65 * 1024)}),
        &[("Origin", origin), ("Authorization", &authorization)],
    )
    .await;
    assert_eq!(status, 413);
    assert_eq!(
        body["message"],
        "request body exceeds 64 KiB or is incomplete"
    );
    assert_eq!(headers["access-control-allow-origin"], origin);
    assert_eq!(headers["connection"], "close");
    assert_eq!(
        api(
            fixture.api,
            "GET",
            "/connections?interval=invalid",
            Value::Null
        )
        .await
        .0,
        200
    );
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn wildcard_cors_preserves_authentication_and_preflight_restrictions() {
    let mut fixture = Fixture::new().await;
    fixture.tcp_controller_mut()["cors_origins"] = json!(["*"]);
    let mut process = fixture.start().await;
    let authorization = format!("Bearer {SECRET}");
    for origin in ["https://other.example", "http://localhost:3000", "null"] {
        for (credential, expected) in [
            (None, 401),
            (Some("Bearer wrong"), 401),
            (Some(authorization.as_str()), 200),
        ] {
            let mut headers = vec![("Origin", origin)];
            if let Some(credential) = credential {
                headers.push(("Authorization", credential));
            }
            let (status, headers, _) = request_io(
                TcpStream::connect(fixture.api).await.unwrap(),
                "GET",
                "/version",
                Value::Null,
                &headers,
            )
            .await;
            assert_eq!(status, expected);
            assert_eq!(headers["access-control-allow-origin"], origin);
            assert_eq!(headers["vary"], "Origin");
        }
    }
    let origin = "https://other.example";
    for (method, requested_headers, private_network, expected) in [
        ("PUT", "Authorization, Content-Type", false, 204),
        ("TRACE", "Authorization", false, 403),
        ("PUT", "X-Custom", false, 403),
        ("PUT", "Authorization", true, 403),
    ] {
        let mut headers = vec![
            ("Origin", origin),
            ("Access-Control-Request-Method", method),
            ("Access-Control-Request-Headers", requested_headers),
        ];
        if private_network {
            headers.push(("Access-Control-Request-Private-Network", "true"));
        }
        let (status, headers, _) = request_io(
            TcpStream::connect(fixture.api).await.unwrap(),
            "OPTIONS",
            "/proxies/outbound",
            Value::Null,
            &headers,
        )
        .await;
        assert_eq!(status, expected);
        assert_eq!(headers["access-control-allow-origin"], origin);
        assert!(
            headers
                .get("access-control-allow-private-network")
                .is_none()
        );
    }
    for (token, expected) in [("", 401), ("wrong", 401), (SECRET, 101)] {
        let (status, headers, _) = request_io(
            TcpStream::connect(fixture.api).await.unwrap(),
            "GET",
            &format!("/connections?token={token}"),
            Value::Null,
            &[
                ("Origin", origin),
                ("Connection", "Upgrade"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Version", "13"),
                ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ],
        )
        .await;
        assert_eq!(status, expected);
        assert_eq!(headers["access-control-allow-origin"], origin);
    }
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn defaults_follow_config_without_cache_writes_and_controller_changes_reject_reload() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    assert_eq!(fixture.selected().await, "east");
    flow(fixture.entry, b'E').await;
    fixture.outbound_mut()["default"] = json!("west");
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    assert_eq!(fixture.selected().await, "west");
    flow(fixture.entry, b'W').await;
    assert!(!fixture.directory.path().join("cache.db").exists());
    fixture.stop(&mut process).await;
    fixture.outbound_mut()["default"] = json!("east");
    let mut process = fixture.start().await;
    assert_eq!(fixture.selected().await, "east");
    flow(fixture.entry, b'E').await;
    fixture.tcp_controller_mut()["secret"] = json!("changed-secret");
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("require a restart").await;
    assert_eq!(fixture.selected().await, "east");
    flow(fixture.entry, b'E').await;
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn udp_payload_totals_and_destination_cancellation_are_isolated() {
    use shoes_test_support::{
        socks5::Socks5UdpAssociation, test_servers::start_udp_echo_server_with_suffix,
    };
    let mut fixture = Fixture::new().await;
    fixture.outbound_mut()["client_chains"] = json!([
        {"chain":[{"name":"east", "protocol":{"type":"direct"}}]},
        {"chain":[{"name":"west", "protocol":{"type":"direct"}}]}
    ]);
    let mut process = fixture.start().await;
    let a = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let b = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let a = SocketAddr::from(([127, 0, 0, 1], a.local_addr().port()));
    let b = SocketAddr::from(([127, 0, 0, 1], b.local_addr().port()));
    let udp = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
        .await
        .unwrap();
    assert_eq!(udp.send_to(a, b"first").await.unwrap(), b"first");
    assert_eq!(udp.send_to(b, b"second").await.unwrap(), b"second");
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let connections = snapshot["connections"].as_array().unwrap();
    assert_eq!(connections.len(), 2);
    assert!(
        connections
            .iter()
            .all(|flow| flow["metadata"]["sourceIP"] == "127.0.0.1")
    );
    assert_eq!(snapshot["uploadTotal"], 11);
    assert_eq!(snapshot["downloadTotal"], 11);
    let id = connections
        .iter()
        .find(|flow| flow["metadata"]["destinationPort"].as_str() == Some(&a.port().to_string()))
        .unwrap()["id"]
        .as_str()
        .unwrap();
    assert_eq!(
        api(
            fixture.api,
            "DELETE",
            &format!("/connections/{id}"),
            Value::Null
        )
        .await
        .0,
        204
    );
    timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
            if snapshot["connections"].as_array().unwrap().len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(udp.send_to(b, b"survives").await.unwrap(), b"survives");
    assert_eq!(udp.send_to(a, b"reopened").await.unwrap(), b"reopened");
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    assert_eq!(snapshot["uploadTotal"], 27);
    assert_eq!(snapshot["downloadTotal"], 27);
    assert!(
        snapshot["connections"]
            .as_array()
            .unwrap()
            .iter()
            .all(|flow| flow["id"] != id)
    );
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn stalled_requests_release_shared_connection_budget() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut subscriptions = Vec::new();
    for _ in 0..16 {
        subscriptions.push(websocket(fixture.api).await);
    }
    let mut stalled = Vec::new();
    for _ in 0..48 {
        let mut socket = TcpStream::connect(fixture.api).await.unwrap();
        socket
            .write_all(b"GET /version HTTP/1.1\r\nHost: local")
            .await
            .unwrap();
        stalled.push(socket);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut excess = TcpStream::connect(fixture.api).await.unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(2), excess.read_u8()).await,
        Ok(Err(_))
    ));
    assert!(matches!(
        timeout(Duration::from_secs(17), stalled[0].read_u8()).await,
        Ok(Err(_))
    ));
    drop(stalled);
    assert_eq!(
        api(fixture.api, "GET", "/version", Value::Null).await.0,
        200
    );
    frame(&mut subscriptions[0]).await;
    drop(subscriptions);
    let mut body = TcpStream::connect(fixture.api).await.unwrap();
    body.write_all(format!("PUT /proxies/outbound HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {SECRET}\r\nContent-Length: 100\r\n\r\n{{").as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(12), body.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 408"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(
        api(fixture.api, "GET", "/version", Value::Null).await.0,
        200
    );
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn websocket_ping_before_first_frame_preserves_snapshot() {
    use hyper_tungstenite::tungstenite::Message;
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut ws = websocket_path(fixture.api, "/connections?interval=60000").await;
    ws.send(Message::Ping(b"before-first-frame".to_vec().into()))
        .await
        .unwrap();
    timeout(Duration::from_secs(2), async {
        let mut pong = false;
        let mut snapshot = false;
        while !pong || !snapshot {
            match ws.next().await.unwrap().unwrap() {
                Message::Pong(bytes) => {
                    assert_eq!(&bytes[..], b"before-first-frame");
                    pong = true;
                }
                Message::Text(bytes) => {
                    let frame: Value = serde_json::from_str(&bytes).unwrap();
                    assert!(frame["connections"].is_array());
                    snapshot = true;
                }
                message => panic!("unexpected frame: {message:?}"),
            }
        }
    })
    .await
    .unwrap();
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn shared_rates_live_connection_snapshots_and_ndjson_streams() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut live = flow(fixture.entry, b'E').await;
    let mut connections = websocket(fixture.api).await;
    assert_eq!(frame(&mut connections).await["connections"][0]["upload"], 4);
    let mut rates = websocket_path(fixture.api, "/traffic").await;
    let mut other_rates = websocket_path(fixture.api, "/traffic").await;
    let mut memory = websocket_path(fixture.api, "/memory").await;
    check_flow(&mut live, b'E').await;
    let mut samples = Vec::new();
    for socket in [&mut rates, &mut other_rates] {
        samples.push(
            timeout(Duration::from_secs(3), async {
                loop {
                    let sample = frame(socket).await;
                    if sample["upTotal"] == 8 {
                        break sample;
                    }
                }
            })
            .await
            .unwrap(),
        );
    }
    let rate = &samples[0];
    assert_eq!(rate, &samples[1]);
    assert_eq!(rate["upTotal"], 8);
    assert!(rate["up"].as_u64().unwrap() > 0);
    assert_eq!(frame(&mut memory).await["inuse"], 0);
    assert!(frame(&mut memory).await["inuse"].as_u64().unwrap() > 0);
    let snapshot = timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = frame(&mut connections).await;
            if snapshot["uploadTotal"] == 8 && snapshot["downloadTotal"] == 8 {
                break snapshot;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(snapshot["connections"][0]["upload"], 8);
    assert_eq!(snapshot["connections"][0]["download"], 8);
    let stream = TcpStream::connect(fixture.api).await.unwrap();
    let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(driver));
    let response = sender
        .send_request(
            hyper::Request::builder()
                .uri("/traffic")
                .header("Host", "localhost")
                .header("Authorization", format!("Bearer {SECRET}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    for _ in 0..2 {
        let frame = timeout(Duration::from_secs(3), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let bytes = frame.into_data().unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["upTotal"], 8);
    }
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn failed_save_keeps_routing_and_streams_real_logs_in_both_formats() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut logs = websocket_path(fixture.api, "/logs?level=warning").await;
    let mut structured = websocket_path(fixture.api, "/logs?level=error&format=structured").await;
    std::fs::create_dir(fixture.directory.path().join("cache.db")).unwrap();
    let (status, _) = api(
        fixture.api,
        "PUT",
        "/proxies/outbound",
        json!({"name":"west"}),
    )
    .await;
    assert_eq!(status, 500);
    let event = frame(&mut logs).await;
    assert_eq!(event["type"], "error");
    assert!(
        event["payload"]
            .as_str()
            .unwrap()
            .contains("persist selector choice")
    );
    let event = frame(&mut structured).await;
    assert_eq!(event["level"], "error");
    assert!(event["time"].is_string());
    assert_eq!(event["fields"], json!([]));
    assert_eq!(fixture.selected().await, "east");
    flow(fixture.entry, b'E').await;
    std::fs::remove_dir(fixture.directory.path().join("cache.db")).unwrap();
    fixture.select("west").await;
    flow(fixture.entry, b'W').await;
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn layered_and_multiplexed_tcp_counts_payload_and_cancels_only_one_stream() {
    let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("0.0.0.0", 0)
        .await
        .unwrap();
    let destination = SocketAddr::from(([127, 0, 0, 1], echo.local_addr().port()));
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let vless = json!({"type":"vless", "user_id":shoes_test_support::test_fixture::TEST_UUID});
    let mut mux = vless.clone();
    mux["h2mux"] = json!({});
    struct ProtocolCase {
        name: &'static str,
        server: Value,
        client: Value,
        tls_alpn: Option<&'static str>,
        quic: bool,
        exercise_udp: bool,
    }
    let mut protocols = vec![
        ProtocolCase {
            name: "socks",
            server: json!({"type":"socks"}),
            client: json!({"type":"socks"}),
            tls_alpn: None,
            quic: false,
            exercise_udp: false,
        },
        ProtocolCase {
            name: "http",
            server: json!({"type":"http"}),
            client: json!({"type":"http"}),
            tls_alpn: None,
            quic: false,
            exercise_udp: false,
        },
        ProtocolCase {
            name: "vless",
            server: vless.clone(),
            client: vless.clone(),
            tls_alpn: None,
            quic: false,
            exercise_udp: true,
        },
        ProtocolCase {
            name: "h2mux",
            server: vless.clone(),
            client: mux,
            tls_alpn: None,
            quic: false,
            exercise_udp: true,
        },
        ProtocolCase {
            name: "http2",
            server: json!({"type":"http"}),
            client: json!({"type":"http", "http_version":"h2"}),
            tls_alpn: Some("h2"),
            quic: false,
            exercise_udp: false,
        },
        ProtocolCase {
            name: "anytls",
            server: json!({"type":"anytls", "users":[{"name":"test", "password":"test-secret"}]}),
            client: json!({"type":"anytls", "password":"test-secret"}),
            tls_alpn: Some("h2"),
            quic: false,
            exercise_udp: true,
        },
        ProtocolCase {
            name: "naive",
            server: json!({"type":"naiveproxy", "users":[{"name":"test", "username":"test", "password":"test-secret"}]}),
            client: json!({"type":"naiveproxy", "username":"test", "password":"test-secret"}),
            tls_alpn: Some("h2"),
            quic: false,
            exercise_udp: false,
        },
    ];
    for (name, exercise_udp) in [("shadowsocks", true), ("snell", true), ("trojan", false)] {
        let mut protocol = json!({"type":name, "password":"test-secret"});
        if name != "trojan" {
            protocol["cipher"] = json!("chacha20-ietf-poly1305");
        }
        protocols.push(ProtocolCase {
            name,
            server: protocol.clone(),
            client: protocol,
            tls_alpn: None,
            quic: false,
            exercise_udp,
        });
    }
    for (version, tls_alpn, quic) in [
        ("h1", Some("http/1.1"), false),
        ("h2", Some("h2"), false),
        ("h3", None, true),
    ] {
        let server =
            json!({"type":"xhttp", "path":"/tunnel", "http_version":version, "protocol":vless});
        let mut client = server.clone();
        client["mode"] = json!("stream-one");
        protocols.push(ProtocolCase {
            name: version,
            server,
            client,
            tls_alpn,
            quic,
            exercise_udp: false,
        });
    }
    for ProtocolCase {
        name,
        mut server,
        mut client,
        tls_alpn,
        quic,
        exercise_udp,
    } in protocols
    {
        if let Some(alpn) = tls_alpn {
            server = json!({"type":"tls", "default_tls_target":{"cert":certificate.cert.pem(), "key":certificate.signing_key.serialize_pem(), "alpn_protocols":[alpn], "protocol":server}});
            client = json!({"type":"tls", "sni_hostname":"localhost", "verify":false, "alpn_protocols":[alpn], "protocol":client});
        }
        let directory = tempfile::tempdir().unwrap();
        let (controller_listener, controller) = reserve_address();
        let (remote_listener, remote) = reserve_address();
        let (entry_listener, entry) = reserve_address();
        let server_path = directory.path().join("server.yaml");
        let client_path = directory.path().join("client.yaml");
        let mut server_config = json!([
            {"clash_api_address":format!("0.0.0.0:{}", controller.port()), "secret":SECRET},
            {"name":name, "address":format!("0.0.0.0:{}", remote.port()), "protocol":server, "rules":"allow-all-direct"}
        ]);
        let mut client_config = json!([
            {"address":format!("0.0.0.0:{}", entry.port()), "protocol":{"type":"socks"}, "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":[{"address":remote.to_string(), "protocol":client}]}]}
        ]);
        if quic {
            server_config[1]["transport"] = json!("quic");
            server_config[1]["quic_settings"] = json!({"cert":certificate.cert.pem(), "key":certificate.signing_key.serialize_pem(), "alpn_protocols":["h3"], "num_endpoints":1});
            let outbound = &mut client_config[0]["rules"][0]["client_chain"][0];
            outbound["transport"] = json!("quic");
            outbound["quic_settings"] = json!({"verify":false, "sni_hostname":"localhost", "alpn_protocols":["h3"], "num_endpoints":1});
        }
        std::fs::write(&server_path, serde_yaml::to_string(&server_config).unwrap()).unwrap();
        std::fs::write(&client_path, serde_yaml::to_string(&client_config).unwrap()).unwrap();
        drop(controller_listener);
        drop(remote_listener);
        let mut server = Process::start(&server_path, &["--no-reload"]);
        server.wait_for("Servers ready").await;
        drop(entry_listener);
        let mut client = Process::start(&client_path, &["--no-reload"]);
        client.wait_for("Servers ready").await;
        let payload = vec![b'x'; 4096];
        let mut streams = Vec::new();
        let mut first_id = None;
        for _ in 0..2 {
            let mut stream = timeout(
                Duration::from_secs(5),
                shoes_test_support::wireguard::connect(entry.port(), destination),
            )
            .await
            .unwrap()
            .unwrap();
            stream.write_all(&payload).await.unwrap();
            let mut bytes = vec![0; payload.len()];
            timeout(Duration::from_secs(5), stream.read_exact(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(bytes, payload, "{name}");
            streams.push(stream);
            if first_id.is_none() {
                let snapshot = api(controller, "GET", "/connections", Value::Null).await.1;
                let connections = snapshot["connections"].as_array().unwrap();
                assert_eq!(connections.len(), 1, "{name}: {snapshot}");
                first_id = Some(connections[0]["id"].as_str().unwrap().to_owned());
            }
        }
        let snapshot = api(controller, "GET", "/connections", Value::Null).await.1;
        let connections = snapshot["connections"].as_array().unwrap();
        assert_eq!(connections.len(), 2, "{name}: {snapshot}");
        assert_eq!(snapshot["uploadTotal"], 8192, "{name}: {snapshot}");
        assert_eq!(snapshot["downloadTotal"], 8192, "{name}: {snapshot}");
        assert!(
            connections
                .iter()
                .all(|flow| flow["metadata"]["sourceIP"] == "127.0.0.1"),
            "{name}: {snapshot}"
        );
        let id = first_id.unwrap();
        assert_eq!(
            api(
                controller,
                "DELETE",
                &format!("/connections/{id}"),
                Value::Null
            )
            .await
            .0,
            204
        );
        assert!(
            timeout(Duration::from_secs(3), streams[0].read_u8())
                .await
                .unwrap_or_else(|_| panic!("{name}: cancelled stream did not close"))
                .is_err(),
            "{name}: cancelled stream delivered unexpected data"
        );
        let remaining = timeout(Duration::from_secs(3), async {
            loop {
                let snapshot = api(controller, "GET", "/connections", Value::Null).await.1;
                if snapshot["connections"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|flow| flow["id"] != id)
                {
                    break snapshot;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: cancelled flow remained registered"));
        assert_eq!(
            remaining["connections"].as_array().unwrap().len(),
            1,
            "{name}"
        );
        timeout(Duration::from_secs(3), async {
            streams[1].write_all(&payload).await.unwrap();
            let mut bytes = vec![0; payload.len()];
            streams[1].read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, payload, "{name}: sibling payload");
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: sibling stopped relaying"));
        assert_eq!(
            api(controller, "DELETE", "/connections", Value::Null)
                .await
                .0,
            204
        );
        if exercise_udp {
            timeout(Duration::from_secs(3), async {
                while !api(controller, "GET", "/connections", Value::Null).await.1["connections"]
                    .as_array()
                    .unwrap()
                    .is_empty()
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            let baseline = api(controller, "GET", "/connections", Value::Null).await.1;
            let udp_peer = shoes_test_support::test_servers::start_udp_echo_server_with_suffix(
                "0.0.0.0", 0, b"",
            )
            .await
            .unwrap();
            let destination = SocketAddr::from(([127, 0, 0, 1], udp_peer.local_addr().port()));
            let udp = shoes_test_support::socks5::Socks5UdpAssociation::connect(
                "127.0.0.1",
                entry.port(),
            )
            .await
            .unwrap();
            assert_eq!(
                timeout(
                    Duration::from_secs(5),
                    udp.send_to(destination, b"datagram")
                )
                .await
                .unwrap_or_else(|_| panic!("{name} UDP receive timed out"))
                .unwrap(),
                b"datagram",
                "{name}"
            );
            let snapshot = api(controller, "GET", "/connections", Value::Null).await.1;
            assert_eq!(
                snapshot["uploadTotal"].as_u64().unwrap()
                    - baseline["uploadTotal"].as_u64().unwrap(),
                8,
                "{name}: {snapshot}"
            );
            assert_eq!(
                snapshot["downloadTotal"].as_u64().unwrap()
                    - baseline["downloadTotal"].as_u64().unwrap(),
                8,
                "{name}: {snapshot}"
            );
            assert_eq!(
                snapshot["connections"].as_array().unwrap().len(),
                1,
                "{name}: {snapshot}"
            );
            assert_eq!(
                snapshot["connections"][0]["metadata"]["network"], "udp",
                "{name}"
            );
            assert_eq!(
                snapshot["connections"][0]["metadata"]["sourceIP"], "127.0.0.1",
                "{name}"
            );
        }
        client.signal(libc::SIGTERM);
        server.signal(libc::SIGTERM);
        assert!(client.exit().await.success());
        assert!(server.exit().await.success());
    }
}

/// Forwards to a fallback member's server. Stalled, it holds new connections
/// without answering, so checks time out while the open ones keep working: only
/// shoes itself can then close them.
async fn member_relay(target: SocketAddr) -> (SocketAddr, Arc<AtomicBool>, AbortOnDropHandle<()>) {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let stalled = Arc::new(AtomicBool::new(false));
    let flag = stalled.clone();
    let task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        let mut held = Vec::new();
        loop {
            let (mut inbound, _) = listener.accept().await.unwrap();
            if flag.load(Ordering::SeqCst) {
                held.push(inbound);
                continue;
            }
            sessions.spawn(async move {
                let mut outbound = TcpStream::connect(target).await?;
                tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await
            });
        }
    });
    (address, stalled, AbortOnDropHandle::new(task))
}

async fn assert_closed(stream: &mut TcpStream) {
    let mut bytes = [0; 16];
    let result = timeout(Duration::from_secs(10), stream.read(&mut bytes))
        .await
        .expect("connection stayed open on a failed member");
    assert!(!matches!(result, Ok(count) if count > 0), "{result:?}");
}

#[tokio::test]
async fn fallback_closes_connections_of_a_failed_member_and_no_others() {
    use shoes_test_support::socks5::Socks5UdpAssociation;
    use shoes_test_support::test_fixture::TEST_UUID;

    let (east_probe, _east) = egress(b'E').await;
    let (west_probe, _west) = egress(b'W').await;
    let server = |port: u16, probe: Option<SocketAddr>| {
        let mut rules = Vec::new();
        if let Some(probe) = probe {
            rules.push(json!({"mask":"192.0.2.100/32", "action":"allow",
                "client_chain":{"address":probe.to_string(), "protocol":{"type":"socks"}}}));
        }
        rules.push(json!({"mask":"0.0.0.0/0", "action":"allow", "client_chain":"direct"}));
        json!({"address":format!("0.0.0.0:{port}"),
            "protocol":{"type":"vless", "user_id":TEST_UUID}, "rules":rules})
    };
    let ports: Vec<_> = (0..7).map(|_| reserve_address()).collect();
    let [east, west, hop, api_address, closing, keeping, plain] =
        std::array::from_fn(|index| ports[index].1);
    let (east_relay, east_stalled, _east_relay) =
        member_relay(([127, 0, 0, 1], east.port()).into()).await;
    let (west_relay, west_stalled, _west_relay) =
        member_relay(([127, 0, 0, 1], west.port()).into()).await;
    let node = |name: &str, address: SocketAddr| {
        json!({"client_group":name, "client_chain":{
            "address":address.to_string(), "protocol":{"type":"vless", "user_id":TEST_UUID}}})
    };
    // Both groups reach "east" through two hops; only one closes connections.
    let group = |name: &str, suffix: &str, close: bool| {
        let mut group = json!({"client_group":name, "type":"fallback",
        "url":"http://192.0.2.100/", "interval":1, "timeout":500, "lazy":false,
        "client_chains":[
            {"name":format!("east{suffix}"), "chain":["hop-node", "east-node"]},
            {"name":format!("west{suffix}"), "chain":["west-node"]}
        ]});
        if close {
            group["close_on_failure"] = json!(true);
        }
        group
    };
    let entry = |address: SocketAddr, chain: &str| {
        json!({"address":format!("0.0.0.0:{}", address.port()),
            "protocol":{"type":"socks", "udp_enabled":true},
            "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":chain}]})
    };
    let config = json!([
        {"clash_api_address":format!("0.0.0.0:{}", api_address.port()), "secret":SECRET},
        server(east.port(), Some(east_probe)),
        server(west.port(), Some(west_probe)),
        server(hop.port(), None),
        node("east-node", east_relay),
        node("west-node", west_relay),
        node("hop-node", ([127, 0, 0, 1], hop.port()).into()),
        group("closing", "", true),
        group("keeping", "-kept", false),
        entry(closing, "closing"),
        entry(keeping, "keeping"),
        entry(plain, "east-node"),
    ]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(ports);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;

    let now = |group: &'static str, member: &'static str| async move {
        timeout(Duration::from_secs(10), async {
            loop {
                let proxy = api(
                    api_address,
                    "GET",
                    &format!("/proxies/{group}"),
                    Value::Null,
                )
                .await
                .1;
                if proxy["now"] == member {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{group} never chose {member}"));
    };
    let checked = |member: &'static str, works: bool| async move {
        timeout(Duration::from_secs(10), async {
            loop {
                let proxy = api(
                    api_address,
                    "GET",
                    &format!("/proxies/{member}"),
                    Value::Null,
                )
                .await
                .1;
                if proxy["history"]
                    .as_array()
                    .and_then(|history| history.last())
                    .is_some_and(|last| (last["delay"] != 0) == works)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{member} never reported working={works}"));
    };
    let echo = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let echo_address = SocketAddr::from(([127, 0, 0, 1], echo.local_addr().unwrap().port()));
    let _echo = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut packet = [0; 512];
        loop {
            let (length, peer) = echo.recv_from(&mut packet).await.unwrap();
            echo.send_to(&packet[..length], peer).await.unwrap();
        }
    }));
    // The member each UDP flow of the closing group goes through.
    let udp_routes = || async {
        api(api_address, "GET", "/connections", Value::Null).await.1["connections"]
            .as_array()
            .unwrap()
            .iter()
            // The servers in the same process list their own flows too.
            .filter(|connection| connection["metadata"]["network"] == "udp")
            .map(|connection| connection["chains"].to_string())
            .filter(|chains| chains.contains("\"closing\""))
            .collect::<Vec<_>>()
    };
    let through = |routes: Vec<String>, node: &str| {
        assert!(
            routes.len() == 1 && routes[0].contains(node),
            "{node}: {routes:?}"
        );
    };

    checked("east", true).await;
    checked("west", true).await;
    now("closing", "east").await;
    let mut opened = flow(closing, b'E').await;
    let mut kept = flow(keeping, b'E').await;
    let mut direct = flow(plain, b'E').await;

    // A reload replaces the groups; the connection above must stay watched.
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    checked("east", true).await;
    checked("west", true).await;
    check_flow(&mut opened, b'E').await;
    let datagrams = Socks5UdpAssociation::connect("127.0.0.1", closing.port())
        .await
        .unwrap();
    assert_eq!(
        datagrams.send_to(echo_address, b"one").await.unwrap(),
        b"one"
    );
    through(udp_routes().await, "east-node");

    east_stalled.store(true, Ordering::SeqCst);
    // Chosen before the check has failed, so it must not outlive the switch.
    let mut racing = TcpStream::connect(("127.0.0.1", closing.port()))
        .await
        .unwrap();
    racing.write_all(&[5, 1, 0]).await.unwrap();
    racing.read_exact(&mut [0; 2]).await.unwrap();
    racing
        .write_all(&[5, 1, 0, 1, 192, 0, 2, 100, 0, 80])
        .await
        .unwrap();
    assert_closed(&mut opened).await;
    let mut reply = Vec::new();
    timeout(Duration::from_secs(10), racing.read_to_end(&mut reply))
        .await
        .expect("a connection begun during the switch stayed on the failed member")
        .ok();
    now("closing", "west").await;
    assert!(udp_routes().await.is_empty());
    check_flow(&mut kept, b'E').await;
    check_flow(&mut direct, b'E').await;
    let mut next = flow(closing, b'W').await;
    assert_eq!(
        datagrams.send_to(echo_address, b"two").await.unwrap(),
        b"two"
    );
    through(udp_routes().await, "west-node");

    // Returning to the recovered member closes nothing.
    east_stalled.store(false, Ordering::SeqCst);
    now("closing", "east").await;
    check_flow(&mut next, b'W').await;
    assert_eq!(udp_routes().await.len(), 1);
    let mut returned = flow(closing, b'E').await;

    // The member the group left behind fails later: its connections close then.
    west_stalled.store(true, Ordering::SeqCst);
    assert_closed(&mut next).await;
    timeout(Duration::from_secs(5), async {
        while !udp_routes().await.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a UDP flow stayed on a failed member");
    check_flow(&mut returned, b'E').await;

    // Losing every member closes nothing while the choice stays, until one works.
    east_stalled.store(true, Ordering::SeqCst);
    checked("east", false).await;
    check_flow(&mut returned, b'E').await;
    west_stalled.store(false, Ordering::SeqCst);
    assert_closed(&mut returned).await;
    now("closing", "west").await;
    check_flow(&mut kept, b'E').await;
    check_flow(&mut direct, b'E').await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

#[tokio::test]
async fn rule_set_ranges_are_reported_and_every_change_is_announced() {
    async fn serve(origin: &TcpListener, body: &str) {
        timeout(Duration::from_secs(8), async {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
        })
        .await
        .unwrap();
    }
    // Ranges that merge, one that is a name and one that also needs a port.
    let first = r#"{"version":1,"rules":[{"ip_cidr":["10.0.0.0/25","2001:db8::/33"]},{"ip_cidr":["10.0.0.128/25","2001:db8:8000::/33"]},{"domain":["a.example","b.example"]},{"ip_cidr":["192.0.2.0/24"],"port":[80]}]}"#;
    let second =
        r#"{"version":1,"rules":[{"ip_cidr":["10.0.0.1/32","10.0.0.2/31","10.0.0.4/32"]}]}"#;

    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let config = directory.path().join("config.yaml");
    std::fs::write(
        directory.path().join("local.json"),
        r#"{"version":1,"rules":[{"ip_cidr":["198.51.100.7/32"]}]}"#,
    )
    .unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/SECRET-PATH/list.json?token=SECRETTOKEN",
        origin.local_addr().unwrap()
    );
    let controller = available_address();
    let inbound = available_address();
    let write = |local: bool| {
        // The second configuration also drops the remote list's name.
        let mut rules = vec![
            json!({"name":"remote-list","url":url,"update_interval":"1s",
            "download":{"client_chain":"direct","bootstrap_url":"system"},"action":"block"}),
        ];
        if !local {
            rules[0].as_object_mut().unwrap().remove("name");
        }
        if local {
            rules.push(json!({"name":"local-list","path":"local.json","action":"block"}));
        }
        // Neither of these is a rule set.
        rules.push(json!({"masks":"203.0.113.0/24","action":"block"}));
        rules.push(json!({"masks":"0.0.0.0/0","action":"allow"}));
        std::fs::write(
            &config,
            json!([
                {"clash_api_address":controller.to_string(),"secret":SECRET},
                {"address":inbound.to_string(),"protocol":{"type":"socks"},"rules":rules}
            ])
            .to_string(),
        )
        .unwrap();
    };
    write(true);
    let mut process = Process::start(&config, &[]);
    serve(&origin, first).await;
    process.wait_for("Servers ready").await;

    let (status, answer) = api(controller, "GET", "/shoes/rule-sets", Value::Null).await;
    assert_eq!(status, 200, "{answer}");
    assert!(!answer.to_string().contains("SECRET"), "{answer}");
    let sets = answer["ruleSets"].as_array().unwrap();
    assert_eq!(sets.len(), 2, "{answer}");
    assert_eq!(sets[0]["name"], "local-list");
    assert_eq!(sets[0]["ipv4"], json!(["198.51.100.7/32"]));
    assert_eq!(sets[0]["omitted"], 0);
    assert_eq!(sets[1]["name"], "remote-list");
    assert_eq!(sets[1]["ipv4"], json!(["10.0.0.0/24"]));
    assert_eq!(sets[1]["ipv6"], json!(["2001:db8::/32"]));
    // Two names, and one compound rule.
    assert_eq!(sets[1]["omitted"], 3);
    let summary = |answer: &Value| {
        json!({"revision":answer["revision"],"ruleSets":answer["ruleSets"].as_array().unwrap()
            .iter().map(|set| json!({"name":set["name"],"revision":set["revision"]}))
            .collect::<Vec<_>>()})
    };

    let mut changes = websocket_path(controller, "/shoes/rule-sets/changes").await;
    assert_eq!(frame(&mut changes).await, summary(&answer));

    // An unchanged download announces nothing; a changed one is announced.
    serve(&origin, first).await;
    assert!(
        timeout(Duration::from_millis(500), changes.next())
            .await
            .is_err()
    );
    serve(&origin, second).await;
    process.wait_for("Servers ready").await;
    let announced = frame(&mut changes).await;
    let (_, changed) = api(controller, "GET", "/shoes/rule-sets", Value::Null).await;
    assert_eq!(announced, summary(&changed));
    assert_ne!(changed["revision"], answer["revision"]);
    assert_eq!(changed["ruleSets"][0], answer["ruleSets"][0]);
    assert_eq!(
        changed["ruleSets"][1]["ipv4"],
        json!(["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/32"])
    );
    assert_eq!(changed["ruleSets"][1]["ipv6"], json!([]));

    // So is a reload that drops a set.
    write(false);
    process.wait_for("Servers ready").await;
    let reloaded = frame(&mut changes).await;
    assert_eq!(reloaded["ruleSets"].as_array().unwrap().len(), 1);
    let unnamed = reloaded["ruleSets"][0]["name"].as_str().unwrap();
    let base = format!("http://{}/...#", origin.local_addr().unwrap());
    assert!(
        unnamed.starts_with(&base) && unnamed.len() == base.len() + 8,
        "{unnamed}"
    );
    let (_, answer) = api(controller, "GET", "/shoes/rule-sets", Value::Null).await;
    assert_eq!(answer["ruleSets"][0]["name"], unnamed);
    assert!(!answer.to_string().contains("SECRET"), "{answer}");

    // A later subscriber gets the current list first, over plain HTTP too.
    let mut stream = TcpStream::connect(controller).await.unwrap();
    stream
        .write_all(format!("GET /shoes/rule-sets/changes HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {SECRET}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut received = String::new();
    timeout(Duration::from_secs(3), async {
        while !received.contains("}]}\n") {
            let mut bytes = [0; 1024];
            let length = stream.read(&mut bytes).await.unwrap();
            assert_ne!(length, 0, "{received}");
            received.push_str(std::str::from_utf8(&bytes[..length]).unwrap());
        }
    })
    .await
    .unwrap();
    assert!(
        received.contains(reloaded["revision"].as_str().unwrap()),
        "{received}"
    );

    for path in ["/shoes/rule-sets", "/shoes/rule-sets/changes"] {
        let stream = TcpStream::connect(controller).await.unwrap();
        let (status, _, _) = request_io(stream, "GET", path, Value::Null, &[]).await;
        assert_eq!(status, 401, "{path}");
    }
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

#[tokio::test]
async fn health_reports_silent_dns_servers_and_unsaved_rules_once_per_transition() {
    async fn connect(inbound: SocketAddr, name: &str) {
        let mut stream = TcpStream::connect(inbound).await.unwrap();
        let mut request = vec![5, 1, 0, 5, 1, 0, 3, name.len() as u8];
        request.extend(name.as_bytes());
        request.extend(443u16.to_be_bytes());
        stream.write_all(&request).await.unwrap();
        // No name resolves, so the connection fails once the lookup is over.
        let _ = timeout(Duration::from_secs(8), stream.read_to_end(&mut Vec::new()))
            .await
            .unwrap();
    }
    async fn nothing_new(health: &mut hyper_tungstenite::WebSocketStream<TcpStream>) {
        let message = timeout(Duration::from_millis(300), health.next()).await;
        assert!(message.is_err(), "{message:?}");
    }

    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let config = directory.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_address = origin.local_addr().unwrap();
    let _origin = AbortOnDropHandle::new(tokio::spawn(async move {
        let body = r#"{"version":1,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}"#;
        loop {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    }));
    // Answers every query with NXDOMAIN while it is not silent.
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let silent = Arc::new(AtomicBool::new(false));
    let muted = silent.clone();
    let _dns = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut query = [0; 512];
        loop {
            let (length, peer) = dns.recv_from(&mut query).await.unwrap();
            if !muted.load(Ordering::Relaxed) {
                query[2] |= 0x80;
                query[3] = 0x83;
                dns.send_to(&query[..length], peer).await.unwrap();
            }
        }
    }));

    let (controller, inbound, dead) = (
        available_address(),
        available_address(),
        available_address(),
    );
    let write = |rule_interval: &str| {
        std::fs::write(
            &config,
            json!([
                {"clash_api_address":controller.to_string(),"secret":SECRET},
                {"global_settings":{"rule_cache_dir":"./cache"}},
                // The second server refuses every connection, so the lookup of a
                // missing name ends with its error.
                {"dns_group":"main","dns_servers":[
                    {"url":format!("udp://{dns_address}"),"timeout_secs":1},
                    {"url":format!("https://{dead}/SECRET-PATH"),"timeout_secs":2}
                ]},
                {"address":inbound.to_string(),"protocol":{"type":"socks"},"dns":{"servers":"main"},"rules":[
                    {"name":"remote-list",
                     "url":format!("http://{origin_address}/SECRET-PATH/list.json?token=SECRETTOKEN"),
                     "path":"cache/rules.json","update_interval":rule_interval,
                     "download":{"client_chain":"direct","bootstrap_url":"system"},
                     "action":"block"},
                    {"masks":"0.0.0.0/0","action":"allow"}
                ]}
            ])
            .to_string(),
        )
        .unwrap();
    };
    write("1d");
    let mut process = Process::start(&config, &[]);
    process.wait_for("Servers ready").await;

    let healthy = json!({"dns":[],"ruleCache":[]});
    let failing = json!([{"name":"main","error":"connection_refused"}]);
    let mut health = websocket_path(controller, "/shoes/health").await;
    assert_eq!(frame(&mut health).await, healthy);
    connect(inbound, "missing.example").await;
    nothing_new(&mut health).await;

    // One message for the outage, whatever the number of queries.
    silent.store(true, Ordering::Relaxed);
    connect(inbound, "first.example").await;
    assert_eq!(
        frame(&mut health).await,
        json!({"dns":failing,"ruleCache":[]})
    );
    connect(inbound, "second.example").await;
    nothing_new(&mut health).await;

    // A reload keeps the state, and a later subscriber gets it first.
    let cached = directory.path().join("cache/rules.json");
    std::fs::remove_file(&cached).unwrap();
    std::fs::create_dir(&cached).unwrap();
    write("1s");
    process.wait_for("Servers ready").await;
    let unsaved = frame(&mut health).await;
    assert_eq!(unsaved["dns"], failing);
    assert_eq!(unsaved["ruleCache"].as_array().unwrap().len(), 1);
    assert_eq!(unsaved["ruleCache"][0]["name"], "remote-list");
    let mut stream = TcpStream::connect(controller).await.unwrap();
    stream
        .write_all(format!("GET /shoes/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {SECRET}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut received = String::new();
    timeout(Duration::from_secs(3), async {
        while !received.contains("}]}\n") {
            let mut bytes = [0; 1024];
            let length = stream.read(&mut bytes).await.unwrap();
            assert_ne!(length, 0, "{received}");
            received.push_str(std::str::from_utf8(&bytes[..length]).unwrap());
        }
    })
    .await
    .unwrap();
    assert!(received.contains(&unsaved.to_string()), "{received}");
    assert!(!received.contains("SECRET"), "{received}");

    std::fs::remove_dir(&cached).unwrap();
    assert_eq!(
        frame(&mut health).await,
        json!({"dns":failing,"ruleCache":[]})
    );
    assert!(cached.is_file());

    silent.store(false, Ordering::Relaxed);
    connect(inbound, "third.example").await;
    assert_eq!(frame(&mut health).await, healthy);

    let stream = TcpStream::connect(controller).await.unwrap();
    let (status, _, _) = request_io(stream, "GET", "/shoes/health", Value::Null, &[]).await;
    assert_eq!(status, 401);
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}
