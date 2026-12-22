use crate::{Process, available_address, roundtrip};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const BLOCK: &[u8] = br#"{"version":1,"rules":[{"ip_cidr":["127.0.0.0/8"]}]}"#;
const MISS: &[u8] = br#"{"version":1,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}"#;

fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    std::fs::create_dir(dir.path().join("cache")).unwrap();
    std::fs::set_permissions(
        dir.path().join("cache"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    dir
}

fn cached(path: &Path, body: &[u8]) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::File::open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::now())
        .unwrap();
}

fn write_config(
    path: &Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    url: &str,
    interval: &str,
) -> serde_json::Value {
    let value = serde_json::json!([
        {"global_settings": {"rule_cache_dir": "./cache"}},
        {"address": address.to_string(), "protocol": {"type": "forward", "target": target.to_string()},
         "rules": [
            {"url": url, "path": "cache/rules.json", "update_interval": interval, "download": {"client_chain": "direct", "bootstrap_url": "system"}, "action": "block"},
            {"masks": {"any_destination": true}, "action": "allow"}
         ]}
    ]);
    std::fs::write(path, value.to_string()).unwrap();
    value
}

async fn command(path: &Path, args: &[&str]) -> std::process::Output {
    let path = path.to_owned();
    let args: Vec<_> = args.iter().map(|arg| arg.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_shoes"))
            .args(["-t", "1"])
            .args(args)
            .arg(path)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

/// An offline check accepted a set it could not read, and said so without its URL.
fn assert_unchecked(output: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stdout.contains("Not checked: content of remote rule set "),
        "{stdout}"
    );
    assert!(!stdout.contains("SECRET"), "{stdout}");
}

async fn request(listener: &TcpListener) -> TcpStream {
    request_head(listener).await.0
}

async fn request_head(listener: &TcpListener) -> (TcpStream, String) {
    timeout(Duration::from_secs(8), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() < 16384);
        }
        (stream, String::from_utf8_lossy(&bytes).into_owned())
    })
    .await
    .unwrap()
}

async fn respond(mut stream: TcpStream, body: &[u8]) {
    respond_on(&mut stream, body).await;
}

async fn respond_on(stream: &mut TcpStream, body: &[u8]) {
    stream
        .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes())
        .await
        .unwrap();
    stream.write_all(body).await.unwrap();
}

async fn blocked(address: std::net::SocketAddr) {
    timeout(Duration::from_secs(2), async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let _ = stream.write_all(b"denied").await;
        assert!(stream.read_u8().await.is_err());
    })
    .await
    .unwrap();
}

async fn quiet(child: &mut Process) {
    assert!(
        timeout(Duration::from_secs(6), async {
            while let Some(line) = child.lines.recv().await {
                assert!(!line.contains("SECRET"), "{line}");
                assert!(
                    !line.contains("Servers ready") && !line.contains("Reload rejected"),
                    "{line}"
                );
            }
            panic!("process exited unexpectedly");
        })
        .await
        .is_err()
    );
}

fn write_memory_config(
    path: &Path,
    address: std::net::SocketAddr,
    target: std::net::SocketAddr,
    url: &str,
    interval: &str,
) -> serde_json::Value {
    let mut value = write_config(path, address, target, url, interval);
    value.as_array_mut().unwrap().remove(0);
    value[0]["rules"][0].as_object_mut().unwrap().remove("path");
    std::fs::write(path, value.to_string()).unwrap();
    value
}

#[tokio::test]
async fn memory_sources_bootstrap_once_reuse_on_reload_and_require_network_after_restart() {
    let dir = directory();
    std::fs::remove_dir(dir.path().join("cache")).unwrap();
    let path = dir.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    let mut value = write_memory_config(
        &path,
        address,
        echo.local_addr(),
        &format!("http://{}/rules.json?SECRET", origin.local_addr().unwrap()),
        "7d",
    );
    let duplicate = value[0]["rules"][0].clone();
    value[0]["rules"]
        .as_array_mut()
        .unwrap()
        .insert(0, duplicate);
    std::fs::write(&path, value.to_string()).unwrap();

    let offline = command(&path, &["--dry-run"]).await;
    assert_unchecked(&offline);
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
    let mut child = Process::start(&path, &["--no-reload"]);
    let pending = request(&origin).await;
    assert!(TcpStream::connect(address).await.is_err());
    respond(pending, MISS).await;
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
    drop(origin);

    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    let restarted = command(&path, &["--no-reload"]).await;
    assert!(!restarted.status.success());
    assert!(!String::from_utf8_lossy(&restarted.stdout).contains("Servers ready"));
    assert!(!String::from_utf8_lossy(&restarted.stderr).contains("SECRET"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[tokio::test]
async fn memory_refresh_replaces_rules_and_retains_them_on_unchanged_or_invalid_downloads() {
    let dir = directory();
    std::fs::remove_dir(dir.path().join("cache")).unwrap();
    let path = dir.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    write_memory_config(
        &path,
        address,
        echo.local_addr(),
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        "1s",
    );
    let mut child = Process::start(&path, &["--no-reload"]);
    respond(request(&origin).await, MISS).await;
    child.wait_for("Servers ready").await;
    let mut retained = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut retained).await;
    respond(request(&origin).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(&mut retained).await;
    respond(request(&origin).await, BLOCK).await;
    respond(request(&origin).await, b"SECRET invalid data").await;
    let pending = request(&origin).await;
    quiet(&mut child).await;
    blocked(address).await;
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    drop(pending);
}

#[tokio::test]
async fn memory_refresh_survives_activation_failure_and_recovers_without_download() {
    let dir = directory();
    std::fs::remove_dir(dir.path().join("cache")).unwrap();
    let path = dir.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    let mut value = write_memory_config(
        &path,
        address,
        echo.local_addr(),
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        "1s",
    );
    let mut child = Process::start(&path, &["--no-reload"]);
    respond(request(&origin).await, MISS).await;
    child.wait_for("Servers ready").await;
    let mut retained = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut retained).await;
    let pending = request(&origin).await;
    value[0]["rules"][0]["update_interval"] = serde_json::json!("7d");
    value.as_array_mut().unwrap().push(serde_json::json!({
        "path": dir.path().join("missing/listener.sock"), "protocol": {"type": "socks"}
    }));
    std::fs::write(&path, value.to_string()).unwrap();
    respond(pending, BLOCK).await;
    child
        .wait_for("Reload rejected; previous servers restored")
        .await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    roundtrip(&mut retained).await;
    value.as_array_mut().unwrap().pop();
    std::fs::write(&path, value.to_string()).unwrap();
    drop(origin);
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(&mut retained).await;
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

#[tokio::test]
async fn generated_cache_paths_allow_restart_during_an_origin_outage() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    let mut value = write_memory_config(
        &path,
        address,
        address,
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        "7d",
    );
    value.as_array_mut().unwrap().insert(
        0,
        serde_json::json!({"global_settings": {"rule_cache_dir": "./cache"}}),
    );
    std::fs::write(&path, value.to_string()).unwrap();
    let mut child = Process::start(&path, &["--no-reload"]);
    respond(request(&origin).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    let files: Vec<_> = std::fs::read_dir(dir.path().join("cache"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rules"))
        .collect();
    assert_eq!(files.len(), 1);
    assert_eq!(std::fs::read(&files[0]).unwrap(), BLOCK);
    assert_eq!(std::fs::metadata(&files[0]).unwrap().mode() & 0o777, 0o600);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    drop(origin);
    assert!(command(&path, &["--dry-run"]).await.status.success());
    let mut restarted = Process::start(&path, &["--no-reload"]);
    restarted.wait_for("Servers ready").await;
    blocked(address).await;
    restarted.signal(libc::SIGTERM);
    assert!(restarted.exit().await.success());
}

#[tokio::test]
async fn cache_save_failures_do_not_block_startup_refresh_or_reload() {
    for cold_start in [false, true] {
        let dir = directory();
        let path = dir.path().join("config.yaml");
        let cache = dir.path().join("cache/rules.json");
        let stage = dir.path().join("cache/rules.json.shoes-update.tmp");
        let trap = dir.path().join("untouched");
        std::fs::write(&trap, b"untouched").unwrap();
        std::os::unix::fs::symlink(&trap, &stage).unwrap();
        if !cold_start {
            cached(&cache, MISS);
        }
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
            .await
            .unwrap();
        let address = available_address();
        write_config(
            &path,
            address,
            echo.local_addr(),
            &format!("http://{}/rules.json", origin.local_addr().unwrap()),
            "1s",
        );
        let mut child = Process::start(&path, &["--no-reload"]);
        if !cold_start {
            child.wait_for("Servers ready").await;
            roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
        }
        respond(request(&origin).await, BLOCK).await;
        child.wait_for("Servers ready").await;
        blocked(address).await;
        assert_eq!(std::fs::read(&trap).unwrap(), b"untouched");
        if cold_start {
            assert!(!cache.exists());
        } else {
            assert_eq!(std::fs::read(&cache).unwrap(), MISS);
        }
        let mut cancelled = request(&origin).await;
        child.signal(libc::SIGHUP);
        child.wait_for("Servers ready").await;
        assert!(
            timeout(Duration::from_secs(2), cancelled.read_u8())
                .await
                .unwrap()
                .is_err()
        );
        drop(cancelled);
        blocked(address).await;
        std::fs::remove_file(&stage).unwrap();
        respond(request(&origin).await, BLOCK).await;
        let pending = request(&origin).await;
        assert_eq!(std::fs::read(&cache).unwrap(), BLOCK);
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
        drop(pending);
        drop(origin);
        let mut restarted = Process::start(&path, &["--no-reload"]);
        restarted.wait_for("Servers ready").await;
        blocked(address).await;
        restarted.signal(libc::SIGTERM);
        assert!(restarted.exit().await.success());
    }
}

#[tokio::test]
async fn lost_cache_lease_does_not_block_memory_updates_or_touch_replacement_files() {
    for replace_root in [false, true] {
        let dir = directory();
        let path = dir.path().join("config.yaml");
        let root = dir.path().join("cache");
        let cache = root.join("rules.json");
        cached(&cache, MISS);
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
            .await
            .unwrap();
        let address = available_address();
        write_config(
            &path,
            address,
            echo.local_addr(),
            &format!("http://{}/rules.json", origin.local_addr().unwrap()),
            "1s",
        );
        let mut child = Process::start(&path, &["--no-reload"]);
        child.wait_for("Servers ready").await;
        let pending = request(&origin).await;
        if replace_root {
            std::fs::rename(&root, dir.path().join("original")).unwrap();
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        } else {
            std::fs::remove_file(root.join("owner.lock")).unwrap();
        }
        cached(&root.join("owner.lock"), b"");
        cached(&cache, b"replacement namespace");
        respond(pending, BLOCK).await;
        child.wait_for("Servers ready").await;
        blocked(address).await;
        child.signal(libc::SIGHUP);
        child.wait_for("Servers ready").await;
        blocked(address).await;
        assert_eq!(std::fs::read(&cache).unwrap(), b"replacement namespace");
        assert!(!root.join("rules.json.shoes-update.tmp").exists());
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
    }
}

#[tokio::test]
async fn offline_checks_never_download_and_runtime_refetches_invalid_caches() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let root = dir.path().join("cache");
    let cache = root.join("rules.json");
    std::fs::remove_dir(&root).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    write_config(
        &path,
        address,
        address,
        &format!(
            "http://{}/rules.json?SECRET",
            listener.local_addr().unwrap()
        ),
        "7d",
    );
    assert_unchecked(&command(&path, &["--dry-run"]).await);
    let output = Command::new(env!("CARGO_BIN_EXE_shoes"))
        .args(["check", "-t", "1"])
        .arg(&path)
        .output()
        .unwrap();
    assert_unchecked(&output);
    assert!(!root.exists());
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    cached(&cache, br#"{"version":1,"SECRET":[]}"#);
    let output = command(&path, &["--dry-run"]).await;
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("offline checks never download"), "{error}");
    assert!(!error.contains("SECRET"), "{error}");
    assert_eq!(
        std::fs::read(&cache).unwrap(),
        br#"{"version":1,"SECRET":[]}"#
    );
    let mut child = Process::start(&path, &[]);
    respond(request(&listener).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    assert_eq!(std::fs::read(&cache).unwrap(), BLOCK);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    std::fs::remove_file(&cache).unwrap();
    let external = dir.path().join("external.json");
    cached(&external, MISS);
    std::os::unix::fs::symlink(&external, &cache).unwrap();
    assert!(!command(&path, &["--dry-run"]).await.status.success());
    assert_eq!(std::fs::read(&external).unwrap(), MISS);
    std::fs::remove_file(&cache).unwrap();
    cached(&cache, MISS);
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(!command(&path, &["--dry-run"]).await.status.success());
    assert_eq!(std::fs::read(&cache).unwrap(), MISS);
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn offline_checks_validate_what_an_uncached_source_declares() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let source = serde_json::json!({
        "url": "https://lists.invalid/SECRET-PATH/list?token=SECRET",
        "download": {"client_chain": "direct", "bootstrap_url": "system"},
    });
    let config = |source: &serde_json::Value, extra: Option<serde_json::Value>| {
        let mut config = vec![
            serde_json::json!({"rule_source_group": "remote", "rules": [source]}),
            serde_json::json!({"dns_group": "fake", "dns_servers": "udp://192.0.2.53",
                "fake_ip": {"only_rule_source_group": "remote"}}),
            serde_json::json!({"address": "127.0.0.1:1", "protocol": {"type": "socks"},
            "dns": {"servers": "fake"}, "rules": [
                {"masks": {"rule_source_group": "remote"}, "action": "block"},
                {"masks": {"any_destination": true}, "action": "allow"}
            ]}),
        ];
        config.extend(extra);
        serde_json::Value::Array(config).to_string()
    };
    // A Fake DNS scope needs names; unknown content must not be taken to have none.
    std::fs::write(&path, config(&source, None)).unwrap();
    let output = command(&path, &["--dry-run"]).await;
    assert_unchecked(&output);
    let line =
        |name: &str| format!("Not checked: content of remote rule set {name} (no cached copy)");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let prefix = line("https://lists.invalid/...#");
    let (prefix, suffix) = prefix.split_once(" (").unwrap();
    let found = stdout.lines().find(|line| line.starts_with(prefix));
    assert!(
        found.is_some_and(|line| line.ends_with(suffix) && is_short_hash(&line[prefix.len()..])),
        "{stdout}"
    );
    let mut tagged = source.clone();
    tagged["name"] = serde_json::json!("ads-list");
    std::fs::write(&path, config(&tagged, None)).unwrap();
    let output = command(&path, &["--dry-run"]).await;
    assert_unchecked(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(&line("ads-list")), "{stdout}");
    let named = serde_json::json!({"dns_group": "named", "dns_servers": "udp://192.0.2.53"});
    for (field, value, extra, expected) in [
        (
            "format",
            serde_json::json!("mihomo_yaml"),
            None,
            "requires behavior",
        ),
        (
            "format",
            serde_json::json!("geosite_dat"),
            None,
            "require an explicit code",
        ),
        (
            "code",
            serde_json::json!("cn"),
            None,
            "require an explicit format",
        ),
        (
            "update_interval",
            serde_json::json!("1w"),
            None,
            "update_interval",
        ),
        (
            "url",
            serde_json::json!("ftp://lists.invalid/list"),
            None,
            "requires HTTP(S)",
        ),
        (
            "download",
            serde_json::json!({"client_chain": "missing", "bootstrap_url": "system"}),
            None,
            "missing",
        ),
        (
            "download",
            serde_json::json!({"client_chain": "direct", "bootstrap_url": "named"}),
            Some(named),
            "named DNS groups are not supported",
        ),
    ] {
        let mut broken = source.clone();
        broken[field] = value;
        std::fs::write(&path, config(&broken, extra)).unwrap();
        let output = command(&path, &["--dry-run"]).await;
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{field}: {expected}");
        assert!(error.contains(expected), "{field}: {error}");
    }
}

#[tokio::test]
async fn config_edits_during_bootstrap_survive_watch_rebuilds() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    let mut value = write_config(
        &path,
        address,
        echo.local_addr(),
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        "7d",
    );
    let mut child = Process::start(&path, &[]);
    let pending = request(&origin).await;
    value[1]["rules"][0]["action"] = serde_json::json!("allow");
    std::fs::write(&path, value.to_string()).unwrap();
    respond(pending, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    quiet(&mut child).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

#[tokio::test]
async fn startup_creates_nested_caches_before_listeners_and_holds_the_lease() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let root = dir.path().join("missing/nested/cache");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    let mut value = write_config(
        &path,
        address,
        address,
        &format!("http://{}/rules.json", listener.local_addr().unwrap()),
        "7d",
    );
    value[0]["global_settings"]["rule_cache_dir"] = serde_json::json!("missing/nested/cache");
    value[1]["rules"][0]["path"] = serde_json::json!("missing/nested/cache/rules.json");
    std::fs::write(&path, value.to_string()).unwrap();
    let dry_run = command(&path, &["--dry-run"]).await;
    let check = Command::new(env!("CARGO_BIN_EXE_shoes"))
        .args(["check", "-t", "1"])
        .arg(&path)
        .output()
        .unwrap();
    for output in [dry_run, check] {
        assert_unchecked(&output);
    }
    assert!(!dir.path().join("missing").exists());
    let mut child = Process::start(&path, &[]);
    let pending = request(&listener).await;
    assert!(TcpStream::connect(address).await.is_err());
    let output = command(&path, &[]).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("already owned"));
    respond(pending, BLOCK).await;
    child.wait_for("Servers ready").await;
    assert_eq!(std::fs::read(root.join("rules.json")).unwrap(), BLOCK);
    blocked(address).await;
    quiet(&mut child).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    assert!(command(&path, &["--dry-run"]).await.status.success());
}

#[tokio::test]
async fn restrictive_umasks_require_explicit_cache_directory_setup() {
    use std::os::unix::process::CommandExt;
    // Root can bypass the filesystem access checks exercised here.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for mask in [0o200, 0o400, 0o600, 0o777] {
        let dir = directory();
        let root = dir.path().join("cache");
        std::fs::remove_dir(&root).unwrap();
        let path = dir.path().join("config.yaml");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = available_address();
        write_config(
            &path,
            address,
            address,
            &format!("http://{}/rules.json", listener.local_addr().unwrap()),
            "7d",
        );
        let start = || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_shoes"));
            command
                .args(["-t", "1", "--no-reload"])
                .arg(&path)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            unsafe {
                command.pre_exec(move || {
                    libc::umask(mask);
                    Ok(())
                });
            }
            Process::from_child(command.spawn().unwrap())
        };
        let mut child = start();
        child
            .wait_for(&format!(
                "rule_cache_dir {}: {}",
                root.display(),
                std::io::Error::from_raw_os_error(libc::EACCES),
            ))
            .await;
        assert!(!child.exit().await.success());
        let mode = std::fs::metadata(&root).unwrap().mode() & 0o777;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(u64::from(mode), 0o700 & !u64::from(mask));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        let mut child = start();
        respond(request(&listener).await, MISS).await;
        child.wait_for("Servers ready").await;
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
        assert!(command(&path, &["--dry-run"]).await.status.success());
    }
}

#[tokio::test]
async fn bootstrap_keeps_completed_files_without_activating_a_failed_candidate() {
    for failure in ["download", "compile"] {
        let dir = directory();
        let path = dir.path().join("config.yaml");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = available_address();
        let mut value = write_config(
            &path,
            address,
            address,
            &format!("http://{}/rules.json", listener.local_addr().unwrap()),
            "7d",
        );
        let mut second = value[1]["rules"][0].clone();
        second["path"] = serde_json::json!("cache/second.json");
        if failure == "download" {
            value[1]["rules"].as_array_mut().unwrap().push(second);
        } else {
            value[1]["rules"][0]["action"] = serde_json::json!("allow");
            value[1]["rules"][0]["client_chain"] = serde_json::json!("missing-client");
        }
        std::fs::write(&path, value.to_string()).unwrap();
        let mut child = Process::start(&path, &["--no-reload"]);
        respond(request(&listener).await, BLOCK).await;
        if failure == "download" {
            respond(request(&listener).await, b"DOWNLOADED_SECRET").await;
        }
        assert!(!child.exit().await.success());
        assert_eq!(
            std::fs::read(dir.path().join("cache/rules.json")).unwrap(),
            BLOCK
        );
        assert!(!dir.path().join("cache/second.json").exists());
        assert!(TcpStream::connect(address).await.is_err());
        while let Some(line) = child.lines.recv().await {
            assert!(!line.contains("DOWNLOADED_SECRET"), "{line}");
        }
    }
}

#[tokio::test]
async fn bootstrap_uses_inline_proxy_and_never_falls_back_to_direct() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    let mut value = write_config(
        &path,
        address,
        address,
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        "7d",
    );
    value[1]["rules"][0]["download"]["client_chain"] = serde_json::json!({
        "address": format!("localhost:{}", proxy.local_addr().unwrap().port()), "protocol": {"type": "socks"}
    });
    std::fs::write(&path, value.to_string()).unwrap();
    let mut child = Process::start(&path, &["--no-reload"]);
    let (mut stream, _) = timeout(Duration::from_secs(8), proxy.accept())
        .await
        .unwrap()
        .unwrap();
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    let mut connect = [0; 10];
    stream.read_exact(&mut connect).await.unwrap();
    assert_eq!(&connect[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
    assert_eq!(
        u16::from_be_bytes([connect[8], connect[9]]),
        origin.local_addr().unwrap().port()
    );
    stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .unwrap();
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(stream.read_u8().await.unwrap());
    }
    assert!(TcpStream::connect(address).await.is_err());
    respond(stream, BLOCK).await;
    child.wait_for("Servers ready").await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    std::fs::remove_file(dir.path().join("cache/rules.json")).unwrap();
    drop(proxy);
    let output = command(&path, &[]).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no direct fallback"));
    assert!(
        timeout(Duration::from_millis(100), origin.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn unsupported_bootstrap_routes_only_fail_when_caches_are_missing() {
    for route in ["round-robin", "selector", "url-test", "named-dns", "quic"] {
        let dir = directory();
        let path = dir.path().join("config.yaml");
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = available_address();
        let mut value = write_config(
            &path,
            address,
            address,
            &format!("http://{}/rules.json", origin.local_addr().unwrap()),
            "7d",
        );
        match route {
            "named-dns" => {
                value.as_array_mut().unwrap().push(
                    serde_json::json!({"dns_group": "system", "dns_servers": "tcp://127.0.0.1:1"}),
                );
            }
            "quic" => {
                value[1]["rules"][0]["download"]["client_chain"] = serde_json::json!({"address": "127.0.0.1:1", "transport": "quic", "quic_settings": {"verify": false}, "protocol": {"type": "socks"}});
            }
            _ => {
                let mut group = serde_json::json!({"client_group": "outbound", "type": route, "client_proxies": ["direct"]});
                if route == "url-test" {
                    group["url"] = serde_json::json!("http://probe.invalid/");
                    group["lazy"] = serde_json::json!(true);
                }
                value.as_array_mut().unwrap().push(group);
                value[1]["rules"][0]["download"]["client_chain"] = serde_json::json!("outbound");
            }
        }
        std::fs::write(&path, value.to_string()).unwrap();
        let output = command(&path, &[]).await;
        assert!(!output.status.success(), "{route}");
        let expected = if route == "named-dns" {
            "named DNS groups are not supported"
        } else {
            "missing-cache bootstrap supports only"
        };
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(TcpStream::connect(address).await.is_err());
        assert!(!dir.path().join("cache/rules.json").exists());
        cached(&dir.path().join("cache/rules.json"), MISS);
        let mut child = Process::start(&path, &["--no-reload"]);
        child.wait_for("Servers ready").await;
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
        assert!(
            timeout(Duration::from_millis(100), origin.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn reload_bootstrap_failure_retains_active_traffic_and_success_activates_once() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    let mut value = write_config(
        &path,
        address,
        echo.local_addr(),
        &format!("http://{}/rules.json", listener.local_addr().unwrap()),
        "7d",
    );
    let cache = dir.path().join("cache/rules.json");
    cached(&cache, MISS);
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    let mut retained = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut retained).await;
    std::fs::remove_file(&cache).unwrap();
    let cache = dir.path().join("cache/next.json");
    value[1]["rules"][0]["path"] = serde_json::json!("cache/next.json");
    // SIGHUP here would race the watched edit's delayed FSEvents notification.
    std::fs::write(&path, value.to_string()).unwrap();
    let pending = request(&listener).await;
    roundtrip(&mut retained).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    respond(pending, b"DOWNLOADED_SECRET").await;
    child
        .wait_for("Reload rejected; current servers retained")
        .await;
    assert!(!cache.exists());
    roundtrip(&mut retained).await;
    child.signal(libc::SIGHUP);
    respond(request(&listener).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(&mut retained).await;
    quiet(&mut child).await;
    value[0]["global_settings"]["rule_cache_dir"] = serde_json::json!("./other");
    value[1]["rules"][0]["path"] = serde_json::json!("other/rules.json");
    std::fs::write(&path, value.to_string()).unwrap();
    child.signal(libc::SIGHUP);
    child
        .wait_for("changing rule_cache_dir requires a restart")
        .await;
    assert!(!dir.path().join("other").exists());
    value[0]["global_settings"]["rule_cache_dir"] = serde_json::json!("./cache");
    value[1]["rules"][0]["path"] = serde_json::json!("cache/next.json");
    std::fs::write(&path, value.to_string()).unwrap();
    std::fs::remove_dir_all(dir.path().join("cache")).unwrap();
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    assert!(!dir.path().join("cache").exists());
    blocked(address).await;
    roundtrip(&mut retained).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

#[tokio::test]
async fn refresh_owns_reload_and_retains_noops_failures_and_existing_flows() {
    for flags in [vec![], vec!["--no-reload"]] {
        let dir = directory();
        let path = dir.path().join("config.yaml");
        let cache = dir.path().join("cache/rules.json");
        cached(&cache, MISS);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
            .await
            .unwrap();
        let address = available_address();
        write_config(
            &path,
            address,
            echo.local_addr(),
            &format!(
                "http://{}/rules.json?SECRET",
                listener.local_addr().unwrap()
            ),
            "1s",
        );
        let mut child = Process::start(&path, &flags);
        child.wait_for("Servers ready").await;
        let mut retained = TcpStream::connect(address).await.unwrap();
        roundtrip(&mut retained).await;
        respond(request(&listener).await, BLOCK).await;
        child.wait_for("Servers ready").await;
        blocked(address).await;
        roundtrip(&mut retained).await;
        let original = std::fs::metadata(&cache).unwrap();
        respond(request(&listener).await, BLOCK).await;
        respond(request(&listener).await, b"SECRET invalid data").await;
        let pending = request(&listener).await;
        quiet(&mut child).await;
        assert_eq!(std::fs::read(&cache).unwrap(), BLOCK);
        let current = std::fs::metadata(&cache).unwrap();
        assert_eq!(current.ino(), original.ino());
        assert_eq!(current.modified().unwrap(), original.modified().unwrap());
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
        drop(pending);
        assert!(
            !dir.path()
                .join("cache/rules.json.shoes-update.tmp")
                .exists()
        );
        let mut restarted = Process::start(&path, &["--no-reload"]);
        restarted.wait_for("Servers ready").await;
        blocked(address).await;
        restarted.signal(libc::SIGTERM);
        assert!(restarted.exit().await.success());
    }
}

#[tokio::test]
async fn cache_edits_do_not_replace_retained_rules_but_yaml_remains_watched() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let cache = dir.path().join("cache/rules.json");
    cached(&cache, MISS);
    let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    let mut value = write_config(
        &path,
        address,
        echo.local_addr(),
        "http://127.0.0.1:1/rules.json",
        "7d",
    );
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    cached(&cache, BLOCK);
    quiet(&mut child).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    value[1]["rules"].as_array_mut().unwrap().remove(0);
    std::fs::write(&path, value.to_string()).unwrap();
    child.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

#[tokio::test]
async fn config_edits_cancel_inflight_refresh_without_publishing() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let cache = dir.path().join("cache/rules.json");
    cached(&cache, MISS);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    let mut value = write_config(
        &path,
        address,
        address,
        &format!("http://{}/rules.json", listener.local_addr().unwrap()),
        "1s",
    );
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    let mut pending = request(&listener).await;
    value[1]["rules"] =
        serde_json::json!([{"masks": {"any_destination": true}, "action": "block"}]);
    std::fs::write(&path, value.to_string()).unwrap();
    child.wait_for("Servers ready").await;
    assert!(
        timeout(Duration::from_secs(2), pending.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(std::fs::read(&cache).unwrap(), MISS);
    assert!(
        !dir.path()
            .join("cache/rules.json.shoes-update.tmp")
            .exists()
    );
    blocked(address).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

#[tokio::test]
async fn cancelled_bootstrap_releases_lease_and_recovers_staging() {
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        let dir = directory();
        let path = dir.path().join("config.yaml");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = available_address();
        write_config(
            &path,
            address,
            address,
            &format!("http://{}/rules.json", listener.local_addr().unwrap()),
            "7d",
        );
        let mut first = Process::start(&path, &["--no-reload"]);
        let pending = request(&listener).await;
        first.signal(signal);
        let _ = first.exit().await;
        drop(pending);
        assert!(!dir.path().join("cache/rules.json").exists());
        let stage = dir.path().join("cache/rules.json.shoes-update.tmp");
        cached(&stage, b"abandoned stage");
        assert!(stage.exists());
        let mut recovered = Process::start(&path, &["--no-reload"]);
        respond(request(&listener).await, BLOCK).await;
        recovered.wait_for("Servers ready").await;
        recovered.signal(libc::SIGTERM);
        assert!(recovered.exit().await.success());
        assert!(!stage.exists());
        assert_eq!(
            std::fs::read(dir.path().join("cache/rules.json")).unwrap(),
            BLOCK
        );
    }
}

#[tokio::test]
async fn startup_bind_failure_keeps_installed_cache_for_restart() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let cache = dir.path().join("cache/rules.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = occupied.local_addr().unwrap();
    write_config(
        &path,
        address,
        address,
        &format!("http://{}/rules.json", origin.local_addr().unwrap()),
        "7d",
    );
    let mut child = Process::start(&path, &["--no-reload"]);
    respond(request(&origin).await, BLOCK).await;
    assert!(!child.exit().await.success());
    assert_eq!(std::fs::read(&cache).unwrap(), BLOCK);
    let installed = std::fs::metadata(&cache).unwrap();
    assert!(command(&path, &["--dry-run"]).await.status.success());

    drop(origin);
    drop(occupied);
    let mut restarted = Process::start(&path, &["--no-reload"]);
    restarted.wait_for("Servers ready").await;
    blocked(address).await;
    assert_eq!(std::fs::metadata(&cache).unwrap().ino(), installed.ino());
    restarted.signal(libc::SIGTERM);
    assert!(restarted.exit().await.success());
}

#[tokio::test]
async fn post_install_activation_failure_restores_traffic_and_retry_uses_cache() {
    for refresh in [false, true] {
        let dir = directory();
        let path = dir.path().join("config.yaml");
        let mut cache = dir.path().join("cache/rules.json");
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
            .await
            .unwrap();
        let (reservation, address) = crate::reserve_address();
        let mut value = write_config(
            &path,
            address,
            echo.local_addr(),
            &format!("http://{}/rules.json", origin.local_addr().unwrap()),
            "7d",
        );
        value[0]["global_settings"]["reload_grace_secs"] = serde_json::json!(60);
        std::fs::write(&path, value.to_string()).unwrap();
        cached(&cache, MISS);
        if refresh {
            std::fs::File::open(&cache)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - Duration::from_secs(8 * 86400))
                .unwrap();
        }
        drop(reservation);
        let mut child = Process::start(&path, &["--no-reload"]);
        child.wait_for("Servers ready").await;
        let mut retained = TcpStream::connect(address).await.unwrap();
        roundtrip(&mut retained).await;

        let missing = dir.path().join("missing");
        value.as_array_mut().unwrap().push(serde_json::json!({
            "path": missing.join("listener.sock"), "protocol": {"type": "socks"}
        }));
        std::fs::write(&path, value.to_string()).unwrap();
        if !refresh {
            cache = dir.path().join("cache/changed.json");
            value[1]["rules"][0]["path"] = serde_json::json!("cache/changed.json");
            std::fs::write(&path, value.to_string()).unwrap();
            child.signal(libc::SIGHUP);
        }
        let pending = request(&origin).await;
        roundtrip(&mut retained).await;
        roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
        respond(pending, BLOCK).await;
        child
            .wait_for("Reload rejected; previous servers restored")
            .await;
        assert_eq!(std::fs::read(&cache).unwrap(), BLOCK);
        assert!(
            !dir.path()
                .join("cache/rules.json.shoes-update.tmp")
                .exists()
        );
        let installed = std::fs::metadata(&cache).unwrap();
        roundtrip(&mut retained).await;
        roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;

        drop(origin);
        std::fs::create_dir(&missing).unwrap();
        child.signal(libc::SIGHUP);
        child.wait_for("Servers ready").await;
        blocked(address).await;
        roundtrip(&mut retained).await;
        let current = std::fs::metadata(&cache).unwrap();
        assert_eq!(current.ino(), installed.ino());
        assert_eq!(current.modified().unwrap(), installed.modified().unwrap());
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());

        let mut restarted = Process::start(&path, &["--no-reload"]);
        restarted.wait_for("Servers ready").await;
        blocked(address).await;
        assert_eq!(std::fs::read(&cache).unwrap(), BLOCK);
        restarted.signal(libc::SIGTERM);
        assert!(restarted.exit().await.success());
    }
}

#[cfg(feature = "external-network-tests")]
#[tokio::test]
async fn public_https_bootstrap_and_refresh_use_verified_tls() {
    const URL: &str = "https://raw.githubusercontent.com/cfal/shoes/5fdbe696c57f2f0ed4a59d61deebeea1dfd7e2aa/tests/fixtures/rule_sets/singbox.json";
    const EXPECTED: &[u8] = include_bytes!("../../fixtures/rule_sets/singbox.json");
    for refresh in [false, true] {
        let dir = directory();
        let path = dir.path().join("config.yaml");
        let cache = dir.path().join("cache/rules.json");
        let echo = shoes_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
            .await
            .unwrap();
        let (hit_reservation, hit) = crate::reserve_address();
        let (miss_reservation, miss) = crate::reserve_address();
        let mut value = vec![serde_json::json!({"global_settings": {"rule_cache_dir": "./cache"}})];
        for (address, target) in [(hit, "192.0.2.1:443"), (miss, "198.51.100.1:443")] {
            value.push(serde_json::json!({
                "address": address.to_string(),
                "protocol": {"type": "forward", "target": target},
                "rules": [
                    {"masks": {"url": URL, "path": "cache/rules.json", "update_interval": "7d",
                     "download": {"client_chain": "direct", "bootstrap_url": "system"}},
                     "no_resolve": true, "override_address": echo.local_addr().to_string()},
                    "block-all"
                ]
            }));
        }
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        if refresh {
            cached(&cache, BLOCK);
            std::fs::File::open(&cache)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - Duration::from_secs(8 * 86400))
                .unwrap();
        }
        drop((hit_reservation, miss_reservation));
        let mut child = Process::start(&path, &["--no-reload"]);
        if refresh {
            child.wait_for("Servers ready").await;
        }
        child
            .wait_for_timeout("Servers ready", Duration::from_secs(130))
            .await;
        assert_eq!(std::fs::read(&cache).unwrap(), EXPECTED);
        assert_eq!(std::fs::metadata(&cache).unwrap().mode() & 0o777, 0o600);
        assert!(
            !dir.path()
                .join("cache/rules.json.shoes-update.tmp")
                .exists()
        );
        roundtrip(&mut TcpStream::connect(hit).await.unwrap()).await;
        blocked(miss).await;
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
        assert!(command(&path, &["--dry-run"]).await.status.success());
    }
}

/// Eight hex digits followed by anything that is not one.
fn is_short_hash(text: &str) -> bool {
    text.len() >= 8
        && text.bytes().take(8).all(|byte| byte.is_ascii_hexdigit())
        && !text.as_bytes().get(8).is_some_and(u8::is_ascii_hexdigit)
}

/// The first line containing `marker`; no line up to it may hold a token.
async fn line_with(child: &mut Process, marker: &str) -> String {
    let mut seen = String::new();
    let found = timeout(Duration::from_secs(8), async {
        while let Some(line) = child.lines.recv().await {
            assert!(!line.contains("SECRET"), "{line}");
            seen.push_str(&line);
            seen.push('\n');
            if line.contains(marker) {
                return Some(line);
            }
        }
        None
    })
    .await;
    match found {
        Ok(Some(line)) => line,
        _ => panic!("no line with {marker:?}:\n{seen}"),
    }
}

async fn refuse(stream: TcpStream) {
    let mut stream = stream;
    stream
        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_failed_list_is_named_at_startup_on_refresh_and_on_reload_without_its_token() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", origin.local_addr().unwrap());
    let address = available_address();
    let target = "127.0.0.1:9".parse().unwrap();
    let write = |names: &[Option<&str>]| {
        let mut config = write_memory_config(
            &path,
            address,
            target,
            &format!("{base}/SECRET-PATH/first.json?token=SECRET"),
            "1s",
        );
        let template = config[0]["rules"][0].clone();
        let rules = config[0]["rules"].as_array_mut().unwrap();
        for (index, name) in names.iter().enumerate() {
            let mut rule = template.clone();
            if index != 0 {
                rule["url"] = format!("{base}/SECRET-PATH/added.json?token=SECRET").into();
            }
            if let Some(name) = name {
                rule["name"] = (*name).into();
            }
            if index == 0 {
                rules[0] = rule;
            } else {
                rules.insert(index, rule);
            }
        }
        std::fs::write(&path, config.to_string()).unwrap();
    };

    for (name, expected) in [
        (Some("ads-list"), "ads-list: ".to_string()),
        (None, format!("{base}/...#")),
    ] {
        write(&[name]);
        let mut child = Process::start(&path, &[]);
        refuse(request(&origin).await).await;
        line_with(&mut child, &format!("rule bootstrap {expected}")).await;
        assert!(!child.exit().await.success());
    }

    write(&[Some("ads-list")]);
    // The refresh lines are warnings, below what the other tests ask for.
    let mut child = Process::from_child(
        Command::new(env!("CARGO_BIN_EXE_shoes"))
            .args(["-t", "1"])
            .arg(&path)
            .env("RUST_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    respond(request(&origin).await, MISS).await;
    line_with(&mut child, "Servers ready").await;
    refuse(request(&origin).await).await;
    line_with(&mut child, "Remote rules retained for ads-list: ").await;

    // The reload reuses the first list and fails on the one it adds. A refresh of
    // the first list may arrive before it.
    write(&[Some("ads-list"), Some("new-list")]);
    loop {
        let mut stream = request_head(&origin).await;
        if stream.1.starts_with("GET /SECRET-PATH/added.json") {
            refuse(stream.0).await;
            break;
        }
        respond_on(&mut stream.0, MISS).await;
    }
    line_with(&mut child, "rule bootstrap new-list: ").await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

#[tokio::test]
async fn a_rule_source_name_stands_for_one_source() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let source = |name: &str, url: &str| {
        serde_json::json!({"name": name, "url": url, "action": "block",
            "download": {"client_chain": "direct", "bootstrap_url": "system"}})
    };
    for (rules, expected) in [
        (
            vec![source(
                "https://lists.invalid/?token=SECRET",
                "https://a.invalid/",
            )],
            "rule source name must be 1-64 ASCII letters, digits, '.', '_' or '-'",
        ),
        (
            vec![
                source("ads", "https://a.invalid/?token=SECRET"),
                source("ads", "https://b.invalid/?token=SECRET"),
            ],
            "rule source name 'ads' is used for two different sources",
        ),
        (
            vec![
                source("ads", "https://a.invalid/?token=SECRET"),
                source("more", "https://a.invalid/?token=SECRET"),
            ],
            "one rule source has two names: 'ads' and 'more'",
        ),
    ] {
        std::fs::write(
            &path,
            serde_json::json!([{"address": "127.0.0.1:1", "protocol": {"type": "socks"},
                "rules": rules}])
            .to_string(),
        )
        .unwrap();
        let output = command(&path, &["--dry-run"]).await;
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{expected}");
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("SECRET"), "{error}");
    }
}

#[tokio::test]
async fn an_unnamed_list_is_named_by_its_origin_and_cache_hash_only() {
    let dir = directory();
    let path = dir.path().join("config.yaml");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", origin.local_addr().unwrap());
    let url = format!("{base}/SECRET-PATH/list.json?token=SECRET");
    let mut config = write_config(
        &path,
        available_address(),
        "127.0.0.1:9".parse().unwrap(),
        &url,
        "1s",
    );
    config[1]["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("path");
    std::fs::write(&path, config.to_string()).unwrap();
    let mut child = Process::from_child(
        Command::new(env!("CARGO_BIN_EXE_shoes"))
            .args(["-t", "1"])
            .arg(&path)
            .env("RUST_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    respond(request(&origin).await, MISS).await;
    line_with(&mut child, "Servers ready").await;
    let cached = std::fs::read_dir(dir.path().join("cache"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .find(|name| name.ends_with(".rules"))
        .unwrap();
    let label = format!("{base}/...#{}", &cached[..8]);

    // A redirect carries another URL with a token; neither is printed.
    let mut stream = request(&origin).await;
    stream
        .write_all(b"HTTP/1.1 302 Found\r\nLocation: /SECRET?SECRET\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    line_with(&mut child, &format!("Remote rules retained for {label}: ")).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());

    // Credentials are refused, without printing them either.
    config[1]["rules"][0]["url"] = url.replace("http://", "http://SECRET:SECRET@").into();
    std::fs::write(&path, config.to_string()).unwrap();
    let output = command(&path, &["--dry-run"]).await;
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        error.contains(&format!("rule source {base}/...#"))
            || error.contains("without credentials"),
        "{error}"
    );
    assert!(!error.contains("SECRET"), "{error}");
}
