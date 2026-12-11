use crate::clash_api::{SECRET, api};
use crate::{Process, reserve_address};
use serde_json::{Value, json};
use shoes_test_support::test_fixture::TEST_UUID;
use shoes_test_support::wireguard::{EchoTargets, connect};
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

async fn echo(stream: &mut TcpStream) -> io::Result<()> {
    timeout(Duration::from_secs(3), async {
        stream.write_all(b"ping").await?;
        stream.read_exact(&mut [0; 4]).await
    })
    .await??;
    Ok(())
}

/// A client's listener, and the server's that it tunnels to.
struct Tunnel {
    name: &'static str,
    entry: u16,
    target: EchoTargets,
}

impl Tunnel {
    async fn flow(&self) -> io::Result<TcpStream> {
        let mut stream = connect(self.entry, self.target.tcp()).await?;
        echo(&mut stream).await?;
        Ok(stream)
    }

    async fn close(&self, controller: std::net::SocketAddr) {
        let path = format!("/inbounds/{}/connections", self.name.replace(' ', "%20"));
        let response = api(controller, "DELETE", &path, Value::Null).await;
        assert_eq!(response, (204, Value::Null));
    }
}

#[tokio::test]
async fn closing_an_inbound_ends_tunnels_that_outlive_it() {
    timeout(Duration::from_secs(60), async {
        let directory = tempfile::tempdir().unwrap();
        let write = |name: &str, config: Value| {
            let path = directory.path().join(name);
            std::fs::write(&path, serde_yaml::to_string(&config).unwrap()).unwrap();
            path
        };
        let (reservations, addresses): (Vec<_>, Vec<_>) = (0..5).map(|_| reserve_address()).unzip();
        let [controller, anytls, h2mux, anytls_entry, h2mux_entry] = addresses[..] else {
            unreachable!()
        };
        let target = async || EchoTargets::new(false).await.unwrap();
        let anytls_tunnel = Tunnel {
            name: "any tls",
            entry: anytls_entry.port(),
            target: target().await,
        };
        let h2mux_tunnel = Tunnel {
            name: "h2mux",
            entry: h2mux_entry.port(),
            target: target().await,
        };

        let api_entry = json!({"clash_api_address": controller.to_string(), "secret": SECRET});
        let anytls_listener = json!({
            "name": anytls_tunnel.name,
            "address": anytls.to_string(),
            "protocol": {"type": "anytls", "users": [{"name": "user", "password": "test"}]},
        });
        let h2mux_listener = json!({
            "name": h2mux_tunnel.name,
            "address": h2mux.to_string(),
            "protocol": {"type": "vless", "user_id": TEST_UUID},
        });
        let entry = |address: std::net::SocketAddr, server: std::net::SocketAddr, protocol| {
            json!({
                "address": address.to_string(),
                "protocol": {"type": "socks"},
                "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": {
                    "address": server.to_string(),
                    "protocol": protocol,
                }}],
            })
        };
        let client_config = json!([
            entry(
                anytls_entry,
                anytls,
                json!({"type": "anytls", "password": "test"})
            ),
            entry(
                h2mux_entry,
                h2mux,
                json!({"type": "vless", "user_id": TEST_UUID, "h2mux": {"max_connections": 1}}),
            ),
        ]);

        drop(reservations);
        let both = json!([api_entry, anytls_listener, h2mux_listener]);
        let path = write("server.yaml", both.clone());
        let mut server = Process::start(&path, &["--no-reload"]);
        server.wait_for("Servers ready").await;
        let path = write("client.yaml", client_config);
        let mut client = Process::start(&path, &["--no-reload"]);
        client.wait_for("Servers ready").await;
        // This client keeps AnyTLS tunnels for other flows, and gives each h2mux one a single flow.
        drop(anytls_tunnel.flow().await.unwrap());
        let mut open = h2mux_tunnel.flow().await.unwrap();

        // What was accepted before drains, including new flows in a tunnel.
        write("server.yaml", json!([api_entry]));
        server.signal(libc::SIGHUP);
        server.wait_for("Servers ready").await;
        for address in [anytls, h2mux] {
            TcpStream::connect(address).await.unwrap_err();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        anytls_tunnel.flow().await.unwrap();

        anytls_tunnel.close(controller).await;
        anytls_tunnel.flow().await.unwrap_err();
        echo(&mut open).await.unwrap();
        h2mux_tunnel.close(controller).await;
        echo(&mut open).await.unwrap_err();

        // Listeners of the same names accept new connections, and go on when those are closed.
        write("server.yaml", both);
        server.signal(libc::SIGHUP);
        server.wait_for("Servers ready").await;
        for tunnel in [&anytls_tunnel, &h2mux_tunnel] {
            let mut open = tunnel.flow().await.unwrap();
            tunnel.close(controller).await;
            echo(&mut open).await.unwrap_err();
            tunnel.flow().await.unwrap();
        }
        for (method, path) in [
            ("GET", "/inbounds/h2mux/connections"),
            ("DELETE", "/inbounds/h2mux"),
            ("DELETE", "/inbounds"),
        ] {
            assert_eq!(api(controller, method, path, Value::Null).await.0, 404);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn closing_a_scope_ends_the_tunnels_of_one_target() {
    timeout(Duration::from_secs(60), async {
        let directory = tempfile::tempdir().unwrap();
        let write = |name: &str, config: Value| {
            let path = directory.path().join(name);
            std::fs::write(&path, serde_yaml::to_string(&config).unwrap()).unwrap();
            path
        };
        let (reservations, addresses): (Vec<_>, Vec<_>) = (0..4).map(|_| reserve_address()).unzip();
        let [controller, shared, first_entry, second_entry] = addresses[..] else {
            unreachable!()
        };
        let allow = json!([{"masks": "0.0.0.0/0", "action": "allow", "client_chain": "direct"}]);
        let targets = |paths: [&str; 2]| {
            paths.map(|path| {
                json!({
                    "matching_path": path,
                    "protocol": {"type": "anytls", "users": [{"name": "user", "password": "test"}]},
                    "override_rules": allow,
                })
            })
        };
        let server_config = |paths| {
            json!([
                {"clash_api_address": controller.to_string(), "secret": SECRET},
                {
                    "name": "shared",
                    "address": shared.to_string(),
                    "protocol": {"type": "websocket", "targets": targets(paths)},
                },
            ])
        };
        let entry = |address: std::net::SocketAddr, path: &str| {
            json!({
                "address": address.to_string(),
                "protocol": {"type": "socks"},
                "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": {
                    "address": shared.to_string(),
                    "protocol": {
                        "type": "websocket",
                        "matching_path": path,
                        "protocol": {"type": "anytls", "password": "test"},
                    },
                }}],
            })
        };
        let clients = json!([entry(first_entry, "/first"), entry(second_entry, "/second")]);

        drop(reservations);
        let path = write("server.yaml", server_config(["/first", "/second"]));
        let mut server = Process::start(&path, &["--no-reload"]);
        server.wait_for("Servers ready").await;
        let path = write("client.yaml", clients);
        let mut client = Process::start(&path, &["--no-reload"]);
        client.wait_for("Servers ready").await;
        let mut tunnels = Vec::new();
        for address in [first_entry, second_entry] {
            tunnels.push(Tunnel {
                name: "shared",
                entry: address.port(),
                target: EchoTargets::new(false).await.unwrap(),
            });
        }
        let [first, second] = &tunnels[..] else {
            unreachable!()
        };
        // Both clients keep their tunnels for other flows.
        drop(first.flow().await.unwrap());
        let mut open = second.flow().await.unwrap();

        // The first path is gone, but not from the tunnel that came by it.
        write("server.yaml", server_config(["/gone", "/second"]));
        server.signal(libc::SIGHUP);
        server.wait_for("Servers ready").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        first.flow().await.unwrap();

        let close = async |scope: &str| {
            let path = format!("/inbounds/shared/scopes/{scope}/connections");
            let response = api(controller, "DELETE", &path, Value::Null).await;
            assert_eq!(response, (204, Value::Null));
        };
        close("root%2Fwebsocket%2F2").await;
        first.flow().await.unwrap();
        close("root%2Fwebsocket%2F0").await;
        first.flow().await.unwrap_err();
        echo(&mut open).await.unwrap();
        second.flow().await.unwrap();

        close("root").await;
        echo(&mut open).await.unwrap_err();
        second.flow().await.unwrap();
        for (method, path) in [
            ("GET", "/inbounds/shared/scopes/root/connections"),
            ("DELETE", "/inbounds/shared/scopes/root"),
        ] {
            assert_eq!(api(controller, method, path, Value::Null).await.0, 404);
        }
    })
    .await
    .unwrap();
}
