use super::*;
use crate::tun::NoOpSocketProtector;
use std::{
    io::Write,
    os::{fd::AsRawFd, unix::net::UnixStream},
};

const TIMEOUT: Duration = Duration::from_secs(10);

/// Sessions are a property of the process, so each test needs one of its own.
fn isolated(test: &str, run: impl FnOnce()) {
    const CHILD: &str = "SHOES_KVN_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        run();
    } else {
        let test = format!("kvn::session::tests::{test}");
        shoes_test_support::isolated::run_isolated(&test, CHILD, "1");
    }
}

fn host() -> Host {
    Host {
        protector: Arc::new(NoOpSocketProtector),
        traffic: None,
        stopped: None,
    }
}

fn start_on(device: &UnixStream, host: Host) -> u32 {
    let config = "- device_fd: 0\n  rules: [{masks: 0.0.0.0/0, action: block}]\n";
    start(config, Some(device.as_raw_fd()), host).unwrap_or_else(|()| panic!("{:?}", last_error()))
}

#[test]
fn a_bad_configuration_fails_the_start() {
    isolated("a_bad_configuration_fails_the_start", || {
        let (_peer, device) = UnixStream::pair().unwrap();
        for (config, expected) in [
            ("", "No TUN config"),
            ("- device_fd: 0\n  nonsense: 1\n", "nonsense"),
            (
                "- device_fd: 0\n  rules: [{masks: 0.0.0.0/0, client_chain: missing}]\n",
                "missing",
            ),
        ] {
            start(config, Some(device.as_raw_fd()), host()).unwrap_err();
            let error = last_error().unwrap();
            assert!(error.contains(expected), "{error}");
            assert!(!common::is_service_running());
        }
        // A device that fails is found before the start is over.
        let config = "- device_fd: 0\n";
        start(config, Some(-1), host()).unwrap_err();
        assert!(last_error().is_some());

        let id = start_on(&device, host());
        assert_eq!(last_error(), None);
        assert!(stop(id.into()));
    });
}

#[test]
fn a_session_is_stopped_by_its_own_id_only() {
    isolated("a_session_is_stopped_by_its_own_id_only", || {
        let (_peer, device) = UnixStream::pair().unwrap();
        let (stopped, reports) = mpsc::channel();
        let first = start_on(
            &device,
            Host {
                stopped: Some(Box::new(move |_, _| stopped.send(()).unwrap())),
                ..host()
            },
        );
        start("- device_fd: 0\n", Some(device.as_raw_fd()), host()).unwrap_err();
        assert_eq!(last_error().unwrap(), "service already running");
        assert!(stop(i64::from(first) + 1) && stop(0) && stop(-1));
        assert!(common::is_service_running());
        assert!(stop(first.into()));
        assert!(!common::is_service_running());
        // A requested stop is not reported, and its callback is gone.
        assert!(
            reports
                .recv_timeout(TIMEOUT)
                .is_err_and(|e| e == RecvTimeoutError::Disconnected)
        );

        let second = start_on(&device, host());
        assert_ne!(first, second);
        assert!(stop(first.into()));
        assert!(common::is_service_running());
        assert!(stop(second.into()));
        assert!(stop(second.into()));
    });
}

#[test]
fn an_unexpected_end_is_reported_where_sessions_can_be_started() {
    isolated(
        "an_unexpected_end_is_reported_where_sessions_can_be_started",
        || {
            let (peer, device) = UnixStream::pair().unwrap();
            let (_second_peer, second_device) = UnixStream::pair().unwrap();
            let (stopped, reports) = mpsc::channel();
            let callback = move |id, reason: &str| {
                let running = common::is_service_running();
                let restarted = start_on(&second_device, host());
                stopped
                    .send((id, reason.to_owned(), running, restarted))
                    .unwrap();
            };
            let id = start_on(
                &device,
                Host {
                    stopped: Some(Box::new(callback)),
                    ..host()
                },
            );
            drop(peer);
            let (ended, reason, running, restarted) = reports.recv_timeout(TIMEOUT).unwrap();
            assert_eq!(ended, id);
            assert!(reason.contains("EOF"), "{reason}");
            assert!(!running);
            assert!(stop(id.into()), "stopping a session that ended");
            assert!(common::is_service_running());
            assert!(stop(restarted.into()));
        },
    );
}

#[test]
fn traffic_is_counted_per_session() {
    isolated("traffic_is_counted_per_session", || {
        let (mut peer, device) = UnixStream::pair().unwrap();
        let (traffic, reports) = mpsc::channel();
        let id = start_on(
            &device,
            Host {
                traffic: Some(Box::new(move |up, down| traffic.send((up, down)).unwrap())),
                ..host()
            },
        );
        // An IPv4 packet of a protocol that is ignored, after Apple's address family.
        let mut packet = vec![
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 253, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1,
        ];
        if cfg!(target_vendor = "apple") {
            packet.splice(0..0, [0, 0, 0, libc::AF_INET as u8]);
        }
        peer.write_all(&packet).unwrap();
        let sent = packet.len() as u64;
        let (up, _) = reports.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(up, sent);
        assert!(stats().contains(&format!(r#""upload_bytes":{sent},"#)));
        assert!(stop(id.into()));

        let id = start_on(&device, host());
        assert_eq!(hooks::traffic(), (0, 0));
        assert!(stop(id.into()));
    });
}

#[test]
fn the_descriptor_replaces_the_one_in_the_configuration() {
    let config = "- dns_group: a\n  servers: [system]\n- device_fd: 0\n  mtu: 9000\n  rules: [{masks: '0.0.0.0/0', client_chain: {protocol: {type: shadowsocks, password: '0123'}}}]\n";
    let parse = |yaml: &str| serde_yaml::from_str::<serde_yaml::Value>(yaml).unwrap();
    let mut expected = parse(config);
    expected[1]["device_fd"] = 7.into();
    // Everything else stays, including a string that looks like a number.
    assert_eq!(parse(&with_device_fd(config, 7).unwrap()), expected);
    assert!(with_device_fd("- address: 127.0.0.1:1\n", 7).is_err());
    assert!(with_device_fd("{", 7).is_err());
}

#[test]
fn the_network_change_reaches_every_tunnel() {
    let mut tunnel = hooks::network_changes();
    assert!(!tunnel.has_changed().unwrap());
    assert!(hooks::network_changed() >= 1);
    assert!(tunnel.has_changed().unwrap());
    tunnel.mark_unchanged();
    assert!(!tunnel.has_changed().unwrap());
}
