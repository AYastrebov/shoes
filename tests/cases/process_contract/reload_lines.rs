//! The two lines a supervisor reads to learn how a reload ended.
//!
//! A supervisor takes the line `Servers ready` as a whole, and any line that
//! starts with `Reload rejected;`. Changing either breaks it, so these tests
//! compare them exactly instead of searching for a part.

use std::os::fd::OwnedFd;
use std::process::{Command, Stdio};
use std::time::Duration;

use tokio::time::timeout;

use crate::{Process, available_address, forward};

/// The next line that ends a start or a reload, as a supervisor picks it.
async fn outcome(process: &mut Process) -> String {
    timeout(Duration::from_secs(8), async {
        loop {
            let line = process.lines.recv().await.expect("shoes exited");
            if line == "Servers ready" || line.starts_with("Reload rejected;") {
                return line;
            }
        }
    })
    .await
    .expect("no outcome line")
}

#[tokio::test]
async fn every_reload_ends_in_one_of_two_exact_lines() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let config = format!(
        "{}- device_fd: 0\n  rules: allow-all-direct\n",
        forward(available_address(), available_address())
    );
    std::fs::write(&path, &config).unwrap();
    // A socket stands in for the TUN device.
    let (_peer, device) = std::os::unix::net::UnixStream::pair().unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_shoes"))
        .args(["-t", "1", "--no-reload"])
        .arg(&path)
        .stdin(Stdio::from(OwnedFd::from(device)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut process = Process::from_child(child);
    assert_eq!(outcome(&mut process).await, "Servers ready");

    // A file that cannot be read is refused before anything is touched.
    std::fs::write(&path, "- [").unwrap();
    process.signal(libc::SIGHUP);
    let line = outcome(&mut process).await;
    assert!(
        line.starts_with("Reload rejected; current servers retained: "),
        "{line}"
    );

    // A second device that cannot be opened fails only after the switch.
    std::fs::write(
        &path,
        format!("{config}- device_fd: -1\n  rules: allow-all-direct\n"),
    )
    .unwrap();
    process.signal(libc::SIGHUP);
    let line = outcome(&mut process).await;
    assert!(
        line.starts_with("Reload rejected; previous servers restored: "),
        "{line}"
    );

    std::fs::write(&path, &config).unwrap();
    process.signal(libc::SIGHUP);
    assert_eq!(outcome(&mut process).await, "Servers ready");
}
