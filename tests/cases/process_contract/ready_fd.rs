//! `--ready-fd`: one byte once the first start serves, a closed pipe otherwise.

use std::io::{PipeReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::json;
use tokio::time::timeout;

use crate::{Process, available_address};

/// Above any descriptor the test process has open, so `dup2` always makes a copy.
const FD: i32 = 100;

/// A shoes command that holds the write end of the returned pipe as `FD`.
fn command(arguments: &[&str]) -> (Command, PipeReader) {
    let (reader, writer) = std::io::pipe().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_shoes"));
    command
        .args(arguments)
        .env("RUST_LOG", "error")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: dup2 is async-signal-safe. The copy it makes survives the exec.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(writer.as_raw_fd(), FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    (command, reader)
}

/// Everything written before the pipe closed.
async fn received(mut reader: PipeReader) -> Vec<u8> {
    let read = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        bytes
    });
    timeout(Duration::from_secs(8), read)
        .await
        .expect("the pipe stayed open")
        .unwrap()
}

fn listener(port: u16) -> serde_json::Value {
    json!({"address": format!("127.0.0.1:{port}"), "protocol": {"type": "socks"}})
}

fn write(path: &Path, config: serde_json::Value) {
    std::fs::write(path, config.to_string()).unwrap();
}

#[tokio::test]
async fn a_start_that_serves_writes_one_byte_and_closes_the_pipe() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let port = available_address().port();
    let api = available_address().port();
    write(
        &path,
        json!([{"clash_api_address": format!("127.0.0.1:{api}"), "secret": "s"}, listener(port)]),
    );
    let (mut command, reader) = command(&["-t", "1", "--ready-fd", "100"]);
    let child = command.arg(&path).spawn().unwrap();
    drop(command);
    let mut process = Process::from_child(child);
    // The end of file arrives while shoes runs, so shoes itself closed the pipe.
    let bytes = received(reader).await;
    if bytes != b"1" {
        process.wait_for("Servers ready").await;
        panic!("received {bytes:?}");
    }
    std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::net::TcpStream::connect(("127.0.0.1", api)).unwrap();
    process.wait_for("Servers ready").await;
    // A reload has no pipe left to write to.
    process.reload_and_wait("Servers ready").await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

#[tokio::test]
async fn a_failed_start_closes_the_pipe_without_the_byte() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied = occupied.local_addr().unwrap().port();
    let port = available_address().port();
    for config in [
        json!([listener(occupied)]),
        json!([{"address": "nowhere"}]),
        // The controller binds after the listeners were prepared.
        json!([{"clash_api_address": format!("127.0.0.1:{occupied}"), "secret": "s"}, listener(port)]),
    ] {
        let occupied = std::net::TcpListener::bind(("127.0.0.1", occupied));
        write(&path, config.clone());
        let (mut command, reader) = command(&["-t", "1", "--ready-fd", "100"]);
        let child = command.arg(&path).spawn().unwrap();
        drop(command);
        let mut process = Process::from_child(child);
        assert_eq!(received(reader).await, b"", "{config}");
        assert!(!process.exit().await.success(), "{config}");
        drop(occupied);
    }
}

#[test]
fn the_option_is_refused_where_it_cannot_report_a_start() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    write(&path, json!([listener(available_address().port())]));
    let path = path.to_str().unwrap();
    for (arguments, expected) in [
        (
            &["--ready-fd", "200", path][..],
            "--ready-fd names a descriptor that is not open",
        ),
        (
            &["--ready-fd", "x", path],
            "--ready-fd needs a descriptor number",
        ),
        (
            &["--ready-fd", "1", path],
            "--ready-fd needs a descriptor number",
        ),
        (&["--ready-fd"], "--ready-fd needs a descriptor number"),
        (
            &["--ready-fd", "100", "--ready-fd", "100", path],
            "--ready-fd may be given only once",
        ),
        (
            &["check", "--ready-fd", "100", path],
            "--ready-fd only applies to starting servers",
        ),
        (
            &["--ready-fd", "100", "--dry-run", path],
            "--ready-fd only applies to starting servers",
        ),
        (
            &["--ready-fd", "100", "-V"],
            "--ready-fd only applies to starting servers",
        ),
        (
            &["-V", "--ready-fd", "100"],
            "--ready-fd only applies to starting servers",
        ),
        (
            &["--ready-fd", "100", "--version"],
            "--ready-fd only applies to starting servers",
        ),
        (
            &["--ready-fd", "100", "generate-vless-user-id"],
            "--ready-fd only applies to starting servers",
        ),
        (
            &["generate-reality-keypair", "--ready-fd", "100"],
            "--ready-fd only applies to starting servers",
        ),
        (
            &[path, "--ready-fd", "100"],
            "--ready-fd only applies to starting servers",
        ),
    ] {
        let (mut command, mut reader) = command(arguments);
        let output = command.output().unwrap();
        drop(command);
        assert_eq!(output.status.code(), Some(1), "{arguments:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(expected), "{arguments:?}: {error}");
        assert!(output.stdout.is_empty(), "{arguments:?}");
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert!(bytes.is_empty(), "{arguments:?}");
    }
}
