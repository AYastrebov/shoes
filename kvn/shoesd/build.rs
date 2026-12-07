//! Generates the protocol, which needs `protoc`.

fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-env-changed=KVN_VERSION");
    // The tests are the client's only user.
    tonic_prost_build::configure().compile_protos(&["proto/daemon.proto"], &["proto"])
}
