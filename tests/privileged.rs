#[path = "cases/privileged/naiveproxy_interop.rs"]
mod naiveproxy_interop;
#[path = "cases/privileged/naiveproxy_uot_integration.rs"]
mod naiveproxy_uot;
#[path = "cases/privileged/tun_integration.rs"]
mod tun;
#[cfg(target_os = "linux")]
#[path = "cases/privileged/tun_first_start.rs"]
mod tun_first_start;
#[cfg(target_os = "linux")]
#[path = "cases/privileged/tun_kernel.rs"]
mod tun_kernel;
#[cfg(target_os = "linux")]
#[path = "cases/privileged/tun_loop.rs"]
mod tun_loop;
#[cfg(target_os = "linux")]
#[path = "cases/privileged/wireguard_kernel.rs"]
mod wireguard_kernel;
#[cfg(target_os = "linux")]
#[path = "cases/wireguard_support.rs"]
mod wireguard_support;
