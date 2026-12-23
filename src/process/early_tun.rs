//! The TUN devices of a first start, opened before anything is fetched.
//!
//! A host may refuse its routed addresses while the device they lead into does
//! not exist. Without the device a rule list whose server lies in such a range
//! could never be fetched, and the device would never be made.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use super::ExternalTun;
use crate::config::{Config, TunConfig};
use crate::loop_guard::{FirstStart, TunRegistration};
use crate::tun::RetainedDevice;

pub(super) struct EarlyTun {
    /// Host-configured devices; they stay open across reloads.
    pub external: HashMap<String, ExternalTun>,
    /// Devices shoes configured, for the first start of their servers alone.
    pub created: HashMap<String, Arc<RetainedDevice>>,
    /// Lets a refused download wait for the host's routes until dropped.
    pub waiting: Option<FirstStart>,
    /// Nothing reads the devices yet, but direct dials are already kept out of
    /// them. What arrives meanwhile stays in the kernel's bounded device queue.
    _guards: Vec<TunRegistration>,
}

/// Opens the devices of `configs`. `None` when there is none to open ahead: no
/// TUN, only managed ones, which have no route before shoes installs it, or
/// settings that the validation which follows is going to refuse.
pub(super) fn open(configs: &[Config]) -> io::Result<Option<EarlyTun>> {
    let tuns: Vec<&TunConfig> = configs
        .iter()
        .filter_map(|config| match config {
            Config::TunServer(tun) => Some(tun),
            _ => None,
        })
        .filter(|tun| !tun.auto_route)
        .collect();
    if tuns
        .iter()
        .any(|tun| crate::config::check_tun_settings(tun).is_err())
    {
        return Ok(None);
    }
    let mut early = EarlyTun {
        external: HashMap::new(),
        created: HashMap::new(),
        waiting: None,
        _guards: Vec::new(),
    };
    for tun in tuns {
        if let Some(fd) = tun.device_fd {
            early._guards.extend(crate::loop_guard::register_tun(fd));
            continue;
        }
        let Some(name) = &tun.device_name else {
            continue;
        };
        // A repeated name is for the validation to report.
        if early.external.contains_key(name) || early.created.contains_key(name) {
            continue;
        }
        let device = if tun.external_configuration {
            let device = Arc::new(RetainedDevice::attach(name, tun.segmentation_offload)?);
            early.external.insert(
                name.clone(),
                ExternalTun {
                    device: device.clone(),
                    requested_offload: tun.segmentation_offload,
                },
            );
            device
        } else {
            println!("Creating TUN device {name}");
            let device = Arc::new(RetainedDevice::configured(tun)?);
            early.created.insert(name.clone(), device.clone());
            device
        };
        early
            ._guards
            .extend(crate::loop_guard::register_tun(device.raw_fd()));
    }
    if early._guards.is_empty() {
        return Ok(None);
    }
    early.waiting = FirstStart::begin();
    Ok(Some(early))
}
