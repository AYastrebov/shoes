//! TUN stacks that keep serving while a reload replaces the rules behind them.

use std::io;
use std::sync::Arc;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::TunServerConfig;
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::ResolvedTunConfig;
use crate::resolver::Resolver;

/// What a stack asks for each new flow. Open flows keep the routes they started with.
#[derive(Clone)]
pub(crate) struct Routes {
    pub proxy_selector: Arc<ClientProxySelector>,
    pub resolver: Arc<dyn Resolver>,
}

impl Routes {
    pub fn new(config: &ResolvedTunConfig, resolver: Arc<dyn Resolver>) -> io::Result<Self> {
        Ok(Self {
            proxy_selector: super::proxy_selector(config, resolver.clone())?,
            resolver,
        })
    }

    /// For a stack whose routes never change.
    pub fn fixed(self) -> watch::Receiver<Self> {
        watch::channel(self).1
    }
}

/// Everything a running stack was built from; routes are the only part it can replace.
#[derive(PartialEq)]
struct Settings {
    server: TunServerConfig,
    external_configuration: bool,
}

impl Settings {
    fn new(config: &ResolvedTunConfig) -> Self {
        Self {
            server: super::server_config(config, false),
            external_configuration: config.external_configuration,
        }
    }
}

struct Stack {
    settings: Settings,
    routes: watch::Sender<Routes>,
    task: JoinHandle<io::Result<()>>,
    /// Survives a failed activation attempt: the configuration on either side of it has this stack.
    retained: bool,
}

/// Unmanaged TUN stacks of the running servers.
#[derive(Default)]
pub(crate) struct Stacks(Vec<Stack>);

impl Stacks {
    pub fn push(
        &mut self,
        config: &ResolvedTunConfig,
        routes: watch::Sender<Routes>,
        task: JoinHandle<io::Result<()>>,
    ) {
        self.0.push(Stack {
            settings: Settings::new(config),
            routes,
            task,
            retained: false,
        });
    }

    /// Gives the stack already serving `config` its new routes. False means a stack has to start.
    pub fn reroute(
        &self,
        config: &ResolvedTunConfig,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<bool> {
        let settings = Settings::new(config);
        let Some(stack) = self
            .0
            .iter()
            .find(|stack| stack.retained && stack.settings == settings)
        else {
            return Ok(false);
        };
        stack
            .routes
            .send_replace(Routes::new(config, resolver.clone())?);
        Ok(true)
    }

    /// Stops every stack that `next` does not describe exactly.
    pub async fn retain_for_reload<'a>(
        &mut self,
        next: impl Iterator<Item = &'a ResolvedTunConfig>,
    ) {
        let next: Vec<_> = next
            .filter(|config| !config.auto_route)
            .map(Settings::new)
            .collect();
        for stack in &mut self.0 {
            stack.retained = !stack.task.is_finished() && next.contains(&stack.settings);
        }
        self.stop_unretained().await;
    }

    pub async fn stop(&mut self) {
        for stack in &mut self.0 {
            stack.retained = false;
        }
        self.stop_unretained().await;
    }

    pub async fn stop_unretained(&mut self) {
        for stack in self.0.iter().filter(|stack| !stack.retained) {
            stack.task.abort();
        }
        // Keep each task in the list until joined in case shutdown interrupts us.
        while let Some(index) = self.0.iter().position(|stack| !stack.retained) {
            let _ = (&mut self.0[index].task).await;
            self.0.swap_remove(index);
        }
    }

    /// Resolves when a stack ends; never while there is none.
    pub async fn finished(&mut self) -> Result<io::Result<()>, tokio::task::JoinError> {
        if self.0.is_empty() {
            return std::future::pending().await;
        }
        let tasks = self.0.iter_mut().map(|stack| &mut stack.task);
        let (result, index, _) = futures::future::select_all(tasks).await;
        self.0.swap_remove(index);
        result
    }
}

impl Drop for Stacks {
    fn drop(&mut self) {
        for stack in &self.0 {
            stack.task.abort();
        }
    }
}
