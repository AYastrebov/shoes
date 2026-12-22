use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::time::Instant;

use super::interrupt::{Interrupt, Routes};
use crate::atomic::AtomicU64;

use crate::config::{FallbackConfig, UrlTestConfig};

tokio::task_local! {
    pub static BACKGROUND: ();
}

pub fn is_background() -> bool {
    BACKGROUND.try_with(|_| ()).is_ok()
}

// Only unambiguous transport failures request a recheck. A user destination's
// failure is not evidence that the configured probe URL is unreachable.
pub fn remote_failure(error: &io::Error) -> bool {
    if crate::resources::is_exhausted(error) {
        return false;
    }
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::TimedOut
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    )
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    at: Instant,
    delay: Option<u16>,
}

#[derive(Debug, Default)]
struct State {
    revision: u64,
    samples: HashMap<String, Sample>,
    incumbent: [Option<String>; 2],
    last_touch: Option<Instant>,
    last_check: Option<Instant>,
    recheck: bool,
}

#[derive(Debug)]
pub struct AutomaticGroup {
    pub config: UrlTestConfig,
    /// Fallback groups rank members by order instead of delay.
    ordered: bool,
    pub members: Vec<String>,
    state: Mutex<State>,
    /// Present with `close_on_failure`.
    routes: Option<RwLock<Arc<Mutex<Routes>>>>,
    instance: u64,
}

static INSTANCES: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Default)]
pub struct AutomaticGroups(pub BTreeMap<String, AutomaticGroup>);

impl AutomaticGroups {
    pub fn insert(
        &mut self,
        name: String,
        config: UrlTestConfig,
        members: Vec<String>,
    ) -> io::Result<()> {
        self.insert_group(name, config, false, members)
    }

    pub fn insert_fallback(
        &mut self,
        name: String,
        config: FallbackConfig,
        members: Vec<String>,
    ) -> io::Result<()> {
        let close = config.close_on_failure;
        self.insert_group(name.clone(), config.into(), true, members)?;
        if close && let Some(group) = self.0.get_mut(&name) {
            group.routes = Some(Default::default());
        }
        Ok(())
    }

    /// Lets this generation's checks decide what closes.
    pub(crate) fn publish(&self) {
        for group in self.0.values() {
            if let Some(routes) = &group.routes {
                routes.read().lock().publish(group.instance);
            }
        }
    }

    /// Takes over the connections that the previous generation's groups watch.
    pub(crate) fn adopt(&self, previous: &Self) {
        for (name, group) in &self.0 {
            if let Some(routes) = &group.routes
                && let Some(old) = previous.0.get(name).and_then(|old| old.routes.as_ref())
            {
                // The guard ends here: both may be the same group.
                let shared = old.read().clone();
                *routes.write() = shared;
            }
        }
    }

    fn insert_group(
        &mut self,
        name: String,
        mut config: UrlTestConfig,
        ordered: bool,
        members: Vec<String>,
    ) -> io::Result<()> {
        config.validate()?;
        if members.is_empty() || members.iter().collect::<HashSet<_>>().len() != members.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "url-test and fallback groups require nonempty, distinct members",
            ));
        }
        config.url = url::Url::parse(&config.url)
            .map_err(io::Error::other)?
            .to_string();
        self.0.insert(
            name,
            AutomaticGroup {
                config,
                ordered,
                members,
                state: Mutex::default(),
                routes: None,
                instance: INSTANCES.fetch_add(1, Ordering::Relaxed),
            },
        );
        Ok(())
    }

    #[cfg(test)]
    pub fn record(&self, member: &str, url: &str, delay: Option<u16>) {
        for group in self.0.values() {
            if group.config.url == url && group.members.iter().any(|name| name == member) {
                let revision = group.revision();
                group.record_if_current(member, revision, delay);
            }
        }
    }

    pub(crate) fn tickets(&self, member: &str, url: &str) -> Vec<(&AutomaticGroup, u64)> {
        self.0
            .values()
            .filter(|group| {
                group.config.url == url && group.members.iter().any(|name| name == member)
            })
            .map(|group| (group, group.state.lock().revision))
            .collect()
    }

    pub(crate) fn choices_changed(&self) {
        for group in self.0.values() {
            let mut state = group.state.lock();
            state.revision = state.revision.wrapping_add(1);
            state.samples.clear();
            state.incumbent = [None, None];
            state.last_check = None;
        }
    }

    pub fn touch(&self, name: &str, failed: bool) {
        if !is_background()
            && let Some(group) = self.0.get(name)
        {
            let mut state = group.state.lock();
            state.last_touch = Some(Instant::now());
            state.recheck |= failed;
        }
    }
}

impl AutomaticGroup {
    pub(crate) fn revision(&self) -> u64 {
        self.state.lock().revision
    }

    pub(crate) fn record_if_current(&self, member: &str, revision: u64, delay: Option<u16>) {
        let mut state = self.state.lock();
        if state.revision != revision {
            return;
        }
        state.samples.insert(
            member.into(),
            Sample {
                at: Instant::now(),
                delay,
            },
        );
        if let Some(routes) = &self.routes {
            routes
                .read()
                .lock()
                .checked(self.instance, &|name| healthy(&state, name), &|name| {
                    failed(&state, name)
                });
        }
    }
    fn fresh(&self, sample: &Sample, now: Instant) -> bool {
        now.duration_since(sample.at)
            <= Duration::from_secs(self.config.interval * 2)
                + Duration::from_millis(self.config.timeout)
    }

    pub fn choose(&self, eligible: &HashSet<&str>, udp: bool) -> Option<String> {
        let now = Instant::now();
        let mut state = self.state.lock();
        let selected = self.select_member(&state, eligible, udp, now);
        state.incumbent[usize::from(udp)] = selected.clone();
        selected
    }

    /// Chooses for a connection, which a group with `close_on_failure` then holds.
    pub(crate) fn choose_for(
        &self,
        eligible: &HashSet<&str>,
        udp: bool,
        interrupt: &mut Option<Interrupt>,
    ) -> Option<String> {
        let Some(routes) = &self.routes else {
            return self.choose(eligible, udp);
        };
        let order: Vec<String> = self
            .members
            .iter()
            .filter(|name| eligible.contains(name.as_str()))
            .cloned()
            .collect();
        // One lock covers the choice and the hold, so no switch can fall between.
        let mut state = self.state.lock();
        let routes = routes.read().clone();
        // With no working member the choice stays where the group last moved it.
        let stay = if order.iter().any(|name| healthy(&state, name)) {
            None
        } else {
            routes
                .lock()
                .current(&order)
                .filter(|name| failed(&state, name))
                .map(str::to_owned)
        };
        let selected =
            stay.or_else(|| self.select_member(&state, eligible, udp, Instant::now()))?;
        state.incumbent[usize::from(udp)] = Some(selected.clone());
        if !is_background() {
            let interrupt = interrupt.get_or_insert_with(Default::default);
            let hold = Routes::hold(
                &routes,
                self.instance,
                order,
                &selected,
                interrupt.token.clone(),
            );
            interrupt.holds.push(hold);
        }
        Some(selected)
    }

    pub(crate) fn peek(&self, eligible: &HashSet<&str>, udp: bool) -> Option<String> {
        let now = Instant::now();
        self.select_member(&self.state.lock(), eligible, udp, now)
    }

    fn select_member(
        &self,
        state: &State,
        eligible: &HashSet<&str>,
        udp: bool,
        now: Instant,
    ) -> Option<String> {
        if self.ordered {
            return self.first_healthy(state, eligible, udp);
        }
        let delay = |name: &str| {
            state
                .samples
                .get(name)
                .filter(|sample| self.fresh(sample, now))
                .and_then(|sample| sample.delay)
        };
        let best = self
            .members
            .iter()
            .filter(|name| eligible.contains(name.as_str()))
            .filter_map(|name| delay(name).map(|delay| (name, delay)))
            .min_by_key(|(_, delay)| *delay);
        let incumbent = state.incumbent[usize::from(udp)]
            .as_ref()
            .filter(|name| eligible.contains(name.as_str()));
        match (best, incumbent) {
            (Some((best, best_delay)), Some(current)) => {
                if delay(current).is_some_and(|delay| {
                    u32::from(delay) <= u32::from(best_delay) + u32::from(self.config.tolerance)
                }) {
                    Some(current.clone())
                } else {
                    Some(best.clone())
                }
            }
            (Some((best, _)), None) => Some(best.clone()),
            (None, Some(current)) => Some(current.clone()),
            (None, None) => self
                .members
                .iter()
                .find(|name| eligible.contains(name.as_str()))
                .cloned(),
        }
    }

    /// The first member whose latest check succeeded, however old that check is.
    ///
    /// Samples age while a lazy group is idle. If age counted, the round that wakes the group
    /// would send traffic to whichever member answers first, past a preferred one that works.
    fn first_healthy(&self, state: &State, eligible: &HashSet<&str>, udp: bool) -> Option<String> {
        let mut members = self
            .members
            .iter()
            .filter(|name| eligible.contains(name.as_str()));
        members
            .clone()
            .find(|name| {
                state
                    .samples
                    .get(*name)
                    .is_some_and(|sample| sample.delay.is_some())
            })
            .or_else(|| {
                state.incumbent[usize::from(udp)]
                    .as_ref()
                    .filter(|name| eligible.contains(name.as_str()))
            })
            .or_else(|| members.next())
            .cloned()
    }

    pub fn health(&self, member: &str) -> &'static str {
        let state = self.state.lock();
        match state.samples.get(member) {
            None => "unprobed",
            Some(sample) if !self.fresh(sample, Instant::now()) => "stale",
            Some(Sample { delay: Some(_), .. }) => "healthy",
            Some(_) => "dead",
        }
    }

    pub fn due_members(&self, now: Instant) -> Option<std::ops::Range<usize>> {
        let mut state = self.state.lock();
        // Open connections that a failure would close keep a lazy group checking.
        let in_use = self
            .routes
            .as_ref()
            .is_some_and(|routes| routes.read().lock().in_use());
        let interval = Duration::from_secs(self.config.interval);
        if let Some(last_check) = state.last_check {
            let elapsed = now.duration_since(last_check);
            let recheck_due = state.recheck && elapsed >= Duration::from_secs(1);
            if !recheck_due {
                if elapsed < interval {
                    return None;
                }
                let idle = state
                    .last_touch
                    .is_none_or(|touch| now.duration_since(touch) >= interval);
                if self.config.lazy && idle && !in_use {
                    return None;
                }
            }
        }
        state.last_check = Some(now);
        state.recheck = false;
        Some(0..self.members.len())
    }

    pub fn cancel_check(&self) {
        self.state.lock().last_check = None;
    }
}

fn healthy(state: &State, member: &str) -> bool {
    state
        .samples
        .get(member)
        .is_some_and(|sample| sample.delay.is_some())
}

fn failed(state: &State, member: &str) -> bool {
    state
        .samples
        .get(member)
        .is_some_and(|sample| sample.delay.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn groups() -> AutomaticGroups {
        let mut groups = AutomaticGroups::default();
        for (name, url) in [
            ("one", "http://one.invalid/"),
            ("two", "http://two.invalid/"),
        ] {
            groups
                .insert(
                    name.into(),
                    UrlTestConfig {
                        url: url.into(),
                        interval: 10,
                        timeout: 1000,
                        tolerance: 50,
                        lazy: true,
                    },
                    vec!["a".into(), "b".into()],
                )
                .unwrap();
        }
        groups
    }

    #[test]
    fn every_selector_change_invalidates_all_groups_but_noops_preserve_samples() {
        use crate::control::selection::{SelectionOwner, SelectorDefinition};
        use std::sync::Arc;

        let mut owner = SelectionOwner::new(None).unwrap();
        let mut view = owner
            .prepare(BTreeMap::from([(
                "unrelated".into(),
                SelectorDefinition {
                    members: vec!["a".into(), "b".into()],
                    default: None,
                },
            )]))
            .unwrap();
        Arc::get_mut(&mut view).unwrap().automatic = groups();
        owner.activate(view.clone()).unwrap();
        let groups = &view.automatic;
        let group = &groups.0["one"];
        let eligible = HashSet::from(["a", "b"]);
        for group in groups.0.values() {
            groups.record("b", &group.config.url, Some(5));
            assert_eq!(group.choose(&eligible, false).as_deref(), Some("b"));
            assert_eq!(group.choose(&eligible, true).as_deref(), Some("b"));
            assert!(group.due_members(Instant::now()).is_some());
        }
        let (_, revision) = groups.tickets("b", &group.config.url)[0];
        owner.select("unrelated", "a").unwrap();
        assert_eq!(group.revision(), revision);
        for group in groups.0.values() {
            assert_eq!(group.health("b"), "healthy");
            assert!(group.due_members(Instant::now()).is_none());
        }

        owner.select("unrelated", "b").unwrap();
        owner.select("unrelated", "a").unwrap();
        group.record_if_current("b", revision, Some(1));
        for group in groups.0.values() {
            assert_eq!(group.health("b"), "unprobed");
            assert_eq!(group.choose(&eligible, false).as_deref(), Some("a"));
            assert_eq!(group.choose(&eligible, true).as_deref(), Some("a"));
            assert!(group.due_members(Instant::now()).is_some());
        }
        let (_, revision) = groups.tickets("a", &group.config.url)[0];
        group.record_if_current("a", revision, Some(3));
        assert_eq!(group.health("a"), "healthy");
        assert_eq!(groups.0["two"].health("a"), "unprobed");
    }

    #[tokio::test(start_paused = true)]
    async fn selection_health_tolerance_failure_recovery_and_staleness_are_url_scoped() {
        let groups = groups();
        let group = &groups.0["one"];
        let both = HashSet::from(["a", "b"]);
        assert_eq!(group.choose(&both, false).as_deref(), Some("a"));
        assert_eq!(group.health("a"), "unprobed");
        groups.record("b", "http://two.invalid/", Some(1));
        assert_eq!(group.choose(&both, false).as_deref(), Some("a"));
        assert_eq!(groups.0["two"].choose(&both, false).as_deref(), Some("b"));
        groups.record("a", &group.config.url, Some(100));
        groups.record("b", &group.config.url, Some(50));
        assert_eq!(group.choose(&both, false).as_deref(), Some("a"));
        groups.record("b", &group.config.url, Some(49));
        assert_eq!(group.choose(&both, false).as_deref(), Some("b"));
        groups.record("b", &group.config.url, None);
        assert_eq!(group.choose(&both, false).as_deref(), Some("a"));
        groups.record("b", &group.config.url, Some(1));
        assert_eq!(group.choose(&both, false).as_deref(), Some("b"));
        assert_eq!(
            group.choose(&HashSet::from(["a"]), true).as_deref(),
            Some("a")
        );
        assert_eq!(group.choose(&both, false).as_deref(), Some("b"));
        groups.record("a", &group.config.url, None);
        groups.record("b", &group.config.url, None);
        assert_eq!(group.health("b"), "dead");
        assert_eq!(group.choose(&both, false).as_deref(), Some("b"));
        groups.record("b", &group.config.url, Some(1));
        tokio::time::advance(Duration::from_secs(22)).await;
        assert_eq!(group.health("b"), "stale");
        assert_eq!(group.choose(&both, false).as_deref(), Some("b"));
        assert!(group.choose(&HashSet::new(), true).is_none());
        groups.record("a", &group.config.url, Some(150));
        assert_eq!(group.choose(&both, false).as_deref(), Some("a"));
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_follows_member_order_and_returns_to_the_preferred_member() {
        let url = "http://probe.invalid/";
        let mut groups = AutomaticGroups::default();
        groups
            .insert_fallback(
                "backup".into(),
                FallbackConfig {
                    url: url.into(),
                    interval: 10,
                    timeout: 1000,
                    lazy: true,
                    close_on_failure: false,
                },
                vec!["a".into(), "b".into(), "c".into()],
            )
            .unwrap();
        let group = &groups.0["backup"];
        let all = HashSet::from(["a", "b", "c"]);
        let choose = || group.choose(&all, false).unwrap();
        assert_eq!(choose(), "a");
        // Without a result for "a", the first member known to work wins.
        groups.record("c", url, Some(1));
        assert_eq!(choose(), "c");
        groups.record("b", url, Some(900));
        assert_eq!(choose(), "b");
        groups.record("a", url, Some(1000));
        assert_eq!(choose(), "a");
        // Failover and return ignore delay.
        groups.record("a", url, None);
        assert_eq!(choose(), "b");
        assert_eq!(group.peek(&all, false).as_deref(), Some("b"));
        groups.record("a", url, Some(1000));
        assert_eq!(choose(), "a");
        // A better member that cannot carry UDP does not hold UDP flows.
        let udp = HashSet::from(["b", "c"]);
        assert_eq!(group.choose(&udp, true).as_deref(), Some("b"));
        assert_eq!(choose(), "a");
        // With every member down, new flows stay where they were.
        groups.record("a", url, None);
        assert_eq!(choose(), "b");
        groups.record("b", url, None);
        groups.record("c", url, None);
        assert_eq!(choose(), "b");
        assert_eq!(
            group.choose(&HashSet::from(["a", "c"]), false).as_deref(),
            Some("a")
        );
        assert!(group.choose(&HashSet::new(), false).is_none());
        groups.record("c", url, Some(1));
        assert_eq!(choose(), "c");
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_keeps_the_preferred_member_when_its_success_is_stale() {
        let url = "http://probe.invalid/";
        let mut groups = AutomaticGroups::default();
        groups
            .insert_fallback(
                "backup".into(),
                FallbackConfig {
                    url: url.into(),
                    interval: 10,
                    timeout: 1000,
                    lazy: true,
                    close_on_failure: false,
                },
                vec!["a".into(), "b".into()],
            )
            .unwrap();
        let group = &groups.0["backup"];
        let both = HashSet::from(["a", "b"]);
        groups.record("a", url, Some(100));
        groups.record("b", url, Some(1));
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(group.health("a"), "stale");
        // The faster member answers the wake-up round first.
        groups.record("b", url, Some(1));
        assert_eq!(group.choose(&both, false).as_deref(), Some("a"));
        groups.record("a", url, None);
        assert_eq!(group.choose(&both, false).as_deref(), Some("b"));
        // An old failure still counts too.
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(group.choose(&both, false).as_deref(), Some("b"));
    }

    fn closing_group(members: &[&str]) -> AutomaticGroups {
        let mut groups = AutomaticGroups::default();
        groups
            .insert_fallback(
                "backup".into(),
                FallbackConfig {
                    url: "http://probe.invalid/".into(),
                    interval: 10,
                    timeout: 1000,
                    lazy: true,
                    close_on_failure: true,
                },
                members.iter().map(|name| name.to_string()).collect(),
            )
            .unwrap();
        groups
    }

    /// One connection's choice, and the token that closes it.
    fn connect(groups: &AutomaticGroups, eligible: &[&str], udp: bool) -> (String, Interrupt) {
        let mut interrupt = None;
        let member = groups.0["backup"]
            .choose_for(&eligible.iter().copied().collect(), udp, &mut interrupt)
            .unwrap();
        (member, interrupt.unwrap())
    }

    fn check(groups: &AutomaticGroups, member: &str, works: bool) {
        groups.record(member, "http://probe.invalid/", works.then_some(5));
    }

    #[test]
    fn a_failed_member_closes_its_connections_and_a_return_closes_nothing() {
        let groups = closing_group(&["a", "b", "c"]);
        let all = ["a", "b", "c"];
        for member in all {
            check(&groups, member, true);
        }
        let (member, first) = connect(&groups, &all, false);
        assert_eq!(member, "a");
        let (_, datagrams) = connect(&groups, &all, true);
        check(&groups, "a", true);
        check(&groups, "c", false);
        assert!(!first.token.is_cancelled());
        check(&groups, "a", false);
        assert!(first.token.is_cancelled() && datagrams.token.is_cancelled());
        let (member, second) = connect(&groups, &all, false);
        assert_eq!(member, "b");
        check(&groups, "a", true);
        assert!(!second.token.is_cancelled(), "a return closes nothing");
        assert_eq!(connect(&groups, &all, false).0, "a");
        check(&groups, "b", false);
        assert!(
            second.token.is_cancelled(),
            "b failed after the group left it"
        );
    }

    #[test]
    fn connections_left_on_a_member_close_once_it_has_failed_and_another_works() {
        let groups = closing_group(&["a", "b"]);
        let all = ["a", "b"];
        check(&groups, "a", false);
        check(&groups, "b", true);
        let (member, left) = connect(&groups, &all, false);
        assert_eq!(member, "b");
        check(&groups, "a", true);
        let (member, current) = connect(&groups, &all, false);
        assert_eq!(member, "a");

        // Both fail: the choice stays, and nothing closes.
        check(&groups, "a", false);
        assert!(current.token.is_cancelled(), "b still works here");
        assert!(!left.token.is_cancelled());
        check(&groups, "b", false);
        check(&groups, "a", false);
        assert!(!left.token.is_cancelled(), "no member works");
        check(&groups, "a", true);
        assert!(left.token.is_cancelled());
    }

    #[test]
    fn nothing_closes_while_every_member_is_down() {
        let groups = closing_group(&["a", "b"]);
        let all = ["a", "b"];
        check(&groups, "a", true);
        check(&groups, "b", false);
        let (_, held) = connect(&groups, &all, false);
        check(&groups, "a", false);
        check(&groups, "b", false);
        assert!(!held.token.is_cancelled());
        // The choice leaves "a" only now, because "b" works again.
        check(&groups, "b", true);
        assert!(held.token.is_cancelled());

        // After a switch no connection asked about, all members fail. New
        // connections stay where the group went, so they close nothing there.
        check(&groups, "a", true);
        let (_, old) = connect(&groups, &all, false);
        check(&groups, "a", false);
        assert!(old.token.is_cancelled());
        let (member, on_b) = connect(&groups, &all, false);
        assert_eq!(member, "b");
        check(&groups, "b", false);
        assert_eq!(connect(&groups, &all, false).0, "b");
        assert!(!on_b.token.is_cancelled());
    }

    #[test]
    fn a_member_passed_over_before_its_first_result_still_closes() {
        let groups = closing_group(&["a", "b"]);
        let all = ["a", "b"];
        let (member, early) = connect(&groups, &all, false);
        assert_eq!(member, "a");
        check(&groups, "b", true);
        assert!(!early.token.is_cancelled());
        check(&groups, "a", false);
        assert!(early.token.is_cancelled());
    }

    #[test]
    fn udp_stays_when_no_working_member_can_carry_it() {
        let groups = closing_group(&["a", "tcp-only"]);
        check(&groups, "a", true);
        check(&groups, "tcp-only", true);
        let (_, stream) = connect(&groups, &["a", "tcp-only"], false);
        let (_, datagrams) = connect(&groups, &["a"], true);
        check(&groups, "a", false);
        assert!(stream.token.is_cancelled());
        assert!(!datagrams.token.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn a_lazy_group_keeps_checking_while_it_holds_connections() {
        let groups = closing_group(&["a", "b"]);
        let group = &groups.0["backup"];
        assert!(group.due_members(Instant::now()).is_some());
        let held = connect(&groups, &["a", "b"], false).1;
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(group.due_members(Instant::now()).is_some());
        drop(held);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(group.due_members(Instant::now()).is_none());
    }

    #[test]
    fn a_reload_keeps_watching_older_connections() {
        let old = closing_group(&["a", "b"]);
        old.publish();
        check(&old, "a", true);
        let all = ["a", "b"];
        let (_, held) = connect(&old, &all, false);

        // A candidate that is never published changes nothing.
        closing_group(&["a", "b"]).adopt(&old);
        check(&old, "b", true);
        let new = closing_group(&["a", "b"]);
        new.adopt(&old);
        new.publish();
        // A session that outlived the reload still asks the retired group.
        check(&old, "a", false);
        let (member, late) = connect(&old, &all, false);
        assert_eq!(member, "b");
        assert!(!held.token.is_cancelled() && !late.token.is_cancelled());
        check(&new, "b", true);
        check(&new, "a", false);
        assert!(held.token.is_cancelled());
        assert!(!late.token.is_cancelled());
    }

    #[test]
    fn peeking_with_different_eligibility_preserves_forwarding_incumbents() {
        let groups = groups();
        let group = &groups.0["one"];
        let both = HashSet::from(["a", "b"]);
        let only_b = HashSet::from(["b"]);
        groups.record("a", &group.config.url, Some(100));
        groups.record("b", &group.config.url, Some(140));
        for udp in [false, true] {
            assert_eq!(group.peek(&only_b, udp).as_deref(), Some("b"));
            assert_eq!(group.state.lock().incumbent[usize::from(udp)], None);
            assert_eq!(group.choose(&both, udp).as_deref(), Some("a"));
            assert_eq!(group.peek(&only_b, udp).as_deref(), Some("b"));
            assert_eq!(
                group.state.lock().incumbent[usize::from(udp)].as_deref(),
                Some("a")
            );
            assert_eq!(group.choose(&both, udp).as_deref(), Some("a"));
            assert_eq!(group.choose(&only_b, udp).as_deref(), Some("b"));
            assert!(group.peek(&HashSet::new(), udp).is_none());
            assert_eq!(group.peek(&both, udp).as_deref(), Some("b"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_startup_probe_suppression_touch_and_rate_limited_recheck() {
        let groups = groups();
        let group = &groups.0["one"];
        assert_eq!(group.due_members(Instant::now()), Some(0..2));
        tokio::time::advance(Duration::from_secs(10)).await;
        BACKGROUND
            .scope((), async {
                groups.touch("one", true);
            })
            .await;
        assert!(group.due_members(Instant::now()).is_none());
        groups.touch("one", false);
        assert_eq!(group.due_members(Instant::now()), Some(0..2));
        groups.touch("one", true);
        assert!(group.due_members(Instant::now()).is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(group.due_members(Instant::now()), Some(0..2));
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(group.due_members(Instant::now()).is_none());
    }

    #[test]
    fn local_errors_do_not_request_remote_health_changes() {
        for kind in [
            io::ErrorKind::WouldBlock,
            io::ErrorKind::Unsupported,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::ResourceBusy,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Other,
        ] {
            assert!(!remote_failure(&io::Error::from(kind)), "{kind:?}");
        }
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::TimedOut,
            io::ErrorKind::BrokenPipe,
        ] {
            assert!(remote_failure(&io::Error::from(kind)), "{kind:?}");
        }
    }
}
