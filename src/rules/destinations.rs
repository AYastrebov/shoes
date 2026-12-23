//! The destination addresses a compiled condition matches on their own.

use std::borrow::Cow;

use super::{IpRanges, Kind, Predicate};

pub(crate) struct Destinations<'a> {
    /// Merged, sorted ranges.
    pub ranges: Cow<'a, IpRanges>,
    /// Conditions that are not "this destination address": each name, keyword,
    /// pattern, port range and source range, and each compound condition, once.
    pub omitted: usize,
}

impl Predicate {
    pub(crate) fn destinations(&self) -> Destinations<'_> {
        let mut parts = Vec::new();
        let mut omitted = 0;
        self.collect(&mut parts, &mut omitted);
        let ranges = match parts.as_slice() {
            // A compiled leaf is already merged.
            [ranges] => Cow::Borrowed(*ranges),
            _ => {
                let mut all = IpRanges::default();
                for ranges in parts {
                    all.v4.extend_from_slice(&ranges.v4);
                    all.v6.extend_from_slice(&ranges.v6);
                }
                Cow::Owned(all.finish())
            }
        };
        Destinations { ranges, omitted }
    }

    fn collect<'a>(&'a self, parts: &mut Vec<&'a IpRanges>, omitted: &mut usize) {
        static EVERYTHING: std::sync::LazyLock<IpRanges> = std::sync::LazyLock::new(|| IpRanges {
            v4: vec![(0, u32::MAX)],
            v6: vec![(0, u128::MAX)],
        });
        match &self.kind {
            Kind::Ips(ranges, _) => parts.push(ranges),
            Kind::Constant(true) => parts.push(&EVERYTHING),
            Kind::Constant(false) => {}
            Kind::Any(children) => {
                for child in children {
                    child.collect(parts, omitted);
                }
            }
            // Port 0 stands for every port.
            Kind::ByPort(cases) => {
                for (port, child) in cases {
                    if *port == 0 {
                        child.collect(parts, omitted);
                    } else {
                        *omitted += 1;
                    }
                }
            }
            Kind::Domains(names, _) => *omitted += names.len(),
            Kind::Keywords(matcher) => *omitted += matcher.patterns_len(),
            Kind::Regex(matcher) => *omitted += matcher.pattern_len(),
            Kind::Ports(ports) => *omitted += ports.len(),
            Kind::Sources(ranges) => *omitted += ranges.v4.len() + ranges.v6.len(),
            Kind::Networks(_) | Kind::Protocols(_) | Kind::All(_) | Kind::Not(_) => *omitted += 1,
        }
    }

    /// Records this condition and every condition it is built from.
    pub(crate) fn reach(&self, seen: &mut std::collections::HashSet<*const Predicate>) {
        if !seen.insert(std::ptr::from_ref(self)) {
            return;
        }
        match &self.kind {
            Kind::Any(children) | Kind::All(children) => {
                children.iter().for_each(|child| child.reach(seen));
            }
            Kind::ByPort(cases) => cases.iter().for_each(|(_, child)| child.reach(seen)),
            Kind::Not(child) => child.reach(seen),
            _ => {}
        }
    }
}
