//! The destination address ranges of the rule sets a generation routes by.
//!
//! Only the compiled conditions are held, which the rules hold anyway. Ranges
//! are read out of them when a controller client asks.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

use serde::ser::{Serialize, SerializeSeq, SerializeStruct, Serializer};

use crate::rules::Predicate;
use crate::rules::destinations::Destinations;

pub(crate) struct RuleSet {
    name: String,
    code: Option<String>,
    attributes: Vec<String>,
    predicate: Arc<Predicate>,
    revision: OnceLock<String>,
}

impl RuleSet {
    pub(crate) fn new(
        name: String,
        code: Option<String>,
        attributes: Vec<String>,
        predicate: Arc<Predicate>,
    ) -> Self {
        Self {
            name,
            code,
            attributes,
            predicate,
            revision: OnceLock::new(),
        }
    }

    pub(crate) fn identity(&self) -> (&str, Option<&str>, &[String]) {
        (&self.name, self.code.as_deref(), &self.attributes)
    }

    /// Changes exactly when the reported ranges or the omitted count do.
    fn revision(&self, known: Option<&Destinations>) -> &str {
        self.revision.get_or_init(|| {
            let read;
            let destinations = match known {
                Some(destinations) => destinations,
                None => {
                    read = self.predicate.destinations();
                    &read
                }
            };
            let mut hash = blake3::Hasher::new();
            hash.update(&(destinations.omitted as u64).to_le_bytes());
            hash.update(&(destinations.ranges.v4.len() as u64).to_le_bytes());
            for (start, end) in &destinations.ranges.v4 {
                hash.update(&start.to_le_bytes()).update(&end.to_le_bytes());
            }
            for (start, end) in &destinations.ranges.v6 {
                hash.update(&start.to_le_bytes()).update(&end.to_le_bytes());
            }
            short(hash)
        })
    }
}

fn short(hash: blake3::Hasher) -> String {
    hash.finalize().to_hex()[..32].to_string()
}

#[derive(Default)]
pub(crate) struct RuleSets(Vec<RuleSet>);

impl From<Vec<RuleSet>> for RuleSets {
    fn from(sets: Vec<RuleSet>) -> Self {
        Self(sets)
    }
}

impl RuleSets {
    /// One value for the whole list: names, and the revision of each set.
    pub(crate) fn revision(&self) -> String {
        let mut hash = blake3::Hasher::new();
        for set in &self.0 {
            // JSON keeps the fields apart whatever they contain.
            let entry = serde_json::to_vec(&(set.identity(), set.revision(None)))
                .expect("strings serialize");
            hash.update(&entry);
        }
        short(hash)
    }

    /// The answer to a read: every set with its ranges.
    pub(crate) fn ranges(&self) -> impl Serialize {
        Document {
            sets: self,
            ranges: true,
        }
    }

    /// The change notice: every set with its revision only.
    pub(crate) fn summary(&self) -> impl Serialize {
        Document {
            sets: self,
            ranges: false,
        }
    }
}

struct Document<'a> {
    sets: &'a RuleSets,
    ranges: bool,
}

impl Serialize for Document<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut document = serializer.serialize_struct("RuleSets", 2)?;
        document.serialize_field("revision", &self.sets.revision())?;
        document.serialize_field("ruleSets", &Entries(self))?;
        document.end()
    }
}

struct Entries<'a>(&'a Document<'a>);

impl Serialize for Entries<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut entries = serializer.serialize_seq(Some(self.0.sets.0.len()))?;
        for set in &self.0.sets.0 {
            entries.serialize_element(&Entry {
                set,
                ranges: self.0.ranges,
            })?;
        }
        entries.end()
    }
}

struct Entry<'a> {
    set: &'a RuleSet,
    ranges: bool,
}

impl Serialize for Entry<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let set = self.set;
        let mut entry = serializer.serialize_struct("RuleSet", 7)?;
        entry.serialize_field("name", &set.name)?;
        if let Some(code) = &set.code {
            entry.serialize_field("code", code)?;
        }
        if !set.attributes.is_empty() {
            entry.serialize_field("attributes", &set.attributes)?;
        }
        if self.ranges {
            // Read, written and dropped one set at a time.
            let destinations = set.predicate.destinations();
            entry.serialize_field("revision", set.revision(Some(&destinations)))?;
            entry.serialize_field("omitted", &destinations.omitted)?;
            entry.serialize_field("ipv4", &V4(&destinations.ranges.v4))?;
            entry.serialize_field("ipv6", &V6(&destinations.ranges.v6))?;
        } else {
            entry.serialize_field("revision", set.revision(None))?;
        }
        entry.end()
    }
}

/// Calls `emit` with the start and length of each of the fewest prefixes that
/// cover `start..=end` in an address of `width` bits.
fn prefixes<E>(
    mut start: u128,
    end: u128,
    width: u32,
    mut emit: impl FnMut(u128, u32) -> Result<(), E>,
) -> Result<(), E> {
    loop {
        let aligned = start.trailing_zeros().min(width);
        let fits = (end - start).checked_add(1).map_or(128, u128::ilog2);
        let host = aligned.min(fits);
        emit(start, width - host)?;
        let last = start | u128::MAX.checked_shr(128 - host).unwrap_or(0);
        if last >= end {
            return Ok(());
        }
        start = last + 1;
    }
}

struct V4<'a>(&'a [(u32, u32)]);

impl Serialize for V4<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut list = serializer.serialize_seq(None)?;
        for &(start, end) in self.0 {
            prefixes(start.into(), end.into(), 32, |start, length| {
                list.serialize_element(&format_args!("{}/{length}", Ipv4Addr::from(start as u32)))
            })?;
        }
        list.end()
    }
}

struct V6<'a>(&'a [(u128, u128)]);

impl Serialize for V6<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut list = serializer.serialize_seq(None)?;
        for &(start, end) in self.0 {
            prefixes(start, end, 128, |start, length| {
                list.serialize_element(&format_args!("{}/{length}", Ipv6Addr::from(start)))
            })?;
        }
        list.end()
    }
}

/// Serializes on a blocking thread, one of the controller's snapshot jobs at a time.
pub(crate) async fn render<T: Send + 'static>(
    gate: Arc<tokio::sync::Semaphore>,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let permit = gate.acquire_owned().await.map_err(io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Compiler, Expression};

    fn v4(start: &str, end: &str) -> serde_json::Value {
        let number = |address: &str| u32::from(address.parse::<Ipv4Addr>().unwrap());
        serde_json::to_value(V4(&[(number(start), number(end))])).unwrap()
    }

    #[test]
    fn ranges_are_written_as_the_fewest_prefixes() {
        use serde_json::json;
        assert_eq!(v4("0.0.0.0", "255.255.255.255"), json!(["0.0.0.0/0"]));
        assert_eq!(
            v4("255.255.255.255", "255.255.255.255"),
            json!(["255.255.255.255/32"])
        );
        assert_eq!(
            v4("10.0.0.1", "10.0.0.6"),
            json!(["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"])
        );
        assert_eq!(v4("128.0.0.0", "255.255.255.255"), json!(["128.0.0.0/1"]));
        assert_eq!(
            serde_json::to_value(V6(&[(0, u128::MAX)])).unwrap(),
            json!(["::/0"])
        );
        assert_eq!(
            serde_json::to_value(V6(&[(1, u128::MAX)]))
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            128
        );
        assert_eq!(
            serde_json::to_value(V6(&[(u128::MAX - 1, u128::MAX)])).unwrap(),
            json!(["ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"])
        );
    }

    #[test]
    fn only_destination_addresses_are_reported_and_the_rest_is_counted() {
        use Expression::*;
        let cidr = |cidr: &str| IpCidr(vec![cidr.into()]);
        let strings = |values: &[&str]| values.iter().map(|value| value.to_string()).collect();
        let predicate = Compiler::default()
            .compile(Any(vec![
                cidr("10.0.0.0/25"),
                Any(vec![cidr("10.0.0.128/25")]),
                Domain(strings(&["a.example", "b.example"])),
                DomainKeyword(strings(&["video"])),
                DomainRegex(strings(&["^x$", "^y$"])),
                DestinationPort(vec![443]),
                SourceIpCidr(strings(&["192.0.2.0/24"])),
                All(vec![cidr("172.16.0.0/12"), DestinationPort(vec![80])]),
                Not(Box::new(cidr("192.168.0.0/16"))),
            ]))
            .unwrap();
        let destinations = predicate.destinations();
        assert_eq!(
            serde_json::to_value(V4(&destinations.ranges.v4)).unwrap(),
            serde_json::json!(["10.0.0.0/24"])
        );
        assert!(destinations.ranges.v6.is_empty());
        assert_eq!(destinations.omitted, 9);
    }
}
