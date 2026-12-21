use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum FakeIpConfig {
    Enabled(bool),
    Options(FakeIpOptions),
}

impl FakeIpConfig {
    pub fn options(&self) -> Option<FakeIpOptions> {
        match self {
            Self::Enabled(false) => None,
            Self::Enabled(true) => Some(FakeIpOptions::default()),
            Self::Options(options) => Some(options.clone()),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingFamily {
    #[default]
    Forward,
    Nodata,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpsRecords {
    #[default]
    Forward,
    Suppress,
}

/// The compiled form of `only_rule_source_group`, attached while the configuration is validated.
#[derive(Debug, Clone)]
pub struct Scope(pub(crate) std::sync::Arc<crate::rules::Predicate>);

impl Scope {
    /// Only the name is known when a query is answered, so conditions on anything else miss.
    pub(super) fn contains(&self, name: &str) -> bool {
        self.0.evaluate(Some(name), None, 0) == crate::rules::Outcome::Match
    }
}

/// The group name identifies the scope within a configuration; the predicate is derived from it.
impl PartialEq for Scope {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Scope {}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FakeIpOptions {
    pub ipv4_range: Option<String>,
    pub ipv6_range: Option<String>,
    pub max_entries: usize,
    pub bypass_domains: Vec<String>,
    /// Limits synthetic addresses to names matching this rule source group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_rule_source_group: Option<String>,
    #[serde(skip)]
    pub scope: Option<Scope>,
    pub missing_family: MissingFamily,
    pub https_records: HttpsRecords,
    pub state_file: Option<PathBuf>,
}

impl Default for FakeIpOptions {
    fn default() -> Self {
        Self {
            ipv4_range: Some("198.18.0.0/15".into()),
            ipv6_range: None,
            max_entries: 65_536,
            bypass_domains: Vec::new(),
            only_rule_source_group: None,
            scope: None,
            missing_family: MissingFamily::Forward,
            https_records: HttpsRecords::Forward,
            state_file: None,
        }
    }
}

impl FakeIpOptions {
    /// Compiles `only_rule_source_group`; every rule source group is known to the compiler.
    pub(crate) fn resolve_scope(
        &mut self,
        compiler: &mut crate::rules::Compiler,
    ) -> io::Result<()> {
        let Some(name) = &self.only_rule_source_group else {
            return Ok(());
        };
        let predicate = compiler
            .compile(crate::rules::Expression::RuleSourceGroup(name.clone()))
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("fake DNS only_rule_source_group: {error}"),
                )
            })?;
        let scope = Scope(predicate);
        if !scope.0.dependencies.hostname && !scope.contains("name.invalid") {
            return Err(invalid(format!(
                "fake DNS only_rule_source_group '{name}' has no domain conditions, so no name would match it"
            )));
        }
        self.scope = Some(scope);
        Ok(())
    }
}

pub(super) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
