//! Strict RFC 7622 JID normalization wrappers around the `jid` crate.
//!
//! Enforces:
//! - Lowercase / stringprep / IDNA normalization via `jid`.
//! - Hard per-part limit of [`MAX_JID_PART_BYTES`] (1023 bytes) for localpart,
//!   domainpart, and resourcepart.
//! - Rejection of control characters and whitespace in all parts.

use std::fmt;
use std::str::FromStr;

use jid::{BareJid as InnerBareJid, FullJid as InnerFullJid, Jid as InnerJid};

/// Maximum allowed UTF-8 byte length per JID part (RFC 7622 §3.1).
pub const MAX_JID_PART_BYTES: usize = 1023;

/// Error returned when parsing or constructing an invalid JID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JidError {
    /// Input is empty or syntactically malformed.
    InvalidSyntax(&'static str),
    /// A JID part exceeds [`MAX_JID_PART_BYTES`].
    PartTooLong(&'static str),
    /// Input contains a forbidden control or whitespace character.
    ForbiddenCharacter(&'static str),
    /// Normalization via `jid` (nodeprep / nameprep / resourceprep / IDNA) failed.
    NormalizationFailed(String),
}

impl fmt::Display for JidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSyntax(msg) => write!(f, "invalid JID syntax: {msg}"),
            Self::PartTooLong(part) => {
                write!(f, "JID {part} exceeds {MAX_JID_PART_BYTES} bytes")
            }
            Self::ForbiddenCharacter(part) => {
                write!(
                    f,
                    "JID {part} contains forbidden control or whitespace character"
                )
            }
            Self::NormalizationFailed(msg) => write!(f, "JID normalization failed: {msg}"),
        }
    }
}

impl std::error::Error for JidError {}

fn validate_part_chars(part: &str, name: &'static str) -> Result<(), JidError> {
    if part.len() > MAX_JID_PART_BYTES {
        return Err(JidError::PartTooLong(name));
    }
    if part.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(JidError::ForbiddenCharacter(name));
    }
    Ok(())
}

/// A strictly validated and normalized bare JID (`[local@]domain`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BareJid(InnerBareJid);

impl BareJid {
    /// Parses and normalizes a bare JID string.
    pub fn parse(input: &str) -> Result<Self, JidError> {
        if input.is_empty() {
            return Err(JidError::InvalidSyntax("empty JID"));
        }
        if input.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(JidError::ForbiddenCharacter("jid"));
        }
        if input.contains('/') {
            return Err(JidError::InvalidSyntax("bare JID must not contain '/'"));
        }
        if let Some((node, domain)) = input.split_once('@') {
            if node.is_empty() {
                return Err(JidError::InvalidSyntax("empty localpart"));
            }
            if domain.is_empty() {
                return Err(JidError::InvalidSyntax("empty domainpart"));
            }
            if domain.contains('@') {
                return Err(JidError::InvalidSyntax("multiple '@' separators"));
            }
            validate_part_chars(node, "localpart")?;
            validate_part_chars(domain, "domainpart")?;
        } else {
            validate_part_chars(input, "domainpart")?;
        }

        let inner = InnerBareJid::from_str(input)
            .map_err(|err| JidError::NormalizationFailed(err.to_string()))?;

        if let Some(node) = inner.node() {
            validate_part_chars(node.as_str(), "localpart")?;
        }
        validate_part_chars(inner.domain().as_str(), "domainpart")?;

        Ok(Self(inner))
    }

    /// Returns the normalized JID string slice.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns the optional normalized localpart (node).
    pub fn localpart(&self) -> Option<&str> {
        self.0.node().map(|n| n.as_str())
    }

    /// Returns the normalized domainpart.
    pub fn domainpart(&self) -> &str {
        self.0.domain().as_str()
    }

    /// Attaches and validates a resourcepart to produce a [`FullJid`].
    pub fn with_resource(&self, resource: &str) -> Result<FullJid, JidError> {
        if resource.is_empty() {
            return Err(JidError::InvalidSyntax("empty resourcepart"));
        }
        validate_part_chars(resource, "resourcepart")?;
        let candidate = format!("{}/{resource}", self.0.as_str());
        FullJid::parse(&candidate)
    }

    /// Returns a reference to the underlying `jid::BareJid`.
    pub fn inner(&self) -> &InnerBareJid {
        &self.0
    }
}

impl FromStr for BareJid {
    type Err = JidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl AsRef<str> for BareJid {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for BareJid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A strictly validated and normalized full JID (`[local@]domain/resource`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FullJid(InnerFullJid);

impl FullJid {
    /// Parses and normalizes a full JID string.
    pub fn parse(input: &str) -> Result<Self, JidError> {
        if input.is_empty() {
            return Err(JidError::InvalidSyntax("empty JID"));
        }
        if input.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(JidError::ForbiddenCharacter("jid"));
        }
        let Some((bare_str, resource)) = input.split_once('/') else {
            return Err(JidError::InvalidSyntax("full JID missing '/resource'"));
        };
        if resource.is_empty() {
            return Err(JidError::InvalidSyntax("empty resourcepart"));
        }
        validate_part_chars(resource, "resourcepart")?;
        let _ = BareJid::parse(bare_str)?;

        let inner = InnerFullJid::from_str(input)
            .map_err(|err| JidError::NormalizationFailed(err.to_string()))?;

        if let Some(node) = inner.node() {
            validate_part_chars(node.as_str(), "localpart")?;
        }
        validate_part_chars(inner.domain().as_str(), "domainpart")?;
        validate_part_chars(inner.resource().as_str(), "resourcepart")?;

        Ok(Self(inner))
    }

    /// Returns the normalized JID string slice.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns the optional normalized localpart (node).
    pub fn localpart(&self) -> Option<&str> {
        self.0.node().map(|n| n.as_str())
    }

    /// Returns the normalized domainpart.
    pub fn domainpart(&self) -> &str {
        self.0.domain().as_str()
    }

    /// Returns the normalized resourcepart.
    pub fn resourcepart(&self) -> &str {
        self.0.resource().as_str()
    }

    /// Returns the bare form of this JID.
    pub fn to_bare(&self) -> BareJid {
        BareJid(self.0.to_bare())
    }

    /// Returns a reference to the underlying `jid::FullJid`.
    pub fn inner(&self) -> &InnerFullJid {
        &self.0
    }
}

impl FromStr for FullJid {
    type Err = JidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl AsRef<str> for FullJid {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for FullJid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Either a [`BareJid`] or a [`FullJid`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Jid {
    Bare(BareJid),
    Full(FullJid),
}

impl Jid {
    /// Parses and normalizes either a bare or full JID.
    pub fn parse(input: &str) -> Result<Self, JidError> {
        if input.contains('/') {
            FullJid::parse(input).map(Self::Full)
        } else {
            BareJid::parse(input).map(Self::Bare)
        }
    }

    /// Returns the normalized JID string slice.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Bare(j) => j.as_str(),
            Self::Full(j) => j.as_str(),
        }
    }

    /// Returns the bare JID representation.
    pub fn to_bare(&self) -> BareJid {
        match self {
            Self::Bare(j) => j.clone(),
            Self::Full(j) => j.to_bare(),
        }
    }

    /// Converts to the underlying `jid::Jid`.
    pub fn to_inner(&self) -> InnerJid {
        match self {
            Self::Bare(j) => InnerJid::from(j.0.clone()),
            Self::Full(j) => InnerJid::from(j.0.clone()),
        }
    }
}

impl FromStr for Jid {
    type Err = JidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for Jid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};

    #[test]
    fn normalizes_bare_and_full_jids() -> Result<(), String> {
        let bare = BareJid::parse("Alice@Example.COM").must()?;
        assert_eq!(bare.as_str(), "alice@example.com");
        assert_eq!(bare.localpart(), Some("alice"));
        assert_eq!(bare.domainpart(), "example.com");

        let full = FullJid::parse("Alice@Example.COM/Mobile").must()?;
        assert_eq!(full.as_str(), "alice@example.com/Mobile");
        assert_eq!(full.localpart(), Some("alice"));
        assert_eq!(full.domainpart(), "example.com");
        assert_eq!(full.resourcepart(), "Mobile");
        assert_eq!(full.to_bare(), bare);

        let domain_only = BareJid::parse("EXAMPLE.COM").must()?;
        assert_eq!(domain_only.as_str(), "example.com");
        assert_eq!(domain_only.localpart(), None);

        let attached = bare.with_resource("desktop-1").must()?;
        assert_eq!(attached.as_str(), "alice@example.com/desktop-1");
        Ok(())
    }

    #[test]
    fn rejects_empty_malformed_control_and_whitespace() -> Result<(), String> {
        for bad in [
            "",
            "@example.com",
            "alice@",
            "alice@@example.com",
            "alice@example.com/",
            "alice@example.com/res",
            "alice\u{0000}@example.com",
            "alice\n@example.com",
            "alice @example.com",
            "alice@exam ple.com",
        ] {
            let _ = BareJid::parse(bad).must_err()?;
        }

        for bad in [
            "",
            "alice@example.com",
            "alice@example.com/",
            "@example.com/res",
            "alice@example.com/bad\u{0007}res",
            "alice@example.com/bad res",
        ] {
            let _ = FullJid::parse(bad).must_err()?;
        }
        Ok(())
    }

    #[test]
    fn enforces_1023_byte_per_part_limit() -> Result<(), String> {
        let local_ok = "a".repeat(MAX_JID_PART_BYTES);
        let jid_ok = format!("{local_ok}@example.com");
        let parsed = BareJid::parse(&jid_ok).must()?;
        assert_eq!(parsed.localpart().must()?.len(), MAX_JID_PART_BYTES);

        let local_too_long = "a".repeat(MAX_JID_PART_BYTES + 1);
        let jid_bad = format!("{local_too_long}@example.com");
        let err = BareJid::parse(&jid_bad).must_err()?;
        assert_eq!(err, JidError::PartTooLong("localpart"));

        let res_ok = "r".repeat(MAX_JID_PART_BYTES);
        let full_ok = format!("alice@example.com/{res_ok}");
        assert_eq!(
            FullJid::parse(&full_ok).must()?.resourcepart().len(),
            MAX_JID_PART_BYTES
        );

        let res_bad = "r".repeat(MAX_JID_PART_BYTES + 1);
        let full_bad = format!("alice@example.com/{res_bad}");
        let err = FullJid::parse(&full_bad).must_err()?;
        assert_eq!(err, JidError::PartTooLong("resourcepart"));
        Ok(())
    }
}
