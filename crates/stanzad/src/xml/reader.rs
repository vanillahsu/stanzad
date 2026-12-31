//! Bounded streaming XML reader built on `rxml`.
//!
//! Enforces:
//! - Rejection of DTDs (`<!DOCTYPE>`), entity declarations (`<!ENTITY>`),
//!   processing instructions, and comments (natively by `rxml`).
//! - Maximum top-level stanza size of [`MAX_STANZA_BYTES`] (65536 bytes).
//! - Maximum element nesting depth of [`MAX_NESTING_DEPTH`] (32 elements).

use std::fmt;

use rxml::error::EndOrError;
use rxml::{Event, Options, Parse, Parser, WithOptions};

/// Maximum permitted size in bytes of a single top-level stanza (64 KiB).
pub const MAX_STANZA_BYTES: usize = 65_536;
/// Maximum permitted element nesting depth.
pub const MAX_NESTING_DEPTH: usize = 32;

/// Error returned by [`XmlReader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlError {
    /// Stream violated stanza size or nesting depth policy.
    PolicyViolation(&'static str),
    /// Malformed XML or forbidden construct (e.g. DTD / ENTITY / comment).
    MalformedXml(String),
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyViolation(msg) => write!(f, "policy-violation: {msg}"),
            Self::MalformedXml(msg) => write!(f, "malformed XML: {msg}"),
        }
    }
}

impl std::error::Error for XmlError {}

/// Stateful bounded streaming XML reader backed by `rxml::Parser`.
pub struct XmlReader {
    parser: Parser,
    max_stanza_bytes: usize,
    max_nesting_depth: usize,
    root_depth: usize,
    depth: usize,
    stanza_bytes: usize,
}

impl XmlReader {
    /// Creates a reader for standalone XML documents/stanzas (`root_depth = 0`)
    /// with the default protocol limits (64 KiB / depth 32).
    pub fn new() -> Self {
        Self::with_limits(MAX_STANZA_BYTES, MAX_NESTING_DEPTH)
    }

    /// Creates a stream-aware reader for XMPP `<stream:stream>` sessions
    /// (`root_depth = 1`) so per-stanza byte limits reset after each top-level
    /// stanza while the outer stream element stays open.
    pub fn new_stream() -> Self {
        Self::with_stream_limits(MAX_STANZA_BYTES, MAX_NESTING_DEPTH, 1)
    }

    /// Creates a standalone reader (`root_depth = 0`) with custom stanza byte
    /// and nesting depth limits.
    pub fn with_limits(max_stanza_bytes: usize, max_nesting_depth: usize) -> Self {
        Self::with_stream_limits(max_stanza_bytes, max_nesting_depth, 0)
    }

    /// Creates a reader with custom stanza byte limit, nesting depth limit
    /// (measured relative to `root_depth`), and `root_depth`.
    ///
    /// For standalone stanzas use `root_depth = 0`. For XMPP sessions wrapped
    /// in an open `<stream:stream>` element use `root_depth = 1`.
    pub fn with_stream_limits(
        max_stanza_bytes: usize,
        max_nesting_depth: usize,
        root_depth: usize,
    ) -> Self {
        Self {
            parser: Parser::with_options(Options::default()),
            max_stanza_bytes,
            max_nesting_depth,
            root_depth,
            depth: 0,
            stanza_bytes: 0,
        }
    }

    /// Resets the accumulated byte count for the current top-level stanza.
    pub fn reset_stanza_bytes(&mut self) {
        self.stanza_bytes = 0;
    }

    /// Returns the current element nesting depth.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Returns the byte count accumulated for the current top-level stanza.
    pub fn stanza_bytes(&self) -> usize {
        self.stanza_bytes
    }

    /// Feeds a chunk of UTF-8 XML bytes into the streaming parser and returns
    /// all complete [`rxml::Event`]s emitted from this chunk.
    ///
    /// Set `at_eof = true` when no further bytes will follow.
    pub fn feed(&mut self, mut chunk: &[u8], at_eof: bool) -> Result<Vec<Event>, XmlError> {
        let mut events = Vec::new();
        loop {
            let before = chunk.len();
            let result = self.parser.parse(&mut chunk, at_eof);
            let consumed = before.saturating_sub(chunk.len());

            if consumed > 0 {
                self.stanza_bytes = self.stanza_bytes.saturating_add(consumed);
                if self.stanza_bytes > self.max_stanza_bytes {
                    return Err(XmlError::PolicyViolation("stanza size exceeds limit"));
                }
            }

            match result {
                Ok(Some(event)) => {
                    match &event {
                        Event::StartElement(..) => {
                            self.depth = self.depth.saturating_add(1);
                            if self.root_depth > 0 && self.depth == self.root_depth {
                                // Opening the outer stream element (e.g. <stream:stream>)
                                // does not consume the first stanza's byte budget.
                                self.stanza_bytes = 0;
                            } else if self.depth.saturating_sub(self.root_depth)
                                > self.max_nesting_depth
                            {
                                return Err(XmlError::PolicyViolation(
                                    "element nesting depth exceeds limit",
                                ));
                            }
                        }
                        Event::EndElement(..) => {
                            self.depth = self.depth.saturating_sub(1);
                            if self.depth <= self.root_depth {
                                self.stanza_bytes = 0;
                            }
                        }
                        Event::XmlDeclaration(..) => {
                            // XML declaration does not count toward stanza payload size.
                            if self.depth <= self.root_depth {
                                self.stanza_bytes = 0;
                            }
                        }
                        Event::Text(..) => {}
                    }
                    events.push(event);
                }
                Ok(None) => break,
                Err(EndOrError::NeedMoreData) => {
                    if consumed == 0 || chunk.is_empty() {
                        break;
                    }
                }
                Err(EndOrError::Error(err)) => {
                    return Err(XmlError::MalformedXml(err.to_string()));
                }
            }
        }
        Ok(events)
    }
}

impl Default for XmlReader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};

    fn make_stanza_of_exact_len(total_len: usize) -> Result<String, String> {
        let prefix = "<m>";
        let suffix = "</m>";
        if total_len < prefix.len() + suffix.len() {
            return Err("total_len too small".to_owned());
        }
        let body_len = total_len - prefix.len() - suffix.len();
        let mut s = String::with_capacity(total_len);
        s.push_str(prefix);
        s.extend(std::iter::repeat_n('a', body_len));
        s.push_str(suffix);
        assert_eq!(s.len(), total_len);
        Ok(s)
    }

    fn make_nested_xml(depth: usize) -> String {
        let mut s = String::new();
        for i in 0..depth {
            s.push_str(&format!("<e{i}>"));
        }
        for i in (0..depth).rev() {
            s.push_str(&format!("</e{i}>"));
        }
        s
    }

    #[test]
    fn rejects_dtd_and_billion_laughs() -> Result<(), String> {
        for payload in [
            b"<!DOCTYPE stream>".as_slice(),
            b"<!DOCTYPE foo [<!ENTITY x \"a\">]><foo>&x;</foo>".as_slice(),
            b"<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;\">]><lolz>&lol2;</lolz>"
                .as_slice(),
        ] {
            let mut reader = XmlReader::new();
            let err = reader.feed(payload, true).must_err()?;
            assert!(matches!(err, XmlError::MalformedXml(_)));
        }
        Ok(())
    }

    #[test]
    fn stanza_size_exact_boundary() -> Result<(), String> {
        let ok_xml = make_stanza_of_exact_len(MAX_STANZA_BYTES)?;
        let mut reader = XmlReader::new();
        let events = reader.feed(ok_xml.as_bytes(), true).must()?;
        assert!(events.iter().any(|e| matches!(e, Event::StartElement(..))));
        assert!(events.iter().any(|e| matches!(e, Event::EndElement(..))));
        assert_eq!(reader.stanza_bytes(), 0);
        assert_eq!(reader.depth(), 0);

        let too_big_xml = make_stanza_of_exact_len(MAX_STANZA_BYTES + 1)?;
        let mut reader = XmlReader::new();
        let err = reader.feed(too_big_xml.as_bytes(), true).must_err()?;
        assert!(matches!(err, XmlError::PolicyViolation(_)));
        Ok(())
    }

    #[test]
    fn nesting_depth_exact_boundary() -> Result<(), String> {
        let ok_xml = make_nested_xml(MAX_NESTING_DEPTH);
        let mut reader = XmlReader::new();
        let events = reader.feed(ok_xml.as_bytes(), true).must()?;
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::StartElement(..)))
                .count(),
            MAX_NESTING_DEPTH
        );
        assert_eq!(reader.depth(), 0);

        let too_deep_xml = make_nested_xml(MAX_NESTING_DEPTH + 1);
        let mut reader = XmlReader::new();
        let err = reader.feed(too_deep_xml.as_bytes(), true).must_err()?;
        assert!(matches!(err, XmlError::PolicyViolation(_)));
        Ok(())
    }

    #[test]
    fn handles_one_byte_chunking_with_utf8() -> Result<(), String> {
        let input = "<message to=\"alice@example.com\"><body>hello 世界 🌍</body></message>";
        let mut reader = XmlReader::new();
        let mut all_events = Vec::new();
        for byte in input.as_bytes() {
            let mut evs = reader.feed(std::slice::from_ref(byte), false).must()?;
            all_events.append(&mut evs);
        }
        let mut tail = reader.feed(&[], true).must()?;
        all_events.append(&mut tail);

        let text: String = all_events
            .iter()
            .filter_map(|ev| match ev {
                Event::Text(_, t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(text, "hello 世界 🌍");
        assert_eq!(reader.depth(), 0);
        assert_eq!(reader.stanza_bytes(), 0);
        Ok(())
    }

    #[test]
    fn stream_mode_resets_stanza_bytes_between_top_level_stanzas() -> Result<(), String> {
        let mut reader = XmlReader::new_stream();
        let open = b"<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client'>";
        let _ = reader.feed(open, false).must()?;
        assert_eq!(reader.depth(), 1);
        assert_eq!(reader.stanza_bytes(), 0);

        // Send 10 stanzas of 8 KiB each (80 KiB cumulative > 64 KiB limit).
        let stanza = make_stanza_of_exact_len(8 * 1024)?;
        for _ in 0..10 {
            let events = reader.feed(stanza.as_bytes(), false).must()?;
            assert!(events.iter().any(|e| matches!(e, Event::StartElement(..))));
            assert!(events.iter().any(|e| matches!(e, Event::EndElement(..))));
            assert_eq!(reader.depth(), 1);
            assert_eq!(reader.stanza_bytes(), 0);
        }

        // Single stanza exceeding 64 KiB inside the stream must still fail.
        let oversized = make_stanza_of_exact_len(MAX_STANZA_BYTES + 1)?;
        let err = reader.feed(oversized.as_bytes(), false).must_err()?;
        assert!(matches!(err, XmlError::PolicyViolation(_)));
        Ok(())
    }

    #[test]
    fn stream_mode_enforces_nesting_depth_relative_to_root() -> Result<(), String> {
        let mut reader = XmlReader::new_stream();
        let open = b"<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client'>";
        let _ = reader.feed(open, false).must()?;
        assert_eq!(reader.depth(), 1);

        let ok_nested = make_nested_xml(MAX_NESTING_DEPTH);
        let _ = reader.feed(ok_nested.as_bytes(), false).must()?;
        assert_eq!(reader.depth(), 1);

        let too_deep = make_nested_xml(MAX_NESTING_DEPTH + 1);
        let err = reader.feed(too_deep.as_bytes(), false).must_err()?;
        assert!(matches!(err, XmlError::PolicyViolation(_)));
        Ok(())
    }
}
