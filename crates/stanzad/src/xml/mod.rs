//! Bounded streaming XML parsing and escaping serialization built on `rxml`.

pub mod reader;
pub mod writer;

pub use reader::{MAX_NESTING_DEPTH, MAX_STANZA_BYTES, XmlError, XmlReader};
pub use writer::{XmlWriter, escape_attr, escape_text, validate_xml_text};
