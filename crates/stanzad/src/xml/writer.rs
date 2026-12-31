//! Safe escaping XML writer that rejects invalid XML 1.0 control characters.

use crate::xml::reader::XmlError;

/// Validates that `s` contains only characters permitted in XML 1.0
/// (`#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]`).
pub fn validate_xml_text(s: &str) -> Result<(), XmlError> {
    for ch in s.chars() {
        let cp = ch as u32;
        let valid = matches!(
            cp,
            0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x1_0000..=0x10_FFFF
        );
        if !valid {
            return Err(XmlError::MalformedXml(format!(
                "invalid XML 1.0 character U+{cp:04X}"
            )));
        }
    }
    Ok(())
}

/// Escapes `&`, `<`, `>`, `"`, and `'` for XML text content, rejecting invalid
/// XML 1.0 control characters.
pub fn escape_text(input: &str) -> Result<String, XmlError> {
    validate_xml_text(input)?;
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        push_escaped(&mut out, ch);
    }
    Ok(out)
}

/// Escapes `&`, `<`, `>`, `"`, and `'` for XML attribute values, rejecting
/// invalid XML 1.0 control characters.
pub fn escape_attr(input: &str) -> Result<String, XmlError> {
    escape_text(input)
}

fn push_escaped(out: &mut String, ch: char) {
    match ch {
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '"' => out.push_str("&quot;"),
        '\'' => out.push_str("&apos;"),
        other => out.push(other),
    }
}

/// Lightweight streaming XML builder guaranteeing properly escaped text and
/// attribute values.
#[derive(Debug, Default, Clone)]
pub struct XmlWriter {
    buf: String,
    stack: Vec<String>,
}

impl XmlWriter {
    /// Creates an empty writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes an opening element tag with escaped attributes.
    pub fn start_element(&mut self, name: &str, attrs: &[(&str, &str)]) -> Result<(), XmlError> {
        validate_xml_name(name)?;
        self.buf.push('<');
        self.buf.push_str(name);
        for (k, v) in attrs {
            validate_xml_name(k)?;
            let escaped = escape_attr(v)?;
            self.buf.push(' ');
            self.buf.push_str(k);
            self.buf.push_str("=\"");
            self.buf.push_str(&escaped);
            self.buf.push('"');
        }
        self.buf.push('>');
        self.stack.push(name.to_owned());
        Ok(())
    }

    /// Writes a self-closing element tag with escaped attributes.
    pub fn empty_element(&mut self, name: &str, attrs: &[(&str, &str)]) -> Result<(), XmlError> {
        validate_xml_name(name)?;
        self.buf.push('<');
        self.buf.push_str(name);
        for (k, v) in attrs {
            validate_xml_name(k)?;
            let escaped = escape_attr(v)?;
            self.buf.push(' ');
            self.buf.push_str(k);
            self.buf.push_str("=\"");
            self.buf.push_str(&escaped);
            self.buf.push('"');
        }
        self.buf.push_str("/>");
        Ok(())
    }

    /// Writes escaped text content.
    pub fn text(&mut self, text: &str) -> Result<(), XmlError> {
        let escaped = escape_text(text)?;
        self.buf.push_str(&escaped);
        Ok(())
    }

    /// Closes the most recently opened element.
    pub fn end_element(&mut self) -> Result<(), XmlError> {
        let Some(name) = self.stack.pop() else {
            return Err(XmlError::MalformedXml(
                "end_element called with empty stack".to_owned(),
            ));
        };
        self.buf.push_str("</");
        self.buf.push_str(&name);
        self.buf.push('>');
        Ok(())
    }

    /// Returns the accumulated XML string.
    pub fn as_str(&self) -> &str {
        &self.buf
    }

    /// Consumes the writer and returns the final XML string, failing if any
    /// element remains unclosed.
    pub fn finish(self) -> Result<String, XmlError> {
        if !self.stack.is_empty() {
            return Err(XmlError::MalformedXml("unclosed XML elements".to_owned()));
        }
        Ok(self.buf)
    }
}

fn validate_xml_name(name: &str) -> Result<(), XmlError> {
    if name.is_empty() {
        return Err(XmlError::MalformedXml("empty XML name".to_owned()));
    }
    if name.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '&' | '"' | '\'' | '=' | '/')
    }) {
        return Err(XmlError::MalformedXml(format!("invalid XML name: {name}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};
    use crate::xml::reader::XmlReader;
    use rxml::Event;

    #[test]
    fn escapes_reserved_chars_and_round_trips() -> Result<(), String> {
        let payload = "<script>&\"hello\"'</script>";
        let attr_val = "a&b<c>\"d\"'e'";

        let mut writer = XmlWriter::new();
        writer
            .start_element("message", &[("id", attr_val)])
            .must()?;
        writer.start_element("body", &[]).must()?;
        writer.text(payload).must()?;
        writer.end_element().must()?;
        writer.end_element().must()?;
        let xml = writer.finish().must()?;

        assert!(xml.contains("&lt;script&gt;&amp;&quot;hello&quot;&apos;&lt;/script&gt;"));
        assert!(xml.contains("id=\"a&amp;b&lt;c&gt;&quot;d&quot;&apos;e&apos;\""));

        let mut reader = XmlReader::new();
        let events = reader.feed(xml.as_bytes(), true).must()?;

        let body_text: String = events
            .iter()
            .filter_map(|e| match e {
                Event::Text(_, t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(body_text, payload);

        let mut saw_attr = false;
        for ev in &events {
            if let Event::StartElement(_, (_, name), attrs) = ev
                && name.as_str() == "message"
            {
                for (_, val) in attrs.iter() {
                    if val == attr_val {
                        saw_attr = true;
                    }
                }
            }
        }
        assert!(saw_attr);
        Ok(())
    }

    #[test]
    fn rejects_invalid_xml_control_chars() -> Result<(), String> {
        for bad in ["\u{0000}", "ok\u{0007}bad", "\u{001F}", "\u{FFFE}"] {
            let _ = escape_text(bad).must_err()?;
            let _ = escape_attr(bad).must_err()?;
        }
        // Tab, LF, CR are valid in XML 1.0.
        assert_eq!(escape_text("a\tb\nc\rd").must()?, "a\tb\nc\rd");
        Ok(())
    }
}
