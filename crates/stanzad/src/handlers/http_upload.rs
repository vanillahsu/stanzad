//! XEP-0363 HTTP File Upload issuing short-lived AWS SigV4 presigned PUT/GET URLs
//! for S3 / SeaweedFS without proxying binary payloads through XML streams.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::config::HttpUploadConfig;
use crate::handlers::{XmlElement, iq_error};
use crate::xml::{XmlError, XmlWriter};

/// XEP-0363 namespace.
pub const NS_HTTP_UPLOAD: &str = "urn:xmpp:http:upload:0";

/// Result of issuing an upload slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadSlot {
    pub object_key: String,
    pub put_url: String,
    pub get_url: String,
}

/// Validates and handles an XEP-0363 `<request xmlns="urn:xmpp:http:upload:0">` IQ.
///
/// Returns an IQ `<slot/>` result for valid requests, or `<not-acceptable/>`
/// when the file exceeds `cfg.max_file_bytes` or violates the MIME allowlist.
pub fn handle_upload_request(
    cfg: &HttpUploadConfig,
    id: Option<&str>,
    from: &str,
    to: &str,
    stanza: &XmlElement,
    amz_date: &str,
    date_stamp: &str,
) -> Result<String, XmlError> {
    let Some(req) = stanza.child_ns("request", NS_HTTP_UPLOAD) else {
        return iq_error(id, Some(from), Some(to), "modify", "bad-request");
    };
    let Some(filename) = req.attr("filename") else {
        return iq_error(id, Some(from), Some(to), "modify", "bad-request");
    };
    let Some(size_str) = req.attr("size") else {
        return iq_error(id, Some(from), Some(to), "modify", "bad-request");
    };
    let Ok(size) = size_str.parse::<u64>() else {
        return iq_error(id, Some(from), Some(to), "modify", "bad-request");
    };

    if !cfg.enabled {
        return iq_error(id, Some(from), Some(to), "cancel", "service-unavailable");
    }

    if size == 0 || size > cfg.max_file_bytes {
        return iq_error(id, Some(from), Some(to), "modify", "not-acceptable");
    }

    let raw_ct = req.attr("content-type").unwrap_or("").trim();
    let content_type = if raw_ct.is_empty() {
        "application/octet-stream"
    } else {
        raw_ct
    };
    let ct_lower = content_type.to_ascii_lowercase();

    // Reject `image/svg+xml` by default (XSS/script risk on public URLs) unless
    // explicitly listed in `allowed_mime_prefixes`.
    let explicit_svg = cfg
        .allowed_mime_prefixes
        .iter()
        .any(|p| p.eq_ignore_ascii_case("image/svg+xml"));
    if ct_lower.starts_with("image/svg+xml") && !explicit_svg {
        return iq_error(id, Some(from), Some(to), "modify", "not-acceptable");
    }

    if !cfg.allowed_mime_prefixes.is_empty() {
        let allowed = cfg
            .allowed_mime_prefixes
            .iter()
            .any(|prefix| ct_lower.starts_with(&prefix.to_ascii_lowercase()));
        if !allowed {
            return iq_error(id, Some(from), Some(to), "modify", "not-acceptable");
        }
    }

    let safe_name = sanitize_filename(filename);
    if safe_name.is_empty() {
        return iq_error(id, Some(from), Some(to), "modify", "bad-request");
    }

    let slot_id = random_slot_id()?;
    let object_key = format!("{slot_id}/{safe_name}");
    let slot = presign_slot_with_meta(cfg, &object_key, size, content_type, amz_date, date_stamp);

    let mut attrs: Vec<(&str, &str)> = vec![("type", "result"), ("from", from), ("to", to)];
    if let Some(id) = id {
        attrs.push(("id", id));
    }
    let mut w = XmlWriter::new();
    w.start_element("iq", &attrs)?;
    w.start_element("slot", &[("xmlns", NS_HTTP_UPLOAD)])?;
    // Per XEP-0363 §4, do NOT emit `<header name="Content-Type">` inside `<put>`
    // (only Authorization/Cookie/Expires are allowed); clients send Content-Length
    // and Content-Type directly matching the SigV4 SignedHeaders.
    w.empty_element("put", &[("url", slot.put_url.as_str())])?;
    w.empty_element("get", &[("url", slot.get_url.as_str())])?;
    w.end_element()?;
    w.end_element()?;
    w.finish()
}

/// Generates AWS SigV4 presigned PUT and GET URLs for `object_key` (legacy wrapper).
pub fn presign_slot(
    cfg: &HttpUploadConfig,
    object_key: &str,
    amz_date: &str,
    date_stamp: &str,
) -> UploadSlot {
    presign_slot_with_meta(
        cfg,
        object_key,
        0,
        "application/octet-stream",
        amz_date,
        date_stamp,
    )
}

/// Generates an AWS SigV4 presigned PUT URL signing `content-length` and
/// `content-type` (when `size > 0`), plus either a signed GET URL (using
/// `get_url_ttl_secs`, default 7 days) or an unsigned public GET URL when
/// `public_get_base_url` is configured.
pub fn presign_slot_with_meta(
    cfg: &HttpUploadConfig,
    object_key: &str,
    size: u64,
    content_type: &str,
    amz_date: &str,
    date_stamp: &str,
) -> UploadSlot {
    let put_ttl = cfg.effective_put_ttl_secs();
    let put_url = presign_url(
        cfg,
        "PUT",
        object_key,
        put_ttl,
        if size > 0 {
            Some((size, content_type))
        } else {
            None
        },
        amz_date,
        date_stamp,
    );
    let get_url = if let Some(ref base) = cfg.public_get_base_url {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            uri_encode_path(object_key)
        )
    } else {
        presign_url(
            cfg,
            "GET",
            object_key,
            cfg.get_url_ttl_secs,
            None,
            amz_date,
            date_stamp,
        )
    };
    UploadSlot {
        object_key: object_key.to_string(),
        put_url,
        get_url,
    }
}

fn presign_url(
    cfg: &HttpUploadConfig,
    method: &str,
    object_key: &str,
    ttl_secs: u64,
    put_meta: Option<(u64, &str)>,
    amz_date: &str,
    date_stamp: &str,
) -> String {
    let endpoint = cfg.endpoint.trim_end_matches('/');
    let host = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or(endpoint);
    let canonical_uri = format!(
        "/{}/{}",
        uri_encode(&cfg.bucket),
        uri_encode_path(object_key)
    );
    let scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let credential = format!("{}/{scope}", cfg.access_key);

    let (canonical_headers, signed_headers) = if let Some((size, ct)) = put_meta {
        (
            format!("content-length:{size}\ncontent-type:{ct}\nhost:{host}\n"),
            "content-length;content-type;host",
        )
    } else {
        (format!("host:{host}\n"), "host")
    };

    let mut params = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date.to_string()),
        ("X-Amz-Expires", ttl_secs.to_string()),
        ("X-Amz-SignedHeaders", signed_headers.to_string()),
    ];
    params.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_query: String = params
        .iter()
        .map(|(k, v)| format!("{}={}", uri_encode(k), uri_encode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
    );
    let req_hash = hex_encode(digest(&SHA256, canonical_request.as_bytes()).as_ref());
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let signing_key = derive_signing_key(&cfg.secret_key, date_stamp, &cfg.region, "s3");
    let signature = hex_encode(&*hmac_sha256(&*signing_key, string_to_sign.as_bytes()));

    format!("{endpoint}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}")
}

fn derive_signing_key(
    secret: &str,
    date: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let mut k_secret = Zeroizing::new(Vec::with_capacity(4 + secret.len()));
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret.as_bytes());
    let k_date = hmac_sha256(&k_secret, date.as_bytes());
    let k_region = hmac_sha256(&*k_date, region.as_bytes());
    let k_service = hmac_sha256(&*k_region, service.as_bytes());
    hmac_sha256(&*k_service, b"aws4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(tag.as_ref());
    out
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | '?' | '#' | '&'))
        .collect::<String>()
        .replace("..", "")
        .trim()
        .to_string()
}

fn uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(upper_hex_nibble(b >> 4));
            out.push(upper_hex_nibble(b & 0x0F));
        }
    }
    out
}

fn uri_encode_path(path: &str) -> String {
    path.split('/')
        .map(uri_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn random_slot_id() -> Result<String, XmlError> {
    let mut raw = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| XmlError::MalformedXml("CSPRNG failure generating upload slot".to_string()))?;
    Ok(hex_encode(&raw))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(lower_hex_nibble(b >> 4));
        out.push(lower_hex_nibble(b & 0x0F));
    }
    out
}

fn lower_hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        10..=15 => char::from(b'a' + (n - 10)),
        _ => '0',
    }
}

fn upper_hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        10..=15 => char::from(b'A' + (n - 10)),
        _ => '0',
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;

    fn test_cfg() -> HttpUploadConfig {
        HttpUploadConfig {
            enabled: true,
            endpoint: "https://s3.example.com".to_string(),
            bucket: "uploads".to_string(),
            region: "us-east-1".to_string(),
            access_key: "AKIAEXAMPLE".to_string(),
            secret_key: "secret-example-key".to_string(),
            max_file_bytes: 1024,
            put_url_ttl_secs: 300,
            get_url_ttl_secs: 604_800,
            public_get_base_url: None,
            url_ttl_secs: None,
            allowed_mime_prefixes: vec!["image/".to_string()],
        }
    }

    fn make_req(filename: &str, size: &str, content_type: &str) -> XmlElement {
        XmlElement {
            namespace: crate::handlers::NS_JABBER_CLIENT.to_string(),
            name: "iq".to_string(),
            attrs: vec![
                ("type".to_string(), "get".to_string()),
                ("id".to_string(), "up1".to_string()),
            ],
            children: vec![crate::handlers::XmlNode::Element(XmlElement {
                namespace: NS_HTTP_UPLOAD.to_string(),
                name: "request".to_string(),
                attrs: vec![
                    ("filename".to_string(), filename.to_string()),
                    ("size".to_string(), size.to_string()),
                    ("content-type".to_string(), content_type.to_string()),
                ],
                children: Vec::new(),
            })],
        }
    }

    #[test]
    fn valid_request_issues_sigv4_put_and_get_urls() -> Result<(), String> {
        let cfg = test_cfg();
        let req = make_req("photo.png", "512", "image/png");
        let xml = handle_upload_request(
            &cfg,
            Some("up1"),
            "upload.example.com",
            "alice@example.com/phone",
            &req,
            "20261231T080000Z",
            "20261231",
        )
        .must()?;

        assert!(xml.contains("type=\"result\""));
        assert!(xml.contains("<slot xmlns=\"urn:xmpp:http:upload:0\">"));
        assert!(xml.contains("<put url=\"https://s3.example.com/uploads/"));
        assert!(xml.contains("<get url=\"https://s3.example.com/uploads/"));
        assert!(xml.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(xml.contains("X-Amz-Signature="));
        assert!(xml.contains("X-Amz-Expires=300"));
        Ok(())
    }

    #[test]
    fn oversized_request_returns_not_acceptable() -> Result<(), String> {
        let cfg = test_cfg();
        let req = make_req("huge.png", "4096", "image/png");
        let xml = handle_upload_request(
            &cfg,
            Some("up2"),
            "upload.example.com",
            "alice@example.com/phone",
            &req,
            "20261231T080000Z",
            "20261231",
        )
        .must()?;

        assert!(xml.contains("type=\"error\""));
        assert!(xml.contains("<not-acceptable xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/>"));
        Ok(())
    }
}
