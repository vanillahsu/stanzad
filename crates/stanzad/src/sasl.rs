//! Constant-time SCRAM-SHA-256 and SCRAM-SHA-256-PLUS (`tls-exporter`)
//! authentication primitives backed by `aws-lc-rs`.
//!
//! Secret material (passwords, salted passwords, derived keys, proofs, and
//! signatures) is wrapped in [`zeroize::Zeroizing`] and wiped on drop.
//! All cryptographic and binding comparisons use
//! [`aws_lc_rs::constant_time::verify_slices_are_equal`].

use std::fmt;
use std::num::NonZeroU32;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, SHA256_OUTPUT_LEN, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::pbkdf2;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::{Zeroize, Zeroizing};

/// Default PBKDF2-HMAC-SHA256 iteration count (RFC 7677 recommendation floor).
pub const DEFAULT_ITERATIONS: u32 = 4096;
/// Minimum accepted PBKDF2 iteration count.
pub const MIN_ITERATIONS: u32 = 4096;
/// Maximum accepted PBKDF2 iteration count to guard against CPU DoS.
pub const MAX_ITERATIONS: u32 = 1_000_000;
/// Generated random salt length in bytes.
pub const SALT_LEN: usize = 32;
/// Raw random nonce length in bytes (base64-encoded length is 32 chars).
pub const NONCE_LEN: usize = 24;
/// Maximum allowed GS2 header length in bytes.
pub const MAX_GS2_HEADER_LEN: usize = 1024;
/// Maximum allowed SCRAM message length in bytes.
pub const MAX_MESSAGE_LEN: usize = 8192;
/// Required channel binding type name for `SCRAM-SHA-256-PLUS`.
pub const TLS_EXPORTER_CB_NAME: &str = "tls-exporter";

/// Supported SCRAM mechanisms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    /// RFC 7677 `SCRAM-SHA-256` without channel binding.
    ScramSha256,
    /// RFC 7677 + RFC 9266 `SCRAM-SHA-256-PLUS` with `tls-exporter` channel binding.
    ScramSha256Plus,
}

impl Mechanism {
    /// Returns the IANA SASL mechanism name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScramSha256 => "SCRAM-SHA-256",
            Self::ScramSha256Plus => "SCRAM-SHA-256-PLUS",
        }
    }
}

/// Stored SCRAM-SHA-256 credential (never stores plaintext password).
///
/// Key and salt buffers are zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct ScramCredential {
    pub salt: Vec<u8>,
    pub iterations: u32,
    pub stored_key: Vec<u8>,
    pub server_key: Vec<u8>,
}

impl Zeroize for ScramCredential {
    fn zeroize(&mut self) {
        self.salt.zeroize();
        self.stored_key.zeroize();
        self.server_key.zeroize();
        self.iterations = 0;
    }
}

impl Drop for ScramCredential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for ScramCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScramCredential")
            .field("salt_len", &self.salt.len())
            .field("iterations", &self.iterations)
            .field("stored_key", &"<redacted>")
            .field("server_key", &"<redacted>")
            .finish()
    }
}

/// SCRAM error type.
///
/// Handshake verification failures always collapse to
/// [`ScramError::AuthenticationFailed`] so callers do not leak which check
/// failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScramError {
    /// Generic authentication or protocol validation failure.
    AuthenticationFailed,
    /// Invalid credential derivation parameter.
    InvalidParameter(&'static str),
    /// Cryptographic backend or RNG failure.
    CryptoFailure,
}

impl fmt::Display for ScramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::InvalidParameter(msg) => write!(f, "invalid SCRAM parameter: {msg}"),
            Self::CryptoFailure => f.write_str("SCRAM cryptographic failure"),
        }
    }
}

impl std::error::Error for ScramError {}

/// GS2 channel-binding flag parsed from `client-first-message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gs2CbindFlag {
    /// `n`: client does not support channel binding.
    NotSupported,
    /// `y`: client supports channel binding, assumes server does not.
    SupportedButNotUsed,
    /// `p=<name>`: client requires the named channel binding type.
    Required(String),
}

/// Parsed `client-first-message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFirst {
    pub gs2_header: String,
    pub gs2_cbind_flag: Gs2CbindFlag,
    pub authzid: Option<String>,
    pub username: String,
    pub client_nonce: String,
    pub client_first_bare: String,
}

/// Derives a [`ScramCredential`] from a password, salt, and iteration count.
pub fn derive_credential(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<ScramCredential, ScramError> {
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(ScramError::InvalidParameter(
            "iteration count out of allowed range",
        ));
    }
    if salt.is_empty() {
        return Err(ScramError::InvalidParameter("salt must not be empty"));
    }
    let Some(iter) = NonZeroU32::new(iterations) else {
        return Err(ScramError::InvalidParameter(
            "iteration count must be non-zero",
        ));
    };

    let mut salted_password = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        salt,
        password,
        &mut *salted_password,
    );

    let client_key = hmac_sha256_zeroizing(&*salted_password, b"Client Key")?;
    let server_key = hmac_sha256_zeroizing(&*salted_password, b"Server Key")?;
    let stored_digest = digest(&SHA256, &*client_key);

    Ok(ScramCredential {
        salt: salt.to_vec(),
        iterations,
        stored_key: stored_digest.as_ref().to_vec(),
        server_key: server_key.to_vec(),
    })
}

/// Derives a deterministic dummy [`ScramCredential`] for nonexistent accounts
/// using `HMAC-SHA256(server_secret, bare_jid)` so the salt is consistent
/// across restarts while indistinguishable from real accounts.
pub fn derive_dummy_credential(
    server_secret: &[u8],
    bare_jid: &str,
    iterations: u32,
) -> ScramCredential {
    let key = hmac::Key::new(hmac::HMAC_SHA256, server_secret);
    let salt_tag = hmac::sign(&key, format!("salt:{bare_jid}").as_bytes());
    let stored_tag = hmac::sign(&key, format!("stored:{bare_jid}").as_bytes());
    let server_tag = hmac::sign(&key, format!("server:{bare_jid}").as_bytes());
    ScramCredential {
        salt: salt_tag.as_ref()[..16].to_vec(),
        iterations: iterations.clamp(MIN_ITERATIONS, MAX_ITERATIONS),
        stored_key: stored_tag.as_ref().to_vec(),
        server_key: server_tag.as_ref().to_vec(),
    }
}

/// Generates a fresh random salt and derives a [`ScramCredential`].
pub fn generate_credential(
    password: &[u8],
    iterations: u32,
) -> Result<ScramCredential, ScramError> {
    let rng = SystemRandom::new();
    let mut salt = [0_u8; SALT_LEN];
    rng.fill(&mut salt).map_err(|_| ScramError::CryptoFailure)?;
    derive_credential(password, &salt, iterations)
}

/// Generates a base64-encoded random SCRAM nonce.
pub fn generate_nonce() -> Result<String, ScramError> {
    let rng = SystemRandom::new();
    let mut raw = [0_u8; NONCE_LEN];
    rng.fill(&mut raw).map_err(|_| ScramError::CryptoFailure)?;
    Ok(BASE64.encode(raw))
}

/// Escapes `=` and `,` in a SCRAM username (`saslname`) per RFC 5802 §5.1.
pub fn sasl_escape_username(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '=' => out.push_str("=3D"),
            ',' => out.push_str("=2C"),
            other => out.push(other),
        }
    }
    out
}

/// Unescapes a SCRAM `saslname` per RFC 5802 §5.1, rejecting invalid escapes.
pub fn sasl_unescape_username(input: &str) -> Result<String, ScramError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if i + 2 >= bytes.len() {
                return Err(ScramError::AuthenticationFailed);
            }
            match &bytes[i + 1..i + 3] {
                b"2C" => out.push(b','),
                b"3D" => out.push(b'='),
                _ => return Err(ScramError::AuthenticationFailed),
            }
            i += 3;
        } else if bytes[i] == b',' {
            return Err(ScramError::AuthenticationFailed);
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ScramError::AuthenticationFailed)
}

/// Parses and validates a SCRAM `client-first-message`.
pub fn parse_client_first(msg: &str) -> Result<ClientFirst, ScramError> {
    if msg.is_empty() || msg.len() > MAX_MESSAGE_LEN {
        return Err(ScramError::AuthenticationFailed);
    }

    // GS2 header format: <cbind-flag>,[a=<authzid>],<client-first-bare>
    let Some(first_comma) = msg.find(',') else {
        return Err(ScramError::AuthenticationFailed);
    };
    let flag_part = &msg[..first_comma];
    let rest_after_flag = &msg[first_comma + 1..];

    let Some(second_comma) = rest_after_flag.find(',') else {
        return Err(ScramError::AuthenticationFailed);
    };
    let header_len = first_comma + 1 + second_comma + 1;
    if header_len > MAX_GS2_HEADER_LEN {
        return Err(ScramError::AuthenticationFailed);
    }

    let gs2_header = &msg[..header_len];
    let authzid_part = &rest_after_flag[..second_comma];
    let client_first_bare = &msg[header_len..];

    let gs2_cbind_flag = match flag_part {
        "n" => Gs2CbindFlag::NotSupported,
        "y" => Gs2CbindFlag::SupportedButNotUsed,
        other => match other.strip_prefix("p=") {
            Some(cb_name) if is_valid_cb_name(cb_name) => {
                Gs2CbindFlag::Required(cb_name.to_owned())
            }
            _ => return Err(ScramError::AuthenticationFailed),
        },
    };

    let authzid = if authzid_part.is_empty() {
        None
    } else if let Some(raw_authzid) = authzid_part.strip_prefix("a=") {
        if raw_authzid.is_empty() {
            return Err(ScramError::AuthenticationFailed);
        }
        Some(sasl_unescape_username(raw_authzid)?)
    } else {
        return Err(ScramError::AuthenticationFailed);
    };

    if client_first_bare.is_empty() {
        return Err(ScramError::AuthenticationFailed);
    }

    let mut username: Option<String> = None;
    let mut client_nonce: Option<String> = None;

    for (idx, field) in client_first_bare.split(',').enumerate() {
        if idx == 0 {
            let Some(raw_user) = field.strip_prefix("n=") else {
                return Err(ScramError::AuthenticationFailed);
            };
            let decoded = sasl_unescape_username(raw_user)?;
            if decoded.is_empty() {
                return Err(ScramError::AuthenticationFailed);
            }
            username = Some(decoded);
        } else if idx == 1 {
            let Some(nonce) = field.strip_prefix("r=") else {
                return Err(ScramError::AuthenticationFailed);
            };
            if !is_valid_nonce(nonce) {
                return Err(ScramError::AuthenticationFailed);
            }
            client_nonce = Some(nonce.to_owned());
        } else {
            // Optional extensions (e.g. m=) are ignored only if syntactically valid.
            if field.starts_with("m=") {
                // RFC 5802: mandatory extensions that are not understood MUST fail.
                return Err(ScramError::AuthenticationFailed);
            }
            if !is_valid_extension(field) {
                return Err(ScramError::AuthenticationFailed);
            }
        }
    }

    let (Some(username), Some(client_nonce)) = (username, client_nonce) else {
        return Err(ScramError::AuthenticationFailed);
    };

    Ok(ClientFirst {
        gs2_header: gs2_header.to_owned(),
        gs2_cbind_flag,
        authzid,
        username,
        client_nonce,
        client_first_bare: client_first_bare.to_owned(),
    })
}

/// Server-side SCRAM-SHA-256 / SCRAM-SHA-256-PLUS state machine.
pub struct ScramServer {
    state: Option<ServerAwaitingFinal>,
}

struct ServerAwaitingFinal {
    gs2_header: Vec<u8>,
    expected_cb_data: Option<Vec<u8>>,
    combined_nonce: String,
    client_first_bare: String,
    server_first: String,
    stored_key: Zeroizing<Vec<u8>>,
    server_key: Zeroizing<Vec<u8>>,
}

impl ScramServer {
    /// Initializes the server state after the caller has looked up
    /// `credential` for `client_first.username`, returning the server state
    /// machine and the `server-first-message` string.
    pub fn start_with_credential(
        mechanism: Mechanism,
        client_first: &ClientFirst,
        credential: &ScramCredential,
        channel_binding: Option<&[u8]>,
        server_nonce: &str,
    ) -> Result<(Self, String), ScramError> {
        if !is_valid_nonce(server_nonce)
            || credential.stored_key.len() != SHA256_OUTPUT_LEN
            || credential.server_key.len() != SHA256_OUTPUT_LEN
            || !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&credential.iterations)
            || credential.salt.is_empty()
        {
            return Err(ScramError::AuthenticationFailed);
        }

        let expected_cb_data = match (mechanism, &client_first.gs2_cbind_flag) {
            (Mechanism::ScramSha256Plus, Gs2CbindFlag::Required(cb_name)) => {
                if cb_name != TLS_EXPORTER_CB_NAME {
                    return Err(ScramError::AuthenticationFailed);
                }
                let Some(cb) = channel_binding else {
                    return Err(ScramError::AuthenticationFailed);
                };
                if cb.is_empty() {
                    return Err(ScramError::AuthenticationFailed);
                }
                Some(cb.to_vec())
            }
            (Mechanism::ScramSha256, Gs2CbindFlag::NotSupported) => None,
            // RFC 5802 §6: if the server advertised SCRAM-SHA-256-PLUS (indicated by
            // `channel_binding.is_some()`), it MUST reject `y` (SupportedButNotUsed)
            // to prevent MITM downgrade attacks; when PLUS was not advertised (e.g.
            // WebSocket), `y` is permitted.
            (Mechanism::ScramSha256, Gs2CbindFlag::SupportedButNotUsed) => {
                if channel_binding.is_some() {
                    return Err(ScramError::AuthenticationFailed);
                }
                None
            }
            _ => return Err(ScramError::AuthenticationFailed),
        };

        let combined_nonce = format!("{}{}", client_first.client_nonce, server_nonce);
        let server_first = format!(
            "r={},s={},i={}",
            combined_nonce,
            BASE64.encode(&credential.salt),
            credential.iterations
        );

        let state = ServerAwaitingFinal {
            gs2_header: client_first.gs2_header.as_bytes().to_vec(),
            expected_cb_data,
            combined_nonce,
            client_first_bare: client_first.client_first_bare.clone(),
            server_first: server_first.clone(),
            stored_key: Zeroizing::new(credential.stored_key.clone()),
            server_key: Zeroizing::new(credential.server_key.clone()),
        };

        Ok((Self { state: Some(state) }, server_first))
    }

    /// Convenience wrapper that generates a fresh random server nonce.
    pub fn start(
        mechanism: Mechanism,
        client_first: &ClientFirst,
        credential: &ScramCredential,
        channel_binding: Option<&[u8]>,
    ) -> Result<(Self, String), ScramError> {
        let server_nonce = generate_nonce()?;
        Self::start_with_credential(
            mechanism,
            client_first,
            credential,
            channel_binding,
            &server_nonce,
        )
    }

    /// Verifies `client-final-message` in constant time and returns the
    /// `server-final-message` (`v=<base64>`) on success.
    ///
    /// Consumes the internal state so a single handshake instance cannot be
    /// replayed.
    pub fn finish(&mut self, client_final_msg: &str) -> Result<String, ScramError> {
        let state = self.state.take().ok_or(ScramError::AuthenticationFailed)?;

        if client_final_msg.is_empty() || client_final_msg.len() > MAX_MESSAGE_LEN {
            return Err(ScramError::AuthenticationFailed);
        }

        let Some(proof_marker) = client_final_msg.rfind(",p=") else {
            return Err(ScramError::AuthenticationFailed);
        };
        let without_proof = &client_final_msg[..proof_marker];
        let proof_b64 = &client_final_msg[proof_marker + 3..];

        let mut cbind_b64: Option<&str> = None;
        let mut nonce: Option<&str> = None;

        for (idx, field) in without_proof.split(',').enumerate() {
            if idx == 0 {
                let Some(val) = field.strip_prefix("c=") else {
                    return Err(ScramError::AuthenticationFailed);
                };
                cbind_b64 = Some(val);
            } else if idx == 1 {
                let Some(val) = field.strip_prefix("r=") else {
                    return Err(ScramError::AuthenticationFailed);
                };
                nonce = Some(val);
            } else if !is_valid_extension(field) {
                return Err(ScramError::AuthenticationFailed);
            }
        }

        let (Some(cbind_b64), Some(nonce)) = (cbind_b64, nonce) else {
            return Err(ScramError::AuthenticationFailed);
        };

        // Constant-time nonce verification.
        verify_slices_are_equal(nonce.as_bytes(), state.combined_nonce.as_bytes())
            .map_err(|_| ScramError::AuthenticationFailed)?;

        // Decode and constant-time verify channel binding input.
        let cbind_actual = BASE64
            .decode(cbind_b64)
            .map_err(|_| ScramError::AuthenticationFailed)?;
        let mut cbind_expected = state.gs2_header;
        if let Some(cb_data) = state.expected_cb_data {
            cbind_expected.extend_from_slice(&cb_data);
        }
        verify_slices_are_equal(&cbind_actual, &cbind_expected)
            .map_err(|_| ScramError::AuthenticationFailed)?;

        // Decode client proof into zeroized buffer.
        let client_proof = Zeroizing::new(
            BASE64
                .decode(proof_b64)
                .map_err(|_| ScramError::AuthenticationFailed)?,
        );
        if client_proof.len() != SHA256_OUTPUT_LEN {
            return Err(ScramError::AuthenticationFailed);
        }

        // AuthMessage = client-first-message-bare + "," + server-first-message + "," + client-final-message-without-proof
        let mut auth_message = String::with_capacity(
            state.client_first_bare.len() + 1 + state.server_first.len() + 1 + without_proof.len(),
        );
        auth_message.push_str(&state.client_first_bare);
        auth_message.push(',');
        auth_message.push_str(&state.server_first);
        auth_message.push(',');
        auth_message.push_str(without_proof);

        // ClientSignature = HMAC(StoredKey, AuthMessage)
        let client_signature = hmac_sha256_zeroizing(&state.stored_key, auth_message.as_bytes())?;

        // ClientKey = ClientProof XOR ClientSignature
        let mut client_key = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
        for i in 0..SHA256_OUTPUT_LEN {
            client_key[i] = client_proof[i] ^ client_signature[i];
        }

        // StoredKey' = H(ClientKey)
        let computed_stored_key = digest(&SHA256, &*client_key);

        // Constant-time comparison against stored key.
        verify_slices_are_equal(computed_stored_key.as_ref(), &state.stored_key)
            .map_err(|_| ScramError::AuthenticationFailed)?;

        // ServerSignature = HMAC(ServerKey, AuthMessage)
        let server_signature = hmac_sha256_zeroizing(&state.server_key, auth_message.as_bytes())?;

        Ok(format!("v={}", BASE64.encode(*server_signature)))
    }
}

/// Computes HMAC-SHA-256 directly into a [`Zeroizing`] buffer.
fn hmac_sha256_zeroizing(
    key_bytes: &[u8],
    data: &[u8],
) -> Result<Zeroizing<[u8; SHA256_OUTPUT_LEN]>, ScramError> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
    let mut out = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
    hmac::sign_to_buffer(&key, data, &mut *out).map_err(|_| ScramError::CryptoFailure)?;
    Ok(out)
}

fn is_valid_nonce(nonce: &str) -> bool {
    !nonce.is_empty()
        && nonce.len() <= 256
        && nonce.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

fn is_valid_cb_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn is_valid_extension(field: &str) -> bool {
    let mut bytes = field.bytes();
    let Some(attr) = bytes.next() else {
        return false;
    };
    let Some(eq) = bytes.next() else {
        return false;
    };
    attr.is_ascii_alphabetic() && eq == b'=' && bytes.len() > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};

    fn client_compute_final(
        password: &[u8],
        client_first_bare: &str,
        server_first: &str,
        gs2_header: &str,
        cb_data: Option<&[u8]>,
    ) -> Result<(String, String), String> {
        let mut nonce = None;
        let mut salt_b64 = None;
        let mut iterations = None;

        for field in server_first.split(',') {
            if let Some(v) = field.strip_prefix("r=") {
                nonce = Some(v);
            } else if let Some(v) = field.strip_prefix("s=") {
                salt_b64 = Some(v);
            } else if let Some(v) = field.strip_prefix("i=") {
                iterations = Some(v.parse::<u32>().must()?);
            }
        }
        let nonce = nonce.must()?;
        let salt = BASE64.decode(salt_b64.must()?).must()?;
        let iter = NonZeroU32::new(iterations.must()?).must()?;

        let mut salted_password = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iter,
            &salt,
            password,
            &mut *salted_password,
        );

        let client_key = hmac_sha256_zeroizing(&*salted_password, b"Client Key").must()?;
        let stored_key = digest(&SHA256, &*client_key);
        let server_key = hmac_sha256_zeroizing(&*salted_password, b"Server Key").must()?;

        let mut cbind_input = gs2_header.as_bytes().to_vec();
        if let Some(cb) = cb_data {
            cbind_input.extend_from_slice(cb);
        }
        let without_proof = format!("c={},r={nonce}", BASE64.encode(cbind_input));
        let auth_message = format!("{client_first_bare},{server_first},{without_proof}");

        let client_signature =
            hmac_sha256_zeroizing(stored_key.as_ref(), auth_message.as_bytes()).must()?;
        let mut proof = Zeroizing::new([0_u8; SHA256_OUTPUT_LEN]);
        for i in 0..SHA256_OUTPUT_LEN {
            proof[i] = client_key[i] ^ client_signature[i];
        }
        let server_signature =
            hmac_sha256_zeroizing(&*server_key, auth_message.as_bytes()).must()?;

        Ok((
            format!("{without_proof},p={}", BASE64.encode(*proof)),
            format!("v={}", BASE64.encode(*server_signature)),
        ))
    }

    #[test]
    fn rfc7677_scram_sha256_handshake_round_trip() -> Result<(), String> {
        let password = b"pencil";
        let salt = BASE64.decode("W22ZaJ0SNY7soEsUEjb6gQ==").must()?;
        let cred = derive_credential(password, &salt, 4096).must()?;

        let client_first_msg = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
        let client_first = parse_client_first(client_first_msg).must()?;
        assert_eq!(client_first.username, "user");
        assert_eq!(client_first.client_nonce, "rOprNGfwEbeRWgbNEkqO");
        assert_eq!(client_first.gs2_header, "n,,");
        assert_eq!(client_first.gs2_cbind_flag, Gs2CbindFlag::NotSupported);

        let (mut server, server_first) = ScramServer::start_with_credential(
            Mechanism::ScramSha256,
            &client_first,
            &cred,
            None,
            "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        )
        .must()?;

        assert_eq!(
            server_first,
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
        );

        let client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
        let server_final = server.finish(client_final).must()?;
        assert_eq!(
            server_final,
            "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
        );

        // Replay of the same handshake instance must fail.
        let err = server.finish(client_final).must_err()?;
        assert_eq!(err, ScramError::AuthenticationFailed);

        Ok(())
    }

    #[test]
    fn scram_sha256_plus_tls_exporter_round_trip() -> Result<(), String> {
        let password = b"correct-horse-battery-staple";
        let cred = generate_credential(password, DEFAULT_ITERATIONS).must()?;
        let cb_data = b"tls-exporter-channel-binding-bytes-32";

        let client_first_msg = "p=tls-exporter,,n=alice@example.com,r=clientNonce123";
        let client_first = parse_client_first(client_first_msg).must()?;
        assert_eq!(
            client_first.gs2_cbind_flag,
            Gs2CbindFlag::Required("tls-exporter".to_owned())
        );

        let (mut server, server_first) = ScramServer::start(
            Mechanism::ScramSha256Plus,
            &client_first,
            &cred,
            Some(cb_data),
        )
        .must()?;

        let (client_final, expected_server_final) = client_compute_final(
            password,
            &client_first.client_first_bare,
            &server_first,
            &client_first.gs2_header,
            Some(cb_data),
        )?;

        let server_final = server.finish(&client_final).must()?;
        assert_eq!(server_final, expected_server_final);
        Ok(())
    }

    #[test]
    fn rejects_wrong_proof_and_channel_binding_mismatch() -> Result<(), String> {
        let password = b"super-secret";
        let cred = generate_credential(password, DEFAULT_ITERATIONS).must()?;
        let cb_data = b"exporter-good";
        let client_first = parse_client_first("p=tls-exporter,,n=bob,r=nonceABC").must()?;

        // Mismatched channel binding data must yield generic AuthenticationFailed.
        let (mut server, server_first) = ScramServer::start(
            Mechanism::ScramSha256Plus,
            &client_first,
            &cred,
            Some(cb_data),
        )
        .must()?;
        let (bad_cb_final, _) = client_compute_final(
            password,
            &client_first.client_first_bare,
            &server_first,
            &client_first.gs2_header,
            Some(b"exporter-evil"),
        )?;
        assert_eq!(
            server.finish(&bad_cb_final).must_err()?,
            ScramError::AuthenticationFailed
        );

        // Wrong password proof must yield the exact same generic AuthenticationFailed.
        let (mut server, server_first) = ScramServer::start(
            Mechanism::ScramSha256Plus,
            &client_first,
            &cred,
            Some(cb_data),
        )
        .must()?;
        let (bad_pw_final, _) = client_compute_final(
            b"wrong-password",
            &client_first.client_first_bare,
            &server_first,
            &client_first.gs2_header,
            Some(cb_data),
        )?;
        assert_eq!(
            server.finish(&bad_pw_final).must_err()?,
            ScramError::AuthenticationFailed
        );

        Ok(())
    }

    #[test]
    fn rejects_low_iterations_and_invalid_escapes() -> Result<(), String> {
        assert!(derive_credential(b"pw", b"salt", 4095).is_err());
        assert!(derive_credential(b"pw", b"salt", MAX_ITERATIONS + 1).is_err());
        assert!(derive_credential(b"pw", b"", DEFAULT_ITERATIONS).is_err());

        assert_eq!(sasl_escape_username("a=b,c"), "a=3Db=2Cc");
        assert_eq!(sasl_unescape_username("a=3Db=2Cc").must()?, "a=b,c");
        assert_eq!(
            sasl_unescape_username("bad=20escape").must_err()?,
            ScramError::AuthenticationFailed
        );
        assert_eq!(
            sasl_unescape_username("trailing=").must_err()?,
            ScramError::AuthenticationFailed
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_client_first_and_mechanism_mismatch() -> Result<(), String> {
        // Mandatory extension must fail.
        assert_eq!(
            parse_client_first("n,,n=alice,r=abc,m=unknown").must_err()?,
            ScramError::AuthenticationFailed
        );
        // Missing comma / invalid header.
        assert_eq!(
            parse_client_first("invalid").must_err()?,
            ScramError::AuthenticationFailed
        );
        // Plus mechanism with `n` flag must fail.
        let cred = generate_credential(b"pw", DEFAULT_ITERATIONS).must()?;
        let cf = parse_client_first("n,,n=alice,r=abc").must()?;
        assert!(ScramServer::start(Mechanism::ScramSha256Plus, &cf, &cred, Some(b"cb")).is_err());
        // Non-plus mechanism with `p=tls-exporter` must fail.
        let cf_plus = parse_client_first("p=tls-exporter,,n=alice,r=abc").must()?;
        assert!(ScramServer::start(Mechanism::ScramSha256, &cf_plus, &cred, None).is_err());
        Ok(())
    }

    #[test]
    fn scram_credential_debug_is_redacted_and_zeroizes_on_call() -> Result<(), String> {
        let mut cred = ScramCredential {
            salt: vec![0xAA, 0xBB, 0xCC, 0xDD],
            iterations: DEFAULT_ITERATIONS,
            stored_key: vec![0x11, 0x22, 0x33, 0x44],
            server_key: vec![0x55, 0x66, 0x77, 0x88],
        };
        let dbg = format!("{cred:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("170")); // 0xAA
        assert!(!dbg.contains("17")); // 0x11
        assert!(!dbg.contains("85")); // 0x55

        cred.zeroize();
        assert!(cred.salt.iter().all(|&b| b == 0));
        assert!(cred.stored_key.iter().all(|&b| b == 0));
        assert!(cred.server_key.iter().all(|&b| b == 0));
        assert_eq!(cred.iterations, 0);
        Ok(())
    }
}
