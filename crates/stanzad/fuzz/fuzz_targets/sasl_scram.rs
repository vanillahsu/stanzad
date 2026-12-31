#![no_main]

use libfuzzer_sys::fuzz_target;
use stanzad::sasl::{
    DEFAULT_ITERATIONS, Mechanism, ScramServer, derive_credential, parse_client_first,
    sasl_unescape_username,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = sasl_unescape_username(text);

        if let Ok(client_first) = parse_client_first(text)
            && let Ok(cred) = derive_credential(b"fuzz-password", b"fuzz-salt-bytes!", DEFAULT_ITERATIONS)
        {
            if let Ok((mut server, _)) =
                ScramServer::start(Mechanism::ScramSha256, &client_first, &cred, None)
            {
                let _ = server.finish(text);
            }
            if let Ok((mut server, _)) = ScramServer::start(
                Mechanism::ScramSha256Plus,
                &client_first,
                &cred,
                Some(b"fuzz-tls-exporter"),
            ) {
                let _ = server.finish(text);
            }
        }
    }
});
