#![deny(clippy::unwrap_used, clippy::expect_used)]

use stanzad::config::Config;
use stanzad::test_support::Must;

#[test]
fn example_stanzad_toml_rejects_placeholder_secrets_without_leaking() -> Result<(), String> {
    let raw = include_str!("../../../examples/stanzad.toml");
    let err = match Config::from_toml_str(raw) {
        Ok(_) => return Err("examples/stanzad.toml placeholder secrets must be rejected".into()),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("storage.secret_"),
        "error should name the secret field: {err}"
    );
    assert!(
        !err.contains("REPLACE_WITH_"),
        "error message must not echo secret value: {err}"
    );

    let real = raw
        .replace(
            "REPLACE_WITH_UNIQUE_RAFT_SECRET_AT_LEAST_24_CHARS",
            "0123456789abcdef0123456789abcdef",
        )
        .replace(
            "REPLACE_WITH_UNIQUE_API_SECRET_AT_LEAST_24_CHARS",
            "fedcba9876543210fedcba9876543210",
        );
    let cfg = Config::from_toml_str(&real).must()?;
    assert_eq!(cfg.server.domain, "example.com");
    assert!(!cfg.storage.allow_insecure_dev_secrets);
    Ok(())
}
