#![deny(clippy::unwrap_used, clippy::expect_used)]

use stanzad::config::Config;
use stanzad::test_support::Must;

#[test]
fn example_stanzad_toml_parses_and_validates() -> Result<(), String> {
    let raw = include_str!("../../../examples/stanzad.toml");
    let cfg = Config::from_toml_str(raw).must()?;
    assert_eq!(cfg.server.domain, "example.com");
    assert!(!cfg.storage.allow_insecure_dev_secrets);
    Ok(())
}
