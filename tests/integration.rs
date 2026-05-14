use bastion_dlp::Engine;

fn engine() -> Engine {
    Engine::from_yaml_file("tests/fixtures/basic.yaml").expect("load fixture")
}

#[test]
fn detects_openai_key() {
    let e = engine();
    let text = "auth = sk-proj1234567890abcdefABCDEF1234567890abcdefABCDEF12";
    let r = e.redact(text);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].pattern_name, "openai-api-key");
    assert!(r.redacted.contains("[OPENAI_API_KEY]"));
    assert!(!r.redacted.contains("sk-proj1234567890abcdef"));
}

#[test]
fn anthropic_key_does_not_match_openai_pattern() {
    let e = engine();
    let text = "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let r = e.redact(text);
    let names: Vec<_> = r.findings.iter().map(|f| f.pattern_name.as_str()).collect();
    assert!(names.contains(&"anthropic-api-key"));
    assert!(!names.contains(&"openai-api-key"));
    assert!(r.redacted.contains("[ANTHROPIC_API_KEY]"));
}

#[test]
fn github_token() {
    let e = engine();
    let text = "GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let r = e.redact(text);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].pattern_name, "github-token");
}

#[test]
fn credit_card_luhn_valid() {
    let e = engine();
    let text = "card 4532015112830366 here";
    let r = e.redact(text);
    assert_eq!(r.findings.len(), 1, "expected one luhn-valid match");
    assert_eq!(r.findings[0].pattern_name, "credit-card");
    assert!(r.redacted.contains("[CREDIT_CARD]"));
}

#[test]
fn credit_card_luhn_invalid_is_rejected() {
    let e = engine();
    // Same length, valid prefix, but fails Luhn checksum.
    let text = "card 4532015112830367 here";
    let r = e.redact(text);
    assert_eq!(r.findings.len(), 0, "expected Luhn to reject");
}

#[test]
fn email_requires_context() {
    let e = engine();
    // No context word nearby — should NOT match.
    let no_ctx = "random line foo@example.com other text";
    let r = e.redact(no_ctx);
    assert_eq!(r.findings.len(), 0);

    let with_ctx = "contact: foo@example.com";
    let r = e.redact(with_ctx);
    assert_eq!(r.findings.len(), 1);
    assert!(r.redacted.contains("[EMAIL_ADDRESS]"));
}

#[test]
fn passthrough_when_clean() {
    let e = engine();
    let text = "this text has nothing sensitive in it";
    let r = e.redact(text);
    assert_eq!(r.findings.len(), 0);
    assert_eq!(r.redacted, text);
}

#[test]
fn loads_bastion_signature_directory() {
    // Sanity: the upstream YAML pack must compile end-to-end.
    let path = "../bastion_signature/patterns";
    if !std::path::Path::new(path).exists() {
        eprintln!("skipping: {} not present", path);
        return;
    }
    let e = Engine::from_yaml_dir(path).expect("load bastion_signature patterns");
    assert!(e.pattern_count() > 0);
}
