//! Minimal example: redact sensitive data from MCP tool output before returning it.
//!
//! Run with:
//!   cargo run --example mcp_redact

use bastion_dlp::Engine;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // In a real MCP server, load this once at startup and reuse.
    let engine = Engine::from_yaml_file("tests/fixtures/basic.yaml")?;

    // Imagine this string is the body of an MCP tool_result.
    let tool_output = r#"
        User profile:
          email: contact alice@example.com if you need help
          api_key: sk-proj1234567890abcdefABCDEF1234567890abcdefABCDEF12
          gh: ghp_abcdefghijklmnopqrstuvwxyz0123456789
          card: 4532015112830366
    "#;

    let result = engine.redact(tool_output);

    println!("--- redacted ---\n{}", result.redacted);
    println!("--- findings ({}) ---", result.findings.len());
    for f in &result.findings {
        println!("  {} ({}) @ {}..{}", f.pattern_name, f.pattern_category, f.start, f.end);
    }

    Ok(())
}
