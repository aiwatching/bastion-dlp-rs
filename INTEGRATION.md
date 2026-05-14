# Integration Guide — `bastion-dlp`

> Drop-in DLP redaction for any Rust MCP server (or any Rust service that
> returns text to an LLM). Load YAML rules once, call `redact()` before
> returning a tool result. No external service required.
>
> 中文版:[INTEGRATION.zh-CN.md](./INTEGRATION.zh-CN.md)

---

## 1. What you're getting

| | |
|---|---|
| **Package** | `bastion-dlp` (Rust crate) |
| **Source** | https://github.com/aiwatching/bastion-dlp-rs |
| **Rule pack** | https://github.com/aiwatching/bastion_signature/tree/v0.1/patterns |
| **License** | Apache-2.0 |
| **Status** | v0.1.0 |

The crate ships **no production rules** — you pull them from the
`bastion_signature` repo separately so rules and code can version
independently.

---

## 2. Five-minute quickstart

### 2.1 Add the dependency

```toml
# Cargo.toml
[dependencies]
bastion-dlp = { git = "https://github.com/aiwatching/bastion-dlp-rs", tag = "v0.1.0" }
```

### 2.2 Pull the rule pack

```bash
mkdir -p patterns
curl -L https://raw.githubusercontent.com/aiwatching/bastion_signature/v0.1/patterns/high-confidence.yaml -o patterns/high-confidence.yaml
curl -L https://raw.githubusercontent.com/aiwatching/bastion_signature/v0.1/patterns/validated.yaml      -o patterns/validated.yaml
curl -L https://raw.githubusercontent.com/aiwatching/bastion_signature/v0.1/patterns/context-aware.yaml  -o patterns/context-aware.yaml
```

> Three other options — git submodule, manual clone, or write your own
> YAML — see §6.

### 2.3 Smoke test

```rust
// src/main.rs
use bastion_dlp::Engine;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::from_yaml_dir("./patterns")?;
    let r = engine.redact("contact me at alice@example.com or sk-ant-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    println!("{}", r.redacted);
    Ok(())
}
```

```text
$ cargo run
contact me at [EMAIL_ADDRESS] or [ANTHROPIC_API_KEY]
```

You're done.

---

## 3. Integrating into an MCP server

The crate is **MCP-agnostic** — it knows nothing about the protocol,
`rmcp`, `mcp-sdk-rs`, etc. You call `engine.redact()` on the string you
were about to return.

### 3.1 Recommended pattern: shared `Arc<Engine>`

Build the engine once at startup, share it across all handlers.

```rust
use bastion_dlp::Engine;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub dlp: Arc<Engine>,
}

impl AppState {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            dlp: Arc::new(Engine::from_yaml_dir("./patterns")?),
        })
    }
}
```

`Engine` is `Send + Sync`. Cloning the `Arc` is cheap.

### 3.2 Wrapping a tool handler

```rust
async fn list_customers(state: &AppState, args: ListArgs) -> Result<String, Error> {
    let raw = db::query_customers(&args).await?;   // may contain emails, SSNs, etc.
    let result = state.dlp.redact(&raw);
    Ok(result.redacted)
}
```

### 3.3 Common pitfalls

| Pitfall | Symptom | Fix |
|---|---|---|
| Loading rules in every handler | Slow first request, leaks memory | Build engine once at startup, share via `Arc` |
| Redacting structured JSON as a single string | Works — but values inside arrays/objects are matched character-by-character, not by key | Acceptable for v0.1; rules with `requireContext` use surrounding text well |
| Forgetting to redact streaming responses | Sensitive data leaks chunk-by-chunk | Buffer or redact at end-of-stream (no streaming API yet) |

### 3.4 Inspect what got redacted

`redact()` returns both the redacted string and the findings list:

```rust
let r = state.dlp.redact(&raw);
for f in &r.findings {
    tracing::info!(
        pattern = %f.pattern_name,
        category = %f.pattern_category,
        offset = f.start,
        len = f.value.len(),
        "DLP redacted",
    );
}
return r.redacted;
```

Do **not** log `f.value` — that's the original secret.

---

## 4. API reference

```rust
pub struct Engine { /* ... */ }

impl Engine {
    pub fn from_yaml_dir<P: AsRef<Path>>(dir: P) -> Result<Self>;
    pub fn from_yaml_file<P: AsRef<Path>>(path: P) -> Result<Self>;
    pub fn pattern_count(&self) -> usize;
    pub fn scan(&self, text: &str) -> Vec<Finding>;
    pub fn redact(&self, text: &str) -> RedactResult;
}

pub struct Finding {
    pub pattern_name: String,
    pub pattern_category: String,
    pub value: String,         // the matched substring (raw secret!)
    pub start: usize,          // byte offset
    pub end: usize,            // byte offset (exclusive)
}

pub struct RedactResult {
    pub redacted: String,
    pub findings: Vec<Finding>,
}
```

**Redaction format:** `pattern_name.replace('-', '_').to_uppercase()`
wrapped in `[...]`.
Examples: `openai-api-key` → `[OPENAI_API_KEY]`, `credit-card` → `[CREDIT_CARD]`.

Overlapping findings: the one starting earlier wins; the later one is
silently dropped.

---

## 5. Rule schema

See the [official schema][schema] for the full spec. The crate
implements this subset:

| Field            | Required | Notes |
|------------------|----------|-------|
| `name`           | yes      | Drives the placeholder text |
| `category`       | yes      | Free-form label |
| `regex`          | yes      | Compiled with `fancy-regex` (lookahead/lookbehind supported) |
| `flags`          | no       | `i`, `m`, `s`, `x` honored; `g` ignored (we always iterate) |
| `description`    | yes      | Free-form |
| `validator`      | no       | Built-in: `luhn`, `ssn` |
| `requireContext` | no       | Match dropped unless one of the words appears within ±200 chars of the match |
| `contextVerify`  | no       | **Parsed but not executed** in v0.1 (no-op) |

[schema]: https://github.com/aiwatching/bastion_signature/blob/v0.1/patterns/schema.yaml

### Writing your own rule

```yaml
# patterns/custom.yaml
patterns:
  - name: my-internal-token
    category: high-confidence
    regex: 'INT-[A-Z0-9]{24}'
    flags: g
    description: Internal service token

  - name: employee-id
    category: context-aware
    regex: '\bE\d{6}\b'
    flags: g
    description: Employee ID
    requireContext:
      - employee
      - staff
      - HR
```

Drop the file into your `patterns/` directory — `from_yaml_dir` picks it
up automatically.

---

## 6. Sourcing the rule pack — four options

### Option A. Copy files (simplest)

Shown in §2.2. Good for: trying it out, small projects.

### Option B. Git submodule (stays in sync)

```bash
git submodule add -b v0.1 https://github.com/aiwatching/bastion_signature.git \
    patterns/bastion_signature
```

```rust
Engine::from_yaml_dir("patterns/bastion_signature/patterns")?
```

Pull upstream updates with `git submodule update --remote`.

### Option C. Separate clone

```bash
git clone -b v0.1 https://github.com/aiwatching/bastion_signature \
    ~/.local/share/bastion_signature
```

```rust
Engine::from_yaml_dir(
    dirs::data_local_dir().unwrap().join("bastion_signature/patterns"),
)?
```

### Option D. Your own YAML only

Skip `bastion_signature` entirely. Write your own rules in
`./patterns/` and load them. The crate doesn't care where rules come
from.

---

## 7. Testing your integration

### 7.1 Unit-test your redaction layer

```rust
// tests/dlp.rs
use bastion_dlp::Engine;

fn engine() -> Engine {
    Engine::from_yaml_dir("./patterns").unwrap()
}

#[test]
fn email_is_redacted() {
    let r = engine().redact("contact alice@example.com please");
    assert!(!r.redacted.contains("alice@example.com"));
    assert_eq!(r.findings.len(), 1);
}

#[test]
fn clean_text_passes_through() {
    let r = engine().redact("nothing to see here");
    assert_eq!(r.findings.len(), 0);
    assert_eq!(r.redacted, "nothing to see here");
}
```

Run: `cargo test`.

### 7.2 Manually probe a string

Easiest one-liner:

```bash
cargo run --example mcp_redact   # in the bastion-dlp-rs checkout
```

Or write a tiny binary in your project that takes stdin → prints
redacted output.

### 7.3 Rule isn't matching? Checklist

1. Does the rule have `requireContext`? Add a context word to your test text within ±200 chars.
2. Validator-gated rule (e.g. `credit-card` uses `luhn`)? Your test number must pass the checksum.
3. Regex includes `(?<!...)` / `(?!...)`? Those work — we use `fancy-regex`.
4. Case-insensitive? Check the rule has `flags: gi`.

---

## 8. What this crate does *not* do (yet)

Compared to the full Node.js engine in `bastion/src/dlp/`:

- ❌ No structured-field extraction (no walking JSON keys)
- ❌ No Shannon-entropy generic-secret detection
- ❌ No AI-validator (LLM second-pass)
- ❌ No `contextVerify` execution — the field is parsed but ignored
- ❌ No streaming API — only `&str` in, `String` out
- ❌ No hot-reload of rules — restart to pick up YAML changes

If you need any of these, open an issue.

---

## 9. FAQ

**Q: Does this work with `rmcp` / `mcp-sdk-rs` / framework X?**
Yes. The crate is pure string-in / string-out. Frameworks aren't
involved.

**Q: Can I share one `Engine` across threads / tokio tasks?**
Yes. Wrap in `Arc<Engine>`. The struct is `Send + Sync` and the `scan` /
`redact` methods take `&self`.

**Q: How fast is it?**
~µs to single-digit ms for typical tool output (a few KB), dominated by
regex iteration. Engine build (parsing YAML, compiling regex) is one-time
at startup — typically <50ms for the full bastion_signature pack.

**Q: Can I edit the placeholder format?**
Not yet — it's hardcoded to `[PATTERN_NAME_UPPER]`. Open an issue if
you need this.

**Q: Will it ever ship on crates.io?**
Once the API stabilizes. For now, pin to the v0.1.0 git tag.

**Q: How do I report a false positive or missing rule?**
Rules live in https://github.com/aiwatching/bastion_signature — open
an issue or PR there.

---

## 10. Support

- Bugs / feature requests: https://github.com/aiwatching/bastion-dlp-rs/issues
- Rule pack issues: https://github.com/aiwatching/bastion_signature/issues
