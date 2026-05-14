# bastion-dlp

Embeddable DLP (Data Loss Prevention) scanner for Rust. Designed for **MCP server output redaction** — load YAML rules once, then call `redact()` on every tool result before returning it to the LLM.

- **YAML-driven rules**, compatible with the [bastion_signature](https://github.com/aiwatching/bastion_signature) pack.
- **No service**, no daemon, no IPC — single embedded crate.
- **Type-tagged replacement**: `sk-ant-...` → `[ANTHROPIC_API_KEY]`, `4532...` → `[CREDIT_CARD]`. The LLM still sees the field's type but not the value.
- Built on `fancy-regex` so existing rules with lookbehind / lookahead work as-is.

## Install

Add to your `Cargo.toml`:

```toml
[dependencies]
bastion-dlp = { git = "https://github.com/aiwatching/bastion-dlp-rs" }
```

Pin to a tag for reproducible builds:

```toml
bastion-dlp = { git = "https://github.com/aiwatching/bastion-dlp-rs", tag = "v0.1.0" }
```

Or use a local checkout during development:

```toml
bastion-dlp = { path = "../bastion-dlp-rs" }
```

## Usage

```rust
use bastion_dlp::Engine;

let engine = Engine::from_yaml_dir("./patterns")?;

// In your MCP tool handler:
let raw_output = call_downstream_tool();
let result = engine.redact(&raw_output);
return result.redacted;  // safe to send back to the model
```

`Engine` is `Send + Sync` once built — share via `Arc<Engine>` across handlers.

### Loading from a directory

```rust
let engine = Engine::from_yaml_dir("./patterns")?;
// Loads every *.yaml under ./patterns (recursive), skipping `schema.yaml`.
```

### Loading a single file

```rust
let engine = Engine::from_yaml_file("./rules.yaml")?;
```

## Pattern schema

Identical to the [bastion_signature schema](../bastion_signature/patterns/schema.yaml). Supported fields:

| Field            | Required | Notes                                                                 |
|------------------|----------|-----------------------------------------------------------------------|
| `name`           | yes      | Drives the placeholder: `name.to_upper().replace('-', '_')`           |
| `category`       | yes      | Free-form label                                                       |
| `regex`          | yes      | Compiled with `fancy-regex` (supports lookahead/lookbehind)           |
| `flags`          | no       | `i`, `m`, `s`, `x` honored; `g` ignored (we always iterate)           |
| `description`    | yes      | Free-form                                                             |
| `validator`      | no       | Built-in: `luhn`, `ssn`                                               |
| `requireContext` | no       | Skip the match unless one of the words appears within ±200 chars      |
| `contextVerify`  | no       | Parsed but **not executed** in v0.1 (antiPatterns/confirmPatterns/minEntropy/rejectInCodeBlock are no-ops) |

## Redaction output

Each finding is replaced by `[PATTERN_NAME_UPPER]` (hyphens → underscores). Overlapping findings are deduplicated (earlier-start wins).

## What this crate does NOT do

By design, kept minimal:

- No structured-field extraction (JSON path walking).
- No Shannon-entropy generic-secret detection.
- No AI validator / second-pass LLM review.
- No `contextVerify` execution.

If you need any of these, use the full TS engine in `bastion/src/dlp/`.

## License

Apache-2.0
