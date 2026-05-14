//! # bastion-dlp
//!
//! Embeddable DLP scanner. Load YAML rules (compatible with the
//! `bastion_signature` format), then call [`Engine::redact`] on any text
//! before returning it from an MCP tool / API handler.
//!
//! ```no_run
//! use bastion_dlp::Engine;
//!
//! let engine = Engine::from_yaml_dir("./patterns").unwrap();
//! let result = engine.redact("my key is sk-ant-1234567890abcdef1234567890abcdef1234567890");
//! println!("{}", result.redacted);
//! ```

mod engine;
mod error;
mod loader;
mod pattern;
mod validator;

pub use engine::{Engine, Finding, RedactResult};
pub use error::{Error, Result};
pub use pattern::RawPattern;
pub use validator::{luhn_check, ssn_check};
