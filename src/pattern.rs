use serde::Deserialize;

/// Raw pattern as parsed from a YAML file. Mirrors the bastion_signature schema.
#[derive(Debug, Clone, Deserialize)]
pub struct RawPattern {
    pub name: String,
    pub category: String,
    pub regex: String,
    #[serde(default)]
    pub flags: Option<String>,
    pub description: String,
    #[serde(default)]
    pub validator: Option<String>,
    #[serde(default, rename = "requireContext")]
    pub require_context: Option<Vec<String>>,
    /// Parsed but not executed in this crate (v0.1).
    #[serde(default, rename = "contextVerify")]
    pub context_verify: Option<serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PatternFile {
    pub patterns: Vec<RawPattern>,
}
