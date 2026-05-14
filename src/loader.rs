use std::path::Path;

use fancy_regex::Regex;
use walkdir::WalkDir;

use crate::error::{Error, Result};
use crate::pattern::{PatternFile, RawPattern};

/// A regex pattern ready for scanning.
#[derive(Debug)]
pub struct CompiledPattern {
    pub name: String,
    pub category: String,
    #[allow(dead_code)]
    pub description: String,
    pub regex: Regex,
    pub validator: Option<String>,
    pub require_context: Vec<String>,
}

/// Convert JS-style flags (e.g. "gi") into a fancy-regex inline prefix.
/// 'g' is a no-op in Rust (we iterate all matches).
fn flags_to_prefix(flags: Option<&str>) -> String {
    let Some(f) = flags else { return String::new() };
    let mut inline = String::new();
    for c in f.chars() {
        match c {
            'i' | 'm' | 's' | 'x' | 'U' => inline.push(c),
            'g' | 'y' | 'd' | 'u' => {} // ignored
            _ => {}
        }
    }
    if inline.is_empty() {
        String::new()
    } else {
        format!("(?{}){}", inline, "")
    }
}

pub(crate) fn compile(raw: RawPattern) -> Result<CompiledPattern> {
    let prefix = flags_to_prefix(raw.flags.as_deref());
    let source = if prefix.is_empty() {
        raw.regex.clone()
    } else {
        format!("{}{}", prefix, raw.regex)
    };
    let regex = Regex::new(&source).map_err(|e| Error::Regex {
        name: raw.name.clone(),
        source: e,
    })?;
    Ok(CompiledPattern {
        name: raw.name,
        category: raw.category,
        description: raw.description,
        regex,
        validator: raw.validator,
        require_context: raw.require_context.unwrap_or_default(),
    })
}

pub(crate) fn load_file(path: &Path) -> Result<Vec<RawPattern>> {
    let text = std::fs::read_to_string(path).map_err(|e| Error::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    let parsed: PatternFile = serde_yaml_ng::from_str(&text).map_err(|e| Error::Yaml {
        path: path.display().to_string(),
        source: e,
    })?;
    Ok(parsed.patterns)
}

pub(crate) fn load_dir(dir: &Path) -> Result<Vec<RawPattern>> {
    let mut all = Vec::new();
    let mut entries: Vec<_> = WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let p = e.path();
            p.is_file()
                && p.extension()
                    .map(|x| x == "yaml" || x == "yml")
                    .unwrap_or(false)
                // skip the schema documentation file
                && p.file_name()
                    .map(|n| n != "schema.yaml" && n != "schema.yml")
                    .unwrap_or(true)
        })
        .collect();
    // Deterministic order
    entries.sort_by_key(|e| e.path().to_path_buf());
    for entry in entries {
        all.extend(load_file(entry.path())?);
    }
    Ok(all)
}
