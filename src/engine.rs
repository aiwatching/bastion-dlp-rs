use std::path::Path;

use crate::error::Result;
use crate::loader::{self, CompiledPattern};
use crate::validator;

/// Window (in chars) around a regex hit searched for `requireContext` keywords.
const CONTEXT_RADIUS: usize = 200;

/// A single confirmed hit. `value` is the matched substring.
#[derive(Debug, Clone)]
pub struct Finding {
    pub pattern_name: String,
    pub pattern_category: String,
    pub value: String,
    pub start: usize,
    pub end: usize,
}

/// Result of `Engine::redact`.
#[derive(Debug, Clone)]
pub struct RedactResult {
    pub redacted: String,
    pub findings: Vec<Finding>,
}

pub struct Engine {
    patterns: Vec<CompiledPattern>,
}

impl Engine {
    /// Load patterns from every `*.yaml` / `*.yml` file in `dir` (recursive).
    /// Files named `schema.yaml` / `schema.yml` are skipped.
    pub fn from_yaml_dir<P: AsRef<Path>>(dir: P) -> Result<Self> {
        let raws = loader::load_dir(dir.as_ref())?;
        Self::from_raws(raws)
    }

    /// Load patterns from a single YAML file.
    pub fn from_yaml_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let raws = loader::load_file(path.as_ref())?;
        Self::from_raws(raws)
    }

    fn from_raws(raws: Vec<crate::pattern::RawPattern>) -> Result<Self> {
        let mut patterns = Vec::with_capacity(raws.len());
        for raw in raws {
            patterns.push(loader::compile(raw)?);
        }
        Ok(Self { patterns })
    }

    /// How many patterns were loaded.
    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }

    /// Scan without modifying the text.
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        self.scan_inner(text)
    }

    /// Scan and return a redacted copy of `text` with each finding replaced by
    /// `[PATTERN_NAME_UPPER]` (hyphens become underscores).
    pub fn redact(&self, text: &str) -> RedactResult {
        let findings = self.scan_inner(text);
        let redacted = apply_redactions(text, &findings);
        RedactResult { redacted, findings }
    }

    fn scan_inner(&self, text: &str) -> Vec<Finding> {
        let mut out: Vec<Finding> = Vec::new();

        for pat in &self.patterns {
            // Cheap pre-filter: if requireContext is set and no word appears at all, skip.
            if !pat.require_context.is_empty()
                && !has_any_context(text, &pat.require_context)
            {
                continue;
            }

            let mut iter = pat.regex.find_iter(text);
            while let Some(Ok(m)) = iter.next() {
                let value = m.as_str();
                let start = m.start();
                let end = m.end();

                // requireContext window check
                if !pat.require_context.is_empty()
                    && !has_nearby_context(text, start, end, &pat.require_context)
                {
                    continue;
                }

                // Validator (luhn / ssn)
                if let Some(v) = &pat.validator {
                    if !validator::run(v, value) {
                        continue;
                    }
                }

                out.push(Finding {
                    pattern_name: pat.name.clone(),
                    pattern_category: pat.category.clone(),
                    value: value.to_string(),
                    start,
                    end,
                });
            }
        }

        out
    }
}

fn has_any_context(text: &str, words: &[String]) -> bool {
    let lower = text.to_lowercase();
    words.iter().any(|w| word_matches(&lower, w))
}

fn has_nearby_context(text: &str, start: usize, end: usize, words: &[String]) -> bool {
    // Char-safe windowing on byte offsets: we expand byte indices then trim to char boundaries.
    let win_start = start.saturating_sub(CONTEXT_RADIUS * 4); // 4 bytes/char upper bound
    let win_end = (end + CONTEXT_RADIUS * 4).min(text.len());
    let mut s = win_start;
    while s < text.len() && !text.is_char_boundary(s) {
        s += 1;
    }
    let mut e = win_end;
    while e > 0 && !text.is_char_boundary(e) {
        e -= 1;
    }
    let slice = &text[s..e].to_lowercase();
    words.iter().any(|w| word_matches(slice, w))
}

/// Short words (≤3 chars or alphabetic-only) require word-boundary matching to
/// avoid e.g. "ip" matching inside "script". Longer/punctuated words use plain substring.
fn word_matches(haystack_lower: &str, word: &str) -> bool {
    let w = word.to_lowercase();
    if w.is_empty() {
        return false;
    }
    if w.len() > 3 || w.contains('_') || w.contains('.') {
        return haystack_lower.contains(&w);
    }
    // Word-boundary check via manual scan (avoids compiling a regex per call).
    let bytes = haystack_lower.as_bytes();
    let wb = w.as_bytes();
    let mut i = 0;
    while i + wb.len() <= bytes.len() {
        if &bytes[i..i + wb.len()] == wb {
            let left_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            let right_ok = i + wb.len() == bytes.len() || !is_word_byte(bytes[i + wb.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn apply_redactions(text: &str, findings: &[Finding]) -> String {
    if findings.is_empty() {
        return text.to_string();
    }
    // Sort by start ascending; on overlap, drop the later one.
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| (f.start, std::cmp::Reverse(f.end)));

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for f in sorted {
        if f.start < cursor {
            continue; // overlapping with previous redaction
        }
        out.push_str(&text[cursor..f.start]);
        out.push('[');
        out.push_str(&placeholder(&f.pattern_name));
        out.push(']');
        cursor = f.end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn placeholder(name: &str) -> String {
    name.replace('-', "_").to_uppercase()
}
