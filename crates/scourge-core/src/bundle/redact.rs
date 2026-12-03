//! Byte-level redaction of declared secrets (INV-23, INV-27).

use std::fmt;

use super::ExportError;

/// Replacement for every redacted occurrence. Fixed, so it reveals no length.
pub const PLACEHOLDER: &str = "[REDACTED]";
/// Spellings replaced for each secret, in the manifest's redaction policy.
pub const FORMS: [&str; 3] = ["exact", "percent_encoded", "json_escaped"];
/// A shorter value would redact ordinary text and prove nothing.
pub const MIN_SECRET_BYTES: usize = 8;
const MAX_PASSES: usize = 4;

/// A value that must appear nowhere in an export. Debug never prints it.
#[derive(Clone)]
pub struct Secret {
    forms: Vec<Vec<u8>>,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Secret {
    pub fn new(value: impl Into<Vec<u8>>) -> Result<Self, ExportError> {
        let value = value.into();
        if value.len() < MIN_SECRET_BYTES {
            return Err(ExportError::InvalidSecret);
        }
        let mut forms = vec![value.clone()];
        for upper in [true, false] {
            forms.push(percent_encoded(&value, upper));
        }
        if let Ok(text) = std::str::from_utf8(&value) {
            let quoted = serde_json::to_string(text).expect("a string serializes");
            forms.push(quoted.as_bytes()[1..quoted.len() - 1].to_vec());
        }
        forms.sort();
        forms.dedup();
        // Replace the longest spelling first so a shorter one cannot split it.
        forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
        let secret = Self { forms };
        // The placeholder must never spell the secret it replaces.
        if secret.found_in(PLACEHOLDER.as_bytes()) {
            return Err(ExportError::InvalidSecret);
        }
        Ok(secret)
    }

    fn found_in(&self, bytes: &[u8]) -> bool {
        self.forms.iter().any(|form| find(bytes, form).is_some())
    }
}

fn percent_encoded(value: &[u8], upper: bool) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(value.len());
    for &byte in value {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte);
        } else if upper {
            encoded.extend(format!("%{byte:02X}").into_bytes());
        } else {
            encoded.extend(format!("%{byte:02x}").into_bytes());
        }
    }
    encoded
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The declared secrets for one export.
#[derive(Clone, Debug, Default)]
pub struct Redactor {
    secrets: Vec<Secret>,
}

impl Redactor {
    pub fn new(secrets: Vec<Secret>) -> Self {
        Self { secrets }
    }

    /// Return a redacted copy, or `None` when no declared secret occurs.
    /// A replacement can join the placeholder and its neighbours into a new
    /// occurrence, so a bounded number of passes runs and anything left over
    /// refuses the export instead of shipping it.
    pub fn redact(&self, bytes: &[u8]) -> Result<Option<Vec<u8>>, ExportError> {
        if !self.found_in(bytes) {
            return Ok(None);
        }
        let mut output = bytes.to_vec();
        for _ in 0..MAX_PASSES {
            for secret in &self.secrets {
                for form in &secret.forms {
                    output = replace_all(&output, form);
                }
            }
            if !self.found_in(&output) {
                return Ok(Some(output));
            }
        }
        Err(ExportError::SecretRemains)
    }

    pub fn redact_text(&self, text: &str) -> Result<Option<String>, ExportError> {
        Ok(self
            .redact(text.as_bytes())?
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
    }

    pub fn found_in(&self, bytes: &[u8]) -> bool {
        self.secrets.iter().any(|secret| secret.found_in(bytes))
    }
}

fn replace_all(bytes: &[u8], needle: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some(index) = find(rest, needle) {
        output.extend_from_slice(&rest[..index]);
        output.extend_from_slice(PLACEHOLDER.as_bytes());
        rest = &rest[index + needle.len()..];
    }
    output.extend_from_slice(rest);
    output
}
