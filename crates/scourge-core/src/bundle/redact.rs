//! Byte-level redaction of declared secrets (INV-23, INV-27).

use std::fmt;

use super::ExportError;

/// The `scourge.bundle-redaction.v1` replacement for every occurrence of any
/// secret. Read in v1 bundles; no longer written.
pub const PLACEHOLDER: &str = "[REDACTED]";
/// Start of every `scourge.bundle-redaction.v2` placeholder,
/// `[REDACTED:<tag>]`. The tag names which declared credential was replaced,
/// never its length or bytes, so the placeholder is length-independent.
pub const PLACEHOLDER_PREFIX: &str = "[REDACTED:";

/// The tag of the `index`th declared secret: `c1`, `c2`, ...
pub fn tag(index: usize) -> String {
    format!("c{}", index + 1)
}

/// The placeholder that replaces every spelling of the secret tagged `tag`.
pub fn placeholder(tag: &str) -> String {
    format!("{PLACEHOLDER_PREFIX}{tag}]")
}

/// How often `needle` occurs in `haystack`, without overlap.
pub fn occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    let mut count = 0;
    let mut rest = haystack;
    while let Some(index) = find(rest, needle) {
        count += 1;
        rest = &rest[index + needle.len()..];
    }
    count
}
/// Spellings replaced for each secret, in the manifest's redaction policy.
pub const FORMS: [&str; 5] = [
    "exact",
    "percent_encoded",
    "json_escaped",
    BASE64_STANDARD,
    BASE64_URL_SAFE,
];
/// The base64 spelling in the standard alphabet (`+`, `/`), padded or not.
pub const BASE64_STANDARD: &str = "base64_standard";
/// The base64 spelling in the URL-safe alphabet (`-`, `_`), padded or not.
pub const BASE64_URL_SAFE: &str = "base64_url_safe";
/// A shorter value would redact ordinary text and prove nothing. At 8 bytes
/// every base64 spelling still pins at least 10 characters (60 bits), each
/// standing for bits of the secret alone, so a match by chance in other
/// encoded bytes is about one in 2^60 per position.
pub const MIN_SECRET_BYTES: usize = 8;
const MAX_PASSES: usize = 4;

/// One spelling of a secret: the bytes looked for and what they are.
#[derive(Clone)]
struct Form {
    bytes: Vec<u8>,
    /// `exact`, `percent_encoded`, `json_escaped`, or a base64 alphabet.
    kind: &'static str,
    /// For base64: how many bytes of its 3-byte group precede the secret.
    offset: Option<usize>,
}

impl Form {
    fn label(&self) -> String {
        match self.offset {
            Some(offset) => format!("{}(offset={offset})", self.kind),
            None => self.kind.to_owned(),
        }
    }

    fn encoded(&self) -> bool {
        self.offset.is_some()
    }
}

/// A value that must appear nowhere in an export. Debug never prints it.
#[derive(Clone)]
pub struct Secret {
    forms: Vec<Form>,
}

/// One spelling of one declared secret found in some bytes: the secret's
/// tag and the spelling's label (`exact`, `percent_encoded`,
/// `json_escaped`, `base64_standard(offset=N)`, `base64_url_safe(offset=N)`),
/// never the value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Spelling {
    pub tag: String,
    pub spelling: String,
    /// The spelling sits inside an encoding (base64), where a placeholder
    /// cannot stand in for the bytes without breaking the encoding.
    pub encoded: bool,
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
        let plain = |bytes: Vec<u8>, kind: &'static str| Form {
            bytes,
            kind,
            offset: None,
        };
        let mut forms = vec![plain(value.clone(), "exact")];
        for upper in [true, false] {
            forms.push(plain(percent_encoded(&value, upper), "percent_encoded"));
        }
        if let Ok(text) = std::str::from_utf8(&value) {
            let quoted = serde_json::to_string(text).expect("a string serializes");
            forms.push(plain(
                quoted.as_bytes()[1..quoted.len() - 1].to_vec(),
                "json_escaped",
            ));
        }
        for offset in 0..3 {
            let standard = base64_inner(&value, offset);
            let url_safe: Vec<u8> = standard
                .iter()
                .map(|&byte| match byte {
                    b'+' => b'-',
                    b'/' => b'_',
                    byte => byte,
                })
                .collect();
            forms.push(Form {
                bytes: standard,
                kind: BASE64_STANDARD,
                offset: Some(offset),
            });
            forms.push(Form {
                bytes: url_safe,
                kind: BASE64_URL_SAFE,
                offset: Some(offset),
            });
        }
        // One entry per distinct byte string; the first label stays (an
        // alphabet-free base64 spelling is reported as standard).
        let mut seen = std::collections::BTreeSet::new();
        forms.retain(|form| seen.insert(form.bytes.clone()));
        // Replace the longest spelling first so a shorter one cannot split it.
        forms.sort_by_key(|form| std::cmp::Reverse(form.bytes.len()));
        let secret = Self { forms };
        // No placeholder may spell the secret it replaces. One that would
        // only for a longer tag still refuses later, as `SecretRemains`.
        if secret.found_in(PLACEHOLDER.as_bytes()) || secret.found_in(PLACEHOLDER_PREFIX.as_bytes())
        {
            return Err(ExportError::InvalidSecret);
        }
        Ok(secret)
    }

    fn found_in(&self, bytes: &[u8]) -> bool {
        self.forms
            .iter()
            .any(|form| find(bytes, &form.bytes).is_some())
    }
}

/// The base64 characters that encode `value` alone when it starts `offset`
/// bytes (0, 1 or 2) into a 3-byte group of a longer encoded value: the
/// characters that mix a bit of a neighbouring byte are trimmed from both
/// ends, so these occur wherever the value sits, padded or not.
fn base64_inner(value: &[u8], offset: usize) -> Vec<u8> {
    use base64::Engine as _;
    let mut shifted = vec![0u8; offset];
    shifted.extend_from_slice(value);
    let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&shifted);
    // Character i holds bits [6i, 6i + 6); the value holds [8 offset, 8 (offset + len)).
    let start = (8 * offset).div_ceil(6);
    let end = 8 * shifted.len() / 6;
    encoded.as_bytes()[start..end].to_vec()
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
    if needle.is_empty() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The declared secrets for one export, each with its tagged placeholder.
#[derive(Clone, Debug, Default)]
pub struct Redactor {
    secrets: Vec<(Secret, String)>,
}

impl Redactor {
    /// Tag the secrets `c1`, `c2`, ... in the order given.
    pub fn new(secrets: Vec<Secret>) -> Self {
        Self {
            secrets: secrets
                .into_iter()
                .enumerate()
                .map(|(index, secret)| (secret, tag(index)))
                .collect(),
        }
    }

    /// Every declared tag, in order.
    pub fn tags(&self) -> Vec<String> {
        self.secrets.iter().map(|(_, tag)| tag.clone()).collect()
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
            for (secret, tag) in &self.secrets {
                let placeholder = placeholder(tag);
                for form in &secret.forms {
                    output = replace_all(&output, &form.bytes, placeholder.as_bytes());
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
        self.secrets
            .iter()
            .any(|(secret, _)| secret.found_in(bytes))
    }

    /// Whether a base64 spelling of a declared secret lies inside a
    /// base64-encoded value, where a placeholder breaks the encoding: a JSON
    /// string under a key ending `_base64` (Teapot's `request_body_base64`
    /// and `response_body_base64`), or anywhere in bytes that are not JSON.
    /// A base64 spelling elsewhere, such as an `Authorization: Basic` value
    /// in a retained head, is replaced like any other spelling.
    pub fn encoded_in_body(&self, bytes: &[u8]) -> bool {
        let encoded = |bytes: &[u8]| {
            self.secrets.iter().any(|(secret, _)| {
                secret
                    .forms
                    .iter()
                    .any(|form| form.encoded() && find(bytes, &form.bytes).is_some())
            })
        };
        fn visit(value: &serde_json::Value, encoded: &dyn Fn(&[u8]) -> bool) -> bool {
            match value {
                serde_json::Value::Object(object) => {
                    object.iter().any(|(key, value)| match value {
                        serde_json::Value::String(text) if key.ends_with("_base64") => {
                            encoded(text.as_bytes())
                        }
                        value => visit(value, encoded),
                    })
                }
                serde_json::Value::Array(values) => {
                    values.iter().any(|value| visit(value, encoded))
                }
                _ => false,
            }
        }
        match serde_json::from_slice::<serde_json::Value>(bytes) {
            Ok(value) => visit(&value, &encoded),
            Err(_) => encoded(bytes),
        }
    }

    /// Every spelling of every declared secret that occurs in `bytes`, by
    /// tag and label, in tag order.
    pub fn spellings_in(&self, bytes: &[u8]) -> Vec<Spelling> {
        let mut found = Vec::new();
        for (secret, tag) in &self.secrets {
            for form in &secret.forms {
                if find(bytes, &form.bytes).is_some() {
                    found.push(Spelling {
                        tag: tag.clone(),
                        spelling: form.label(),
                        encoded: form.encoded(),
                    });
                }
            }
        }
        found.sort();
        found
    }
}

fn replace_all(bytes: &[u8], needle: &[u8], placeholder: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some(index) = find(rest, needle) {
        output.extend_from_slice(&rest[..index]);
        output.extend_from_slice(placeholder);
        rest = &rest[index + needle.len()..];
    }
    output.extend_from_slice(rest);
    output
}
