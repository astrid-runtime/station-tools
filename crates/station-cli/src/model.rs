//! Persistent configuration for standalone Station sources.
//!
//! A Station source is an explicit trust domain.  This module owns the small
//! on-disk representation used by the helper; it deliberately snapshots the
//! root bytes and never follows a root path during refresh.  The path and all
//! URL values are treated as hostile input.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use std::io;
use std::path::{Component, Path, PathBuf};
use url::Url;

use crate::{CliError, MAX_ROOT_BYTES};

/// Current source-file schema.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// A pinned TUF root, including an exact byte snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PinnedRoot {
    /// Base64 of the exact signed root bytes.
    pub bytes_b64: String,
    /// Optional source path retained as provenance (never followed on refresh).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Tagged SHA-256 digest of `bytes_b64`'s decoded bytes.
    pub fingerprint: String,
}

impl PinnedRoot {
    /// Snapshot bytes from a path and bind them to an explicit fingerprint.
    pub fn from_path(path: impl Into<PathBuf>, fingerprint: &str) -> Result<Self, CliError> {
        let path = path.into();
        validate_path(&path, "trust root")?;
        let metadata = std::fs::symlink_metadata(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(CliError::InvalidInput {
                field: "root",
                message: format!("trust root must be a regular file: {}", path.display()),
            });
        }
        if metadata.len() > MAX_ROOT_BYTES {
            return Err(CliError::Bound {
                path,
                size: metadata.len(),
                limit: MAX_ROOT_BYTES,
            });
        }
        let bytes = std::fs::read(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        if bytes.len() as u64 > MAX_ROOT_BYTES {
            return Err(CliError::Bound {
                path,
                size: bytes.len() as u64,
                limit: MAX_ROOT_BYTES,
            });
        }
        let mut pinned = Self::from_bytes(&bytes, fingerprint)?;
        pinned.path = Some(path.to_string_lossy().into_owned());
        Ok(pinned)
    }

    /// Snapshot root bytes and bind them to an explicit fingerprint.
    pub fn from_bytes(bytes: &[u8], fingerprint: &str) -> Result<Self, CliError> {
        let fingerprint = normalize_root_fingerprint(fingerprint)?;
        let expected = root_fingerprint(bytes);
        if expected != fingerprint {
            return Err(CliError::FingerprintMismatch {
                expected,
                supplied: fingerprint,
            });
        }
        Ok(Self {
            bytes_b64: BASE64.encode(bytes),
            path: None,
            fingerprint,
        })
    }

    /// Decode the exact pinned root bytes.
    pub fn bytes(&self) -> Result<Vec<u8>, CliError> {
        BASE64
            .decode(self.bytes_b64.as_bytes())
            .map_err(|source| CliError::InvalidRootEncoding {
                message: source.to_string(),
            })
    }

    /// Validate all persisted root fields and their byte binding.
    pub fn validate(&self) -> Result<(), CliError> {
        let bytes = self.bytes()?;
        let fingerprint = normalize_root_fingerprint(&self.fingerprint)?;
        if fingerprint != self.fingerprint {
            return Err(CliError::InvalidFingerprint(self.fingerprint.clone()));
        }
        if root_fingerprint(&bytes) != fingerprint {
            return Err(CliError::FingerprintMismatch {
                expected: root_fingerprint(&bytes),
                supplied: fingerprint,
            });
        }
        if let Some(path) = &self.path {
            validate_path(Path::new(path), "trust root")?;
        }
        Ok(())
    }
}

/// Last verified TUF generation summary retained beside a source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VerifiedSnapshot {
    /// Snapshot role version.
    pub version: u64,
    /// Exact serialized trusted-state bytes, base64 encoded.
    pub bytes_b64: String,
    /// BLAKE3 digest of the exact bytes.
    pub digest: String,
}

impl VerifiedSnapshot {
    /// Build a snapshot from exact bytes and a role version.
    pub fn new(version: u64, bytes: &[u8]) -> Result<Self, CliError> {
        Ok(Self {
            version,
            bytes_b64: BASE64.encode(bytes),
            digest: format!("blake3:{}", blake3::hash(bytes).to_hex()),
        })
    }

    /// Validate the persisted digest and encoding.
    pub fn validate(&self) -> Result<(), CliError> {
        let bytes = BASE64.decode(self.bytes_b64.as_bytes()).map_err(|source| {
            CliError::InvalidMetadataEncoding {
                message: source.to_string(),
            }
        })?;
        let expected = format!("blake3:{}", blake3::hash(&bytes).to_hex());
        if expected != self.digest {
            return Err(CliError::MetadataDigestMismatch {
                expected,
                supplied: self.digest.clone(),
            });
        }
        Ok(())
    }
}

/// One configured Station trust source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct StationSource {
    /// Stable source identifier.
    pub id: String,
    /// Canonical Pages base URL (normally ending in `/v1/`).
    pub base_url: String,
    /// Immutable root trust anchor.
    pub root: PinnedRoot,
    /// Whether this source is eligible for explicit resolution.
    pub enabled: bool,
    /// Human-controlled ordering for list output; no implicit fallback uses it.
    pub priority: i32,
    /// Last verified generation summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<VerifiedSnapshot>,
}

impl StationSource {
    /// Validate an untrusted serialized source.
    pub fn validate(&self) -> Result<(), CliError> {
        validate_source_id(&self.id)?;
        let canonical = validate_base_url(&self.base_url)?;
        if canonical != self.base_url {
            return Err(CliError::NonCanonicalUrl {
                supplied: self.base_url.clone(),
                canonical,
            });
        }
        self.root.validate()?;
        if let Some(snapshot) = &self.snapshot {
            snapshot.validate()?;
        }
        Ok(())
    }
}

/// Serialized source configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct StationConfig {
    /// Config schema version.
    pub schema_version: u32,
    /// Sources sorted by priority and stable identifier on write.
    #[serde(default)]
    pub sources: Vec<StationSource>,
}

impl Default for StationConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            sources: Vec::new(),
        }
    }
}

impl StationConfig {
    /// Validate schema, source records, and collision invariants.
    pub fn validate(&self) -> Result<(), CliError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(CliError::UnsupportedSchema {
                found: self.schema_version,
                supported: CONFIG_SCHEMA_VERSION,
            });
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut roots = std::collections::BTreeMap::new();
        let mut urls = std::collections::BTreeMap::new();
        for source in &self.sources {
            source.validate()?;
            if !ids.insert(source.id.clone()) {
                return Err(CliError::DuplicateId(source.id.clone()));
            }
            if let Some(previous) = roots.insert(source.root.fingerprint.clone(), source.id.clone())
                && previous != source.id
            {
                return Err(CliError::DuplicateTrustRoot {
                    fingerprint: source.root.fingerprint.clone(),
                    first: previous,
                    second: source.id.clone(),
                });
            }
            if let Some(previous) = urls.insert(source.base_url.clone(), source.id.clone())
                && previous != source.id
            {
                return Err(CliError::DuplicateUrl {
                    url: source.base_url.clone(),
                    first: previous,
                    second: source.id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Stable, deterministic TOML serialization.
    pub fn to_stable_toml(&self) -> Result<String, CliError> {
        let mut normalized = self.clone();
        normalized.sources.sort_by(|left, right| {
            left.priority
                .cmp(&right.priority)
                .then_with(|| left.id.cmp(&right.id))
        });
        normalized.validate()?;
        toml::to_string_pretty(&normalized).map_err(|source| CliError::Serialize {
            message: source.to_string(),
        })
    }
}

/// Validate the stable source-ID grammar and reject path-like aliases.
pub fn validate_source_id(id: &str) -> Result<(), CliError> {
    if id.is_empty() || id != id.trim() || id != id.to_ascii_lowercase() {
        return Err(CliError::InvalidId(id.to_owned()));
    }
    if id == "." || id == ".." || id.contains('/') || id.contains('\\') {
        return Err(CliError::InvalidId(id.to_owned()));
    }
    let bytes = id.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
    {
        return Err(CliError::InvalidId(id.to_owned()));
    }
    Ok(())
}

/// Validate and canonicalize a Pages URL.  Only HTTPS is accepted.
pub fn validate_base_url(value: &str) -> Result<String, CliError> {
    if value.is_empty() || value.contains('\\') || raw_path_has_traversal(value) {
        return Err(CliError::InvalidUrl(value.to_owned()));
    }
    let parsed = Url::parse(value).map_err(|source| CliError::UrlParse {
        value: value.to_owned(),
        message: source.to_string(),
    })?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err(CliError::InsecureUrl(value.to_owned()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CliError::UrlCredentials(value.to_owned()));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CliError::UrlQueryOrFragment(value.to_owned()));
    }
    if parsed.cannot_be_a_base()
        || parsed.path().to_ascii_lowercase().contains("%2e")
        || parsed.path().to_ascii_lowercase().contains("%2f")
        || parsed.path().to_ascii_lowercase().contains("%5c")
        || parsed.path().to_ascii_lowercase().contains("%25")
    {
        return Err(CliError::InvalidUrl(value.to_owned()));
    }
    let mut canonical = parsed;
    if canonical.port() == Some(443) {
        let _ = canonical.set_port(None);
    }
    if !canonical.path().is_empty() && !canonical.path().ends_with('/') {
        let path = format!("{}/", canonical.path());
        canonical.set_path(&path);
    }
    Ok(canonical.to_string())
}

fn raw_path_has_traversal(value: &str) -> bool {
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let Some(offset) = rest.find('/') else {
        return false;
    };
    let path = rest[offset..].split(['?', '#']).next().unwrap_or_default();
    path.split('/').any(|part| part == "." || part == "..")
}

/// Reject path traversal and symlink roots for operator-selected paths.
pub fn validate_path(path: &Path, kind: &'static str) -> Result<(), CliError> {
    if path.as_os_str().is_empty()
        || path.to_string_lossy().contains('\\')
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CliError::PathTraversal {
            kind,
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

/// Reject every existing symlink component in an operator-controlled path.
///
/// Relative paths are anchored at the process working directory so symlinks
/// above their first component cannot escape inspection. On macOS only the
/// operating system's fixed `/var` -> `/private/var` compatibility alias is
/// accepted; temporary directories commonly use that spelling and the target
/// is verified before the exception is granted.
pub fn reject_existing_symlink_ancestors(path: &Path, kind: &'static str) -> Result<(), CliError> {
    validate_path(path, kind)?;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| CliError::Io {
                path: PathBuf::from("."),
                source,
            })?
            .join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                if !is_macos_var_alias(&current) {
                    return Err(CliError::PathTraversal {
                        kind,
                        path: current,
                    });
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CliError::Io {
                    path: current,
                    source,
                });
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn is_macos_var_alias(path: &Path) -> bool {
    path == Path::new("/var")
        && std::fs::canonicalize(path).is_ok_and(|target| target == Path::new("/private/var"))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_var_alias(_path: &Path) -> bool {
    false
}

/// Tagged SHA-256 digest of exact root bytes.
pub fn root_fingerprint(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// Normalize a tagged or bare SHA-256 root fingerprint.
pub fn normalize_root_fingerprint(value: &str) -> Result<String, CliError> {
    let value = value.trim();
    let tagged = if value.contains(':') {
        value.to_owned()
    } else {
        format!("sha256:{value}")
    };
    let Some(hex_value) = tagged.strip_prefix("sha256:") else {
        return Err(CliError::InvalidFingerprint(value.to_owned()));
    };
    if hex_value.len() != 64
        || !hex_value.bytes().all(|byte| byte.is_ascii_hexdigit())
        || hex_value.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return Err(CliError::InvalidFingerprint(value.to_owned()));
    }
    Ok(tagged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_root_rejects_a_fingerprint_not_bound_to_exact_bytes() {
        let err = PinnedRoot::from_bytes(b"root-v1", &format!("sha256:{}", "00".repeat(32)))
            .expect_err("mismatched root fingerprint was accepted");
        assert!(matches!(err, CliError::FingerprintMismatch { .. }));
    }

    #[test]
    fn source_ids_and_urls_reject_path_and_credential_shapes() {
        for invalid in ["", "../station", "Station", "source/id"] {
            assert!(validate_source_id(invalid).is_err(), "accepted {invalid:?}");
        }
        for invalid in [
            "http://station.example/",
            "https://user:secret@station.example/",
            "https://station.example/?token=secret",
            "https://station.example/../private",
        ] {
            assert!(validate_base_url(invalid).is_err(), "accepted {invalid:?}");
        }
        assert_eq!(
            validate_base_url("https://station.example:443/v1").unwrap(),
            "https://station.example/v1/"
        );
    }
}
