//! Repository scanning and append-only validation.

use super::admit::replay_scan;
use super::generate::{event_target_path, publication_target_path};
use super::{V2ValidationConfig, invalid, protocol_error};
use crate::ToolError;
use astrid_station_protocol::{
    CuratorPolicy, DetachedAuthorization, Digest, EventEnvelopeV2, IncidentEvidence,
    PublicationRecord, PublicationRecordV2, RecoveryPolicy, RecoveryPolicyActivation,
    ReviewReceipt, V2TrustStore,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path};

#[derive(Clone, Debug)]
pub(super) struct InputFile {
    pub(super) path: String,
    pub(super) bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub(super) struct V2Scan {
    pub(super) files: BTreeMap<String, InputFile>,
    pub(super) events: Vec<(String, Vec<u8>, EventEnvelopeV2)>,
    pub(super) policies: BTreeMap<Digest, (String, Vec<u8>, CuratorPolicy)>,
    pub(super) receipts: BTreeMap<Digest, (String, Vec<u8>, ReviewReceipt)>,
    pub(super) publications: Vec<PublicationRecordV2>,
    pub(super) recovery_policies: BTreeMap<Digest, (String, Vec<u8>, RecoveryPolicy)>,
    pub(super) recovery_activations: BTreeMap<Digest, (String, Vec<u8>, RecoveryPolicyActivation)>,
    pub(super) incidents: BTreeMap<Digest, (String, Vec<u8>, IncidentEvidence)>,
    pub(super) current_recovery_activation: Option<Digest>,
}

impl V2Scan {
    fn new(files: BTreeMap<String, InputFile>) -> Self {
        Self {
            files,
            events: Vec::new(),
            policies: BTreeMap::new(),
            receipts: BTreeMap::new(),
            publications: Vec::new(),
            recovery_policies: BTreeMap::new(),
            recovery_activations: BTreeMap::new(),
            incidents: BTreeMap::new(),
            current_recovery_activation: None,
        }
    }
}

/// Result of validating a v2 repository.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct V2ValidationReport {
    /// Whether all immutable objects and the authenticated event chain pass.
    pub accepted: bool,
    /// Number of v2 event envelopes replayed.
    pub event_count: usize,
    /// Number of historical curator policies loaded.
    pub policy_count: usize,
    /// Number of review receipts loaded.
    pub receipt_count: usize,
    /// Number of publication records available to admission checks.
    pub publication_count: usize,
    /// Number of recovery policies loaded.
    pub recovery_policy_count: usize,
    /// Number of recovery policy activations loaded.
    pub recovery_activation_count: usize,
    /// Number of recovery incident evidence objects loaded.
    pub recovery_incident_count: usize,
    /// Structured failures, empty when `accepted` is true.
    pub diagnostics: Vec<String>,
}

/// Validate one repository containing event-v2 objects and replay its chain.
pub fn validate_v2_repository(
    repository: &Path,
    config: &V2ValidationConfig,
) -> Result<V2ValidationReport, ToolError> {
    let scan = scan_repository(repository, config)?;
    let trust = build_trust_store(&scan)?;
    let verifier = config.verifier.as_deref();
    let mut diagnostics = Vec::new();
    if !scan.events.is_empty() && verifier.is_none() {
        diagnostics.push(
            "AUTH_VERIFIER_REQUIRED: EventV2Verifier is required for authoritative replay"
                .to_owned(),
        );
    } else if let Err(error) = replay_scan(&scan, config, verifier, &trust) {
        diagnostics.push(error.to_string());
    }
    let accepted = diagnostics.is_empty();
    Ok(V2ValidationReport {
        accepted,
        event_count: scan.events.len(),
        policy_count: scan.policies.len(),
        receipt_count: scan.receipts.len(),
        publication_count: scan.publications.len(),
        recovery_policy_count: scan.recovery_policies.len(),
        recovery_activation_count: scan.recovery_activations.len(),
        recovery_incident_count: scan.incidents.len(),
        diagnostics,
    })
}

/// Validate append-only history and replay a candidate repository.
pub fn validate_v2_trees(
    base: &Path,
    candidate: &Path,
    config: &V2ValidationConfig,
) -> Result<V2ValidationReport, ToolError> {
    let base_scan = scan_repository(base, config)?;
    let candidate_scan = scan_repository(candidate, config)?;
    let mut diagnostics = Vec::new();
    for (path, base_file) in &base_scan.files {
        if let Some(candidate_file) = candidate_scan.files.get(path)
            && base_file.bytes != candidate_file.bytes
            && is_immutable_v2_path(path)
        {
            diagnostics.push(format!(
                "APPEND_ONLY_EDIT: immutable v2 target `{path}` changed"
            ));
        } else if !candidate_scan.files.contains_key(path) && is_immutable_v2_path(path) {
            diagnostics.push(format!(
                "APPEND_ONLY_DELETE: immutable v2 target `{path}` was removed"
            ));
        }
    }
    let trust = build_trust_store(&candidate_scan)?;
    if !candidate_scan.events.is_empty() && config.verifier.is_none() {
        diagnostics.push(
            "AUTH_VERIFIER_REQUIRED: EventV2Verifier is required for authoritative replay"
                .to_owned(),
        );
    } else if let Err(error) =
        replay_scan(&candidate_scan, config, config.verifier.as_deref(), &trust)
    {
        diagnostics.push(error.to_string());
    }
    Ok(V2ValidationReport {
        accepted: diagnostics.is_empty(),
        event_count: candidate_scan.events.len(),
        policy_count: candidate_scan.policies.len(),
        receipt_count: candidate_scan.receipts.len(),
        publication_count: candidate_scan.publications.len(),
        recovery_policy_count: candidate_scan.recovery_policies.len(),
        recovery_activation_count: candidate_scan.recovery_activations.len(),
        recovery_incident_count: candidate_scan.incidents.len(),
        diagnostics,
    })
}

pub(super) fn scan_repository(
    root: &Path,
    config: &V2ValidationConfig,
) -> Result<V2Scan, ToolError> {
    let files = scan_tree(root, config.max_file_bytes)?;
    let mut scan = V2Scan::new(files);
    for file in scan.files.values() {
        reject_alias_path(&file.path)?;
        if is_event_path(&file.path) {
            let envelope = match serde_json::from_slice::<EventEnvelopeV2>(&file.bytes) {
                Ok(envelope) => envelope,
                Err(error) => {
                    // Explicitly reject legacy EventEnvelope input rather than
                    // allowing digest-only v1 review evidence to become v2
                    // authority.
                    if serde_json::from_slice::<astrid_station_protocol::EventEnvelope>(&file.bytes)
                        .is_ok()
                    {
                        return Err(invalid(
                            &file.path,
                            "legacy EventEnvelope v1 is non-authoritative; submit EventEnvelopeV2 with cryptographic proofs",
                        ));
                    }
                    return Err(invalid(
                        &file.path,
                        format!("event target is not a valid EventEnvelopeV2: {error}"),
                    ));
                }
            };
            envelope
                .verify_digest()
                .map_err(|error| protocol_error(&file.path, error))?;
            if envelope.station() != &config.station_identity {
                return Err(invalid(
                    &file.path,
                    "event envelope station identity does not match the configured trust root",
                ));
            }
            let expected = event_target_path(&envelope);
            if file.path != expected {
                return Err(invalid(
                    &file.path,
                    format!("event target path must be `{expected}`"),
                ));
            }
            scan.events
                .push((file.path.clone(), file.bytes.clone(), envelope));
            continue;
        }
        if let Some(path_digest) = curator_policy_digest_from_path(&file.path) {
            let policy = serde_json::from_slice::<CuratorPolicy>(&file.bytes).map_err(|error| {
                invalid(
                    &file.path,
                    format!("historical curator policy is invalid: {error}"),
                )
            })?;
            if policy.digest() != path_digest {
                return Err(invalid(
                    &file.path,
                    "historical curator policy bytes do not match the content-addressed path",
                ));
            }
            if scan
                .policies
                .insert(path_digest, (file.path.clone(), file.bytes.clone(), policy))
                .is_some()
            {
                return Err(invalid(
                    &file.path,
                    "duplicate historical curator policy digest",
                ));
            }
            continue;
        }
        if let Some(path_digest) = receipt_digest_from_path(&file.path) {
            let receipt =
                serde_json::from_slice::<ReviewReceipt>(&file.bytes).map_err(|error| {
                    invalid(&file.path, format!("review receipt is invalid: {error}"))
                })?;
            scan.receipts.insert(
                path_digest,
                (file.path.clone(), file.bytes.clone(), receipt),
            );
            continue;
        }
        if let Some(path_digest) = recovery_policy_digest_from_path(&file.path) {
            let policy =
                serde_json::from_slice::<RecoveryPolicy>(&file.bytes).map_err(|error| {
                    invalid(&file.path, format!("recovery policy is invalid: {error}"))
                })?;
            if policy.digest() != path_digest {
                return Err(invalid(
                    &file.path,
                    "recovery policy bytes do not match the content-addressed path",
                ));
            }
            if scan
                .recovery_policies
                .insert(path_digest, (file.path.clone(), file.bytes.clone(), policy))
                .is_some()
            {
                return Err(invalid(&file.path, "duplicate recovery policy digest"));
            }
            continue;
        }
        if let Some(path_digest) = recovery_activation_digest_from_path(&file.path) {
            let activation = serde_json::from_slice::<RecoveryPolicyActivation>(&file.bytes)
                .map_err(|error| {
                    invalid(
                        &file.path,
                        format!("recovery activation is invalid: {error}"),
                    )
                })?;
            if activation.digest() != path_digest {
                return Err(invalid(
                    &file.path,
                    "recovery activation bytes do not match the content-addressed path",
                ));
            }
            if scan
                .recovery_activations
                .insert(
                    path_digest,
                    (file.path.clone(), file.bytes.clone(), activation),
                )
                .is_some()
            {
                return Err(invalid(&file.path, "duplicate recovery activation digest"));
            }
            continue;
        }
        if let Some(path_digest) = incident_digest_from_path(&file.path) {
            let evidence =
                serde_json::from_slice::<IncidentEvidence>(&file.bytes).map_err(|error| {
                    invalid(&file.path, format!("recovery incident is invalid: {error}"))
                })?;
            if evidence.station_id() != &config.station_identity.station_id {
                return Err(invalid(
                    &file.path,
                    "recovery incident belongs to another Station",
                ));
            }
            if evidence.digest() != path_digest {
                return Err(invalid(
                    &file.path,
                    "recovery incident bytes do not match the content-addressed path",
                ));
            }
            if scan
                .incidents
                .insert(
                    path_digest,
                    (file.path.clone(), file.bytes.clone(), evidence),
                )
                .is_some()
            {
                return Err(invalid(&file.path, "duplicate recovery incident digest"));
            }
            continue;
        }
        if file.path == "keys/recovery-policies/current.json" {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Pointer {
                activation_digest: Digest,
            }
            let pointer = serde_json::from_slice::<Pointer>(&file.bytes).map_err(|error| {
                invalid(
                    &file.path,
                    format!("recovery activation pointer is invalid: {error}"),
                )
            })?;
            if pointer.activation_digest.algorithm()
                != astrid_station_protocol::DigestAlgorithm::Blake3
            {
                return Err(invalid(
                    &file.path,
                    "recovery activation pointer must use BLAKE3",
                ));
            }
            scan.current_recovery_activation = Some(pointer.activation_digest);
            continue;
        }
        if is_publication_path(&file.path) {
            let publication = match serde_json::from_slice::<PublicationRecordV2>(&file.bytes) {
                Ok(publication) => publication,
                Err(error) => {
                    if serde_json::from_slice::<PublicationRecord>(&file.bytes).is_ok() {
                        return Err(invalid(
                            &file.path,
                            "v1 publication cannot be admitted by the v2 authority scanner",
                        ));
                    }
                    return Err(invalid(
                        &file.path,
                        format!("publication target is not a sealed PublicationRecordV2: {error}"),
                    ));
                }
            };
            let key = publication.key();
            if key.station_id != config.station_identity.station_id {
                return Err(invalid(
                    &file.path,
                    "publication record belongs to another Station",
                ));
            }
            let expected = publication_target_path(&publication);
            if file.path != expected {
                return Err(invalid(
                    &file.path,
                    format!("publication target path must be `{expected}`"),
                ));
            }
            if scan
                .publications
                .iter()
                .any(|existing| existing.publication_digest() == publication.publication_digest())
            {
                return Err(invalid(
                    &file.path,
                    "publication digest is represented by more than one repository path",
                ));
            }
            if scan
                .publications
                .iter()
                .any(|existing| existing.key() == key)
            {
                return Err(invalid(
                    &file.path,
                    "publication identity is represented by more than one repository path",
                ));
            }
            scan.publications.push(publication);
        }
    }
    Ok(scan)
}

pub(super) fn build_trust_store(scan: &V2Scan) -> Result<V2TrustStore, ToolError> {
    let mut trust = V2TrustStore::new();
    for (_, _, policy) in scan.policies.values() {
        trust
            .insert_curator_policy(policy.clone())
            .map_err(|error| protocol_error("curator-policy", error))?;
    }
    for publication in &scan.publications {
        trust
            .insert_publication(publication.clone())
            .map_err(|error| protocol_error("publication", error))?;
    }
    for (_, _, policy) in scan.recovery_policies.values() {
        trust
            .insert_recovery_policy(policy.clone())
            .map_err(|error| protocol_error("recovery-policy", error))?;
    }
    let mut activations = scan
        .recovery_activations
        .iter()
        .map(|(digest, (_, _, activation))| (activation.epoch(), digest, activation))
        .collect::<Vec<_>>();
    activations.sort_by_key(|(epoch, _, _)| *epoch);
    for (_, digest, activation) in activations {
        let inserted = trust
            .insert_recovery_policy_activation(activation.clone())
            .map_err(|error| protocol_error("recovery-policy-activation", error))?;
        if inserted != *digest {
            return Err(invalid(
                "recovery-policy-activation",
                "activation digest changed during trust materialization",
            ));
        }
    }
    if !scan.recovery_activations.is_empty() {
        let current = scan.current_recovery_activation.as_ref().ok_or_else(|| {
            invalid(
                "keys/recovery-policies/current.json",
                "recovery material requires the current activation pointer",
            )
        })?;
        let latest = scan
            .recovery_activations
            .values()
            .max_by_key(|(_, _, activation)| activation.epoch())
            .map(|(_, _, activation)| activation.digest())
            .expect("non-empty recovery activation set has a latest activation");
        if *current != latest {
            return Err(invalid(
                "keys/recovery-policies/current.json",
                "current recovery activation pointer does not name the latest activation",
            ));
        }
    } else if scan.current_recovery_activation.is_some() || !scan.recovery_policies.is_empty() {
        return Err(invalid(
            "keys/recovery-policies/current.json",
            "recovery policy material is incomplete without an activation chain",
        ));
    }
    for (_, _, evidence) in scan.incidents.values() {
        trust
            .insert_incident_evidence(evidence.clone())
            .map_err(|error| protocol_error("recovery-incident", error))?;
    }
    // A receipt digest includes the full derived review subject, so resolve it
    // against each event body before inserting it into the authenticated store.
    for (_, _, envelope) in &scan.events {
        for authorization in envelope.authorizations() {
            let DetachedAuthorization::CuratorReview(review) = authorization else {
                continue;
            };
            let Some((_, _, receipt)) = scan.receipts.get(review.review_receipt_digest()) else {
                continue;
            };
            let digest = receipt
                .digest_for(envelope.body())
                .map_err(|error| protocol_error("review-receipt", error))?;
            if digest != *review.review_receipt_digest() {
                return Err(invalid(
                    "review-receipt",
                    "review receipt digest does not match its content-addressed target",
                ));
            }
            trust
                .insert_review_receipt(receipt.clone(), envelope.body())
                .map_err(|error| protocol_error("review-receipt", error))?;
        }
    }
    Ok(trust)
}

fn is_immutable_v2_path(path: &str) -> bool {
    is_event_path(path)
        || curator_policy_digest_from_path(path).is_some()
        || receipt_digest_from_path(path).is_some()
        || recovery_policy_digest_from_path(path).is_some()
        || recovery_activation_digest_from_path(path).is_some()
        || incident_digest_from_path(path).is_some()
        || is_publication_path(path)
}

fn is_event_path(path: &str) -> bool {
    let parts = path.split('/').collect::<Vec<_>>();
    parts.len() == 2 && parts[0] == "events" && parts[1].ends_with(".json") && parts[1].len() > 5
}

fn curator_policy_digest_from_path(path: &str) -> Option<Digest> {
    let parts = path.split('/').collect::<Vec<_>>();
    if parts.len() != 3 || parts[0] != "keys" || parts[1] != "curator-policies" {
        return None;
    }
    parse_hex_digest(parts[2])
}

fn receipt_digest_from_path(path: &str) -> Option<Digest> {
    let parts = path.split('/').collect::<Vec<_>>();
    if parts.len() != 2 || parts[0] != "review-receipts" {
        return None;
    }
    parse_hex_digest(parts.last().copied().unwrap_or_default())
}

fn recovery_policy_digest_from_path(path: &str) -> Option<Digest> {
    digest_from_three_part_path(path, "recovery-policies")
}

fn recovery_activation_digest_from_path(path: &str) -> Option<Digest> {
    digest_from_three_part_path(path, "recovery-policy-activations")
}

fn digest_from_three_part_path(path: &str, leaf: &str) -> Option<Digest> {
    let parts = path.split('/').collect::<Vec<_>>();
    if parts.len() != 3 || parts[0] != "keys" || parts[1] != leaf {
        return None;
    }
    parse_hex_digest(parts[2])
}

fn incident_digest_from_path(path: &str) -> Option<Digest> {
    let parts = path.split('/').collect::<Vec<_>>();
    if parts.len() != 2 || parts[0] != "recovery-incidents" {
        return None;
    }
    parse_hex_digest(parts[1])
}

fn parse_hex_digest(value: &str) -> Option<Digest> {
    let hex = value.strip_suffix(".json")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    Digest::parse(&format!("blake3:{hex}")).ok()
}

fn is_publication_path(path: &str) -> bool {
    let parts = path.split('/').collect::<Vec<_>>();
    parts.len() == 4 && parts[0] == "records"
}

fn reject_alias_path(path: &str) -> Result<(), ToolError> {
    let lowercase = path.to_ascii_lowercase();
    if (lowercase.starts_with("keys/recovery-policies/")
        || lowercase.starts_with("keys/recovery-policy-activations/")
        || lowercase.starts_with("recovery-incidents/"))
        && lowercase != path
    {
        return Err(invalid(
            path,
            "non-canonical Station target path; recovery targets require lowercase canonical spelling",
        ));
    }
    let alias_root = lowercase.starts_with("recovery-policies/")
        || lowercase.starts_with("recovery-policy-activations/")
        || lowercase.starts_with("incidents/")
        || lowercase.starts_with("keys/recovery-incidents/");
    if alias_root {
        return Err(invalid(
            path,
            "non-canonical Station target path; use keys/recovery-policies/, keys/recovery-policy-activations/, or recovery-incidents/",
        ));
    }
    let parts = path.split('/').collect::<Vec<_>>();
    let publication_root_alias = parts.len() >= 2
        && parts.first().is_some_and(|root| {
            matches!(
                root.to_ascii_lowercase().as_str(),
                "records" | "releases" | "release-records" | "packages"
            )
        })
        && !(parts.first() == Some(&"records") && parts.len() == 4);
    let reserved_alias = (parts.first() == Some(&"receipts") && parts.len() == 2)
        || (parts.first() == Some(&"reviews") && parts.len() == 2)
        || (parts.first() == Some(&"keys")
            && parts.get(1) == Some(&"review-receipts")
            && parts.len() == 3)
        || publication_root_alias
        || (parts.len() == 4
            && matches!(
                parts.first().copied(),
                Some("releases" | "release-records" | "packages")
            ));
    let malformed_canonical = (parts.first() == Some(&"events") && parts.len() == 2)
        || (parts.first() == Some(&"review-receipts") && parts.len() == 2)
        || (parts.first() == Some(&"keys")
            && parts.get(1) == Some(&"curator-policies")
            && parts.len() == 3)
        || (parts.first() == Some(&"keys")
            && matches!(
                parts.get(1).copied(),
                Some("recovery-policies" | "recovery-policy-activations")
            )
            && parts.len() == 3)
        || (parts.first() == Some(&"recovery-incidents") && parts.len() == 2);
    if reserved_alias || malformed_canonical {
        let canonical = if parts.first() == Some(&"keys") {
            "keys/curator-policies/<blake3-hex>.json"
        } else if parts.first() == Some(&"review-receipts") {
            "review-receipts/<blake3-hex>.json"
        } else {
            "records/<namespace>/<name>/<version>.json"
        };
        if curator_policy_digest_from_path(path).is_none()
            && receipt_digest_from_path(path).is_none()
            && !is_event_path(path)
            && !is_publication_path(path)
            && path != "keys/curator-policies/current.json"
            && path != "keys/recovery-policies/current.json"
            && recovery_policy_digest_from_path(path).is_none()
            && recovery_activation_digest_from_path(path).is_none()
            && incident_digest_from_path(path).is_none()
        {
            return Err(invalid(
                path,
                format!("non-canonical Station target path; use `{canonical}`"),
            ));
        }
    }
    Ok(())
}

fn scan_tree(root: &Path, max_file_bytes: u64) -> Result<BTreeMap<String, InputFile>, ToolError> {
    let metadata = fs::symlink_metadata(root)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid(
            root.display().to_string(),
            "repository root must be a directory",
        ));
    }
    let mut files = BTreeMap::new();
    scan_dir(root, root, max_file_bytes, &mut files)?;
    Ok(files)
}

fn scan_dir(
    root: &Path,
    directory: &Path,
    max_file_bytes: u64,
    files: &mut BTreeMap<String, InputFile>,
) -> Result<(), ToolError> {
    let mut entries = fs::read_dir(directory)?.collect::<Result<Vec<_>, std::io::Error>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .map_err(|_| invalid(path.display().to_string(), "path escaped repository root"))?;
        validate_relative(relative)?;
        if relative.components().next().is_some_and(|component| {
            matches!(component, Component::Normal(value) if value == std::ffi::OsStr::new(".git"))
        }) {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(invalid(
                relative.display().to_string(),
                "symlinks are not allowed",
            ));
        }
        if metadata.is_dir() {
            scan_dir(root, &path, max_file_bytes, files)?;
            continue;
        }
        if !metadata.is_file() {
            return Err(invalid(
                relative.display().to_string(),
                "special files are not allowed",
            ));
        }
        if metadata.len() > max_file_bytes {
            return Err(invalid(
                relative.display().to_string(),
                format!("file exceeds the {max_file_bytes} byte limit"),
            ));
        }
        let path_string = relative
            .to_str()
            .ok_or_else(|| invalid(relative.display().to_string(), "non-UTF-8 path"))?
            .replace(std::path::MAIN_SEPARATOR, "/");
        files.insert(
            path_string.clone(),
            InputFile {
                path: path_string,
                bytes: fs::read(&path)?,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_relative(path: &Path) -> Result<(), ToolError> {
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::CurDir
                    | Component::ParentDir
                    | Component::RootDir
                    | Component::Prefix(_)
            )
        })
    {
        return Err(invalid(
            path.display().to_string(),
            "path traversal is not allowed",
        ));
    }
    Ok(())
}
