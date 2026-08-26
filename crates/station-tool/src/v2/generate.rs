//! Immutable TUF target generation.

use super::admit::replay_scan;
use super::scan::{build_trust_store, scan_repository, validate_relative};
use super::{V2ValidationConfig, invalid};
use crate::ToolError;
use astrid_station_protocol::{
    CuratorPolicy, Digest, EventBodyV2, EventEnvelopeV2, IncidentEvidence, PublicationKey,
    PublicationRecordV2, RecoveryPolicy, RecoveryPolicyActivation, StationEvent, StationV2Ledger,
    derive_lifecycle,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use tempfile::Builder;

const IDENTITY_SHARD_SCHEMA: &str = "astrid.station.identity-shard.v1";

pub fn event_target_path(envelope: &EventEnvelopeV2) -> String {
    format!(
        "events/{:020}-{}.json",
        envelope.sequence(),
        envelope.event_digest().hex()
    )
}

/// Canonical publication target path for a sealed station-v2 record.
pub fn publication_target_path(publication: &PublicationRecordV2) -> String {
    let key = publication.key();
    format!(
        "records/{}/{}/{}.json",
        key.coordinate.namespace, key.coordinate.name, key.version
    )
}

/// Canonical immutable historical curator-policy target path.
pub fn curator_policy_target_path(policy: &CuratorPolicy) -> String {
    format!("keys/curator-policies/{}.json", policy.digest().hex())
}

/// Canonical content-addressed receipt target path.
pub fn review_receipt_target_path(receipt_digest: &Digest) -> Result<String, ToolError> {
    if receipt_digest.algorithm() != astrid_station_protocol::DigestAlgorithm::Blake3 {
        return Err(invalid(
            "review-receipt",
            "review receipt targets must use BLAKE3 digests",
        ));
    }
    Ok(format!("review-receipts/{}.json", receipt_digest.hex()))
}

/// Canonical immutable recovery-policy target path.
pub fn recovery_policy_target_path(policy: &RecoveryPolicy) -> String {
    format!("keys/recovery-policies/{}.json", policy.digest().hex())
}

/// Canonical immutable recovery-policy activation target path.
pub fn recovery_activation_target_path(activation: &RecoveryPolicyActivation) -> String {
    format!(
        "keys/recovery-policy-activations/{}.json",
        activation.digest().hex()
    )
}

/// Canonical immutable recovery-incident target path.
pub fn recovery_incident_target_path(evidence: &IncidentEvidence) -> String {
    format!("recovery-incidents/{}.json", evidence.digest().hex())
}

/// Result of deterministic v2 target generation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct V2GenerationReport {
    /// Atomically populated output tree.
    pub output: PathBuf,
    /// Digest of the generated target manifest.
    pub generation: String,
    /// Number of immutable TUF target inputs emitted.
    pub target_count: usize,
    /// Number of event targets emitted.
    pub event_count: usize,
    /// Number of historical curator-policy targets emitted.
    pub policy_count: usize,
    /// Number of review-receipt targets emitted.
    pub receipt_count: usize,
    /// Number of station-v2 publication targets emitted.
    pub publication_count: usize,
    /// Number of immutable recovery-policy targets emitted.
    pub recovery_policy_count: usize,
    /// Number of append-only recovery activation targets emitted.
    pub recovery_activation_count: usize,
    /// Number of recovery incident targets emitted.
    pub recovery_incident_count: usize,
    /// Event-v2 output is still unsigned until the TUF signer runs.
    pub deployment_ready: bool,
}

pub fn generate_v2_pages(
    repository: &Path,
    output: &Path,
    config: &V2ValidationConfig,
) -> Result<V2GenerationReport, ToolError> {
    let scan = scan_repository(repository, config)?;
    let trust = build_trust_store(&scan)?;
    let ledger = replay_scan(&scan, config, config.verifier.as_deref(), &trust)?;
    validate_publication_admissions(&scan.publications, &ledger)?;
    validate_output(output)?;
    if output.exists() {
        return Err(invalid(
            output.display().to_string(),
            "output directory already exists; generation requires a fresh destination",
        ));
    }
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = Builder::new()
        .prefix(".astrid-station-v2-")
        .tempdir_in(parent)?;
    let stage = temporary.path();
    let mut targets = BTreeMap::<String, TargetDigest>::new();
    let mut event_count = 0;
    let mut policy_count = 0;
    let mut receipt_count = 0;
    let mut publication_count = 0;
    let mut recovery_policy_count = 0;
    let mut recovery_activation_count = 0;
    let mut recovery_incident_count = 0;

    for (path, bytes, _) in &scan.events {
        emit_target(stage, &mut targets, path, bytes)?;
        event_count += 1;
    }
    for (digest, (path, bytes, policy)) in &scan.policies {
        let target = curator_policy_target_path(policy);
        if path != &target {
            return Err(invalid(
                path,
                format!("historical curator policy target must be `{target}`"),
            ));
        }
        emit_target(stage, &mut targets, &target, bytes)?;
        let _ = digest;
        policy_count += 1;
    }
    for (digest, (path, bytes, receipt)) in &scan.receipts {
        // Lookup aliases are accepted only as input. Every generated tree
        // publishes one canonical receipt target.
        let canonical = review_receipt_target_path(digest)?;
        let target = canonical;
        let _source_path = path;
        let _ = receipt;
        emit_target(stage, &mut targets, &target, bytes)?;
        receipt_count += 1;
    }
    for publication in &scan.publications {
        let target = publication_target_path(publication);
        let Some(file) = scan.files.get(&target) else {
            return Err(invalid(
                &target,
                "canonical station-v2 publication target is missing",
            ));
        };
        emit_target(stage, &mut targets, &target, &file.bytes)?;
        publication_count += 1;
    }
    emit_identity_shards(stage, &mut targets, &scan.publications, &ledger)?;
    for (path, bytes, policy) in scan.recovery_policies.values() {
        let target = recovery_policy_target_path(policy);
        if path != &target {
            return Err(invalid(
                path,
                format!("recovery policy target must be `{target}`"),
            ));
        }
        emit_target(stage, &mut targets, &target, bytes)?;
        recovery_policy_count += 1;
    }
    for (path, bytes, activation) in scan.recovery_activations.values() {
        let target = recovery_activation_target_path(activation);
        if path != &target {
            return Err(invalid(
                path,
                format!("recovery activation target must be `{target}`"),
            ));
        }
        emit_target(stage, &mut targets, &target, bytes)?;
        recovery_activation_count += 1;
    }
    for (path, bytes, evidence) in scan.incidents.values() {
        let target = recovery_incident_target_path(evidence);
        if path != &target {
            return Err(invalid(
                path,
                format!("recovery incident target must be `{target}`"),
            ));
        }
        emit_target(stage, &mut targets, &target, bytes)?;
        recovery_incident_count += 1;
    }
    // Preserve the optional current curator-policy pointer as a separate
    // target. It never substitutes for the immutable historical objects.
    for (path, file) in &scan.files {
        if path == "keys/curator-policies/current.json"
            || path == "keys/recovery-policies/current.json"
        {
            emit_target(stage, &mut targets, path, &file.bytes)?;
        }
    }

    let targets_value =
        serde_json::to_value(&targets).map_err(|error| invalid("targets", error))?;
    let targets_input = serde_json::json!({
        "schema": "astrid.station.tuf-targets-input.v1",
        "input_only": true,
        "signed": false,
        "consistent_snapshot": true,
        "targets": targets_value,
    });
    let targets_bytes = canonical_json_bytes(&targets_input)?;
    write_staged(stage, "_tuf-input/targets.json", &targets_bytes)?;
    let snapshot_without_digest = serde_json::json!({
        "schema": "astrid.station.snapshot.v1",
        "input_only": true,
        "signed": false,
        "station_id": config.station_identity.station_id,
        "targets": targets_input["targets"].clone(),
    });
    let generation = digest_bytes(&canonical_json_bytes(&snapshot_without_digest)?);
    let snapshot = serde_json::json!({
        "schema": "astrid.station.snapshot.v1",
        "input_only": true,
        "signed": false,
        "station_id": config.station_identity.station_id,
        "generation": generation,
        "targets": snapshot_without_digest["targets"].clone(),
    });
    write_staged(
        stage,
        "_tuf-input/snapshot.json",
        &canonical_json_bytes(&snapshot)?,
    )?;
    fs::rename(stage, output)?;
    Ok(V2GenerationReport {
        output: output.to_path_buf(),
        generation,
        target_count: targets.len(),
        event_count,
        policy_count,
        receipt_count,
        publication_count,
        recovery_policy_count,
        recovery_activation_count,
        recovery_incident_count,
        deployment_ready: false,
    })
}

fn validate_publication_admissions(
    publications: &[PublicationRecordV2],
    ledger: &StationV2Ledger,
) -> Result<(), ToolError> {
    let mut admitted = BTreeMap::<PublicationKey, Digest>::new();
    for envelope in ledger.envelopes() {
        match envelope.body() {
            EventBodyV2::AdmitPublication {
                publication,
                publication_digest,
            } => {
                insert_publication_admission(&mut admitted, publication, publication_digest)?;
            }
            EventBodyV2::Publication(event) if !admitted.contains_key(event.publication()) => {
                return Err(invalid(
                    event.publication().to_string(),
                    "publication event precedes its authenticated admission event",
                ));
            }
            _ => {}
        }
    }
    for publication in publications {
        let key = publication.key();
        let Some(admitted_digest) = admitted.remove(&key) else {
            return Err(invalid(
                key.to_string(),
                "publication record has no authenticated admission event",
            ));
        };
        if &admitted_digest != publication.publication_digest() {
            return Err(invalid(
                key.to_string(),
                "publication admission digest does not match the immutable record",
            ));
        }
    }
    if let Some((publication, _)) = admitted.first_key_value() {
        return Err(invalid(
            publication.to_string(),
            "authenticated admission has no immutable publication record",
        ));
    }
    Ok(())
}

fn insert_publication_admission(
    admitted: &mut BTreeMap<PublicationKey, Digest>,
    publication: &PublicationKey,
    publication_digest: &Digest,
) -> Result<(), ToolError> {
    if admitted
        .insert(publication.clone(), publication_digest.clone())
        .is_some()
    {
        return Err(invalid(
            publication.to_string(),
            "publication has more than one authenticated admission event",
        ));
    }
    Ok(())
}

fn emit_identity_shards(
    stage: &Path,
    targets: &mut BTreeMap<String, TargetDigest>,
    publications: &[PublicationRecordV2],
    ledger: &StationV2Ledger,
) -> Result<(), ToolError> {
    let mut entries = (0..crate::IDENTITY_SHARD_COUNT)
        .map(|shard| (shard, Vec::<Value>::new()))
        .collect::<BTreeMap<_, _>>();
    for publication in publications {
        let key = publication.key();
        let identity = format!("{}@{}", key.coordinate, key.version);
        let shard = usize::from(blake3::hash(identity.as_bytes()).as_bytes()[0]);
        let mut artifact_locations = publication
            .artifact()
            .locations
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        for envelope in ledger.envelopes() {
            if let EventBodyV2::Publication(StationEvent::AddMirror {
                publication,
                mirror,
                ..
            }) = envelope.body()
                && publication == &key
            {
                artifact_locations.insert(mirror.clone());
            }
        }
        let entry = serde_json::json!({
            "identity": identity,
            "namespace": key.coordinate.namespace.as_str(),
            "name": key.coordinate.name.as_str(),
            "version": key.version.to_string(),
            "release_digest": publication.publication_digest().to_string(),
            "object": publication_target_path(publication),
            "status": lifecycle_status(ledger, &key)?,
            "authoritative": true,
            "artifact_locations": artifact_locations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        });
        entries
            .get_mut(&shard)
            .ok_or_else(|| invalid("identity-shard", "derived shard is outside the fixed set"))?
            .push(entry);
    }
    for shard_entries in entries.values_mut() {
        shard_entries
            .sort_by(|left, right| left["identity"].as_str().cmp(&right["identity"].as_str()));
    }
    for (shard, shard_entries) in entries {
        let path = format!("shards/{shard:02x}.json");
        let bytes = canonical_json_bytes(&serde_json::json!({
            "schema": IDENTITY_SHARD_SCHEMA,
            "shard": format!("{shard:02x}"),
            "entries": shard_entries,
        }))?;
        emit_target(stage, targets, &path, &bytes)?;
    }
    Ok(())
}

fn lifecycle_status(
    ledger: &StationV2Ledger,
    key: &PublicationKey,
) -> Result<&'static str, ToolError> {
    let events = ledger
        .envelopes()
        .iter()
        .filter_map(|envelope| match envelope.body() {
            EventBodyV2::Publication(event) if event.publication() == key => Some(event.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let state = derive_lifecycle(&events).map_err(|error| invalid(key.to_string(), error))?;
    if state.is_revoked() {
        Ok("revoked")
    } else if state.is_tombstoned() {
        Ok("tombstoned")
    } else if state.is_yanked() {
        Ok("yanked")
    } else if state.is_deprecated() {
        Ok("deprecated")
    } else {
        Ok("active")
    }
}

/// Alias for [`generate_v2_pages`].
pub fn generate_v2(
    repository: &Path,
    output: &Path,
    config: &V2ValidationConfig,
) -> Result<V2GenerationReport, ToolError> {
    generate_v2_pages(repository, output, config)
}

fn emit_target(
    stage: &Path,
    targets: &mut BTreeMap<String, TargetDigest>,
    target: &str,
    bytes: &[u8],
) -> Result<(), ToolError> {
    let output = format!("v1/{target}");
    write_staged(stage, &output, bytes)?;
    let metadata = TargetDigest {
        digest: format!("blake3:{}", digest_bytes(bytes)),
        size: bytes.len() as u64,
    };
    if targets.insert(target.to_owned(), metadata).is_some() {
        return Err(invalid(target, "duplicate TUF target path"));
    }
    Ok(())
}

fn write_staged(stage: &Path, relative: &str, bytes: &[u8]) -> Result<(), ToolError> {
    let relative_path = Path::new(relative);
    validate_relative(relative_path)?;
    let destination = stage.join(relative_path);
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(destination, bytes)?;
    Ok(())
}

fn validate_output(output: &Path) -> Result<(), ToolError> {
    if output.as_os_str().is_empty()
        || output.components().any(|component| {
            matches!(
                component,
                Component::CurDir | Component::ParentDir | Component::Prefix(_)
            )
        })
    {
        return Err(invalid(output.display().to_string(), "unsafe output path"));
    }
    if let Ok(metadata) = fs::symlink_metadata(output)
        && metadata.file_type().is_symlink()
    {
        return Err(invalid(
            output.display().to_string(),
            "output path may not be a symlink",
        ));
    }
    Ok(())
}

fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, ToolError> {
    serde_json::to_vec(value).map_err(|error| invalid("json", error))
}

fn digest_bytes(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TargetDigest {
    digest: String,
    size: u64,
}
