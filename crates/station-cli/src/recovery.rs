//! Offline Station namespace-recovery ceremony tooling.
//!
//! This module deliberately separates proposal construction from authority:
//! `prepare` emits a non-authority projection and canonical statement bytes,
//! while `assemble` accepts detached signatures and asks the production v2
//! repository validator to admit the resulting event before writing its
//! canonical target.

use crate::{CliError, MAX_EVENT_BYTES, MAX_EVENT_FILES};
use astrid_station_protocol::{
    ActorId, ActorSignature, AuthorizationRole, AuthorizationStatement, CuratorReview,
    DetachedAuthorization, Digest, DigestAlgorithm, Ed25519EventV2Verifier, EventBodyV2,
    EventEnvelopeV2, IncidentEvidence, KeyPolicy, Namespace, StationId, StationIdentity,
    TrustRootFingerprint,
};
use astrid_station_tool::v2::{V2ValidationConfig, event_target_path, validate_v2_repository};
use clap::{Args, Subcommand};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod recovery_tests;

const CEREMONY_SCHEMA: &str = "astrid.station.recovery-ceremony.v1";
const MAX_JSON_BYTES: u64 = 1024 * 1024;
const MAX_AUTHORIZATIONS: usize = 128;

#[cfg(test)]
static PARENT_SYNC_CALLS: AtomicUsize = AtomicUsize::new(0);

/// Explicit offline recovery command.
#[derive(Clone, Debug, Subcommand)]
pub enum RecoveryCommand {
    /// Derive a recovery proposal and authorization statements for external signing.
    Prepare(PrepareArgs),
    /// Assemble detached authorizations and atomically append the event.
    Assemble(AssembleArgs),
}

/// Inputs for `recovery prepare`.
#[derive(Clone, Debug, Args)]
pub struct PrepareArgs {
    /// Canonical Station repository containing the frozen history and trust targets.
    #[arg(long)]
    pub repository: PathBuf,
    /// Strict recovery request JSON.
    #[arg(long)]
    pub request: PathBuf,
    /// Proposal JSON output path.
    #[arg(long)]
    pub output: PathBuf,
    /// Station identifier.
    #[arg(long, default_value = "astrid")]
    pub station_id: String,
    /// Exact tagged trust-root fingerprint.
    #[arg(long)]
    pub trust_root: String,
}

/// Inputs for `recovery assemble`.
#[derive(Clone, Debug, Args)]
pub struct AssembleArgs {
    /// Canonical Station repository to validate and update.
    #[arg(long)]
    pub repository: PathBuf,
    /// Proposal produced by `recovery prepare`.
    #[arg(long)]
    pub proposal: PathBuf,
    /// JSON array of externally produced detached authorizations.
    #[arg(long)]
    pub authorizations: PathBuf,
}

/// Strict request wire for a recovery ceremony.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRequest {
    namespace: Namespace,
    frozen_by_event: Digest,
    new_owner: ActorId,
    new_policy: KeyPolicy,
    recovery_policy_activation_digest: Digest,
    curator_policy_digest: Digest,
    incident_digest: Digest,
    proposer: ActorId,
    recorded_at: String,
    #[serde(default)]
    station_recovery: Vec<UnsignedActorAuthorization>,
    #[serde(default)]
    incoming_owner: Vec<UnsignedActorAuthorization>,
    #[serde(default)]
    curator_reviews: Vec<UnsignedCuratorReview>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsignedActorAuthorization {
    actor: ActorId,
    key_id: Digest,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsignedCuratorReview {
    reviewer: ActorId,
    key_id: Digest,
    review_receipt_digest: Digest,
    curator_policy_digest: Digest,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryActivationPointer {
    activation_digest: Digest,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CuratorPolicyPointer {
    digest: Digest,
}

/// Deterministic, non-authority proposal output. This DTO intentionally does
/// not serialize an event envelope or detached signature bytes. It describes
/// the immutable event projection and the exact signer bindings external
/// authorities must authorize.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryProposal {
    schema: String,
    station: StationIdentity,
    sequence: u64,
    recorded_at: String,
    actor: ActorId,
    prior_event_digest: Option<Digest>,
    body: EventBodyV2,
    statements: Vec<PreparedStatement>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedStatement {
    actor: ActorId,
    role: AuthorizationRole,
    key_id: Digest,
    review_receipt_digest: Option<Digest>,
    curator_policy_digest: Option<Digest>,
    statement: AuthorizationStatement,
    statement_digest: Digest,
    canonical_bytes_hex: String,
}

/// Execute one recovery command.
pub fn run(command: RecoveryCommand, json: bool) -> Result<std::process::ExitCode, CliError> {
    match command {
        RecoveryCommand::Prepare(args) => prepare(args, json),
        RecoveryCommand::Assemble(args) => assemble(args, json),
    }
}

fn prepare(args: PrepareArgs, json: bool) -> Result<std::process::ExitCode, CliError> {
    let repository = canonical_repository(&args.repository)?;
    let request: RecoveryRequest = read_json(&args.request, "recovery request")?;
    let identity = identity(&args.station_id, &args.trust_root)?;
    let validation = validate_repository(&repository, &identity)?;
    let events = load_events(&repository, &identity)?;
    if events.len() > MAX_EVENT_FILES {
        return Err(CliError::Bound {
            path: repository.join("events"),
            size: events.len() as u64,
            limit: MAX_EVENT_FILES as u64,
        });
    }
    let previous = events.last();
    let sequence = previous
        .map(|event| event.sequence().checked_add(1))
        .unwrap_or(Some(1))
        .ok_or_else(|| invalid("sequence", "event sequence overflow"))?;
    if !events
        .iter()
        .any(|event| event.event_digest() == &request.frozen_by_event)
    {
        return Err(invalid(
            "frozen_by_event",
            "freeze event is not present in the authenticated repository history",
        ));
    }
    check_current_pointers(&repository, &request)?;
    check_incident(&repository, &identity, &request)?;
    if request.station_recovery.len() > MAX_AUTHORIZATIONS
        || request.incoming_owner.len() > MAX_AUTHORIZATIONS
        || request.curator_reviews.len() > MAX_AUTHORIZATIONS
        || request.station_recovery.len()
            + request.incoming_owner.len()
            + request.curator_reviews.len()
            > MAX_AUTHORIZATIONS
    {
        return Err(invalid(
            "authorizations",
            "authorization count exceeds the bounded ceremony limit",
        ));
    }
    let mut authorizations = Vec::new();
    for entry in &request.station_recovery {
        authorizations.push(DetachedAuthorization::ActorSignature(ActorSignature::new(
            entry.actor.clone(),
            AuthorizationRole::StationRecovery,
            entry.key_id.clone(),
            [0; 64],
        )?));
    }
    for entry in &request.incoming_owner {
        authorizations.push(DetachedAuthorization::ActorSignature(ActorSignature::new(
            entry.actor.clone(),
            AuthorizationRole::IncomingOwner,
            entry.key_id.clone(),
            [0; 64],
        )?));
    }
    for entry in &request.curator_reviews {
        authorizations.push(DetachedAuthorization::CuratorReview(CuratorReview::new(
            entry.reviewer.clone(),
            entry.key_id.clone(),
            entry.review_receipt_digest.clone(),
            entry.curator_policy_digest.clone(),
            [0; 64],
        )));
    }
    authorizations.sort_by(compare_authorizations);
    let body = EventBodyV2::RecoverNamespace {
        namespace: request.namespace,
        frozen_by_event: request.frozen_by_event,
        new_owner: request.new_owner,
        new_policy: request.new_policy,
        recovery_policy_activation_digest: request.recovery_policy_activation_digest,
        curator_policy_digest: request.curator_policy_digest,
        incident_digest: request.incident_digest,
    };
    // A structurally sealed projection is used only to derive the exact
    // statement bytes. It is never serialized or treated as an event because
    // it contains no external signatures.
    let projection = EventEnvelopeV2::new(
        identity.clone(),
        sequence,
        request.recorded_at.clone(),
        request.proposer.clone(),
        previous.map(|event| event.event_digest().clone()),
        body.clone(),
        authorizations.clone(),
    )?;
    let statements = authorizations
        .iter()
        .map(|authorization| {
            let statement = projection.authorization_statement(authorization);
            PreparedStatement {
                actor: authorization.actor().clone(),
                role: authorization.role(),
                key_id: authorization_key(authorization).clone(),
                review_receipt_digest: match authorization {
                    DetachedAuthorization::CuratorReview(entry) => {
                        Some(entry.review_receipt_digest().clone())
                    }
                    DetachedAuthorization::ActorSignature(_) => None,
                },
                curator_policy_digest: match authorization {
                    DetachedAuthorization::CuratorReview(entry) => {
                        Some(entry.curator_policy_digest().clone())
                    }
                    DetachedAuthorization::ActorSignature(_) => None,
                },
                statement_digest: statement.digest(),
                canonical_bytes_hex: hex::encode(statement.canonical_bytes()),
                statement,
            }
        })
        .collect::<Vec<_>>();
    let proposal = RecoveryProposal {
        schema: CEREMONY_SCHEMA.to_owned(),
        station: identity,
        sequence,
        recorded_at: request.recorded_at,
        actor: request.proposer,
        prior_event_digest: previous.map(|event| event.event_digest().clone()),
        body,
        statements,
    };
    let bytes = serde_json::to_vec_pretty(&proposal).map_err(|error| CliError::Serialize {
        message: error.to_string(),
    })?;
    write_new_file(&args.output, &bytes)?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "schema": CEREMONY_SCHEMA,
                "sequence": proposal.sequence,
                "output": args.output,
                "authenticated_history_events": validation.event_count,
                "authorization_count": proposal.statements.len(),
                "authority": "none",
            })
        );
    } else {
        println!(
            "prepared non-authority recovery proposal sequence {} at {}",
            proposal.sequence,
            args.output.display()
        );
    }
    Ok(std::process::ExitCode::SUCCESS)
}

fn assemble(args: AssembleArgs, json: bool) -> Result<std::process::ExitCode, CliError> {
    assemble_with_hook(args, json, |_| Ok(()))
}

/// Assemble an event while holding the repository recovery lock.  The hook is
/// test-only in practice: it lets the regression suite mutate the live tree
/// in the copy/validate-to-append window and prove the final live revalidation
/// rejects that mutation before a canonical target is written.
fn assemble_with_hook<F>(
    args: AssembleArgs,
    json: bool,
    before_persist: F,
) -> Result<std::process::ExitCode, CliError>
where
    F: FnOnce(&Path) -> Result<(), CliError>,
{
    let repository = canonical_repository(&args.repository)?;
    let _repository_lock = acquire_repository_lock(&repository)?;
    let proposal: RecoveryProposal = read_json(&args.proposal, "recovery proposal")?;
    if proposal.schema != CEREMONY_SCHEMA {
        return Err(invalid("proposal", "unsupported recovery ceremony schema"));
    }
    let detached: Vec<DetachedAuthorization> = read_json(&args.authorizations, "authorizations")?;
    if detached.is_empty() || detached.len() > MAX_AUTHORIZATIONS {
        return Err(invalid(
            "authorizations",
            "detached authorization count is invalid",
        ));
    }
    let expected = proposal
        .statements
        .iter()
        .map(binding_authorization)
        .collect::<Result<Vec<_>, _>>()?;
    if detached.len() != expected.len() {
        return Err(invalid(
            "authorizations",
            "detached authorization count does not match the proposal",
        ));
    }
    let mut supplied = detached;
    supplied.sort_by(compare_authorizations);
    let mut expected = expected;
    expected.sort_by(compare_authorizations);
    if supplied
        .iter()
        .zip(expected.iter())
        .any(|(actual, expected)| !same_authorization_binding(actual, expected))
    {
        return Err(invalid(
            "authorizations",
            "detached authorization actor, role, key, or receipt binding differs from proposal",
        ));
    }
    let projection = EventEnvelopeV2::new(
        proposal.station.clone(),
        proposal.sequence,
        proposal.recorded_at.clone(),
        proposal.actor.clone(),
        proposal.prior_event_digest.clone(),
        proposal.body.clone(),
        expected.clone(),
    )?;
    for (prepared, authorization) in proposal.statements.iter().zip(projection.authorizations()) {
        let statement = projection.authorization_statement(authorization);
        if statement != prepared.statement
            || statement.digest() != prepared.statement_digest
            || hex::encode(statement.canonical_bytes()) != prepared.canonical_bytes_hex
        {
            return Err(invalid(
                "proposal",
                "derived authorization statement does not match the proposal projection",
            ));
        }
    }
    let envelope = EventEnvelopeV2::new(
        projection.station().clone(),
        projection.sequence(),
        projection.recorded_at().to_owned(),
        projection.actor().clone(),
        projection.prior_event_digest().cloned(),
        projection.body().clone(),
        supplied,
    )?;
    let identity = envelope.station().clone();
    let temp_parent = repository.parent().unwrap_or_else(|| Path::new("."));
    let temporary = tempfile::Builder::new()
        .prefix(".astrid-station-recovery-")
        .tempdir_in(temp_parent)
        .map_err(|source| CliError::Io {
            path: temp_parent.to_path_buf(),
            source,
        })?;
    copy_tree(&repository, temporary.path())?;
    // `event_target_path` already includes the canonical `events/` prefix.
    // Joining it directly to the staged repository root is essential: the
    // validator scans this exact path, so a second `events/` component would
    // leave the candidate outside the authenticated replay set.
    let candidate = temporary.path().join(event_target_path(&envelope));
    write_new_file(
        &candidate,
        &serde_json::to_vec_pretty(&envelope).map_err(|error| CliError::Serialize {
            message: error.to_string(),
        })?,
    )?;
    validate_repository(temporary.path(), &identity)?;
    // The source tree may have changed after the staged copy was validated.
    // Keep the append behind the repository lock and revalidate the live tree
    // immediately before the no-clobber write.
    before_persist(&repository)?;
    validate_repository(&repository, &identity)?;
    let destination = repository.join(event_target_path(&envelope));
    write_new_file(
        &destination,
        &serde_json::to_vec_pretty(&envelope).map_err(|error| CliError::Serialize {
            message: error.to_string(),
        })?,
    )?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "schema": CEREMONY_SCHEMA,
                "sequence": envelope.sequence(),
                "event_digest": envelope.event_digest(),
                "events_path": destination,
                "validated": true,
            })
        );
    } else {
        println!(
            "validated and appended recovery event sequence {} at {}",
            envelope.sequence(),
            destination.display()
        );
    }
    Ok(std::process::ExitCode::SUCCESS)
}

struct RepositoryRecoveryLock {
    file: File,
}

impl Drop for RepositoryRecoveryLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

fn repository_recovery_lock_path(repository: &Path) -> PathBuf {
    let digest = blake3::hash(repository.to_string_lossy().as_bytes()).to_hex();
    repository
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".astrid-station-recovery-{digest}.lock"))
}

fn acquire_repository_lock(repository: &Path) -> Result<RepositoryRecoveryLock, CliError> {
    let path = repository_recovery_lock_path(repository);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
    file.lock_exclusive()
        .map_err(|source| CliError::Io { path, source })?;
    Ok(RepositoryRecoveryLock { file })
}

fn identity(station_id: &str, trust_root: &str) -> Result<StationIdentity, CliError> {
    let station_id =
        StationId::new(station_id.to_owned()).map_err(|error| invalid("station-id", error))?;
    let trust_root =
        TrustRootFingerprint::parse(trust_root).map_err(|error| invalid("trust-root", error))?;
    Ok(StationIdentity::new(station_id, trust_root))
}

fn validate_repository(
    repository: &Path,
    identity: &StationIdentity,
) -> Result<astrid_station_tool::v2::V2ValidationReport, CliError> {
    let config =
        V2ValidationConfig::new(identity.clone()).with_verifier(Ed25519EventV2Verifier::new());
    let report = validate_v2_repository(repository, &config)?;
    if !report.accepted {
        return Err(invalid("repository", report.diagnostics.join("; ")));
    }
    Ok(report)
}

fn load_events(
    repository: &Path,
    identity: &StationIdentity,
) -> Result<Vec<EventEnvelopeV2>, CliError> {
    let events_dir = repository.join("events");
    let mut events = Vec::new();
    let entries = match fs::read_dir(&events_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(events),
        Err(source) => {
            return Err(CliError::Io {
                path: events_dir,
                source,
            });
        }
    };
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: events_dir.clone(),
            source,
        })?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(CliError::PathTraversal {
                kind: "events",
                path,
            });
        }
        let bytes = bounded_read(&path, MAX_EVENT_BYTES)?;
        let event: EventEnvelopeV2 =
            serde_json::from_slice(&bytes).map_err(|source| CliError::Json {
                path: path.clone(),
                message: source.to_string(),
            })?;
        if event.station() != identity {
            return Err(invalid(
                "events",
                "event station identity differs from requested station",
            ));
        }
        event.verify_digest()?;
        events.push(event);
    }
    events.sort_by_key(|event| event.sequence());
    Ok(events)
}

fn check_current_pointers(repository: &Path, request: &RecoveryRequest) -> Result<(), CliError> {
    let recovery_pointer = repository.join("keys/recovery-policies/current.json");
    let pointer: RecoveryActivationPointer =
        read_json(&recovery_pointer, "current recovery pointer")?;
    if pointer.activation_digest.algorithm() != DigestAlgorithm::Blake3
        || pointer.activation_digest != request.recovery_policy_activation_digest
    {
        return Err(invalid(
            "recovery_policy_activation_digest",
            "does not match current recovery activation pointer",
        ));
    }
    let curator_pointer = repository.join("keys/curator-policies/current.json");
    let pointer: CuratorPolicyPointer = read_json(&curator_pointer, "current curator pointer")?;
    if pointer.digest.algorithm() != DigestAlgorithm::Blake3
        || pointer.digest != request.curator_policy_digest
    {
        return Err(invalid(
            "curator_policy_digest",
            "does not match current curator policy pointer",
        ));
    }
    Ok(())
}

fn check_incident(
    repository: &Path,
    identity: &StationIdentity,
    request: &RecoveryRequest,
) -> Result<(), CliError> {
    if request.incident_digest.algorithm() != DigestAlgorithm::Blake3 {
        return Err(invalid(
            "incident_digest",
            "incident evidence digest must use BLAKE3",
        ));
    }
    let path = repository.join(format!(
        "recovery-incidents/{}.json",
        request.incident_digest.hex()
    ));
    let incident: IncidentEvidence = read_json(&path, "incident evidence")?;
    if incident.digest() != request.incident_digest
        || incident.station_id() != &identity.station_id
        || incident.namespace() != &request.namespace
        || incident.frozen_by_event() != &request.frozen_by_event
    {
        return Err(invalid(
            "incident_digest",
            "incident evidence does not match station, namespace, or frozen event",
        ));
    }
    Ok(())
}

fn compare_authorizations(left: &DetachedAuthorization, right: &DetachedAuthorization) -> Ordering {
    role_ordinal(left.role())
        .cmp(&role_ordinal(right.role()))
        .then_with(|| left.actor().cmp(right.actor()))
        .then_with(|| authorization_key(left).cmp(authorization_key(right)))
        .then_with(|| receipt_digest(left).cmp(&receipt_digest(right)))
}

fn role_ordinal(role: AuthorizationRole) -> u8 {
    match role {
        AuthorizationRole::Owner => 0,
        AuthorizationRole::IncomingOwner => 1,
        AuthorizationRole::StationRecovery => 2,
        AuthorizationRole::StationCurator => 3,
    }
}

fn authorization_key(authorization: &DetachedAuthorization) -> &Digest {
    match authorization {
        DetachedAuthorization::ActorSignature(entry) => entry.key_id(),
        DetachedAuthorization::CuratorReview(entry) => entry.key_id(),
    }
}

fn receipt_digest(authorization: &DetachedAuthorization) -> Digest {
    match authorization {
        DetachedAuthorization::CuratorReview(entry) => entry.review_receipt_digest().clone(),
        DetachedAuthorization::ActorSignature(_) => Digest::blake3(&[]),
    }
}

fn binding_authorization(binding: &PreparedStatement) -> Result<DetachedAuthorization, CliError> {
    match binding.role {
        AuthorizationRole::StationRecovery | AuthorizationRole::IncomingOwner => {
            if binding.review_receipt_digest.is_some() || binding.curator_policy_digest.is_some() {
                return Err(invalid(
                    "proposal",
                    "actor authorization binding contains curator-only fields",
                ));
            }
            Ok(DetachedAuthorization::ActorSignature(ActorSignature::new(
                binding.actor.clone(),
                binding.role,
                binding.key_id.clone(),
                [0; 64],
            )?))
        }
        AuthorizationRole::StationCurator => {
            let Some(receipt) = binding.review_receipt_digest.clone() else {
                return Err(invalid(
                    "proposal",
                    "curator binding omits review receipt digest",
                ));
            };
            let Some(policy) = binding.curator_policy_digest.clone() else {
                return Err(invalid("proposal", "curator binding omits policy digest"));
            };
            Ok(DetachedAuthorization::CuratorReview(CuratorReview::new(
                binding.actor.clone(),
                binding.key_id.clone(),
                receipt,
                policy,
                [0; 64],
            )))
        }
        AuthorizationRole::Owner => Err(invalid(
            "proposal",
            "owner authorization role is not valid for namespace recovery",
        )),
    }
}

fn same_authorization_binding(left: &DetachedAuthorization, right: &DetachedAuthorization) -> bool {
    match (left, right) {
        (
            DetachedAuthorization::ActorSignature(left),
            DetachedAuthorization::ActorSignature(right),
        ) => {
            left.actor() == right.actor()
                && left.role() == right.role()
                && left.key_id() == right.key_id()
        }
        (
            DetachedAuthorization::CuratorReview(left),
            DetachedAuthorization::CuratorReview(right),
        ) => {
            left.reviewer() == right.reviewer()
                && left.key_id() == right.key_id()
                && left.review_receipt_digest() == right.review_receipt_digest()
                && left.curator_policy_digest() == right.curator_policy_digest()
        }
        _ => false,
    }
}

fn canonical_repository(path: &Path) -> Result<PathBuf, CliError> {
    validate_repo_path(path)?;
    fs::canonicalize(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn validate_repo_path(path: &Path) -> Result<(), CliError> {
    crate::model::validate_path(path, "repository")?;
    let metadata = fs::symlink_metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(invalid("repository", "repository must be a real directory"));
    }
    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path, kind: &'static str) -> Result<T, CliError> {
    let bytes = bounded_read(path, MAX_JSON_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|source| CliError::Json {
        path: path.to_path_buf(),
        message: format!("{kind}: {source}"),
    })
}

fn bounded_read(path: &Path, limit: u64) -> Result<Vec<u8>, CliError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CliError::PathTraversal {
            kind: "recovery input",
            path: path.to_path_buf(),
        });
    }
    if metadata.len() > limit {
        return Err(CliError::Bound {
            path: path.to_path_buf(),
            size: metadata.len(),
            limit,
        });
    }
    fs::read(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if bytes.len() as u64 > MAX_JSON_BYTES {
        return Err(CliError::Bound {
            path: path.to_path_buf(),
            size: bytes.len() as u64,
            limit: MAX_JSON_BYTES,
        });
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let mut temp = NamedTempFile::new_in(path.parent().unwrap_or_else(|| Path::new("."))).map_err(
        |source| CliError::Io {
            path: path.to_path_buf(),
            source,
        },
    )?;
    temp.write_all(bytes).map_err(|source| CliError::Io {
        path: temp.path().to_path_buf(),
        source,
    })?;
    temp.as_file().sync_all().map_err(|source| CliError::Io {
        path: temp.path().to_path_buf(),
        source,
    })?;
    match temp.persist_noclobber(path) {
        Ok(_) => sync_parent_directory(path),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = fs::read(path).map_err(|source| CliError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            if existing == bytes {
                sync_parent_directory(path)
            } else {
                Err(invalid(
                    "output",
                    "target already exists with different bytes",
                ))
            }
        }
        Err(error) => Err(CliError::Io {
            path: path.to_path_buf(),
            source: error.error,
        }),
    }
}

fn sync_parent_directory(path: &Path) -> Result<(), CliError> {
    #[cfg(test)]
    PARENT_SYNC_CALLS.fetch_add(1, AtomicOrdering::SeqCst);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })
}

fn copy_tree(source: &Path, destination: &Path) -> Result<(), CliError> {
    fs::create_dir_all(destination).map_err(|source| CliError::Io {
        path: destination.to_path_buf(),
        source,
    })?;
    for entry in fs::read_dir(source).map_err(|error| CliError::Io {
        path: source.to_path_buf(),
        source: error,
    })? {
        let entry = entry.map_err(|error| CliError::Io {
            path: source.to_path_buf(),
            source: error,
        })?;
        let src = entry.path();
        let dst = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&src).map_err(|source| CliError::Io {
            path: src.clone(),
            source,
        })?;
        if metadata.file_type().is_symlink() {
            return Err(CliError::PathTraversal {
                kind: "repository",
                path: src,
            });
        }
        if metadata.is_dir() {
            copy_tree(&src, &dst)?;
        } else if metadata.is_file() {
            fs::copy(&src, &dst).map_err(|source| CliError::Io { path: src, source })?;
        } else {
            return Err(CliError::InvalidInput {
                field: "repository",
                message: format!("unsupported filesystem entry {}", src.display()),
            });
        }
    }
    Ok(())
}

fn invalid(field: &'static str, message: impl std::fmt::Display) -> CliError {
    CliError::InvalidInput {
        field,
        message: message.to_string(),
    }
}
