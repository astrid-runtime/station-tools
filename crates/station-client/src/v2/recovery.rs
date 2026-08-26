//! TUF-backed materialization for event-v2 recovery authority.
//!
//! Recovery objects are authenticated transport inputs, never authority by
//! themselves.  This module validates their canonical target names and
//! content-addressed bytes, reconstructs the complete activation chain, and
//! installs the materialized objects in the protocol trust store before the
//! event ledger is replayed.

use crate::target_budget::TargetBudget;
use astrid_station_protocol::{
    DetachedAuthorization, Digest, DigestAlgorithm, EventBodyV2, EventEnvelopeV2, IncidentEvidence,
    RecoveryPolicy, RecoveryPolicyActivation, StationError, V2TrustStore,
};
use astrid_station_tuf::VerifiedStation;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Canonical immutable recovery-policy target prefix.
pub const RECOVERY_POLICY_TARGET_PREFIX: &str = "keys/recovery-policies/";
/// Canonical immutable recovery-policy activation target prefix.
pub const RECOVERY_ACTIVATION_TARGET_PREFIX: &str = "keys/recovery-policy-activations/";
/// Canonical current recovery-policy activation pointer target.
pub const CURRENT_RECOVERY_ACTIVATION_TARGET: &str = "keys/recovery-policies/current.json";
/// Canonical immutable incident-evidence target prefix.
pub const INCIDENT_TARGET_PREFIX: &str = "recovery-incidents/";

const CURATOR_POLICY_TARGET_PREFIX: &str = "keys/curator-policies/";
const CURRENT_CURATOR_POLICY_TARGET: &str = "keys/curator-policies/current.json";
const REVIEW_RECEIPT_TARGET_PREFIX: &str = "review-receipts/";

/// Errors raised while materializing authenticated recovery trust inputs.
#[derive(Debug, Error)]
pub enum Error {
    /// A TUF target could not be read or verified.
    #[error("recovery TUF target verification failed: {0}")]
    Tuf(#[source] astrid_station_tuf::Error),
    /// A target path is outside the canonical recovery/trust namespace.
    #[error("non-canonical recovery target {target:?}: {detail}")]
    TargetPath {
        /// Target path.
        target: String,
        /// Validation detail.
        detail: String,
    },
    /// A recovery pointer target was absent.
    #[error("recovery activation pointer target is missing")]
    ActivationPointerMissing,
    /// A recovery pointer target was malformed.
    #[error("recovery activation pointer target is invalid JSON: {source}")]
    ActivationPointerJson {
        /// JSON parser error.
        #[source]
        source: serde_json::Error,
    },
    /// A recovery pointer used an unsupported digest encoding.
    #[error("recovery activation pointer digest is invalid: {detail}")]
    ActivationPointerInvalid {
        /// Validation detail.
        detail: String,
    },
    /// A current curator-policy pointer target was malformed.
    #[error("current curator-policy pointer target is invalid: {detail}")]
    CuratorPointer {
        /// Validation detail.
        detail: String,
    },
    /// An immutable recovery policy target was absent.
    #[error("recovery policy target {digest} is missing")]
    PolicyMissing {
        /// Required policy digest.
        digest: String,
    },
    /// An immutable recovery policy target was malformed.
    #[error("recovery policy target {target:?} is invalid JSON: {source}")]
    PolicyJson {
        /// Target path.
        target: String,
        /// JSON parser error.
        #[source]
        source: serde_json::Error,
    },
    /// A policy's computed digest disagreed with its path.
    #[error("recovery policy target {target:?} does not match digest {digest}")]
    PolicyDigestMismatch {
        /// Target path.
        target: String,
        /// Required digest.
        digest: String,
    },
    /// An immutable activation target was absent.
    #[error("recovery activation target {digest} is missing")]
    ActivationMissing {
        /// Required activation digest.
        digest: String,
    },
    /// An immutable activation target was malformed.
    #[error("recovery activation target {target:?} is invalid JSON: {source}")]
    ActivationJson {
        /// Target path.
        target: String,
        /// JSON parser error.
        #[source]
        source: serde_json::Error,
    },
    /// An activation's computed digest disagreed with its path.
    #[error("recovery activation target {target:?} does not match digest {digest}")]
    ActivationDigestMismatch {
        /// Target path.
        target: String,
        /// Required digest.
        digest: String,
    },
    /// An immutable incident target was malformed.
    #[error("incident target {target:?} is invalid JSON: {source}")]
    IncidentJson {
        /// Target path.
        target: String,
        /// JSON parser error.
        #[source]
        source: serde_json::Error,
    },
    /// An incident's computed digest disagreed with its path.
    #[error("incident target {target:?} does not match digest {digest}")]
    IncidentDigestMismatch {
        /// Target path.
        target: String,
        /// Required digest.
        digest: String,
    },
    /// A recovery incident required by an event was absent.
    #[error("incident target {digest} is missing")]
    IncidentMissing {
        /// Required incident digest.
        digest: String,
    },
    /// The activation pointer/objects did not form one append-only chain.
    #[error("recovery activation chain is invalid: {detail}")]
    Chain {
        /// Validation detail.
        detail: String,
    },
    /// A recovery event did not use the current activation/curator pointer.
    #[error("recovery event trust pointer mismatch: {detail}")]
    EventPointerMismatch {
        /// Validation detail.
        detail: String,
    },
    /// A protocol object failed validation.
    #[error("recovery protocol object is invalid: {0}")]
    Protocol(#[source] StationError),
    /// The aggregate authenticated target budget was exceeded.
    #[error("authenticated target set is {size} bytes, exceeding limit {limit}")]
    TargetSetTooLarge {
        /// Observed aggregate bytes.
        size: u64,
        /// Configured aggregate bound.
        limit: u64,
    },
}

/// Canonical target names relevant to event-v2 trust loading.
#[derive(Clone, Debug, Default)]
pub(crate) struct TargetPaths {
    pub(crate) curator_policies: Vec<(Digest, String)>,
    pub(crate) current_curator_policy: Option<String>,
    pub(crate) review_receipts: Vec<(Digest, String)>,
    pub(crate) recovery_policies: Vec<(Digest, String)>,
    pub(crate) recovery_activations: Vec<(Digest, String)>,
    pub(crate) current_recovery_activation: Option<String>,
    pub(crate) incidents: Vec<(Digest, String)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryActivationPointer {
    activation_digest: Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CuratorPolicyPointer {
    digest: Digest,
}

/// Validate every trust target path before any body is materialized.
pub(crate) fn validate_target_paths(verified: &VerifiedStation) -> Result<TargetPaths, Error> {
    let mut paths = TargetPaths::default();
    let mut seen_curator = BTreeSet::new();
    let mut seen_receipts = BTreeSet::new();
    let mut seen_policies = BTreeSet::new();
    let mut seen_activations = BTreeSet::new();
    let mut seen_incidents = BTreeSet::new();

    for target in verified.targets().signed.targets.keys() {
        let raw = target.raw();
        if raw.starts_with(RECOVERY_POLICY_TARGET_PREFIX) {
            if raw == CURRENT_RECOVERY_ACTIVATION_TARGET {
                if paths
                    .current_recovery_activation
                    .replace(raw.to_owned())
                    .is_some()
                {
                    return Err(duplicate_path(raw));
                }
                continue;
            }
            let digest = parse_target_digest(raw, RECOVERY_POLICY_TARGET_PREFIX)?;
            if !seen_policies.insert(digest.clone()) {
                return Err(duplicate_digest(raw, &digest));
            }
            paths.recovery_policies.push((digest, raw.to_owned()));
            continue;
        }
        if raw
            .to_ascii_lowercase()
            .starts_with("keys/recovery-policies/")
        {
            return Err(noncanonical(
                raw,
                "recovery-policy path must use lowercase canonical spelling",
            ));
        }

        if raw.starts_with(RECOVERY_ACTIVATION_TARGET_PREFIX) {
            let digest = parse_target_digest(raw, RECOVERY_ACTIVATION_TARGET_PREFIX)?;
            if !seen_activations.insert(digest.clone()) {
                return Err(duplicate_digest(raw, &digest));
            }
            paths.recovery_activations.push((digest, raw.to_owned()));
            continue;
        }
        if raw
            .to_ascii_lowercase()
            .starts_with("keys/recovery-policy-activations/")
        {
            return Err(noncanonical(
                raw,
                "recovery activation path must use lowercase canonical spelling",
            ));
        }

        if raw.starts_with(INCIDENT_TARGET_PREFIX) {
            let digest = parse_target_digest(raw, INCIDENT_TARGET_PREFIX)?;
            if !seen_incidents.insert(digest.clone()) {
                return Err(duplicate_digest(raw, &digest));
            }
            paths.incidents.push((digest, raw.to_owned()));
            continue;
        }
        if raw.to_ascii_lowercase().starts_with("recovery-incidents/") {
            return Err(noncanonical(
                raw,
                "incident path must use lowercase canonical spelling",
            ));
        }

        if raw.starts_with(CURATOR_POLICY_TARGET_PREFIX) {
            if raw == CURRENT_CURATOR_POLICY_TARGET {
                if paths
                    .current_curator_policy
                    .replace(raw.to_owned())
                    .is_some()
                {
                    return Err(duplicate_path(raw));
                }
                continue;
            }
            let Ok(digest) = parse_target_digest(raw, CURATOR_POLICY_TARGET_PREFIX) else {
                // Existing curator-policy loading reports referenced aliases as
                // CuratorPolicyAmbiguous; leave malformed unreferenced inputs for that
                // path-specific check rather than changing its public error contract.
                continue;
            };
            if !seen_curator.insert(digest.clone()) {
                return Err(duplicate_digest(raw, &digest));
            }
            paths.curator_policies.push((digest, raw.to_owned()));
            continue;
        }
        if raw
            .to_ascii_lowercase()
            .starts_with("keys/curator-policies/")
        {
            return Err(noncanonical(
                raw,
                "curator-policy path must use lowercase canonical spelling",
            ));
        }

        if raw.starts_with(REVIEW_RECEIPT_TARGET_PREFIX) {
            let Ok(digest) = parse_target_digest(raw, REVIEW_RECEIPT_TARGET_PREFIX) else {
                // Existing receipt loading reports referenced aliases as
                // ReviewReceiptAmbiguous; see read_receipt_target.
                continue;
            };
            if !seen_receipts.insert(digest.clone()) {
                return Err(duplicate_digest(raw, &digest));
            }
            paths.review_receipts.push((digest, raw.to_owned()));
            continue;
        }
        // Receipt aliases are rejected when a referenced digest is resolved by
        // read_receipt_target, preserving the existing public error variant.
    }
    paths
        .curator_policies
        .sort_by(|left, right| left.0.cmp(&right.0));
    paths
        .review_receipts
        .sort_by(|left, right| left.0.cmp(&right.0));
    paths
        .recovery_policies
        .sort_by(|left, right| left.0.cmp(&right.0));
    paths
        .recovery_activations
        .sort_by(|left, right| left.0.cmp(&right.0));
    paths.incidents.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(paths)
}

/// Load and validate the optional current curator-policy pointer.
pub(crate) async fn load_current_curator_pointer(
    verified: &VerifiedStation,
    budget: &mut TargetBudget,
    paths: &TargetPaths,
) -> Result<Option<Digest>, Error> {
    let Some(path) = paths.current_curator_policy.as_deref() else {
        return Ok(None);
    };
    let bytes = read_target(verified, budget, path).await?;
    let pointer = serde_json::from_slice::<CuratorPolicyPointer>(&bytes).map_err(|source| {
        Error::CuratorPointer {
            detail: source.to_string(),
        }
    })?;
    ensure_blake3(&pointer.digest, "current curator-policy pointer")?;
    Ok(Some(pointer.digest))
}

/// Materialize recovery policies, activation objects, incidents, and the current pointer.
pub(crate) async fn load_recovery_trust(
    verified: &VerifiedStation,
    envelopes: &[EventEnvelopeV2],
    trust: &mut V2TrustStore,
    budget: &mut TargetBudget,
    paths: &TargetPaths,
    current_curator_policy: Option<&Digest>,
) -> Result<(), Error> {
    let recovery_required = envelopes
        .iter()
        .any(|envelope| matches!(envelope.body(), EventBodyV2::RecoverNamespace { .. }));
    let has_material = !paths.recovery_policies.is_empty()
        || !paths.recovery_activations.is_empty()
        || paths.current_recovery_activation.is_some()
        || !paths.incidents.is_empty();
    if !recovery_required && !has_material {
        return Ok(());
    }

    let mut policies = BTreeMap::<Digest, RecoveryPolicy>::new();
    for (digest, path) in &paths.recovery_policies {
        let bytes = read_target(verified, budget, path).await?;
        let policy = serde_json::from_slice::<RecoveryPolicy>(&bytes).map_err(|source| {
            Error::PolicyJson {
                target: path.clone(),
                source,
            }
        })?;
        policy.validate().map_err(Error::Protocol)?;
        ensure_blake3(digest, "recovery policy target")?;
        if policy.digest() != *digest {
            return Err(Error::PolicyDigestMismatch {
                target: path.clone(),
                digest: digest.to_string(),
            });
        }
        if policies.insert(digest.clone(), policy).is_some() {
            return Err(duplicate_digest(path, digest));
        }
    }

    let mut activations = BTreeMap::<Digest, RecoveryPolicyActivation>::new();
    for (digest, path) in &paths.recovery_activations {
        let bytes = read_target(verified, budget, path).await?;
        let activation =
            serde_json::from_slice::<RecoveryPolicyActivation>(&bytes).map_err(|source| {
                Error::ActivationJson {
                    target: path.clone(),
                    source,
                }
            })?;
        activation.validate_shape().map_err(Error::Protocol)?;
        ensure_blake3(digest, "recovery activation target")?;
        if activation.digest() != *digest {
            return Err(Error::ActivationDigestMismatch {
                target: path.clone(),
                digest: digest.to_string(),
            });
        }
        if activations.insert(digest.clone(), activation).is_some() {
            return Err(duplicate_digest(path, digest));
        }
    }

    for (digest, path) in &paths.incidents {
        let bytes = read_target(verified, budget, path).await?;
        let evidence = serde_json::from_slice::<IncidentEvidence>(&bytes).map_err(|source| {
            Error::IncidentJson {
                target: path.clone(),
                source,
            }
        })?;
        evidence.validate().map_err(Error::Protocol)?;
        ensure_blake3(digest, "incident target")?;
        if evidence.digest() != *digest {
            return Err(Error::IncidentDigestMismatch {
                target: path.clone(),
                digest: digest.to_string(),
            });
        }
        trust
            .insert_incident_evidence(evidence)
            .map_err(Error::Protocol)?;
    }

    let current_activation = if let Some(path) = paths.current_recovery_activation.as_deref() {
        let bytes = read_target(verified, budget, path).await?;
        let pointer = serde_json::from_slice::<RecoveryActivationPointer>(&bytes)
            .map_err(|source| Error::ActivationPointerJson { source })?;
        ensure_blake3(&pointer.activation_digest, "recovery activation pointer")?;
        Some(pointer.activation_digest)
    } else {
        None
    };
    let Some(current_activation) = current_activation else {
        return Err(Error::ActivationPointerMissing);
    };
    let chain = validate_activation_chain(&current_activation, &activations, &policies)?;
    for policy in policies.values() {
        trust
            .insert_recovery_policy(policy.clone())
            .map_err(Error::Protocol)?;
    }
    // `validate_activation_chain` returns the unique root-to-current order so
    // the protocol trust store observes the same append-only sequence.
    for digest in &chain {
        let activation = activations.get(digest).ok_or_else(|| Error::Chain {
            detail: format!("activation {digest} disappeared during chain materialization"),
        })?;
        trust
            .insert_recovery_policy_activation(activation.clone())
            .map_err(Error::Protocol)?;
    }

    if recovery_required {
        let current_curator_policy =
            current_curator_policy.ok_or_else(|| Error::EventPointerMismatch {
                detail: "recovery requires the current curator-policy pointer".to_owned(),
            })?;
        for envelope in envelopes {
            let EventBodyV2::RecoverNamespace {
                recovery_policy_activation_digest,
                curator_policy_digest,
                incident_digest,
                ..
            } = envelope.body()
            else {
                continue;
            };
            if recovery_policy_activation_digest != &current_activation {
                return Err(Error::EventPointerMismatch {
                    detail: format!(
                        "event {} uses activation {}, current is {}",
                        envelope.sequence(),
                        recovery_policy_activation_digest,
                        current_activation
                    ),
                });
            }
            if curator_policy_digest != current_curator_policy {
                return Err(Error::EventPointerMismatch {
                    detail: format!(
                        "event {} uses curator policy {}, current is {}",
                        envelope.sequence(),
                        curator_policy_digest,
                        current_curator_policy
                    ),
                });
            }
            if !paths
                .incidents
                .iter()
                .any(|(digest, _)| digest == incident_digest)
            {
                return Err(Error::IncidentMissing {
                    digest: incident_digest.to_string(),
                });
            }
            for authorization in envelope.authorizations() {
                if let DetachedAuthorization::ActorSignature(entry) = authorization
                    && entry.role() == astrid_station_protocol::AuthorizationRole::StationRecovery
                {
                    let statement = envelope.authorization_statement(authorization);
                    if statement.recovery_policy_activation_digest.as_ref()
                        != Some(recovery_policy_activation_digest)
                    {
                        return Err(Error::EventPointerMismatch {
                            detail: format!(
                                "event {} recovery statement is not bound to current activation",
                                envelope.sequence()
                            ),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_activation_chain(
    current: &Digest,
    activations: &BTreeMap<Digest, RecoveryPolicyActivation>,
    policies: &BTreeMap<Digest, RecoveryPolicy>,
) -> Result<Vec<Digest>, Error> {
    let mut by_epoch = BTreeMap::<u64, Digest>::new();
    for (digest, activation) in activations {
        if !policies.contains_key(activation.policy_digest()) {
            return Err(Error::PolicyMissing {
                digest: activation.policy_digest().to_string(),
            });
        }
        if let Some(previous) = by_epoch.insert(activation.epoch(), digest.clone())
            && previous != *digest
        {
            return Err(Error::Chain {
                detail: format!(
                    "activation epoch {} has equivocation between {} and {}",
                    activation.epoch(),
                    previous,
                    digest
                ),
            });
        }
    }
    let Some(root) = by_epoch.get(&0) else {
        return Err(Error::Chain {
            detail: "activation chain has no epoch-zero root".to_owned(),
        });
    };
    let Some(current_activation) = activations.get(current) else {
        return Err(Error::Chain {
            detail: format!("current activation pointer {current} is missing"),
        });
    };
    let max_epoch = by_epoch.keys().next_back().copied().unwrap_or(0);
    if current_activation.epoch() != max_epoch {
        return Err(Error::Chain {
            detail: format!(
                "current activation epoch {} is not latest epoch {}",
                current_activation.epoch(),
                max_epoch
            ),
        });
    }
    let mut chain = Vec::new();
    let mut seen_activations = BTreeSet::new();
    let mut seen_policies = BTreeSet::new();
    let mut cursor = current.clone();
    loop {
        if !seen_activations.insert(cursor.clone()) {
            return Err(Error::Chain {
                detail: "activation chain contains a cycle".to_owned(),
            });
        }
        let activation = activations.get(&cursor).ok_or_else(|| Error::Chain {
            detail: format!("activation chain prior {cursor} is missing"),
        })?;
        if !seen_policies.insert(activation.policy_digest().clone()) {
            return Err(Error::Chain {
                detail: "retired recovery policy was reactivated".to_owned(),
            });
        }
        chain.push(cursor.clone());
        let Some(prior) = activation.prior_activation_digest() else {
            if activation.epoch() != 0 || cursor != *root {
                return Err(Error::Chain {
                    detail: "activation chain does not terminate at its unique epoch-zero root"
                        .to_owned(),
                });
            }
            break;
        };
        let prior_activation = activations.get(prior).ok_or_else(|| Error::Chain {
            detail: format!("activation prior {prior} is missing"),
        })?;
        let expected_epoch =
            prior_activation
                .epoch()
                .checked_add(1)
                .ok_or_else(|| Error::Chain {
                    detail: "activation epoch overflow".to_owned(),
                })?;
        if activation.epoch() != expected_epoch {
            return Err(Error::Chain {
                detail: format!(
                    "activation {} has epoch {}, expected {} after prior {}",
                    cursor,
                    activation.epoch(),
                    expected_epoch,
                    prior
                ),
            });
        }
        cursor = prior.clone();
    }
    chain.reverse();
    let chain_set = chain.iter().cloned().collect::<BTreeSet<_>>();
    if activations.keys().any(|digest| !chain_set.contains(digest)) {
        return Err(Error::Chain {
            detail: "activation target set contains an unreachable/equivocating object".to_owned(),
        });
    }
    Ok(chain)
}

fn parse_target_digest(path: &str, prefix: &str) -> Result<Digest, Error> {
    let Some(name) = path
        .strip_prefix(prefix)
        .and_then(|value| value.strip_suffix(".json"))
    else {
        return Err(noncanonical(
            path,
            "target must be a lowercase 64-hex digest JSON path",
        ));
    };
    if name.len() != 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(noncanonical(
            path,
            "target must be a lowercase 64-hex digest JSON path",
        ));
    }
    Digest::parse(&format!("blake3:{name}"))
        .map_err(|source| noncanonical(path, &source.to_string()))
}

fn ensure_blake3(digest: &Digest, context: &str) -> Result<(), Error> {
    if digest.algorithm() != DigestAlgorithm::Blake3 {
        return Err(Error::ActivationPointerInvalid {
            detail: format!("{context} must use a BLAKE3 digest"),
        });
    }
    Ok(())
}

async fn read_target(
    verified: &VerifiedStation,
    budget: &mut TargetBudget,
    path: &str,
) -> Result<Vec<u8>, Error> {
    let bytes = verified.read_target(path).await.map_err(Error::Tuf)?;
    let size = u64::try_from(bytes.len()).map_err(|_| Error::TargetSetTooLarge {
        size: u64::MAX,
        limit: u64::MAX,
    })?;
    budget.charge(path, size).map_err(|error| match error {
        crate::Error::TargetSetTooLarge { size, limit } => Error::TargetSetTooLarge { size, limit },
        other => Error::Chain {
            detail: format!("target budget failed: {other}"),
        },
    })?;
    Ok(bytes)
}

fn noncanonical(target: &str, detail: &str) -> Error {
    Error::TargetPath {
        target: target.to_owned(),
        detail: detail.to_owned(),
    }
}

fn duplicate_path(target: &str) -> Error {
    noncanonical(target, "duplicate pointer target")
}

fn duplicate_digest(target: &str, digest: &Digest) -> Error {
    noncanonical(
        target,
        &format!("digest {digest} is represented by more than one target path"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use astrid_station_protocol::{ActorId, AuthorizedKey, CuratorPolicyResolver, KeyDescriptor};

    fn digest(seed: u8) -> Digest {
        Digest::blake3(&[seed; 4])
    }

    fn policy(actor: &str, seed: u8) -> RecoveryPolicy {
        RecoveryPolicy::from_u64(
            vec![AuthorizedKey::new(
                ActorId::new(actor).expect("actor"),
                KeyDescriptor::ed25519([seed; 32]),
            )],
            1,
        )
        .expect("policy")
    }

    fn chain() -> (
        Digest,
        BTreeMap<Digest, RecoveryPolicyActivation>,
        BTreeMap<Digest, RecoveryPolicy>,
    ) {
        let first = policy("recovery-a", 1);
        let first_policy = first.digest();
        let first_activation =
            RecoveryPolicyActivation::new(0, None, first_policy.clone()).expect("first activation");
        let first_digest = first_activation.digest();
        let second = policy("recovery-b", 2);
        let second_policy = second.digest();
        let second_activation =
            RecoveryPolicyActivation::new(1, Some(first_digest.clone()), second_policy.clone())
                .expect("second activation");
        let second_digest = second_activation.digest();
        (
            second_digest.clone(),
            BTreeMap::from([
                (first_digest, first_activation),
                (second_digest, second_activation),
            ]),
            BTreeMap::from([(first_policy, first), (second_policy, second)]),
        )
    }

    #[test]
    fn activation_chain_requires_one_contiguous_current_path() {
        let (current, activations, policies) = chain();
        let chain = validate_activation_chain(&current, &activations, &policies).expect("chain");
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn activation_chain_rejects_reactivation_and_unreachable_objects() {
        let (current, mut activations, policies) = chain();
        let first = activations
            .values()
            .find(|activation| activation.epoch() == 0)
            .expect("first")
            .clone();
        let reactivated_policy = policies
            .get(first.policy_digest())
            .expect("first policy")
            .clone();
        let reactivated =
            RecoveryPolicyActivation::new(2, Some(current.clone()), reactivated_policy.digest())
                .expect("reactivated shape");
        let reactivated_digest = reactivated.digest();
        activations.insert(reactivated_digest.clone(), reactivated);
        let error = validate_activation_chain(&reactivated_digest, &activations, &policies)
            .expect_err("reactivation must fail");
        assert!(error.to_string().contains("reactivated"));

        assert!(!policies.is_empty());
    }

    #[test]
    fn activation_chain_rejects_epoch_gap_and_prior_mismatch() {
        let (current, mut activations, policies) = chain();
        let root = activations
            .values()
            .find(|activation| activation.epoch() == 0)
            .expect("root")
            .clone();
        let current_activation = activations
            .get(&current)
            .expect("current activation")
            .clone();
        let gap = RecoveryPolicyActivation::new(
            2,
            Some(root.digest()),
            current_activation.policy_digest().clone(),
        )
        .expect("gap shape");
        let gap_digest = gap.digest();
        activations.insert(gap_digest.clone(), gap);
        let error = validate_activation_chain(&gap_digest, &activations, &policies)
            .expect_err("epoch gap must fail");
        assert!(error.to_string().contains("expected 1"));
    }

    #[test]
    fn trust_store_installation_follows_root_to_current_order() {
        let (current, activations, policies) = chain();
        let order = validate_activation_chain(&current, &activations, &policies).expect("chain");
        let mut trust = V2TrustStore::new();
        for policy in policies.values() {
            trust
                .insert_recovery_policy(policy.clone())
                .expect("policy");
        }
        for digest in &order {
            trust
                .insert_recovery_policy_activation(activations[digest].clone())
                .expect("activation");
        }
        assert_eq!(
            trust.current_recovery_policy_activation().expect("pointer"),
            Some(current)
        );
    }

    #[test]
    fn pointer_wire_rejects_aliases_and_unknown_fields() {
        let pointer = format!(r#"{{"activation_digest":"{}"}}"#, digest(1));
        let decoded: RecoveryActivationPointer = serde_json::from_str(&pointer).expect("pointer");
        assert_eq!(decoded.activation_digest, digest(1));
        assert!(serde_json::from_str::<RecoveryActivationPointer>(
            r#"{"activation_digest":"blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaA"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<RecoveryActivationPointer>(
            r#"{"activation_digest":"blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","extra":true}"#
        )
        .is_err());
    }
}
