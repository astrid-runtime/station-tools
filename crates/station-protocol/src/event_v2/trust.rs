use std::collections::BTreeMap;
use std::num::NonZeroU64;

use serde::de;
use serde::{Deserialize, Deserializer, Serialize};

use super::super::{
    ActorId, Digest, Namespace, PublicationRecordV2, StationError, StationId, StationResult,
    put_digest, put_text, put_u64,
};
use super::event::{EventBodyV2, EventEnvelopeV2};
use super::key::{CURATOR_POLICY_DOMAIN, INCIDENT_EVIDENCE_DOMAIN, KeyDescriptor, REVIEW_DOMAIN};
use super::policy::{
    AuthorizedKey, RecoveryPolicy, RecoveryPolicyActivation, sort_authorized_keys, threshold_fits,
    validate_key_set,
};

/// Fixed schema for materialized incident evidence.
pub const INCIDENT_EVIDENCE_SCHEMA: &str = "astrid.station.incident-evidence.v1";

/// Curator policy stored under an immutable content address.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CuratorPolicy {
    /// Fixed policy schema.
    pub(super) schema: String,
    /// Actor-bound curator reviewer keys.
    pub(super) keys: Vec<AuthorizedKey>,
    /// Number of distinct reviewer actors required. Multiple active keys for
    /// one actor support rotation/availability and count as one reviewer.
    pub(super) threshold: NonZeroU64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CuratorPolicyWire {
    schema: String,
    keys: Vec<AuthorizedKey>,
    threshold: NonZeroU64,
}

impl<'de> Deserialize<'de> for CuratorPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = CuratorPolicyWire::deserialize(deserializer)?;
        Self::from_parts(wire.schema, wire.keys, wire.threshold).map_err(de::Error::custom)
    }
}

impl CuratorPolicy {
    /// Creates a historical curator policy.
    pub fn new(keys: Vec<AuthorizedKey>, threshold: NonZeroU64) -> StationResult<Self> {
        let mut keys = keys;
        sort_authorized_keys(&mut keys);
        Self::from_parts(
            "astrid.station.curator-policy.v1".to_owned(),
            keys,
            threshold,
        )
    }

    fn from_parts(
        schema: String,
        keys: Vec<AuthorizedKey>,
        threshold: NonZeroU64,
    ) -> StationResult<Self> {
        let policy = Self {
            schema,
            keys,
            threshold,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates the policy schema and threshold.
    pub fn validate(&self) -> StationResult<()> {
        if self.schema != "astrid.station.curator-policy.v1" {
            return Err(StationError::InvalidEvent(
                "unsupported curator policy schema",
            ));
        }
        validate_key_set(&self.keys)?;
        let reviewer_count = self
            .keys
            .iter()
            .map(AuthorizedKey::actor)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        if !threshold_fits(self.threshold, reviewer_count) {
            return Err(StationError::InvalidEvent(
                "curator policy threshold exceeds distinct reviewer actors",
            ));
        }
        Ok(())
    }

    /// Canonical policy bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, &self.schema);
        put_u64(&mut bytes, self.threshold.get());
        put_u64(
            &mut bytes,
            u64::try_from(self.keys.len())
                .expect("curator policy key vector exceeds u64 wire capacity"),
        );
        for key in &self.keys {
            bytes.extend_from_slice(&key.canonical_bytes());
        }
        bytes
    }

    /// Computes the immutable historical policy digest.
    pub fn digest(&self) -> Digest {
        let mut bytes = CURATOR_POLICY_DOMAIN.to_vec();
        bytes.extend_from_slice(&self.canonical_bytes());
        Digest::blake3(&bytes)
    }

    /// Resolves a curator key id to its actor-bound entry.
    pub fn find(&self, key_id: &Digest) -> Option<&AuthorizedKey> {
        self.keys.iter().find(|key| key.key_id() == *key_id)
    }

    /// Returns canonical curator keys.
    pub fn keys(&self) -> &[AuthorizedKey] {
        &self.keys
    }

    /// Returns the non-zero curator threshold.
    pub const fn threshold(&self) -> NonZeroU64 {
        self.threshold
    }
}

/// Materialized, content-addressed evidence for a namespace recovery.
///
/// The evidence is deliberately small and immutable.  Its digest is carried
/// by the recovery event, while the resolver supplies the exact bytes so a
/// caller cannot replace a reason or bind the incident to another freeze.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentEvidence {
    /// Fixed incident-evidence schema.
    schema: String,
    /// Station whose namespace was frozen.
    station_id: StationId,
    /// Namespace whose owner authority was frozen.
    namespace: Namespace,
    /// Exact emergency-revoke event digest that produced Frozen state.
    frozen_by_event: Digest,
    /// Bounded non-blank incident reason.
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncidentEvidenceWire {
    schema: String,
    station_id: StationId,
    namespace: Namespace,
    frozen_by_event: Digest,
    reason: String,
}

impl<'de> Deserialize<'de> for IncidentEvidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = IncidentEvidenceWire::deserialize(deserializer)?;
        let evidence = Self {
            schema: wire.schema,
            station_id: wire.station_id,
            namespace: wire.namespace,
            frozen_by_event: wire.frozen_by_event,
            reason: wire.reason,
        };
        evidence.validate().map_err(de::Error::custom)?;
        Ok(evidence)
    }
}

impl IncidentEvidence {
    /// Maximum encoded reason length accepted by the protocol.
    pub const MAX_REASON_BYTES: usize = 1024;

    /// Creates and validates incident evidence.
    pub fn new(
        station_id: StationId,
        namespace: Namespace,
        frozen_by_event: Digest,
        reason: impl Into<String>,
    ) -> StationResult<Self> {
        let evidence = Self {
            schema: INCIDENT_EVIDENCE_SCHEMA.to_owned(),
            station_id,
            namespace,
            frozen_by_event,
            reason: reason.into(),
        };
        evidence.validate()?;
        Ok(evidence)
    }

    /// Validates schema and bounded reason shape.
    pub fn validate(&self) -> StationResult<()> {
        if self.schema != INCIDENT_EVIDENCE_SCHEMA {
            return Err(StationError::InvalidEvent(
                "unsupported incident evidence schema",
            ));
        }
        if self.reason.trim().is_empty() {
            return Err(StationError::InvalidEvent(
                "incident evidence reason is empty",
            ));
        }
        if self.reason.len() > Self::MAX_REASON_BYTES {
            return Err(StationError::InvalidEvent(
                "incident evidence reason exceeds the bounded limit",
            ));
        }
        Ok(())
    }

    /// Returns canonical bytes for content addressing.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, &self.schema);
        put_text(&mut bytes, self.station_id.as_str());
        put_text(&mut bytes, self.namespace.as_str());
        put_digest(&mut bytes, &self.frozen_by_event);
        put_text(&mut bytes, &self.reason);
        bytes
    }

    /// Computes the immutable incident-evidence digest.
    pub fn digest(&self) -> Digest {
        let mut bytes = INCIDENT_EVIDENCE_DOMAIN.to_vec();
        bytes.extend_from_slice(&self.canonical_bytes());
        Digest::blake3(&bytes)
    }

    /// Returns the station binding.
    pub fn station_id(&self) -> &StationId {
        &self.station_id
    }

    /// Returns the namespace binding.
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Returns the exact freeze-event binding.
    pub fn frozen_by_event(&self) -> &Digest {
        &self.frozen_by_event
    }

    /// Returns the bounded incident reason.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Returns the fixed evidence schema.
    pub fn schema(&self) -> &str {
        &self.schema
    }
}

/// Curator review decision encoded in a materialized receipt.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewDecision {
    /// Admission decision that may authorize an event.
    Admit,
    /// Rejection/audit decision that never authorizes an event.
    Reject,
}

/// A materialized, content-addressed curator review receipt.
///
/// Fields stay private so callers cannot mutate the digest-bound evidence
/// after construction; serde uses the validated wire representation below.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewReceipt {
    /// Fixed receipt schema.
    schema: String,
    /// Station under review.
    station_id: StationId,
    /// Reviewer identity.
    reviewer: ActorId,
    /// Admission or rejection decision.
    decision: ReviewDecision,
    /// Event sequence reviewed.
    sequence: u64,
    /// Typed body digest reviewed.
    body_digest: Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewReceiptWire {
    schema: String,
    station_id: StationId,
    reviewer: ActorId,
    decision: ReviewDecision,
    sequence: u64,
    body_digest: Digest,
}

impl<'de> Deserialize<'de> for ReviewReceipt {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ReviewReceiptWire::deserialize(deserializer)?;
        let receipt = Self {
            schema: wire.schema,
            station_id: wire.station_id,
            reviewer: wire.reviewer,
            decision: wire.decision,
            sequence: wire.sequence,
            body_digest: wire.body_digest,
        };
        receipt.validate_shape().map_err(de::Error::custom)?;
        Ok(receipt)
    }
}

impl ReviewReceipt {
    /// Creates a receipt after checking its body digest.
    pub fn for_body(
        station_id: StationId,
        reviewer: ActorId,
        decision: ReviewDecision,
        sequence: u64,
        body: &EventBodyV2,
    ) -> Self {
        Self {
            schema: "station-review-receipt-v1".to_owned(),
            station_id,
            reviewer,
            decision,
            sequence,
            body_digest: body.body_digest(),
        }
    }

    /// Creates a receipt from an already computed body digest.
    pub fn new(
        station_id: StationId,
        reviewer: ActorId,
        decision: ReviewDecision,
        sequence: u64,
        body_digest: Digest,
    ) -> Self {
        Self {
            schema: "station-review-receipt-v1".to_owned(),
            station_id,
            reviewer,
            decision,
            sequence,
            body_digest,
        }
    }

    fn validate_shape(&self) -> StationResult<()> {
        if self.schema != "station-review-receipt-v1" {
            return Err(StationError::InvalidEvent(
                "unsupported review receipt schema",
            ));
        }
        if self.sequence == 0 {
            return Err(StationError::InvalidEvent(
                "review receipt sequence must be non-zero",
            ));
        }
        Ok(())
    }

    /// Returns canonical bytes, including the body-derived review subject.
    pub fn canonical_bytes_for(&self, body: &EventBodyV2) -> StationResult<Vec<u8>> {
        if self.body_digest != body.body_digest() {
            return Err(StationError::InvalidEvent(
                "review receipt body digest does not match event body",
            ));
        }
        let mut bytes = Vec::new();
        put_text(&mut bytes, &self.schema);
        put_text(&mut bytes, self.station_id.as_str());
        put_text(&mut bytes, self.reviewer.as_str());
        put_text(
            &mut bytes,
            match self.decision {
                ReviewDecision::Admit => "admit",
                ReviewDecision::Reject => "reject",
            },
        );
        put_u64(&mut bytes, self.sequence);
        put_digest(&mut bytes, &self.body_digest);
        bytes.extend_from_slice(&body.review_subject().canonical_bytes());
        Ok(bytes)
    }

    /// Computes the content-addressed receipt digest for the exact body.
    pub fn digest_for(&self, body: &EventBodyV2) -> StationResult<Digest> {
        let mut bytes = REVIEW_DOMAIN.to_vec();
        bytes.extend_from_slice(&self.canonical_bytes_for(body)?);
        Ok(Digest::blake3(&bytes))
    }

    /// Returns the fixed receipt schema.
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// Returns the Station under review.
    pub fn station_id(&self) -> &StationId {
        &self.station_id
    }

    /// Returns the reviewer identity.
    pub fn reviewer(&self) -> &ActorId {
        &self.reviewer
    }

    /// Returns the admission decision.
    pub const fn decision(&self) -> ReviewDecision {
        self.decision
    }

    /// Returns the reviewed event sequence.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the reviewed body digest.
    pub fn body_digest(&self) -> &Digest {
        &self.body_digest
    }
}

/// Verifies all non-cryptographic receipt bindings against an envelope.
pub fn verify_review_receipt(
    receipt: &ReviewReceipt,
    envelope: &EventEnvelopeV2,
    expected_reviewer: &ActorId,
) -> StationResult<()> {
    receipt.validate_shape()?;
    if receipt.decision() != ReviewDecision::Admit {
        return Err(StationError::InvalidEvent(
            "reject review receipt cannot authorize an event",
        ));
    }
    if receipt.station_id() != &envelope.station().station_id
        || receipt.reviewer() != expected_reviewer
        || receipt.sequence() != envelope.sequence()
        || receipt.body_digest() != &envelope.body_digest()
    {
        return Err(StationError::InvalidEvent(
            "review receipt does not bind the event",
        ));
    }
    receipt.canonical_bytes_for(envelope.body()).map(|_| ())
}

/// Resolves immutable historical curator policies by digest.
pub trait CuratorPolicyResolver {
    /// Loads and authenticates the exact policy identified by `digest`.
    fn resolve_curator_policy(&self, digest: &Digest) -> StationResult<CuratorPolicy>;

    /// Loads and authenticates the exact recovery policy identified by
    /// `digest`.  The default keeps existing resolver implementations
    /// fail-closed until they explicitly load recovery targets.
    fn resolve_recovery_policy(&self, _digest: &Digest) -> StationResult<RecoveryPolicy> {
        Err(StationError::InvalidEvent(
            "recovery policy target is missing",
        ))
    }

    /// Loads an exact recovery-policy activation object.
    fn resolve_recovery_policy_activation(
        &self,
        _digest: &Digest,
    ) -> StationResult<RecoveryPolicyActivation> {
        Err(StationError::InvalidEvent(
            "recovery policy activation target is missing",
        ))
    }

    /// Returns the resolver's advertised latest activation pointer.  The
    /// ledger treats this only as a freshness check after validating the
    /// content-addressed epoch/prior chain.
    fn current_recovery_policy_activation(&self) -> StationResult<Option<Digest>> {
        Ok(None)
    }

    /// Returns the resolver's latest curator-policy pointer, when available.
    /// Recovery requires this pointer to match every curator receipt; the
    /// pointer is not used to resolve any policy bytes.
    fn current_curator_policy(&self) -> StationResult<Option<Digest>> {
        Ok(None)
    }

    /// Loads exact materialized incident evidence.
    fn resolve_incident_evidence(&self, _digest: &Digest) -> StationResult<IncidentEvidence> {
        Err(StationError::InvalidEvent(
            "incident evidence target is missing",
        ))
    }
}

/// Loads materialized review receipts by content digest.
pub trait ReviewReceiptResolver {
    /// Loads the exact receipt identified by `digest`.
    fn resolve_review_receipt(&self, digest: &Digest) -> StationResult<ReviewReceipt>;
}

/// Cryptographic verifier supplied by Station/TUF integration.
pub trait EventV2Verifier {
    /// Verifies a 64-byte Ed25519 signature over the statement digest.
    fn verify(
        &self,
        statement_digest: &Digest,
        signature: &[u8; 64],
        descriptor: &KeyDescriptor,
    ) -> bool;

    /// Verifies a signature supplied at a variable-length input boundary.
    ///
    /// Wire and transport adapters should use this method when they receive a
    /// byte slice. A detached event authorization remains fixed at 64 bytes,
    /// so every other length is rejected before the implementation runs.
    fn verify_bytes(
        &self,
        statement_digest: &Digest,
        signature: &[u8],
        descriptor: &KeyDescriptor,
    ) -> bool {
        let Ok(signature) = <[u8; 64]>::try_from(signature) else {
            return false;
        };
        self.verify(statement_digest, &signature, descriptor)
    }
}

/// Compatibility name for callers that use the longer verifier spelling.
pub type EventV2SignatureVerifier = dyn EventV2Verifier;

/// In-memory historical policy/receipt/publication store used by authenticated
/// event-v2 replay.
///
/// Production client replay loads TUF-authenticated policy, receipt, and
/// publication bytes into this store, then asks the ledger to resolve against
/// those exact digests. Tests may construct a store directly; it is not a
/// test-only type.
#[derive(Clone, Debug, Default)]
pub struct V2TrustStore {
    curator_policies: BTreeMap<Digest, CuratorPolicy>,
    recovery_policies: BTreeMap<Digest, RecoveryPolicy>,
    recovery_policy_activations: BTreeMap<Digest, RecoveryPolicyActivation>,
    current_recovery_policy_activation: Option<Digest>,
    retired_recovery_policies: std::collections::BTreeSet<Digest>,
    current_curator_policy: Option<Digest>,
    receipts: BTreeMap<Digest, ReviewReceipt>,
    publications: BTreeMap<Digest, PublicationRecordV2>,
    incident_evidence: BTreeMap<Digest, IncidentEvidence>,
}

impl V2TrustStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an immutable curator policy under its computed digest.
    pub fn insert_curator_policy(&mut self, policy: CuratorPolicy) -> StationResult<Digest> {
        policy.validate()?;
        let digest = policy.digest();
        self.curator_policies.insert(digest.clone(), policy);
        self.current_curator_policy = Some(digest.clone());
        Ok(digest)
    }

    /// Inserts an immutable recovery policy under its computed digest.
    pub fn insert_recovery_policy(&mut self, policy: RecoveryPolicy) -> StationResult<Digest> {
        policy.validate()?;
        let digest = policy.digest();
        self.recovery_policies.insert(digest.clone(), policy);
        Ok(digest)
    }

    /// Inserts the next append-only recovery-policy activation.
    ///
    /// Epoch/prior continuity and retired-policy non-reactivation are checked
    /// before the object becomes the resolver's advertised current pointer.
    pub fn insert_recovery_policy_activation(
        &mut self,
        activation: RecoveryPolicyActivation,
    ) -> StationResult<Digest> {
        activation.validate_shape()?;
        if !self
            .recovery_policies
            .contains_key(activation.policy_digest())
        {
            return Err(StationError::InvalidEvent(
                "recovery policy activation references a missing policy",
            ));
        }
        if self
            .retired_recovery_policies
            .contains(activation.policy_digest())
        {
            return Err(StationError::InvalidEvent(
                "retired recovery policy cannot be reactivated",
            ));
        }
        if let Some(current_digest) = &self.current_recovery_policy_activation {
            let current = self.recovery_policy_activations.get(current_digest).ok_or(
                StationError::InvalidEvent("current recovery activation target is missing"),
            )?;
            let expected_epoch =
                current
                    .epoch()
                    .checked_add(1)
                    .ok_or(StationError::InvalidEvent(
                        "recovery policy activation epoch overflow",
                    ))?;
            if activation.epoch() != expected_epoch
                || activation.prior_activation_digest() != Some(current_digest)
            {
                return Err(StationError::InvalidEvent(
                    "recovery policy activation chain is not contiguous",
                ));
            }
            if activation.policy_digest() == current.policy_digest() {
                return Err(StationError::InvalidEvent(
                    "recovery policy activation does not change policy",
                ));
            }
            self.retired_recovery_policies
                .insert(current.policy_digest().clone());
        } else if activation.epoch() != 0 || activation.prior_activation_digest().is_some() {
            return Err(StationError::InvalidEvent(
                "first recovery policy activation must start at epoch zero",
            ));
        }
        let digest = activation.digest();
        self.recovery_policy_activations
            .insert(digest.clone(), activation);
        self.current_recovery_policy_activation = Some(digest.clone());
        Ok(digest)
    }

    /// Inserts immutable incident evidence under its computed digest.
    pub fn insert_incident_evidence(
        &mut self,
        evidence: IncidentEvidence,
    ) -> StationResult<Digest> {
        evidence.validate()?;
        let digest = evidence.digest();
        self.incident_evidence.insert(digest.clone(), evidence);
        Ok(digest)
    }

    /// Inserts a receipt under the exact body-derived digest.
    pub fn insert_review_receipt(
        &mut self,
        receipt: ReviewReceipt,
        body: &EventBodyV2,
    ) -> StationResult<Digest> {
        let digest = receipt.digest_for(body)?;
        self.receipts.insert(digest.clone(), receipt);
        Ok(digest)
    }

    /// Inserts a sealed publication under its immutable digest.
    pub fn insert_publication(
        &mut self,
        publication: PublicationRecordV2,
    ) -> StationResult<Digest> {
        let digest = publication.publication_digest().clone();
        self.publications.insert(digest.clone(), publication);
        Ok(digest)
    }

    pub(super) fn publication(&self, digest: &Digest) -> Option<&PublicationRecordV2> {
        self.publications.get(digest)
    }
}

impl CuratorPolicyResolver for V2TrustStore {
    fn resolve_curator_policy(&self, digest: &Digest) -> StationResult<CuratorPolicy> {
        self.curator_policies
            .get(digest)
            .cloned()
            .ok_or(StationError::InvalidEvent(
                "historical curator policy target is missing",
            ))
    }

    fn resolve_recovery_policy(&self, digest: &Digest) -> StationResult<RecoveryPolicy> {
        self.recovery_policies
            .get(digest)
            .cloned()
            .ok_or(StationError::InvalidEvent(
                "recovery policy target is missing",
            ))
    }

    fn resolve_recovery_policy_activation(
        &self,
        digest: &Digest,
    ) -> StationResult<RecoveryPolicyActivation> {
        self.recovery_policy_activations
            .get(digest)
            .cloned()
            .ok_or(StationError::InvalidEvent(
                "recovery policy activation target is missing",
            ))
    }

    fn current_recovery_policy_activation(&self) -> StationResult<Option<Digest>> {
        Ok(self.current_recovery_policy_activation.clone())
    }

    fn current_curator_policy(&self) -> StationResult<Option<Digest>> {
        Ok(self.current_curator_policy.clone())
    }

    fn resolve_incident_evidence(&self, digest: &Digest) -> StationResult<IncidentEvidence> {
        self.incident_evidence
            .get(digest)
            .cloned()
            .ok_or(StationError::InvalidEvent(
                "incident evidence target is missing",
            ))
    }
}

impl ReviewReceiptResolver for V2TrustStore {
    fn resolve_review_receipt(&self, digest: &Digest) -> StationResult<ReviewReceipt> {
        self.receipts
            .get(digest)
            .cloned()
            .ok_or(StationError::InvalidEvent(
                "review receipt target is missing",
            ))
    }
}
