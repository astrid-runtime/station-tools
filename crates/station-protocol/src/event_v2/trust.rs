use std::collections::BTreeMap;
use std::num::NonZeroU64;

use serde::de;
use serde::{Deserialize, Deserializer, Serialize};

use super::super::{
    ActorId, Digest, PublicationRecordV2, StationError, StationId, StationResult, put_digest,
    put_text, put_u64,
};
use super::event::{EventBodyV2, EventEnvelopeV2};
use super::key::{CURATOR_POLICY_DOMAIN, KeyDescriptor, REVIEW_DOMAIN};
use super::policy::{AuthorizedKey, sort_authorized_keys, threshold_fits, validate_key_set};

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
    receipts: BTreeMap<Digest, ReviewReceipt>,
    publications: BTreeMap<Digest, PublicationRecordV2>,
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
