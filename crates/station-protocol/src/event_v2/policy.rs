use std::collections::BTreeMap;
use std::num::NonZeroU64;

use serde::de;
use serde::{Deserialize, Deserializer, Serialize};

use super::super::{ActorId, Digest, StationError, StationResult, put_digest, put_text, put_u64};
use super::key::{KeyDescriptor, RECOVERY_POLICY_ACTIVATION_DOMAIN, RECOVERY_POLICY_DOMAIN};

/// Fixed schema for an actor-bound station recovery policy.
pub const RECOVERY_POLICY_SCHEMA: &str = "astrid.station.recovery-policy.v1";
/// Fixed schema for an append-only recovery-policy activation object.
pub const RECOVERY_POLICY_ACTIVATION_SCHEMA: &str = "astrid.station.recovery-policy-activation.v1";

/// An actor-bound key in an owner or curator policy.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedKey {
    /// Actor identity that this key is permitted to represent.
    pub(super) actor: ActorId,
    /// Authenticated verification-key descriptor.
    pub(super) descriptor: KeyDescriptor,
}

impl AuthorizedKey {
    /// Creates an actor-bound key.
    pub fn new(actor: ActorId, descriptor: KeyDescriptor) -> Self {
        Self { actor, descriptor }
    }

    /// Derived content-addressed key identifier.
    pub fn key_id(&self) -> Digest {
        self.descriptor.key_id()
    }

    /// Returns the actor bound to this key.
    pub fn actor(&self) -> &ActorId {
        &self.actor
    }

    /// Returns the authenticated key descriptor.
    pub fn descriptor(&self) -> &KeyDescriptor {
        &self.descriptor
    }

    /// Canonical bytes for policy sorting and hashing.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, self.actor.as_str());
        bytes.extend_from_slice(&self.descriptor.canonical_bytes());
        bytes
    }
}

pub(super) fn sort_authorized_keys(keys: &mut [AuthorizedKey]) {
    keys.sort_by(|left, right| {
        left.actor
            .as_str()
            .cmp(right.actor.as_str())
            .then_with(|| left.key_id().as_bytes().cmp(right.key_id().as_bytes()))
    });
}

fn keys_are_canonical(keys: &[AuthorizedKey]) -> bool {
    keys.windows(2).all(|pair| {
        pair[0]
            .actor
            .as_str()
            .cmp(pair[1].actor.as_str())
            .then_with(|| pair[0].key_id().as_bytes().cmp(pair[1].key_id().as_bytes()))
            .is_lt()
    })
}

pub(super) fn validate_key_set(keys: &[AuthorizedKey]) -> StationResult<()> {
    if keys.is_empty() {
        return Err(StationError::InvalidEvent("key policy must not be empty"));
    }
    if !keys_are_canonical(keys) && keys.len() > 1 {
        return Err(StationError::InvalidEvent(
            "key policy keys are not canonical",
        ));
    }
    let mut ids = BTreeMap::<Digest, ActorId>::new();
    for key in keys {
        if ids.insert(key.key_id(), key.actor.clone()).is_some() {
            return Err(StationError::InvalidEvent(
                "key identifier is bound to more than one key entry",
            ));
        }
    }
    Ok(())
}

/// A non-empty threshold policy over actor-bound keys.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPolicy {
    /// Canonical sorted unique actor/key entries.
    pub(super) keys: Vec<AuthorizedKey>,
    /// Number of distinct verified key ids required. Owner policies count
    /// active keys, unlike curator policies, which count reviewer actors.
    pub(super) threshold: NonZeroU64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyPolicyWire {
    keys: Vec<AuthorizedKey>,
    threshold: NonZeroU64,
}

impl<'de> Deserialize<'de> for KeyPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = KeyPolicyWire::deserialize(deserializer)?;
        let policy = Self {
            keys: wire.keys,
            threshold: wire.threshold,
        };
        policy.validate().map_err(de::Error::custom)?;
        Ok(policy)
    }
}

impl KeyPolicy {
    /// Creates a policy with an explicitly non-zero threshold.
    pub fn new(keys: Vec<AuthorizedKey>, threshold: NonZeroU64) -> StationResult<Self> {
        let mut keys = keys;
        sort_authorized_keys(&mut keys);
        validate_key_set(&keys)?;
        if !threshold_fits(threshold, keys.len()) {
            return Err(StationError::InvalidEvent(
                "key policy threshold exceeds active keys",
            ));
        }
        Ok(Self { keys, threshold })
    }

    /// Convenience constructor for an integer threshold.
    pub fn from_u64(keys: Vec<AuthorizedKey>, threshold: u64) -> StationResult<Self> {
        let threshold = NonZeroU64::new(threshold).ok_or(StationError::InvalidEvent(
            "key policy threshold must be non-zero",
        ))?;
        Self::new(keys, threshold)
    }

    /// Validates an already decoded policy without normalizing it.
    pub fn validate(&self) -> StationResult<()> {
        validate_key_set(&self.keys)?;
        if !threshold_fits(self.threshold, self.keys.len()) {
            return Err(StationError::InvalidEvent(
                "key policy threshold exceeds active keys",
            ));
        }
        Ok(())
    }

    /// Returns canonical policy bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_u64(&mut bytes, self.threshold.get());
        put_u64(&mut bytes, count_as_u64(self.keys.len()));
        for key in &self.keys {
            bytes.extend_from_slice(&key.canonical_bytes());
        }
        bytes
    }

    /// Finds the unique key entry for a derived key id.
    pub fn find(&self, key_id: &Digest) -> Option<&AuthorizedKey> {
        self.keys.iter().find(|key| key.key_id() == *key_id)
    }

    /// Returns canonical active keys.
    pub fn keys(&self) -> &[AuthorizedKey] {
        &self.keys
    }

    /// Returns the non-zero threshold.
    pub const fn threshold(&self) -> NonZeroU64 {
        self.threshold
    }
}

/// A non-empty actor-bound threshold policy used only by namespace recovery.
///
/// Recovery thresholds count distinct actors, not key ids.  An actor may have
/// more than one enrolled key so that key rotation does not silently change
/// the emergency quorum.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicy {
    /// Fixed recovery-policy schema.
    schema: String,
    /// Canonical sorted actor-bound recovery keys.
    keys: Vec<AuthorizedKey>,
    /// Number of distinct recovery actors required.
    threshold: NonZeroU64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryPolicyWire {
    schema: String,
    keys: Vec<AuthorizedKey>,
    threshold: NonZeroU64,
}

impl<'de> Deserialize<'de> for RecoveryPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = RecoveryPolicyWire::deserialize(deserializer)?;
        Self::from_parts(wire.schema, wire.keys, wire.threshold).map_err(de::Error::custom)
    }
}

impl RecoveryPolicy {
    /// Creates a recovery policy and canonicalizes its key ordering.
    pub fn new(keys: Vec<AuthorizedKey>, threshold: NonZeroU64) -> StationResult<Self> {
        let mut keys = keys;
        sort_authorized_keys(&mut keys);
        Self::from_parts(RECOVERY_POLICY_SCHEMA.to_owned(), keys, threshold)
    }

    /// Convenience constructor for an integer threshold.
    pub fn from_u64(keys: Vec<AuthorizedKey>, threshold: u64) -> StationResult<Self> {
        let threshold = NonZeroU64::new(threshold).ok_or(StationError::InvalidEvent(
            "recovery policy threshold must be non-zero",
        ))?;
        Self::new(keys, threshold)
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

    /// Validates schema, canonical ordering, key uniqueness, and actor quorum.
    pub fn validate(&self) -> StationResult<()> {
        if self.schema != RECOVERY_POLICY_SCHEMA {
            return Err(StationError::InvalidEvent(
                "unsupported recovery policy schema",
            ));
        }
        validate_key_set(&self.keys)?;
        let actor_count = self
            .keys
            .iter()
            .map(AuthorizedKey::actor)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        if !threshold_fits(self.threshold, actor_count) {
            return Err(StationError::InvalidEvent(
                "recovery policy threshold exceeds distinct recovery actors",
            ));
        }
        Ok(())
    }

    /// Returns canonical bytes for content addressing.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, &self.schema);
        put_u64(&mut bytes, self.threshold.get());
        put_u64(
            &mut bytes,
            u64::try_from(self.keys.len())
                .expect("recovery policy key vector exceeds u64 wire capacity"),
        );
        for key in &self.keys {
            bytes.extend_from_slice(&key.canonical_bytes());
        }
        bytes
    }

    /// Computes the immutable content address of this policy.
    pub fn digest(&self) -> Digest {
        let mut bytes = RECOVERY_POLICY_DOMAIN.to_vec();
        bytes.extend_from_slice(&self.canonical_bytes());
        Digest::blake3(&bytes)
    }

    /// Resolves a recovery key id to its actor-bound entry.
    pub fn find(&self, key_id: &Digest) -> Option<&AuthorizedKey> {
        self.keys.iter().find(|key| key.key_id() == *key_id)
    }

    /// Returns canonical recovery keys.
    pub fn keys(&self) -> &[AuthorizedKey] {
        &self.keys
    }

    /// Returns the distinct-actor threshold.
    pub const fn threshold(&self) -> NonZeroU64 {
        self.threshold
    }

    /// Returns the fixed policy schema.
    pub fn schema(&self) -> &str {
        &self.schema
    }
}

/// An append-only activation of one materialized [`RecoveryPolicy`].
///
/// Activation objects are TUF-addressed records, not event authority.  A
/// verifier must validate the complete epoch/prior chain and resolve the
/// policy digest before accepting a recovery event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicyActivation {
    /// Fixed activation schema.
    schema: String,
    /// Monotonic activation epoch; the first activation is epoch zero.
    epoch: u64,
    /// Digest of the immediately prior activation, if any.
    prior_activation_digest: Option<Digest>,
    /// Digest of the materialized recovery policy.
    policy_digest: Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryPolicyActivationWire {
    schema: String,
    epoch: u64,
    prior_activation_digest: Option<Digest>,
    policy_digest: Digest,
}

impl<'de> Deserialize<'de> for RecoveryPolicyActivation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = RecoveryPolicyActivationWire::deserialize(deserializer)?;
        let activation = Self {
            schema: wire.schema,
            epoch: wire.epoch,
            prior_activation_digest: wire.prior_activation_digest,
            policy_digest: wire.policy_digest,
        };
        activation.validate_shape().map_err(de::Error::custom)?;
        Ok(activation)
    }
}

impl RecoveryPolicyActivation {
    /// Creates an activation record after checking epoch/prior shape.
    pub fn new(
        epoch: u64,
        prior_activation_digest: Option<Digest>,
        policy_digest: Digest,
    ) -> StationResult<Self> {
        let activation = Self {
            schema: RECOVERY_POLICY_ACTIVATION_SCHEMA.to_owned(),
            epoch,
            prior_activation_digest,
            policy_digest,
        };
        activation.validate_shape()?;
        Ok(activation)
    }

    /// Validates schema-local epoch encoding. Chain validation is ledger/TUF
    /// state and therefore happens when the activation is resolved.
    pub fn validate_shape(&self) -> StationResult<()> {
        if self.schema != RECOVERY_POLICY_ACTIVATION_SCHEMA {
            return Err(StationError::InvalidEvent(
                "unsupported recovery policy activation schema",
            ));
        }
        if (self.epoch == 0 && self.prior_activation_digest.is_some())
            || (self.epoch > 0 && self.prior_activation_digest.is_none())
        {
            return Err(StationError::InvalidEvent(
                "recovery policy activation prior digest does not match epoch",
            ));
        }
        Ok(())
    }

    /// Returns canonical activation bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, &self.schema);
        put_u64(&mut bytes, self.epoch);
        match &self.prior_activation_digest {
            Some(digest) => {
                bytes.push(1);
                put_digest(&mut bytes, digest);
            }
            None => bytes.push(0),
        }
        put_digest(&mut bytes, &self.policy_digest);
        bytes
    }

    /// Computes the immutable activation digest.
    pub fn digest(&self) -> Digest {
        let mut bytes = RECOVERY_POLICY_ACTIVATION_DOMAIN.to_vec();
        bytes.extend_from_slice(&self.canonical_bytes());
        Digest::blake3(&bytes)
    }

    /// Returns the activation epoch.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the prior activation digest.
    pub fn prior_activation_digest(&self) -> Option<&Digest> {
        self.prior_activation_digest.as_ref()
    }

    /// Returns the materialized recovery policy digest.
    pub fn policy_digest(&self) -> &Digest {
        &self.policy_digest
    }

    /// Returns the fixed activation schema.
    pub fn schema(&self) -> &str {
        &self.schema
    }
}

/// Compares a policy threshold with a collection length without narrowing the
/// threshold.  A policy with a threshold larger than the representable length
/// is never satisfiable, even on a target where `usize` is narrower than `u64`.
pub(super) fn threshold_fits(threshold: NonZeroU64, len: usize) -> bool {
    u64::try_from(len).is_ok_and(|count| threshold.get() <= count)
}

/// Checks whether a verified set meets a threshold without lossy casts.
pub(super) fn threshold_satisfied(threshold: NonZeroU64, count: usize) -> bool {
    threshold_fits(threshold, count)
}

fn count_as_u64(len: usize) -> u64 {
    match u64::try_from(len) {
        Ok(value) => value,
        Err(_) => panic!("event-v2 collection length exceeds u64 wire capacity"),
    }
}

/// Namespace owner authority state reconstructed during replay.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum OwnerAuthorityState {
    /// A namespace with usable owner authority.
    Active {
        /// Current owner actor.
        owner: ActorId,
        /// Active owner threshold policy.
        policy: KeyPolicy,
    },
    /// A namespace suspended by emergency revocation.
    Frozen {
        /// Owner actor at the time the namespace was frozen.
        owner: ActorId,
        /// Remaining keys retained for audit/recovery, never authority.
        remaining_keys: Vec<AuthorizedKey>,
        /// Threshold before the namespace was frozen.
        prior_threshold: NonZeroU64,
        /// Event that caused the freeze.
        frozen_by_event: Digest,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
enum OwnerAuthorityStateWire {
    Active {
        owner: ActorId,
        policy: KeyPolicy,
    },
    Frozen {
        owner: ActorId,
        remaining_keys: Vec<AuthorizedKey>,
        prior_threshold: NonZeroU64,
        frozen_by_event: Digest,
    },
}

impl<'de> Deserialize<'de> for OwnerAuthorityState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let state = match OwnerAuthorityStateWire::deserialize(deserializer)? {
            OwnerAuthorityStateWire::Active { owner, policy } => Self::Active { owner, policy },
            OwnerAuthorityStateWire::Frozen {
                owner,
                remaining_keys,
                prior_threshold,
                frozen_by_event,
            } => Self::Frozen {
                owner,
                remaining_keys,
                prior_threshold,
                frozen_by_event,
            },
        };
        state.validate().map_err(de::Error::custom)?;
        Ok(state)
    }
}

impl OwnerAuthorityState {
    /// Validates canonical state invariants.
    pub fn validate(&self) -> StationResult<()> {
        match self {
            Self::Active { owner, policy } => {
                policy.validate()?;
                if policy.keys.iter().any(|key| key.actor != *owner) {
                    return Err(StationError::InvalidEvent(
                        "active owner policy contains a different actor",
                    ));
                }
            }
            Self::Frozen {
                owner: _,
                remaining_keys,
                prior_threshold: _,
                frozen_by_event: _,
            } => {
                let mut keys = remaining_keys.clone();
                sort_authorized_keys(&mut keys);
                if keys != *remaining_keys {
                    return Err(StationError::InvalidEvent(
                        "frozen remaining keys are not canonical",
                    ));
                }
                validate_key_set_if_nonempty(remaining_keys)?;
            }
        }
        Ok(())
    }

    /// Returns whether this state can authorize an owner action.
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }

    /// Returns the current owner actor.
    pub fn owner(&self) -> &ActorId {
        match self {
            Self::Active { owner, .. } | Self::Frozen { owner, .. } => owner,
        }
    }
}

pub(super) fn validate_key_set_if_nonempty(keys: &[AuthorizedKey]) -> StationResult<()> {
    if keys.is_empty() {
        return Ok(());
    }
    validate_key_set(keys)
}
