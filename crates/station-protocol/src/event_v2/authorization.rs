use serde::de;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::super::{
    ActorId, Digest, StationError, StationId, StationResult, put_digest, put_text, put_u64,
};
use super::key::AUTH_DOMAIN;
use super::key::signature_bytes;

/// Roles that may appear in a detached v2 authorization.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthorizationRole {
    /// Current namespace owner.
    Owner,
    /// Incoming namespace owner proving self-possession.
    IncomingOwner,
    /// Distinct actor approval from the currently activated recovery policy.
    StationRecovery,
    /// Station curator review authority.
    StationCurator,
}

impl AuthorizationRole {
    const fn ordinal(self) -> u8 {
        match self {
            Self::Owner => 0,
            Self::IncomingOwner => 1,
            Self::StationRecovery => 2,
            Self::StationCurator => 3,
        }
    }
}

/// A detached actor signature over an authorization statement.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActorSignature {
    /// Actor identity bound to the resolved key.
    pub(super) actor: ActorId,
    /// Owner or incoming-owner role.
    pub(super) role: AuthorizationRole,
    /// Derived verification-key id.
    pub(super) key_id: Digest,
    /// Ed25519 signature bytes.
    #[serde(with = "signature_bytes")]
    pub(super) signature: [u8; 64],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActorSignatureWire {
    actor: ActorId,
    role: AuthorizationRole,
    key_id: Digest,
    #[serde(with = "signature_bytes")]
    signature: [u8; 64],
}

impl<'de> Deserialize<'de> for ActorSignature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ActorSignatureWire::deserialize(deserializer)?;
        Self::new(wire.actor, wire.role, wire.key_id, wire.signature).map_err(de::Error::custom)
    }
}

impl ActorSignature {
    /// Creates an actor signature entry.
    pub fn new(
        actor: ActorId,
        role: AuthorizationRole,
        key_id: Digest,
        signature: [u8; 64],
    ) -> StationResult<Self> {
        if role == AuthorizationRole::StationCurator {
            return Err(StationError::InvalidEvent(
                "curator signatures use CuratorReview",
            ));
        }
        Ok(Self {
            actor,
            role,
            key_id,
            signature,
        })
    }

    /// Returns the actor identity.
    pub fn actor(&self) -> &ActorId {
        &self.actor
    }

    /// Returns the role.
    pub const fn role(&self) -> AuthorizationRole {
        self.role
    }

    /// Returns the derived key id.
    pub fn key_id(&self) -> &Digest {
        &self.key_id
    }
}

/// A detached curator review receipt signature.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CuratorReview {
    /// Reviewer identity bound to the resolved curator key.
    pub(super) reviewer: ActorId,
    /// Derived curator-key id.
    pub(super) key_id: Digest,
    /// Content-addressed materialized review receipt.
    pub(super) review_receipt_digest: Digest,
    /// Historical curator policy under which this was signed.
    pub(super) curator_policy_digest: Digest,
    /// Ed25519 signature bytes.
    #[serde(with = "signature_bytes")]
    pub(super) signature: [u8; 64],
}

impl CuratorReview {
    /// Creates a curator review entry.
    pub fn new(
        reviewer: ActorId,
        key_id: Digest,
        review_receipt_digest: Digest,
        curator_policy_digest: Digest,
        signature: [u8; 64],
    ) -> Self {
        Self {
            reviewer,
            key_id,
            review_receipt_digest,
            curator_policy_digest,
            signature,
        }
    }

    /// Returns the reviewer identity.
    pub fn reviewer(&self) -> &ActorId {
        &self.reviewer
    }

    /// Returns the derived key id.
    pub fn key_id(&self) -> &Digest {
        &self.key_id
    }

    /// Returns the materialized review receipt digest.
    pub fn review_receipt_digest(&self) -> &Digest {
        &self.review_receipt_digest
    }

    /// Returns the historical curator policy digest.
    pub fn curator_policy_digest(&self) -> &Digest {
        &self.curator_policy_digest
    }
}

/// One role-distinct detached authorization entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DetachedAuthorization {
    /// Owner or incoming-owner actor signature.
    ActorSignature(ActorSignature),
    /// Station curator review signature.
    CuratorReview(CuratorReview),
}

/// Compatibility alias for callers that spell the v2 type explicitly.
pub type DetachedAuthorizationV2 = DetachedAuthorization;

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum DetachedAuthorizationWire {
    ActorSignature {
        actor: ActorId,
        role: AuthorizationRole,
        key_id: Digest,
        #[serde(with = "signature_bytes")]
        signature: [u8; 64],
    },
    CuratorReview {
        reviewer: ActorId,
        key_id: Digest,
        review_receipt_digest: Digest,
        curator_policy_digest: Digest,
        #[serde(with = "signature_bytes")]
        signature: [u8; 64],
    },
}

impl Serialize for DetachedAuthorization {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::ActorSignature(entry) => DetachedAuthorizationWire::ActorSignature {
                actor: entry.actor.clone(),
                role: entry.role,
                key_id: entry.key_id.clone(),
                signature: entry.signature,
            },
            Self::CuratorReview(entry) => DetachedAuthorizationWire::CuratorReview {
                reviewer: entry.reviewer.clone(),
                key_id: entry.key_id.clone(),
                review_receipt_digest: entry.review_receipt_digest.clone(),
                curator_policy_digest: entry.curator_policy_digest.clone(),
                signature: entry.signature,
            },
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DetachedAuthorization {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match DetachedAuthorizationWire::deserialize(deserializer)? {
            DetachedAuthorizationWire::ActorSignature {
                actor,
                role,
                key_id,
                signature,
            } => ActorSignature::new(actor, role, key_id, signature)
                .map(Self::ActorSignature)
                .map_err(de::Error::custom),
            DetachedAuthorizationWire::CuratorReview {
                reviewer,
                key_id,
                review_receipt_digest,
                curator_policy_digest,
                signature,
            } => Ok(Self::CuratorReview(CuratorReview::new(
                reviewer,
                key_id,
                review_receipt_digest,
                curator_policy_digest,
                signature,
            ))),
        }
    }
}

impl DetachedAuthorization {
    /// Returns the authorization role.
    pub const fn role(&self) -> AuthorizationRole {
        match self {
            Self::ActorSignature(entry) => entry.role,
            Self::CuratorReview(_) => AuthorizationRole::StationCurator,
        }
    }

    /// Returns the actor/reviewer identity.
    pub fn actor(&self) -> &ActorId {
        match self {
            Self::ActorSignature(entry) => &entry.actor,
            Self::CuratorReview(entry) => &entry.reviewer,
        }
    }

    pub(super) fn sort_key(&self) -> (u8, &str, &Digest, Option<&Digest>, Option<&Digest>) {
        match self {
            Self::ActorSignature(entry) => (
                entry.role.ordinal(),
                entry.actor.as_str(),
                &entry.key_id,
                None,
                None,
            ),
            Self::CuratorReview(entry) => (
                AuthorizationRole::StationCurator.ordinal(),
                entry.reviewer.as_str(),
                &entry.key_id,
                Some(&entry.review_receipt_digest),
                Some(&entry.curator_policy_digest),
            ),
        }
    }

    pub(super) fn canonical_bytes(&self, statement: &AuthorizationStatement) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self {
            Self::ActorSignature(entry) => {
                put_text(&mut bytes, "actor-signature");
                put_text(&mut bytes, entry.actor.as_str());
                put_text(
                    &mut bytes,
                    match entry.role {
                        AuthorizationRole::Owner => "owner",
                        AuthorizationRole::IncomingOwner => "incoming-owner",
                        AuthorizationRole::StationRecovery => "station-recovery",
                        AuthorizationRole::StationCurator => "station-curator",
                    },
                );
                put_digest(&mut bytes, &entry.key_id);
                bytes.extend_from_slice(&entry.signature);
            }
            Self::CuratorReview(entry) => {
                put_text(&mut bytes, "curator-review");
                put_text(&mut bytes, entry.reviewer.as_str());
                put_digest(&mut bytes, &entry.key_id);
                put_digest(&mut bytes, &entry.review_receipt_digest);
                put_digest(&mut bytes, &entry.curator_policy_digest);
                bytes.extend_from_slice(&entry.signature);
            }
        }
        // Keep this argument in the helper signature so an accidental future
        // caller cannot forget that each completed authorization is statement
        // bound before it enters the envelope digest.
        let _ = statement;
        bytes
    }
}

/// Canonical actor/reviewer intent signed by a detached authorization.
///
/// This is a pure derived wire DTO: it carries no authority or policy state,
/// and every envelope projection is rebuilt from its sealed fields before
/// verification. Public fields preserve serde/wire inspection without making
/// the envelope itself mutable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationStatement {
    /// Station identifier.
    pub station_id: StationId,
    /// Fixed event schema identifier.
    pub event_schema: String,
    /// Typed body digest.
    pub body_digest: Digest,
    /// Actor or reviewer identity from the authorization entry.
    pub actor: ActorId,
    /// Role claimed by the entry.
    pub role: AuthorizationRole,
    /// Global event sequence.
    pub sequence: u64,
    /// Prior event digest, if any.
    pub prior_event_digest: Option<Digest>,
    /// Derived key id.
    pub key_id: Digest,
    /// Required only for station-recovery actor signatures.
    pub recovery_policy_activation_digest: Option<Digest>,
    /// Required only for curator reviews.
    pub review_receipt_digest: Option<Digest>,
    /// Required only for curator reviews.
    pub curator_policy_digest: Option<Digest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationStatementWire {
    station_id: StationId,
    event_schema: String,
    body_digest: Digest,
    actor: ActorId,
    role: AuthorizationRole,
    sequence: u64,
    prior_event_digest: Option<Digest>,
    key_id: Digest,
    recovery_policy_activation_digest: Option<Digest>,
    review_receipt_digest: Option<Digest>,
    curator_policy_digest: Option<Digest>,
}

impl<'de> Deserialize<'de> for AuthorizationStatement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = AuthorizationStatementWire::deserialize(deserializer)?;
        let statement = Self {
            station_id: wire.station_id,
            event_schema: wire.event_schema,
            body_digest: wire.body_digest,
            actor: wire.actor,
            role: wire.role,
            sequence: wire.sequence,
            prior_event_digest: wire.prior_event_digest,
            key_id: wire.key_id,
            recovery_policy_activation_digest: wire.recovery_policy_activation_digest,
            review_receipt_digest: wire.review_receipt_digest,
            curator_policy_digest: wire.curator_policy_digest,
        };
        statement.validate().map_err(de::Error::custom)?;
        Ok(statement)
    }
}

impl AuthorizationStatement {
    /// Validates role-specific optional fields.
    pub fn validate(&self) -> StationResult<()> {
        match self.role {
            AuthorizationRole::Owner | AuthorizationRole::IncomingOwner => {
                if self.recovery_policy_activation_digest.is_some()
                    || self.review_receipt_digest.is_some()
                    || self.curator_policy_digest.is_some()
                {
                    return Err(StationError::InvalidEvent(
                        "owner authorization statement contains role-specific fields",
                    ));
                }
            }
            AuthorizationRole::StationRecovery => {
                if self.recovery_policy_activation_digest.is_none()
                    || self.review_receipt_digest.is_some()
                    || self.curator_policy_digest.is_some()
                {
                    return Err(StationError::InvalidEvent(
                        "recovery authorization statement has invalid bindings",
                    ));
                }
            }
            AuthorizationRole::StationCurator => {
                if self.recovery_policy_activation_digest.is_some()
                    || self.review_receipt_digest.is_none()
                    || self.curator_policy_digest.is_none()
                {
                    return Err(StationError::InvalidEvent(
                        "curator authorization statement has invalid bindings",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Returns canonical statement bytes without the domain separator.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, self.station_id.as_str());
        put_text(&mut bytes, &self.event_schema);
        put_digest(&mut bytes, &self.body_digest);
        put_text(&mut bytes, self.actor.as_str());
        put_u64(&mut bytes, u64::from(self.role.ordinal()));
        put_u64(&mut bytes, self.sequence);
        match &self.prior_event_digest {
            Some(digest) => {
                bytes.push(1);
                put_digest(&mut bytes, digest);
            }
            None => bytes.push(0),
        }
        put_digest(&mut bytes, &self.key_id);
        if let Some(digest) = &self.recovery_policy_activation_digest {
            bytes.push(1);
            put_digest(&mut bytes, digest);
        }
        match &self.review_receipt_digest {
            Some(digest) => {
                bytes.push(1);
                put_digest(&mut bytes, digest);
            }
            None => bytes.push(0),
        }
        match &self.curator_policy_digest {
            Some(digest) => {
                bytes.push(1);
                put_digest(&mut bytes, digest);
            }
            None => bytes.push(0),
        }
        bytes
    }

    /// Computes the domain-separated statement digest to sign.
    pub fn digest(&self) -> Digest {
        let mut bytes = AUTH_DOMAIN.to_vec();
        bytes.extend_from_slice(&self.canonical_bytes());
        Digest::blake3(&bytes)
    }
}
