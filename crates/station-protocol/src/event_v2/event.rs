use serde::de;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::super::{
    ActorId, Digest, Namespace, PublicationKey, StationError, StationEvent, StationEventKind,
    StationId, StationIdentity, StationResult, canonical_rfc3339_utc, put_digest,
    put_publication_key, put_station_event, put_text, put_u64,
};
use super::authorization::{AuthorizationRole, AuthorizationStatement, DetachedAuthorization};
use super::key::{EVENT_BODY_DOMAIN, EVENT_DOMAIN_V2, EVENT_SCHEMA_V2};
use super::namespace::{
    NamespaceClaimV2, NamespaceTransferV2, RevokeMode, RevokeNamespaceKey, RotateNamespaceKey,
};

/// A typed v2 event body.  The body determines the authorization subject.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventBodyV2 {
    /// Admit a new immutable publication.
    AdmitPublication {
        /// Publication coordinate/version.
        publication: PublicationKey,
        /// Exact sealed publication digest.
        publication_digest: Digest,
    },
    /// Apply one allowed publication lifecycle or metadata event.
    Publication(StationEvent),
    /// Establish the initial namespace owner policy.
    NamespaceClaim(NamespaceClaimV2),
    /// Transfer a namespace to an incoming owner policy.
    NamespaceTransfer(NamespaceTransferV2),
    /// Rotate the active owner policy.
    RotateNamespaceKey(RotateNamespaceKey),
    /// Revoke namespace keys.
    RevokeNamespaceKey(RevokeNamespaceKey),
    /// Recover a namespace from an exact frozen event using three distinct
    /// non-substitutable authority roles.
    RecoverNamespace {
        /// Namespace being recovered.
        namespace: Namespace,
        /// Exact emergency-freeze event digest.
        frozen_by_event: Digest,
        /// New owner actor.
        new_owner: ActorId,
        /// New owner key policy.
        new_policy: super::policy::KeyPolicy,
        /// Exact current recovery-policy activation digest.
        recovery_policy_activation_digest: Digest,
        /// Exact current curator-policy digest required for receipts.
        curator_policy_digest: Digest,
        /// Materialized incident-evidence digest.
        incident_digest: Digest,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum EventBodyV2Wire {
    AdmitPublication {
        publication: PublicationKey,
        publication_digest: Digest,
    },
    Publication {
        event: StationEvent,
    },
    NamespaceClaim {
        namespace: Namespace,
        owner: ActorId,
        owner_policy: super::policy::KeyPolicy,
        security_contact: String,
        #[serde(rename = "repository_url")]
        repository: super::super::MirrorUrl,
        github_owner_id: u64,
        github_repository_id: u64,
        license: String,
        reserved_authority: Option<StationId>,
    },
    NamespaceTransfer {
        namespace: Namespace,
        from_owner: ActorId,
        to_owner: ActorId,
        incoming_policy: super::policy::KeyPolicy,
    },
    RotateNamespaceKey {
        namespace: Namespace,
        add: Vec<super::policy::AuthorizedKey>,
        retire: Vec<Digest>,
        threshold: std::num::NonZeroU64,
    },
    RevokeNamespaceKey {
        namespace: Namespace,
        key_ids: Vec<Digest>,
        reason: String,
        mode: RevokeMode,
    },
    RecoverNamespace {
        namespace: Namespace,
        frozen_by_event: Digest,
        new_owner: ActorId,
        new_policy: super::policy::KeyPolicy,
        recovery_policy_activation_digest: Digest,
        curator_policy_digest: Digest,
        incident_digest: Digest,
    },
}

impl Serialize for EventBodyV2 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let wire = match self {
            Self::AdmitPublication {
                publication,
                publication_digest,
            } => EventBodyV2Wire::AdmitPublication {
                publication: publication.clone(),
                publication_digest: publication_digest.clone(),
            },
            Self::Publication(event) => EventBodyV2Wire::Publication {
                event: event.clone(),
            },
            Self::NamespaceClaim(claim) => EventBodyV2Wire::NamespaceClaim {
                namespace: claim.namespace.clone(),
                owner: claim.owner.clone(),
                owner_policy: claim.owner_policy.clone(),
                security_contact: claim.security_contact.clone(),
                repository: claim.repository.clone(),
                github_owner_id: claim.github_owner_id,
                github_repository_id: claim.github_repository_id,
                license: claim.license.clone(),
                reserved_authority: claim.reserved_authority.clone(),
            },
            Self::NamespaceTransfer(transfer) => EventBodyV2Wire::NamespaceTransfer {
                namespace: transfer.namespace.clone(),
                from_owner: transfer.from_owner.clone(),
                to_owner: transfer.to_owner.clone(),
                incoming_policy: transfer.incoming_policy.clone(),
            },
            Self::RotateNamespaceKey(rotation) => EventBodyV2Wire::RotateNamespaceKey {
                namespace: rotation.namespace.clone(),
                add: rotation.add.clone(),
                retire: rotation.retire.clone(),
                threshold: rotation.threshold,
            },
            Self::RevokeNamespaceKey(revocation) => EventBodyV2Wire::RevokeNamespaceKey {
                namespace: revocation.namespace.clone(),
                key_ids: revocation.key_ids.clone(),
                reason: revocation.reason.clone(),
                mode: revocation.mode,
            },
            Self::RecoverNamespace {
                namespace,
                frozen_by_event,
                new_owner,
                new_policy,
                recovery_policy_activation_digest,
                curator_policy_digest,
                incident_digest,
            } => EventBodyV2Wire::RecoverNamespace {
                namespace: namespace.clone(),
                frozen_by_event: frozen_by_event.clone(),
                new_owner: new_owner.clone(),
                new_policy: new_policy.clone(),
                recovery_policy_activation_digest: recovery_policy_activation_digest.clone(),
                curator_policy_digest: curator_policy_digest.clone(),
                incident_digest: incident_digest.clone(),
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EventBodyV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = EventBodyV2Wire::deserialize(deserializer)?;
        let body = match wire {
            EventBodyV2Wire::AdmitPublication {
                publication,
                publication_digest,
            } => Self::AdmitPublication {
                publication,
                publication_digest,
            },
            EventBodyV2Wire::Publication { event } => Self::Publication(event),
            EventBodyV2Wire::NamespaceClaim {
                namespace,
                owner,
                owner_policy,
                security_contact,
                repository,
                github_owner_id,
                github_repository_id,
                license,
                reserved_authority,
            } => NamespaceClaimV2::new(
                namespace,
                owner,
                owner_policy,
                security_contact,
                repository,
                github_owner_id,
                github_repository_id,
                license,
                reserved_authority,
            )
            .map(Self::NamespaceClaim)
            .map_err(de::Error::custom)?,
            EventBodyV2Wire::NamespaceTransfer {
                namespace,
                from_owner,
                to_owner,
                incoming_policy,
            } => NamespaceTransferV2::new(namespace, from_owner, to_owner, incoming_policy)
                .map(Self::NamespaceTransfer)
                .map_err(de::Error::custom)?,
            EventBodyV2Wire::RotateNamespaceKey {
                namespace,
                add,
                retire,
                threshold,
            } => RotateNamespaceKey::new(namespace, add, retire, threshold)
                .map(Self::RotateNamespaceKey)
                .map_err(de::Error::custom)?,
            EventBodyV2Wire::RevokeNamespaceKey {
                namespace,
                key_ids,
                reason,
                mode,
            } => RevokeNamespaceKey::new(namespace, key_ids, reason, mode)
                .map(Self::RevokeNamespaceKey)
                .map_err(de::Error::custom)?,
            EventBodyV2Wire::RecoverNamespace {
                namespace,
                frozen_by_event,
                new_owner,
                new_policy,
                recovery_policy_activation_digest,
                curator_policy_digest,
                incident_digest,
            } => Self::RecoverNamespace {
                namespace,
                frozen_by_event,
                new_owner,
                new_policy,
                recovery_policy_activation_digest,
                curator_policy_digest,
                incident_digest,
            },
        };
        body.validate().map_err(de::Error::custom)?;
        Ok(body)
    }
}

impl EventBodyV2 {
    /// Validates body-specific invariants and rejects legacy owner changes.
    pub fn validate(&self) -> StationResult<()> {
        match self {
            Self::AdmitPublication {
                publication,
                publication_digest: _,
            } => {
                let _ = publication;
            }
            Self::Publication(event) => {
                if event.kind() == StationEventKind::OwnerChange {
                    return Err(StationError::InvalidEvent(
                        "legacy OwnerChange is not valid in event-v2",
                    ));
                }
                event.validate().map_err(|_| {
                    StationError::InvalidEvent("invalid publication lifecycle body")
                })?;
            }
            Self::NamespaceClaim(claim) => {
                claim.validate()?;
            }
            Self::NamespaceTransfer(transfer) => {
                transfer.validate()?;
            }
            Self::RotateNamespaceKey(rotation) => {
                rotation.validate()?;
            }
            Self::RevokeNamespaceKey(revocation) => {
                revocation.validate()?;
            }
            Self::RecoverNamespace {
                namespace: _,
                frozen_by_event: _,
                new_owner,
                new_policy,
                recovery_policy_activation_digest: _,
                curator_policy_digest: _,
                incident_digest: _,
            } => {
                new_policy.validate()?;
                if new_policy.keys().iter().any(|key| key.actor() != new_owner) {
                    return Err(StationError::InvalidEvent(
                        "recovery new-owner policy contains a different actor",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Returns the station id bound by this body, when it has one.
    pub fn station_id(&self) -> Option<&StationId> {
        match self {
            Self::AdmitPublication { publication, .. } => Some(&publication.station_id),
            Self::Publication(event) => Some(&event.publication().station_id),
            Self::NamespaceClaim(_)
            | Self::NamespaceTransfer(_)
            | Self::RotateNamespaceKey(_)
            | Self::RevokeNamespaceKey(_)
            | Self::RecoverNamespace { .. } => None,
        }
    }

    /// Derives the review subject without accepting a caller-supplied target.
    pub fn review_subject(&self) -> ReviewSubject {
        match self {
            Self::AdmitPublication {
                publication_digest, ..
            } => ReviewSubject::PublicationDigest(publication_digest.clone()),
            Self::Publication(event) => ReviewSubject::Publication(event.publication().clone()),
            Self::NamespaceClaim(claim) => ReviewSubject::Namespace(claim.namespace.clone()),
            Self::NamespaceTransfer(transfer) => {
                ReviewSubject::Namespace(transfer.namespace.clone())
            }
            Self::RotateNamespaceKey(rotation) => {
                ReviewSubject::Namespace(rotation.namespace.clone())
            }
            Self::RevokeNamespaceKey(revocation) => {
                ReviewSubject::Namespace(revocation.namespace.clone())
            }
            Self::RecoverNamespace { namespace, .. } => ReviewSubject::Namespace(namespace.clone()),
        }
    }

    /// Returns the body canonical bytes without its domain prefix.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self {
            Self::AdmitPublication {
                publication,
                publication_digest,
            } => {
                put_text(&mut bytes, "admit-publication");
                put_publication_key(&mut bytes, publication);
                put_digest(&mut bytes, publication_digest);
            }
            Self::Publication(event) => {
                put_text(&mut bytes, "publication");
                put_station_event(&mut bytes, event);
            }
            Self::NamespaceClaim(claim) => {
                put_text(&mut bytes, "namespace-claim");
                bytes.extend_from_slice(&claim.canonical_bytes());
            }
            Self::NamespaceTransfer(transfer) => {
                put_text(&mut bytes, "namespace-transfer");
                bytes.extend_from_slice(&transfer.canonical_bytes());
            }
            Self::RotateNamespaceKey(rotation) => {
                put_text(&mut bytes, "rotate-namespace-key");
                bytes.extend_from_slice(&rotation.canonical_bytes());
            }
            Self::RevokeNamespaceKey(revocation) => {
                put_text(&mut bytes, "revoke-namespace-key");
                bytes.extend_from_slice(&revocation.canonical_bytes());
            }
            Self::RecoverNamespace {
                namespace,
                frozen_by_event,
                new_owner,
                new_policy,
                recovery_policy_activation_digest,
                curator_policy_digest,
                incident_digest,
            } => {
                put_text(&mut bytes, "recover-namespace");
                put_text(&mut bytes, namespace.as_str());
                put_digest(&mut bytes, frozen_by_event);
                put_text(&mut bytes, new_owner.as_str());
                bytes.extend_from_slice(&new_policy.canonical_bytes());
                put_digest(&mut bytes, recovery_policy_activation_digest);
                put_digest(&mut bytes, curator_policy_digest);
                put_digest(&mut bytes, incident_digest);
            }
        }
        bytes
    }

    /// Computes the domain-separated body digest.
    pub fn body_digest(&self) -> Digest {
        let mut bytes = EVENT_BODY_DOMAIN.to_vec();
        bytes.extend_from_slice(&self.canonical_bytes());
        Digest::blake3(&bytes)
    }
}

/// A subject derived from a typed event body.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReviewSubject {
    /// A publication admission digest.
    PublicationDigest(Digest),
    /// A publication lifecycle key.
    Publication(PublicationKey),
    /// A namespace authority subject.
    Namespace(Namespace),
    /// A recovery-policy activation object.
    RecoveryPolicyActivation(Digest),
}

impl ReviewSubject {
    pub(super) fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self {
            Self::PublicationDigest(digest) => {
                put_text(&mut bytes, "publication-digest");
                put_digest(&mut bytes, digest);
            }
            Self::Publication(key) => {
                put_text(&mut bytes, "publication");
                put_publication_key(&mut bytes, key);
            }
            Self::Namespace(namespace) => {
                put_text(&mut bytes, "namespace");
                put_text(&mut bytes, namespace.as_str());
            }
            Self::RecoveryPolicyActivation(digest) => {
                put_text(&mut bytes, "recovery-policy-activation");
                put_digest(&mut bytes, digest);
            }
        }
        bytes
    }
}

/// A sealed hash-chained event-v2 envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelopeV2 {
    /// Fixed v2 schema.
    schema: String,
    /// Station trust identity.
    station: StationIdentity,
    /// Contiguous global sequence.
    sequence: u64,
    /// Station-assigned canonical timestamp.
    recorded_at: String,
    /// Proposer/recorder attribution, never signer identity.
    actor: ActorId,
    /// Role-distinct detached authorizations.
    authorizations: Vec<DetachedAuthorization>,
    /// Previous envelope digest.
    prior_event_digest: Option<Digest>,
    /// Typed event body.
    body: EventBodyV2,
    /// Completed envelope digest.
    event_digest: Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventEnvelopeV2Wire {
    schema: String,
    station: StationIdentity,
    sequence: u64,
    recorded_at: String,
    actor: ActorId,
    authorizations: Vec<DetachedAuthorization>,
    prior_event_digest: Option<Digest>,
    body: EventBodyV2,
    event_digest: Digest,
}

impl<'de> Deserialize<'de> for EventEnvelopeV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = EventEnvelopeV2Wire::deserialize(deserializer)?;
        let envelope = Self {
            schema: wire.schema,
            station: wire.station,
            sequence: wire.sequence,
            recorded_at: wire.recorded_at,
            actor: wire.actor,
            authorizations: wire.authorizations,
            prior_event_digest: wire.prior_event_digest,
            body: wire.body,
            event_digest: wire.event_digest,
        };
        envelope.verify_digest().map_err(de::Error::custom)?;
        Ok(envelope)
    }
}

impl EventEnvelopeV2 {
    /// Seals a v2 envelope after checking canonical authorization ordering.
    pub fn new(
        station: StationIdentity,
        sequence: u64,
        recorded_at: impl Into<String>,
        actor: ActorId,
        prior_event_digest: Option<Digest>,
        body: EventBodyV2,
        authorizations: Vec<DetachedAuthorization>,
    ) -> StationResult<Self> {
        Self::seal(
            station,
            sequence,
            recorded_at,
            actor,
            prior_event_digest,
            body,
            authorizations,
        )
    }

    /// Alias for [`EventEnvelopeV2::new`].
    pub fn seal(
        station: StationIdentity,
        sequence: u64,
        recorded_at: impl Into<String>,
        actor: ActorId,
        prior_event_digest: Option<Digest>,
        body: EventBodyV2,
        authorizations: Vec<DetachedAuthorization>,
    ) -> StationResult<Self> {
        body.validate()?;
        if sequence == 0 {
            return Err(StationError::InvalidEvent(
                "event sequence must be non-zero",
            ));
        }
        let recorded_at = canonical_rfc3339_utc(&recorded_at.into())?;
        if (sequence == 1 && prior_event_digest.is_some())
            || (sequence > 1 && prior_event_digest.is_none())
        {
            return Err(StationError::InvalidEvent(
                "event prior digest does not match sequence",
            ));
        }
        validate_authorization_order(&authorizations)?;
        let mut envelope = Self {
            schema: EVENT_SCHEMA_V2.to_owned(),
            station,
            sequence,
            recorded_at,
            actor,
            authorizations,
            prior_event_digest,
            body,
            event_digest: Digest::blake3(&[0; 32]),
        };
        for authorization in &envelope.authorizations {
            envelope.authorization_statement(authorization).validate()?;
        }
        envelope.event_digest = Digest::blake3(&envelope.domain_separated_bytes());
        Ok(envelope)
    }

    /// Recomputes and verifies the envelope digest and structural invariants.
    pub fn verify_digest(&self) -> StationResult<()> {
        if self.schema != EVENT_SCHEMA_V2 {
            return Err(StationError::InvalidEvent("unsupported event-v2 schema"));
        }
        if self.sequence == 0 {
            return Err(StationError::InvalidEvent(
                "event sequence must be non-zero",
            ));
        }
        let canonical_time = canonical_rfc3339_utc(&self.recorded_at)?;
        if canonical_time != self.recorded_at {
            return Err(StationError::InvalidEvent(
                "event timestamp is not canonical RFC3339 UTC",
            ));
        }
        if (self.sequence == 1 && self.prior_event_digest.is_some())
            || (self.sequence > 1 && self.prior_event_digest.is_none())
        {
            return Err(StationError::InvalidEvent(
                "event prior digest does not match sequence",
            ));
        }
        self.body.validate()?;
        if let Some(body_station) = self.body.station_id()
            && body_station != &self.station.station_id
        {
            return Err(StationError::WrongStation {
                event: body_station.clone(),
                expected: self.station.station_id.clone(),
            });
        }
        validate_authorization_order(&self.authorizations)?;
        for authorization in &self.authorizations {
            self.authorization_statement(authorization).validate()?;
        }
        let expected = Digest::blake3(&self.domain_separated_bytes());
        if expected != self.event_digest {
            return Err(StationError::PublicationDigestMismatch);
        }
        Ok(())
    }

    /// Returns the v2 body digest.
    pub fn body_digest(&self) -> Digest {
        self.body.body_digest()
    }

    /// Returns a statement projection for one authorization entry.
    pub fn authorization_statement(
        &self,
        authorization: &DetachedAuthorization,
    ) -> AuthorizationStatement {
        match authorization {
            DetachedAuthorization::ActorSignature(entry) => AuthorizationStatement {
                station_id: self.station.station_id.clone(),
                event_schema: self.schema.clone(),
                body_digest: self.body_digest(),
                actor: entry.actor.clone(),
                role: entry.role,
                sequence: self.sequence,
                prior_event_digest: self.prior_event_digest.clone(),
                key_id: entry.key_id.clone(),
                recovery_policy_activation_digest: match self.body() {
                    EventBodyV2::RecoverNamespace {
                        recovery_policy_activation_digest,
                        ..
                    } if entry.role == AuthorizationRole::StationRecovery => {
                        Some(recovery_policy_activation_digest.clone())
                    }
                    _ => None,
                },
                review_receipt_digest: None,
                curator_policy_digest: None,
            },
            DetachedAuthorization::CuratorReview(entry) => AuthorizationStatement {
                station_id: self.station.station_id.clone(),
                event_schema: self.schema.clone(),
                body_digest: self.body_digest(),
                actor: entry.reviewer.clone(),
                role: AuthorizationRole::StationCurator,
                sequence: self.sequence,
                prior_event_digest: self.prior_event_digest.clone(),
                key_id: entry.key_id.clone(),
                recovery_policy_activation_digest: None,
                review_receipt_digest: Some(entry.review_receipt_digest.clone()),
                curator_policy_digest: Some(entry.curator_policy_digest.clone()),
            },
        }
    }

    /// Returns canonical envelope bytes without its domain separator.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, &self.schema);
        put_text(&mut bytes, self.station.station_id.as_str());
        put_digest(&mut bytes, self.station.trust_root.digest());
        put_u64(&mut bytes, self.sequence);
        put_text(&mut bytes, &self.recorded_at);
        put_text(&mut bytes, self.actor.as_str());
        put_event_body_v2(&mut bytes, &self.body);
        match &self.prior_event_digest {
            Some(digest) => {
                bytes.push(1);
                put_digest(&mut bytes, digest);
            }
            None => bytes.push(0),
        }
        put_u64(
            &mut bytes,
            u64::try_from(self.authorizations.len())
                .expect("event authorization vector exceeds u64 wire capacity"),
        );
        for authorization in &self.authorizations {
            let statement = self.authorization_statement(authorization);
            bytes.extend_from_slice(&statement.canonical_bytes());
            bytes.extend_from_slice(&authorization.canonical_bytes(&statement));
        }
        bytes
    }

    /// Returns the event digest.
    pub fn event_digest(&self) -> &Digest {
        &self.event_digest
    }

    /// Returns the fixed schema identifier.
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// Returns the bound Station identity.
    pub fn station(&self) -> &StationIdentity {
        &self.station
    }

    /// Returns the sequence number.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the Station-assigned timestamp.
    pub fn recorded_at(&self) -> &str {
        &self.recorded_at
    }

    /// Returns proposer/recorder attribution.
    pub fn actor(&self) -> &ActorId {
        &self.actor
    }

    /// Returns the canonical authorization vector.
    pub fn authorizations(&self) -> &[DetachedAuthorization] {
        &self.authorizations
    }

    /// Returns the prior event digest, if any.
    pub fn prior_event_digest(&self) -> Option<&Digest> {
        self.prior_event_digest.as_ref()
    }

    /// Returns the typed event body.
    pub fn body(&self) -> &EventBodyV2 {
        &self.body
    }

    /// Returns the domain-separated digest input.
    pub fn domain_separated_bytes(&self) -> Vec<u8> {
        let mut bytes = EVENT_DOMAIN_V2.to_vec();
        bytes.extend_from_slice(&self.canonical_bytes());
        bytes
    }
}

fn put_event_body_v2(bytes: &mut Vec<u8>, body: &EventBodyV2) {
    bytes.extend_from_slice(&body.canonical_bytes());
}

fn validate_authorization_order(authorizations: &[DetachedAuthorization]) -> StationResult<()> {
    for pair in authorizations.windows(2) {
        if pair[0].sort_key() >= pair[1].sort_key() {
            return Err(StationError::InvalidEvent(
                "authorization vector is unsorted or contains duplicates",
            ));
        }
    }
    Ok(())
}
