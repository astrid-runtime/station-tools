use std::{collections::BTreeMap, num::NonZeroU64};

use super::super::{
    ActorId, Digest, DigestAlgorithm, MirrorUrl, Namespace, StationId, StationIdentity,
    StationResult, TrustRootFingerprint,
};
use super::{
    ActorSignature, AuthorizationRole, AuthorizedKey, CuratorPolicy, CuratorPolicyResolver,
    CuratorReview, DetachedAuthorization, EventBodyV2, EventEnvelopeV2, EventV2Verifier,
    IncidentEvidence, KeyDescriptor, KeyPolicy, NamespaceClaimV2, RecoveryPolicy,
    RecoveryPolicyActivation, ReviewDecision, ReviewReceipt, RevokeMode, RevokeNamespaceKey,
    StationV2Ledger, V2TrustStore,
};

pub(super) fn digest(seed: u8) -> Digest {
    Digest::from_bytes(DigestAlgorithm::Blake3, [seed; 32]).expect("fixed digest")
}

pub(super) fn station() -> StationIdentity {
    StationIdentity::new(
        StationId::new("astrid").expect("station id"),
        TrustRootFingerprint::new(digest(90)),
    )
}

pub(super) fn key(actor: &str, seed: u8) -> AuthorizedKey {
    AuthorizedKey::new(
        ActorId::new(actor).expect("actor id"),
        KeyDescriptor::ed25519([seed; 32]),
    )
}

pub(super) struct DeterministicVerifier;

impl EventV2Verifier for DeterministicVerifier {
    fn verify(
        &self,
        statement_digest: &Digest,
        signature: &[u8; 64],
        descriptor: &KeyDescriptor,
    ) -> bool {
        signature == &signature_for(statement_digest, descriptor)
    }
}

fn signature_for(statement_digest: &Digest, descriptor: &KeyDescriptor) -> [u8; 64] {
    let mut signature = [0_u8; 64];
    signature[..32].copy_from_slice(statement_digest.as_bytes());
    signature[32..].copy_from_slice(descriptor.key_id().as_bytes());
    signature
}

pub(super) fn namespace() -> Namespace {
    Namespace::new("recovery").expect("namespace")
}

pub(super) fn signed(
    station: &StationIdentity,
    sequence: u64,
    prior: Option<Digest>,
    body: EventBodyV2,
    mut authorizations: Vec<DetachedAuthorization>,
    keys: &[&AuthorizedKey],
) -> EventEnvelopeV2 {
    authorizations.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
    let unsigned = EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").expect("recorder"),
        prior.clone(),
        body.clone(),
        authorizations.clone(),
    )
    .expect("unsigned envelope");
    for authorization in &mut authorizations {
        let statement_digest = unsigned.authorization_statement(authorization).digest();
        let key_id = match authorization {
            DetachedAuthorization::ActorSignature(entry) => entry.key_id(),
            DetachedAuthorization::CuratorReview(entry) => entry.key_id(),
        };
        let descriptor = keys
            .iter()
            .find(|key| key.key_id() == *key_id)
            .expect("descriptor for authorization")
            .descriptor();
        match authorization {
            DetachedAuthorization::ActorSignature(entry) => {
                entry.signature = signature_for(&statement_digest, descriptor);
            }
            DetachedAuthorization::CuratorReview(entry) => {
                entry.signature = signature_for(&statement_digest, descriptor);
            }
        }
    }
    EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").expect("recorder"),
        prior,
        body,
        authorizations,
    )
    .expect("signed envelope")
}

pub(super) fn curator_review(
    station: &StationIdentity,
    sequence: u64,
    body: &EventBodyV2,
    curator: &AuthorizedKey,
    policy_digest: &Digest,
    trust: &mut V2TrustStore,
) -> CuratorReview {
    let receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        sequence,
        body,
    );
    let receipt_digest = trust
        .insert_review_receipt(receipt, body)
        .expect("receipt target");
    CuratorReview::new(
        curator.actor().clone(),
        curator.key_id(),
        receipt_digest,
        policy_digest.clone(),
        [0; 64],
    )
}

pub(super) fn append(
    ledger: &mut StationV2Ledger,
    envelope: EventEnvelopeV2,
    trust: &V2TrustStore,
) -> StationResult<()> {
    ledger.append(envelope, Some(&DeterministicVerifier), trust, trust, trust)
}

pub(super) struct Harness {
    pub(super) station: StationIdentity,
    pub(super) recovery: AuthorizedKey,
    pub(super) incoming: AuthorizedKey,
    pub(super) curator: AuthorizedKey,
    pub(super) curator_policy_digest: Digest,
    pub(super) trust: V2TrustStore,
    pub(super) ledger: StationV2Ledger,
}

impl Harness {
    pub(super) fn frozen() -> Self {
        let owner = key("owner", 1);
        Self::frozen_with_owner_keys(vec![owner.clone()], vec![owner.key_id()])
    }

    pub(super) fn frozen_with_owner_keys(
        owner_keys: Vec<AuthorizedKey>,
        revoked_keys: Vec<Digest>,
    ) -> Self {
        let station = station();
        let owner = owner_keys.first().cloned().expect("owner key");
        let recovery = key("recovery", 2);
        let incoming = key("incoming", 3);
        let curator = key("curator", 4);
        let mut trust = V2TrustStore::new();
        let curator_policy_digest = trust
            .insert_curator_policy(
                CuratorPolicy::new(
                    vec![curator.clone()],
                    NonZeroU64::new(1).expect("threshold"),
                )
                .expect("curator policy"),
            )
            .expect("curator digest");
        let mut ledger = StationV2Ledger::new(station.clone());
        let claim = EventBodyV2::NamespaceClaim(
            NamespaceClaimV2::new(
                namespace(),
                owner.actor().clone(),
                KeyPolicy::from_u64(owner_keys.clone(), 1).expect("owner policy"),
                "security@example.com",
                MirrorUrl::new("https://example.com/recovery").expect("repository"),
                1,
                2,
                "MIT",
                None,
            )
            .expect("claim"),
        );
        let claim_review = curator_review(
            &station,
            1,
            &claim,
            &curator,
            &curator_policy_digest,
            &mut trust,
        );
        let claim = signed(
            &station,
            1,
            None,
            claim,
            vec![
                DetachedAuthorization::ActorSignature(
                    ActorSignature::new(
                        owner.actor().clone(),
                        AuthorizationRole::Owner,
                        owner.key_id(),
                        [0; 64],
                    )
                    .expect("owner auth"),
                ),
                DetachedAuthorization::CuratorReview(claim_review),
            ],
            &[&owner, &curator],
        );
        append(&mut ledger, claim, &trust).expect("claim append");
        let freeze = EventBodyV2::RevokeNamespaceKey(
            RevokeNamespaceKey::new(namespace(), revoked_keys, "incident", RevokeMode::Emergency)
                .expect("freeze"),
        );
        let freeze_review = curator_review(
            &station,
            2,
            &freeze,
            &curator,
            &curator_policy_digest,
            &mut trust,
        );
        let freeze = signed(
            &station,
            2,
            ledger
                .envelopes()
                .last()
                .map(|event| event.event_digest().clone()),
            freeze,
            vec![DetachedAuthorization::CuratorReview(freeze_review)],
            &[&curator],
        );
        append(&mut ledger, freeze, &trust).expect("freeze append");
        Self {
            station,
            recovery,
            incoming,
            curator,
            curator_policy_digest,
            trust,
            ledger,
        }
    }

    pub(super) fn install_activation(&mut self) -> (Digest, Digest) {
        self.install_activation_with_policy(vec![self.recovery.clone()], 1)
    }

    pub(super) fn install_activation_with_policy(
        &mut self,
        keys: Vec<AuthorizedKey>,
        threshold: u64,
    ) -> (Digest, Digest) {
        let policy = RecoveryPolicy::from_u64(keys, threshold).expect("recovery policy");
        let policy_digest = self
            .trust
            .insert_recovery_policy(policy)
            .expect("recovery policy digest");
        let activation =
            RecoveryPolicyActivation::new(0, None, policy_digest.clone()).expect("activation");
        let activation_digest = self
            .trust
            .insert_recovery_policy_activation(activation)
            .expect("activation digest");
        (activation_digest, policy_digest)
    }

    pub(super) fn recovery_body(&mut self, activation_digest: Digest) -> EventBodyV2 {
        self.recovery_body_for(activation_digest, &self.incoming.clone())
    }

    pub(super) fn recovery_body_for(
        &mut self,
        activation_digest: Digest,
        incoming: &AuthorizedKey,
    ) -> EventBodyV2 {
        let frozen_by_event = self
            .ledger
            .envelopes()
            .last()
            .expect("frozen event")
            .event_digest()
            .clone();
        let evidence = IncidentEvidence::new(
            self.station.station_id.clone(),
            namespace(),
            frozen_by_event.clone(),
            "owner key compromise",
        )
        .expect("evidence");
        let evidence_digest = self
            .trust
            .insert_incident_evidence(evidence)
            .expect("evidence digest");
        EventBodyV2::RecoverNamespace {
            namespace: namespace(),
            frozen_by_event,
            new_owner: incoming.actor().clone(),
            new_policy: KeyPolicy::from_u64(vec![incoming.clone()], 1).expect("incoming policy"),
            recovery_policy_activation_digest: activation_digest,
            curator_policy_digest: self.curator_policy_digest.clone(),
            incident_digest: evidence_digest,
        }
    }

    pub(super) fn sign_recovery(&mut self, activation_digest: Digest) -> EventEnvelopeV2 {
        let body = self.recovery_body(activation_digest);
        let review = curator_review(
            &self.station,
            u64::try_from(self.ledger.envelopes().len()).expect("sequence") + 1,
            &body,
            &self.curator,
            &self.curator_policy_digest,
            &mut self.trust,
        );
        self.recovery_envelope(
            body,
            vec![self.recovery.clone()],
            vec![self.incoming.clone()],
            vec![(
                self.curator.clone(),
                review.curator_policy_digest().clone(),
                review.review_receipt_digest().clone(),
            )],
        )
    }

    pub(super) fn recovery_envelope(
        &mut self,
        body: EventBodyV2,
        recovery_keys: Vec<AuthorizedKey>,
        incoming_keys: Vec<AuthorizedKey>,
        curator_reviews: Vec<(AuthorizedKey, Digest, Digest)>,
    ) -> EventEnvelopeV2 {
        let authorizations = recovery_keys
            .iter()
            .map(|key| {
                DetachedAuthorization::ActorSignature(
                    ActorSignature::new(
                        key.actor().clone(),
                        AuthorizationRole::StationRecovery,
                        key.key_id(),
                        [0; 64],
                    )
                    .expect("recovery auth"),
                )
            })
            .chain(incoming_keys.iter().map(|key| {
                DetachedAuthorization::ActorSignature(
                    ActorSignature::new(
                        key.actor().clone(),
                        AuthorizationRole::IncomingOwner,
                        key.key_id(),
                        [0; 64],
                    )
                    .expect("incoming auth"),
                )
            }))
            .chain(curator_reviews.iter().map(|(curator, policy, receipt)| {
                DetachedAuthorization::CuratorReview(CuratorReview::new(
                    curator.actor().clone(),
                    curator.key_id(),
                    receipt.clone(),
                    policy.clone(),
                    [0; 64],
                ))
            }))
            .collect::<Vec<_>>();
        let mut keys = recovery_keys
            .iter()
            .chain(incoming_keys.iter())
            .chain(curator_reviews.iter().map(|(curator, _, _)| curator))
            .collect::<Vec<_>>();
        keys.sort_by_key(|key| key.key_id().clone());
        keys.dedup_by(|left, right| left.key_id() == right.key_id());
        let sequence = u64::try_from(self.ledger.envelopes().len()).expect("sequence") + 1;
        let prior = self
            .ledger
            .envelopes()
            .last()
            .map(|event| event.event_digest().clone());
        signed(&self.station, sequence, prior, body, authorizations, &keys)
    }
}

#[derive(Clone)]
pub(super) struct RecoveryResolver {
    inner: V2TrustStore,
    pub(super) current_activation: Option<Digest>,
    activation_overrides: BTreeMap<Digest, RecoveryPolicyActivation>,
}

impl RecoveryResolver {
    pub(super) fn from_store(inner: V2TrustStore) -> Self {
        let current_activation = inner
            .current_recovery_policy_activation()
            .expect("current activation");
        Self {
            inner,
            current_activation,
            activation_overrides: BTreeMap::new(),
        }
    }

    pub(super) fn with_current_activation(mut self, current_activation: Digest) -> Self {
        self.current_activation = Some(current_activation);
        self
    }

    pub(super) fn override_activation(
        mut self,
        digest: Digest,
        activation: RecoveryPolicyActivation,
    ) -> Self {
        self.activation_overrides.insert(digest, activation);
        self
    }
}

impl CuratorPolicyResolver for RecoveryResolver {
    fn resolve_curator_policy(&self, digest: &Digest) -> StationResult<CuratorPolicy> {
        self.inner.resolve_curator_policy(digest)
    }

    fn resolve_recovery_policy(&self, digest: &Digest) -> StationResult<RecoveryPolicy> {
        self.inner.resolve_recovery_policy(digest)
    }

    fn resolve_recovery_policy_activation(
        &self,
        digest: &Digest,
    ) -> StationResult<RecoveryPolicyActivation> {
        self.activation_overrides
            .get(digest)
            .cloned()
            .or_else(|| self.inner.resolve_recovery_policy_activation(digest).ok())
            .ok_or(super::super::StationError::InvalidEvent(
                "recovery policy activation target is missing",
            ))
    }

    fn current_recovery_policy_activation(&self) -> StationResult<Option<Digest>> {
        Ok(self.current_activation.clone())
    }

    fn current_curator_policy(&self) -> StationResult<Option<Digest>> {
        self.inner.current_curator_policy()
    }

    fn resolve_incident_evidence(&self, digest: &Digest) -> StationResult<IncidentEvidence> {
        self.inner.resolve_incident_evidence(digest)
    }
}

pub(super) fn assert_rejected(harness: &mut Harness, envelope: EventEnvelopeV2) {
    let before = harness.ledger.envelopes().len();
    assert!(append(&mut harness.ledger, envelope, &harness.trust).is_err());
    assert_eq!(harness.ledger.envelopes().len(), before);
}

pub(super) fn recovered_at_second_activation() -> (Harness, Digest, Digest, AuthorizedKey) {
    let mut harness = Harness::frozen();
    let (first_digest, _) = harness.install_activation();
    let recovery = key("recovery-second-generation", 38);
    let policy_digest = harness
        .trust
        .insert_recovery_policy(RecoveryPolicy::from_u64(vec![recovery.clone()], 1).unwrap())
        .unwrap();
    let second =
        RecoveryPolicyActivation::new(1, Some(first_digest.clone()), policy_digest).unwrap();
    let second_digest = harness
        .trust
        .insert_recovery_policy_activation(second)
        .unwrap();
    let incoming = harness.incoming.clone();
    let body = harness.recovery_body_for(second_digest.clone(), &incoming);
    let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
    let review = curator_review(
        &harness.station,
        sequence,
        &body,
        &harness.curator,
        &harness.curator_policy_digest,
        &mut harness.trust,
    );
    let curator = harness.curator.clone();
    let policy = harness.curator_policy_digest.clone();
    let envelope = harness.recovery_envelope(
        body,
        vec![recovery.clone()],
        vec![incoming],
        vec![(curator, policy, review.review_receipt_digest().clone())],
    );
    append(&mut harness.ledger, envelope, &harness.trust).unwrap();
    (harness, first_digest, second_digest, recovery)
}

pub(super) fn freeze_recovered_namespace(harness: &mut Harness) -> Digest {
    let body = EventBodyV2::RevokeNamespaceKey(
        RevokeNamespaceKey::new(
            namespace(),
            vec![harness.incoming.key_id()],
            "second independent incident",
            RevokeMode::Emergency,
        )
        .unwrap(),
    );
    let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
    let review = curator_review(
        &harness.station,
        sequence,
        &body,
        &harness.curator,
        &harness.curator_policy_digest,
        &mut harness.trust,
    );
    let envelope = signed(
        &harness.station,
        sequence,
        harness
            .ledger
            .envelopes()
            .last()
            .map(|event| event.event_digest().clone()),
        body,
        vec![DetachedAuthorization::CuratorReview(review)],
        &[&harness.curator],
    );
    let digest = envelope.event_digest().clone();
    append(&mut harness.ledger, envelope, &harness.trust).unwrap();
    digest
}
