use super::super::{
    ActorId, BuildProvenance, CanonicalSemVer, CapabilityProjectionV2, CapsuleArtifactV2,
    CapsuleTransportDigests, ComponentClaimsV2, Coordinate, DependencyClaims, Digest,
    DigestAlgorithm, EmbeddedPackageIdentity, GitObjectId, IpcProjectionV2, MirrorUrl, Namespace,
    PackageClaimsV2, PublicationKey, PublicationRecord, PublicationRecordV2,
    PublicationRecordV2Input, PublisherIdentity, RuntimeRequirements, SourceProvenance,
    StationEvent, StationId, StationIdentity, StationResult, TrustRootFingerprint, WitFileClaims,
};
use super::*;
use std::collections::BTreeMap;
use std::num::NonZeroU64;

fn digest(seed: u8) -> Digest {
    Digest::from_bytes(DigestAlgorithm::Blake3, [seed; 32]).unwrap()
}

fn station() -> StationIdentity {
    StationIdentity::new(
        StationId::new("astrid").unwrap(),
        TrustRootFingerprint::new(digest(9)),
    )
}

fn key(actor: &str, seed: u8) -> AuthorizedKey {
    AuthorizedKey::new(
        ActorId::new(actor).unwrap(),
        KeyDescriptor::ed25519([seed; 32]),
    )
}

struct DeterministicVerifier;

impl EventV2Verifier for DeterministicVerifier {
    fn verify(
        &self,
        statement_digest: &Digest,
        signature: &[u8; 64],
        descriptor: &KeyDescriptor,
    ) -> bool {
        let expected = signature_for(statement_digest, descriptor);
        signature == &expected
    }
}

fn signature_for(statement_digest: &Digest, descriptor: &KeyDescriptor) -> [u8; 64] {
    let mut signature = [0_u8; 64];
    signature[..32].copy_from_slice(statement_digest.as_bytes());
    signature[32..].copy_from_slice(descriptor.key_id().as_bytes());
    signature
}

fn claim_body(owner_policy: KeyPolicy) -> EventBodyV2 {
    EventBodyV2::NamespaceClaim(
        NamespaceClaimV2::new(
            Namespace::new("demo").unwrap(),
            ActorId::new("alice").unwrap(),
            owner_policy,
            "security@example.com",
            MirrorUrl::new("https://example.com/demo").unwrap(),
            1,
            2,
            "MIT",
            None,
        )
        .unwrap(),
    )
}

struct ReviewContext<'a> {
    curator: &'a AuthorizedKey,
    curator_policy_digest: Digest,
    receipt_digest: Digest,
}

fn signed_envelope(
    station: &StationIdentity,
    sequence: u64,
    prior: Option<Digest>,
    body: EventBodyV2,
    actor_keys: &[(&AuthorizedKey, AuthorizationRole)],
    context: ReviewContext<'_>,
) -> EventEnvelopeV2 {
    signed_envelopes(station, sequence, prior, body, actor_keys, &[context])
}

fn signed_envelopes(
    station: &StationIdentity,
    sequence: u64,
    prior: Option<Digest>,
    body: EventBodyV2,
    actor_keys: &[(&AuthorizedKey, AuthorizationRole)],
    contexts: &[ReviewContext<'_>],
) -> EventEnvelopeV2 {
    let mut authorizations = actor_keys
        .iter()
        .map(|(key, role)| {
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(key.actor().clone(), *role, key.key_id(), [0; 64]).unwrap(),
            )
        })
        .chain(contexts.iter().map(|context| {
            DetachedAuthorization::CuratorReview(CuratorReview::new(
                context.curator.actor().clone(),
                context.curator.key_id(),
                context.receipt_digest.clone(),
                context.curator_policy_digest.clone(),
                [0; 64],
            ))
        }))
        .collect::<Vec<_>>();
    authorizations.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
    let envelope = EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        prior,
        body,
        authorizations.clone(),
    )
    .unwrap();
    for authorization in &mut authorizations {
        let statement_digest = envelope.authorization_statement(authorization).digest();
        match authorization {
            DetachedAuthorization::ActorSignature(entry) => {
                let descriptor = actor_keys
                    .iter()
                    .find(|(key, role)| key.key_id() == *entry.key_id() && *role == entry.role())
                    .map(|(key, _)| key.descriptor())
                    .expect("actor entry has a policy key");
                entry.signature = signature_for(&statement_digest, descriptor);
            }
            DetachedAuthorization::CuratorReview(entry) => {
                let descriptor = contexts
                    .iter()
                    .find(|context| context.curator.key_id() == *entry.key_id())
                    .map(|context| context.curator.descriptor())
                    .expect("curator entry has a policy key");
                entry.signature = signature_for(&statement_digest, descriptor);
            }
        }
    }
    EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        envelope.prior_event_digest().cloned(),
        envelope.body().clone(),
        authorizations,
    )
    .unwrap()
}

fn publication_for(publisher: PublisherIdentity) -> PublicationRecordV2 {
    let coordinate: Coordinate = "@demo/demo-capsule".parse().unwrap();
    let version: CanonicalSemVer = "1.0.0".parse().unwrap();
    let transport = CapsuleTransportDigests::new(
        Digest::from_bytes(DigestAlgorithm::Sha256, [1_u8; 32]).unwrap(),
        digest(1),
    )
    .unwrap();
    let artifact = CapsuleArtifactV2::new(
        42,
        "application/vnd.astrid.capsule",
        vec![MirrorUrl::new("https://github.com/astrid-runtime/demo/releases/v1.0.0").unwrap()],
        transport,
    )
    .unwrap();
    let wit = WitFileClaims::new(BTreeMap::new()).unwrap();
    let capabilities = CapabilityProjectionV2::new(
        false,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        false,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        false,
    )
    .unwrap();
    let ipc = IpcProjectionV2::new(Vec::new()).unwrap();
    let runtime = RuntimeRequirements::new("astrid", "wasm32-unknown-unknown").unwrap();
    let dependencies = DependencyClaims::new(Vec::new()).unwrap();
    let package_seed = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            digest(8),
        ),
        manifest_digest: digest(10),
        capsule_content_digest: digest(11),
        components: ComponentClaimsV2::new(1, digest(12)).unwrap(),
        wit,
        capabilities,
        ipc,
        runtime,
        dependencies,
    };
    let package_digest = package_seed.derived_package_digest(&coordinate, &version);
    let package = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            package_digest,
        ),
        ..package_seed
    };
    PublicationRecordV2::seal(PublicationRecordV2Input {
        schema: super::super::PUBLICATION_SCHEMA_V2.to_owned(),
        station_id: station().station_id.clone(),
        coordinate,
        version,
        artifact,
        metadata: BTreeMap::new(),
        publisher,
        source: SourceProvenance::new(
            MirrorUrl::new("https://github.com/astrid-runtime/demo").unwrap(),
            1,
            2,
            GitObjectId::new("a".repeat(40)).unwrap(),
            GitObjectId::new("b".repeat(40)).unwrap(),
            "v1.0.0",
            Some("capsule".to_owned()),
            digest(3),
        )
        .unwrap(),
        package,
        provenance: BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            digest(13),
            MirrorUrl::new("https://github.com/astrid-runtime/demo/actions").unwrap(),
            "attestation:demo",
        )
        .unwrap(),
        embedded_provenance: None,
    })
    .unwrap()
}

#[test]
fn v1_publication_record_cannot_insert_or_admit() {
    let v1 = serde_json::from_str::<PublicationRecord>(include_str!(
        "../../tests/fixtures/valid-publication.json"
    ))
    .unwrap();
    let wire = serde_json::to_value(&v1).unwrap();
    assert!(serde_json::from_value::<PublicationRecordV2>(wire).is_err());
    let station = station();
    let owner = key("alice", 1);
    let curator = key("reviewer", 9);
    let mut trust = V2TrustStore::new();
    let curator_policy_digest = trust
        .insert_curator_policy(
            CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap(),
        )
        .unwrap();
    assert!(trust.publication(v1.publication_digest()).is_none());

    let claim = EventBodyV2::NamespaceClaim(
        NamespaceClaimV2::new(
            Namespace::new("official").unwrap(),
            owner.actor().clone(),
            KeyPolicy::from_u64(vec![owner.clone()], 1).unwrap(),
            "security@example.com",
            MirrorUrl::new("https://example.com/official").unwrap(),
            1,
            2,
            "MIT",
            None,
        )
        .unwrap(),
    );
    let claim_envelope = admit_and_sign(
        &mut trust,
        AdmitRequest {
            station: &station,
            sequence: 1,
            prior: None,
            body: claim,
            actor_keys: &[(&owner, AuthorizationRole::Owner)],
            curator: &curator,
            curator_policy_digest: &curator_policy_digest,
        },
    );
    let claim_digest = claim_envelope.event_digest().clone();
    let mut ledger = StationV2Ledger::new(station.clone());
    append(&mut ledger, claim_envelope, &trust).unwrap();

    let admit = EventBodyV2::AdmitPublication {
        publication: v1.key(),
        publication_digest: v1.publication_digest().clone(),
    };
    let admit_envelope = admit_and_sign(
        &mut trust,
        AdmitRequest {
            station: &station,
            sequence: 2,
            prior: Some(claim_digest),
            body: admit,
            actor_keys: &[(&owner, AuthorizationRole::Owner)],
            curator: &curator,
            curator_policy_digest: &curator_policy_digest,
        },
    );
    assert!(append(&mut ledger, admit_envelope, &trust).is_err());
    assert_eq!(ledger.envelopes().len(), 1);
}

struct AdmitRequest<'a> {
    station: &'a StationIdentity,
    sequence: u64,
    prior: Option<Digest>,
    body: EventBodyV2,
    actor_keys: &'a [(&'a AuthorizedKey, AuthorizationRole)],
    curator: &'a AuthorizedKey,
    curator_policy_digest: &'a Digest,
}

fn admit_and_sign(trust: &mut V2TrustStore, request: AdmitRequest<'_>) -> EventEnvelopeV2 {
    let receipt = ReviewReceipt::for_body(
        request.station.station_id.clone(),
        request.curator.actor().clone(),
        ReviewDecision::Admit,
        request.sequence,
        &request.body,
    );
    let receipt_digest = trust.insert_review_receipt(receipt, &request.body).unwrap();
    signed_envelope(
        request.station,
        request.sequence,
        request.prior,
        request.body,
        request.actor_keys,
        ReviewContext {
            curator: request.curator,
            curator_policy_digest: request.curator_policy_digest.clone(),
            receipt_digest,
        },
    )
}

fn append(
    ledger: &mut StationV2Ledger,
    envelope: EventEnvelopeV2,
    trust: &V2TrustStore,
) -> StationResult<()> {
    ledger.append(envelope, Some(&DeterministicVerifier), trust, trust, trust)
}

fn demo() -> Namespace {
    Namespace::new("demo").unwrap()
}

#[test]
fn key_id_uses_domain_separated_descriptor() {
    let descriptor = KeyDescriptor::ed25519([7; 32]);
    let mut bytes = KEY_ID_DOMAIN.to_vec();
    bytes.extend_from_slice(&descriptor.canonical_bytes());
    assert_eq!(descriptor.key_id(), Digest::blake3(&bytes));
    assert_eq!(descriptor.public_key_hex(), "07".repeat(32));
}

#[test]
fn empty_key_policy_rejected() {
    assert!(KeyPolicy::from_u64(Vec::new(), 1).is_err());
    assert!(serde_json::from_str::<KeyPolicy>(r#"{"keys":[],"threshold":1}"#).is_err());
}

#[test]
fn curator_policy_threshold_counts_distinct_reviewer_actors() {
    let reviewer_key = key("reviewer", 9);
    let rotated_key = key("reviewer", 10);
    assert!(
        CuratorPolicy::new(
            vec![reviewer_key.clone(), rotated_key.clone()],
            NonZeroU64::new(2).unwrap(),
        )
        .is_err()
    );

    let distinct = CuratorPolicy::new(
        vec![reviewer_key.clone(), key("reviewer-b", 11)],
        NonZeroU64::new(2).unwrap(),
    )
    .unwrap();
    let round_trip =
        serde_json::from_value::<CuratorPolicy>(serde_json::to_value(&distinct).unwrap()).unwrap();
    assert_eq!(round_trip, distinct);

    let one_actor =
        CuratorPolicy::new(vec![reviewer_key, rotated_key], NonZeroU64::new(1).unwrap()).unwrap();
    let mut wire = serde_json::to_value(one_actor).unwrap();
    wire["threshold"] = serde_json::json!(2);
    assert!(serde_json::from_value::<CuratorPolicy>(wire).is_err());
}

#[derive(Clone)]
struct FixedCuratorPolicy(CuratorPolicy);

impl CuratorPolicyResolver for FixedCuratorPolicy {
    fn resolve_curator_policy(&self, _digest: &Digest) -> StationResult<CuratorPolicy> {
        Ok(self.0.clone())
    }
}

#[test]
fn ledger_append_rejects_same_reviewer_multi_key_curator_threshold() {
    let station = station();
    let owner = key("alice", 1);
    let reviewer = key("reviewer", 9);
    let rotated_reviewer = key("reviewer", 10);
    let valid_shape = CuratorPolicy::new(
        vec![reviewer.clone(), rotated_reviewer.clone()],
        NonZeroU64::new(1).unwrap(),
    )
    .unwrap();
    // Construct the historical malformed policy only to exercise replay's
    // fail-closed validation path; public construction rejects this shape.
    let malformed = CuratorPolicy {
        threshold: NonZeroU64::new(2).unwrap(),
        ..valid_shape
    };
    let policy_digest = malformed.digest();
    let body = claim_body(KeyPolicy::from_u64(vec![owner.clone()], 1).unwrap());
    let mut trust = V2TrustStore::new();
    let receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        reviewer.actor().clone(),
        ReviewDecision::Admit,
        1,
        &body,
    );
    let receipt_digest = trust.insert_review_receipt(receipt, &body).unwrap();
    let contexts = [
        ReviewContext {
            curator: &reviewer,
            curator_policy_digest: policy_digest.clone(),
            receipt_digest: receipt_digest.clone(),
        },
        ReviewContext {
            curator: &rotated_reviewer,
            curator_policy_digest: policy_digest,
            receipt_digest,
        },
    ];
    let envelope = signed_envelopes(
        &station,
        1,
        None,
        body,
        &[(&owner, AuthorizationRole::Owner)],
        &contexts,
    );
    let mut ledger = StationV2Ledger::new(station);
    assert!(
        ledger
            .append(
                envelope,
                Some(&DeterministicVerifier),
                &FixedCuratorPolicy(malformed),
                &trust,
                &trust,
            )
            .is_err()
    );
    assert!(ledger.envelopes().is_empty());
}

#[test]
fn ledger_append_accepts_two_distinct_reviewers_curator_threshold() {
    let station = station();
    let owner = key("alice", 1);
    let reviewer_a = key("reviewer-a", 9);
    let reviewer_b = key("reviewer-b", 10);
    let curator_policy = CuratorPolicy::new(
        vec![reviewer_a.clone(), reviewer_b.clone()],
        NonZeroU64::new(2).unwrap(),
    )
    .unwrap();
    let mut trust = V2TrustStore::new();
    let policy_digest = trust.insert_curator_policy(curator_policy).unwrap();
    let body = claim_body(KeyPolicy::from_u64(vec![owner.clone()], 1).unwrap());
    let receipt_a = trust
        .insert_review_receipt(
            ReviewReceipt::for_body(
                station.station_id.clone(),
                reviewer_a.actor().clone(),
                ReviewDecision::Admit,
                1,
                &body,
            ),
            &body,
        )
        .unwrap();
    let receipt_b = trust
        .insert_review_receipt(
            ReviewReceipt::for_body(
                station.station_id.clone(),
                reviewer_b.actor().clone(),
                ReviewDecision::Admit,
                1,
                &body,
            ),
            &body,
        )
        .unwrap();
    let contexts = [
        ReviewContext {
            curator: &reviewer_a,
            curator_policy_digest: policy_digest.clone(),
            receipt_digest: receipt_a,
        },
        ReviewContext {
            curator: &reviewer_b,
            curator_policy_digest: policy_digest,
            receipt_digest: receipt_b,
        },
    ];
    let envelope = signed_envelopes(
        &station,
        1,
        None,
        body,
        &[(&owner, AuthorizationRole::Owner)],
        &contexts,
    );
    let mut ledger = StationV2Ledger::new(station);
    ledger
        .append(
            envelope,
            Some(&DeterministicVerifier),
            &trust,
            &trust,
            &trust,
        )
        .unwrap();
    assert_eq!(ledger.envelopes().len(), 1);
}

#[test]
fn key_id_bound_to_two_actors_rejected() {
    let descriptor = KeyDescriptor::ed25519([1; 32]);
    assert!(
        KeyPolicy::from_u64(
            vec![
                AuthorizedKey::new(ActorId::new("alice").unwrap(), descriptor.clone()),
                AuthorizedKey::new(ActorId::new("bob").unwrap(), descriptor),
            ],
            1,
        )
        .is_err()
    );
}

#[test]
fn actor_bound_policy_rejects_mismatch() {
    let policy = KeyPolicy::from_u64(vec![key("alice", 1)], 1).unwrap();
    let entry = ActorSignature::new(
        ActorId::new("bob").unwrap(),
        AuthorizationRole::Owner,
        policy.keys[0].key_id(),
        [0; 64],
    )
    .unwrap();
    let body = EventBodyV2::NamespaceClaim(
        NamespaceClaimV2::new(
            Namespace::new("demo").unwrap(),
            ActorId::new("alice").unwrap(),
            policy,
            "security@example.com",
            MirrorUrl::new("https://example.com/demo").unwrap(),
            1,
            2,
            "MIT",
            None,
        )
        .unwrap(),
    );
    let envelope = EventEnvelopeV2::new(
        station(),
        1,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        None,
        body,
        vec![DetachedAuthorization::ActorSignature(entry)],
    )
    .unwrap();
    let statement = envelope.authorization_statement(&envelope.authorizations()[0]);
    assert_ne!(statement.actor, ActorId::new("alice").unwrap());
    let trust = V2TrustStore::new();
    let mut ledger = StationV2Ledger::new(station());
    assert!(
        ledger
            .append(
                envelope,
                Some(&DeterministicVerifier),
                &trust,
                &trust,
                &trust,
            )
            .is_err()
    );
}

#[test]
fn ownerchange_v1_rejected_by_v2() {
    let key = PublicationKey::new(
        station().station_id.clone(),
        "@demo/capsule".parse().unwrap(),
        "1.0.0".parse().unwrap(),
    );
    let body = EventBodyV2::Publication(StationEvent::owner_change(
        ActorId::new("alice").unwrap(),
        key,
        ActorId::new("alice").unwrap(),
        ActorId::new("bob").unwrap(),
    ));
    assert!(body.validate().is_err());
}

#[test]
fn unsorted_or_duplicate_authorization_vector_rejected() {
    let alice = key("alice", 1);
    let bob = key("bob", 2);
    let body = EventBodyV2::NamespaceClaim(
        NamespaceClaimV2::new(
            Namespace::new("demo").unwrap(),
            ActorId::new("alice").unwrap(),
            KeyPolicy::from_u64(vec![alice.clone()], 1).unwrap(),
            "security@example.com",
            MirrorUrl::new("https://example.com/demo").unwrap(),
            1,
            2,
            "MIT",
            None,
        )
        .unwrap(),
    );
    let first = DetachedAuthorization::ActorSignature(
        ActorSignature::new(
            bob.actor.clone(),
            AuthorizationRole::Owner,
            bob.key_id(),
            [0; 64],
        )
        .unwrap(),
    );
    let second = DetachedAuthorization::ActorSignature(
        ActorSignature::new(
            alice.actor.clone(),
            AuthorizationRole::Owner,
            alice.key_id(),
            [0; 64],
        )
        .unwrap(),
    );
    assert!(
        EventEnvelopeV2::new(
            station(),
            1,
            "2026-01-01T00:00:00Z",
            ActorId::new("recorder").unwrap(),
            None,
            body,
            vec![first, second],
        )
        .is_err()
    );
}

#[test]
fn reject_receipt_authorizes_event_rejected() {
    let body = EventBodyV2::NamespaceClaim(
        NamespaceClaimV2::new(
            Namespace::new("demo").unwrap(),
            ActorId::new("alice").unwrap(),
            KeyPolicy::from_u64(vec![key("alice", 1)], 1).unwrap(),
            "security@example.com",
            MirrorUrl::new("https://example.com/demo").unwrap(),
            1,
            2,
            "MIT",
            None,
        )
        .unwrap(),
    );
    let receipt = ReviewReceipt::for_body(
        station().station_id.clone(),
        ActorId::new("reviewer").unwrap(),
        ReviewDecision::Reject,
        1,
        &body,
    );
    let envelope = EventEnvelopeV2::new(
        station(),
        1,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        None,
        body,
        Vec::new(),
    )
    .unwrap();
    assert!(
        verify_review_receipt(&receipt, &envelope, &ActorId::new("reviewer").unwrap(),).is_err()
    );
}

#[test]
fn ledger_append_replays_claim_transfer_rotation_and_emergency_freeze() {
    let station = station();
    let alice = key("alice", 1);
    let bob = key("bob", 2);
    let bob_second = key("bob", 3);
    let curator = key("reviewer", 9);
    let curator_policy =
        CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap();
    let mut trust = V2TrustStore::new();
    let curator_policy_digest = trust.insert_curator_policy(curator_policy).unwrap();

    let claim = claim_body(KeyPolicy::from_u64(vec![alice.clone()], 1).unwrap());
    let claim_receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        1,
        &claim,
    );
    let claim_receipt_digest = trust.insert_review_receipt(claim_receipt, &claim).unwrap();
    let claim_envelope = signed_envelope(
        &station,
        1,
        None,
        claim,
        &[(&alice, AuthorizationRole::Owner)],
        ReviewContext {
            curator: &curator,
            curator_policy_digest: curator_policy_digest.clone(),
            receipt_digest: claim_receipt_digest,
        },
    );
    let claim_digest = claim_envelope.event_digest().clone();
    let mut ledger = StationV2Ledger::new(station.clone());
    ledger
        .append(
            claim_envelope,
            Some(&DeterministicVerifier),
            &trust,
            &trust,
            &trust,
        )
        .unwrap();
    assert!(
        ledger
            .namespace_state(&Namespace::new("demo").unwrap())
            .is_some_and(OwnerAuthorityState::is_active)
    );

    let transfer = EventBodyV2::NamespaceTransfer(
        NamespaceTransferV2::new(
            Namespace::new("demo").unwrap(),
            ActorId::new("alice").unwrap(),
            ActorId::new("bob").unwrap(),
            KeyPolicy::from_u64(vec![bob.clone()], 1).unwrap(),
        )
        .unwrap(),
    );
    let transfer_receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        2,
        &transfer,
    );
    let transfer_receipt_digest = trust
        .insert_review_receipt(transfer_receipt, &transfer)
        .unwrap();
    let transfer_envelope = signed_envelope(
        &station,
        2,
        Some(claim_digest),
        transfer,
        &[
            (&alice, AuthorizationRole::Owner),
            (&bob, AuthorizationRole::IncomingOwner),
        ],
        ReviewContext {
            curator: &curator,
            curator_policy_digest: curator_policy_digest.clone(),
            receipt_digest: transfer_receipt_digest,
        },
    );
    let transfer_digest = transfer_envelope.event_digest().clone();
    ledger
        .append(
            transfer_envelope,
            Some(&DeterministicVerifier),
            &trust,
            &trust,
            &trust,
        )
        .unwrap();

    let rotation = EventBodyV2::RotateNamespaceKey(
        RotateNamespaceKey::new(
            Namespace::new("demo").unwrap(),
            vec![bob_second.clone()],
            Vec::new(),
            NonZeroU64::new(1).unwrap(),
        )
        .unwrap(),
    );
    let rotation_receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        3,
        &rotation,
    );
    let rotation_receipt_digest = trust
        .insert_review_receipt(rotation_receipt, &rotation)
        .unwrap();
    let rotation_envelope = signed_envelope(
        &station,
        3,
        Some(transfer_digest),
        rotation,
        &[(&bob, AuthorizationRole::Owner)],
        ReviewContext {
            curator: &curator,
            curator_policy_digest: curator_policy_digest.clone(),
            receipt_digest: rotation_receipt_digest,
        },
    );
    let rotation_digest = rotation_envelope.event_digest().clone();
    ledger
        .append(
            rotation_envelope,
            Some(&DeterministicVerifier),
            &trust,
            &trust,
            &trust,
        )
        .unwrap();

    let emergency = EventBodyV2::RevokeNamespaceKey(
        RevokeNamespaceKey::new(
            Namespace::new("demo").unwrap(),
            vec![bob_second.key_id()],
            "compromised",
            RevokeMode::Emergency,
        )
        .unwrap(),
    );
    let emergency_receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        4,
        &emergency,
    );
    let emergency_receipt_digest = trust
        .insert_review_receipt(emergency_receipt, &emergency)
        .unwrap();
    let emergency_envelope = signed_envelope(
        &station,
        4,
        Some(rotation_digest),
        emergency,
        &[],
        ReviewContext {
            curator: &curator,
            curator_policy_digest,
            receipt_digest: emergency_receipt_digest,
        },
    );
    let emergency_digest = emergency_envelope.event_digest().clone();
    ledger
        .append(
            emergency_envelope,
            Some(&DeterministicVerifier),
            &trust,
            &trust,
            &trust,
        )
        .unwrap();
    assert!(matches!(
        ledger.namespace_state(&Namespace::new("demo").unwrap()),
        Some(OwnerAuthorityState::Frozen { remaining_keys, .. })
            if remaining_keys.len() == 1 && remaining_keys[0].key_id() == bob.key_id()
    ));
    let denied_body = EventBodyV2::RotateNamespaceKey(
        RotateNamespaceKey::new(
            Namespace::new("demo").unwrap(),
            vec![key("bob", 4)],
            Vec::new(),
            NonZeroU64::new(1).unwrap(),
        )
        .unwrap(),
    );
    let denied = EventEnvelopeV2::new(
        station,
        5,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        Some(emergency_digest),
        denied_body,
        Vec::new(),
    )
    .unwrap();
    assert!(
        ledger
            .append(denied, Some(&DeterministicVerifier), &trust, &trust, &trust,)
            .is_err()
    );
}

#[test]
fn namespace_constructor_invariants_hold_after_serde_decode() {
    let claim = claim_body(KeyPolicy::from_u64(vec![key("alice", 1)], 1).unwrap());
    let EventBodyV2::NamespaceClaim(claim) = claim else {
        unreachable!();
    };
    let mut value = serde_json::to_value(&claim).unwrap();
    value["github_owner_id"] = serde_json::json!(0);
    assert!(serde_json::from_value::<NamespaceClaimV2>(value).is_err());

    let mut value = serde_json::to_value(&claim).unwrap();
    value["security_contact"] = serde_json::json!("  \t");
    assert!(serde_json::from_value::<NamespaceClaimV2>(value).is_err());

    let mut value = serde_json::to_value(&claim).unwrap();
    value["license"] = serde_json::json!(" ");
    assert!(serde_json::from_value::<NamespaceClaimV2>(value).is_err());

    let transfer = NamespaceTransferV2::new(
        Namespace::new("demo").unwrap(),
        ActorId::new("alice").unwrap(),
        ActorId::new("bob").unwrap(),
        KeyPolicy::from_u64(vec![key("bob", 2)], 1).unwrap(),
    )
    .unwrap();
    let mut value = serde_json::to_value(&transfer).unwrap();
    value["to_owner"] = serde_json::json!("alice");
    assert!(serde_json::from_value::<NamespaceTransferV2>(value).is_err());

    let rotation = RotateNamespaceKey::new(
        Namespace::new("demo").unwrap(),
        vec![key("alice", 1), key("alice", 2)],
        vec![digest(3)],
        NonZeroU64::new(1).unwrap(),
    )
    .unwrap();
    let mut value = serde_json::to_value(&rotation).unwrap();
    let add = value["add"].as_array_mut().unwrap();
    add.swap(0, 1);
    assert!(serde_json::from_value::<RotateNamespaceKey>(value).is_err());

    let mut value = serde_json::to_value(&rotation).unwrap();
    value["retire"] = serde_json::json!([digest(3), digest(3)]);
    assert!(serde_json::from_value::<RotateNamespaceKey>(value).is_err());

    let revocation = RevokeNamespaceKey::new(
        Namespace::new("demo").unwrap(),
        vec![digest(3), digest(4)],
        "compromised",
        RevokeMode::Owner,
    )
    .unwrap();
    let mut value = serde_json::to_value(&revocation).unwrap();
    value["key_ids"] = serde_json::json!([digest(3), digest(3)]);
    assert!(serde_json::from_value::<RevokeNamespaceKey>(value).is_err());

    let mut value = serde_json::to_value(&revocation).unwrap();
    value["reason"] = serde_json::json!("  ");
    assert!(serde_json::from_value::<RevokeNamespaceKey>(value).is_err());
}

#[test]
fn stable_authorization_wire_rejects_curator_actor_signature() {
    let value = serde_json::json!({
        "type": "actor-signature",
        "actor": "reviewer",
        "role": "station-curator",
        "key_id": digest(1),
        "signature": "00".repeat(64),
    });
    assert!(serde_json::from_value::<DetachedAuthorization>(value).is_err());
}

#[test]
fn ledger_new_binds_station_identity_without_default() {
    let identity = station();
    let ledger = StationV2Ledger::new(identity.clone());
    assert_eq!(ledger.identity(), &identity);
    assert!(ledger.envelopes().is_empty());
    assert!(
        ledger
            .namespace_state(&Namespace::new("demo").unwrap())
            .is_none()
    );
}

#[path = "ledger_tests.rs"]
mod ledger_tests;
