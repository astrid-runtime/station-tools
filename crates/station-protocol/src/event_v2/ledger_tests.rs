use super::super::super::{
    ActorId, Digest, EventAuthorization, PublicationKey, PublisherIdentity, StationEvent,
    StationIdentity, StationResult,
};
use super::super::{
    ActorSignature, AuthorizationRole, AuthorizedKey, CuratorPolicy, CuratorPolicyResolver,
    CuratorReview, DetachedAuthorization, EventBodyV2, EventEnvelopeV2, KeyPolicy,
    NamespaceTransferV2, OwnerAuthorityState, ReviewDecision, ReviewReceipt, RevokeMode,
    RevokeNamespaceKey, RotateNamespaceKey, StationV2Ledger, V2TrustStore,
};
use super::{
    AdmitRequest, DeterministicVerifier, ReviewContext, admit_and_sign, append, claim_body, demo,
    digest, key, publication_for, signature_for, signed_envelope, station,
};
use std::num::NonZeroU64;

struct Harness {
    station: StationIdentity,
    alice: AuthorizedKey,
    alice_b: AuthorizedKey,
    bob: AuthorizedKey,
    bob_b: AuthorizedKey,
    curator: AuthorizedKey,
    curator_policy_digest: Digest,
    trust: V2TrustStore,
    ledger: StationV2Ledger,
    head: Option<Digest>,
}

impl Harness {
    fn with_policies(
        owner_keys: Vec<AuthorizedKey>,
        owner_threshold: u64,
        curator_keys: Vec<AuthorizedKey>,
        curator_threshold: u64,
    ) -> Self {
        let station = station();
        let alice = key("alice", 1);
        let alice_b = key("alice", 11);
        let bob = key("bob", 2);
        let bob_b = key("bob", 3);
        let curator = key("reviewer", 9);
        let mut trust = V2TrustStore::new();
        let curator_policy =
            CuratorPolicy::new(curator_keys, NonZeroU64::new(curator_threshold).unwrap()).unwrap();
        let curator_policy_digest = trust.insert_curator_policy(curator_policy).unwrap();
        let mut harness = Self {
            station: station.clone(),
            alice,
            alice_b,
            bob,
            bob_b,
            curator,
            curator_policy_digest,
            trust,
            ledger: StationV2Ledger::new(station),
            head: None,
        };
        let owners: Vec<AuthorizedKey> = owner_keys;
        let owner_refs: Vec<(&AuthorizedKey, AuthorizationRole)> = owners
            .iter()
            .map(|owned| (owned, AuthorizationRole::Owner))
            .collect();
        let claim = claim_body(KeyPolicy::from_u64(owners.clone(), owner_threshold).unwrap());
        let envelope = admit_and_sign(
            &mut harness.trust,
            AdmitRequest {
                station: &harness.station,
                sequence: 1,
                prior: None,
                body: claim,
                actor_keys: &owner_refs,
                curator: &harness.curator,
                curator_policy_digest: &harness.curator_policy_digest,
            },
        );
        harness.append_ok(envelope);
        harness
    }

    fn claimed_alice() -> Self {
        let alice = key("alice", 1);
        Self::with_policies(vec![alice], 1, vec![key("reviewer", 9)], 1)
    }

    fn claimed_alice_threshold2() -> Self {
        Self::with_policies(
            vec![key("alice", 1), key("alice", 11)],
            2,
            vec![key("reviewer", 9)],
            1,
        )
    }

    fn transferred_to_bob() -> Self {
        let mut harness = Self::claimed_alice();
        let transfer = EventBodyV2::NamespaceTransfer(
            NamespaceTransferV2::new(
                demo(),
                ActorId::new("alice").unwrap(),
                ActorId::new("bob").unwrap(),
                KeyPolicy::from_u64(vec![harness.bob.clone()], 1).unwrap(),
            )
            .unwrap(),
        );
        let envelope = harness.sign(
            transfer,
            &[
                (&harness.alice.clone(), AuthorizationRole::Owner),
                (&harness.bob.clone(), AuthorizationRole::IncomingOwner),
            ],
        );
        harness.append_ok(envelope);
        harness
    }

    fn frozen_with_remaining_bob() -> Self {
        let mut harness = Self::transferred_to_bob();
        let rotation = EventBodyV2::RotateNamespaceKey(
            RotateNamespaceKey::new(
                demo(),
                vec![harness.bob_b.clone()],
                Vec::new(),
                NonZeroU64::new(1).unwrap(),
            )
            .unwrap(),
        );
        let envelope = harness.sign(
            rotation,
            &[(&harness.bob.clone(), AuthorizationRole::Owner)],
        );
        harness.append_ok(envelope);
        let emergency = EventBodyV2::RevokeNamespaceKey(
            RevokeNamespaceKey::new(
                demo(),
                vec![harness.bob_b.key_id()],
                "compromised",
                RevokeMode::Emergency,
            )
            .unwrap(),
        );
        let envelope = harness.sign(emergency, &[]);
        harness.append_ok(envelope);
        assert!(matches!(
            harness.ledger.namespace_state(&demo()),
            Some(OwnerAuthorityState::Frozen { remaining_keys, .. })
                if remaining_keys.len() == 1 && remaining_keys[0].key_id() == harness.bob.key_id()
        ));
        harness
    }

    fn sign(
        &mut self,
        body: EventBodyV2,
        actor_keys: &[(&AuthorizedKey, AuthorizationRole)],
    ) -> EventEnvelopeV2 {
        let sequence = u64::try_from(self.ledger.envelopes().len()).unwrap() + 1;
        admit_and_sign(
            &mut self.trust,
            AdmitRequest {
                station: &self.station,
                sequence,
                prior: self.head.clone(),
                body,
                actor_keys,
                curator: &self.curator,
                curator_policy_digest: &self.curator_policy_digest,
            },
        )
    }

    fn append_ok(&mut self, envelope: EventEnvelopeV2) {
        let digest = envelope.event_digest().clone();
        append(&mut self.ledger, envelope, &self.trust).unwrap();
        self.head = Some(digest);
    }

    fn append_err(&mut self, envelope: EventEnvelopeV2) {
        let before = self.ledger.envelopes().len();
        assert!(append(&mut self.ledger, envelope, &self.trust).is_err());
        assert_eq!(self.ledger.envelopes().len(), before);
    }

    fn publication_key(&self) -> PublicationKey {
        PublicationKey::new(
            self.station.station_id.clone(),
            "@demo/demo-capsule".parse().unwrap(),
            "1.0.0".parse().unwrap(),
        )
    }
}

struct SubstitutingPolicies {
    inner: V2TrustStore,
    requested: Digest,
    substitute: CuratorPolicy,
}

impl CuratorPolicyResolver for SubstitutingPolicies {
    fn resolve_curator_policy(&self, digest: &Digest) -> StationResult<CuratorPolicy> {
        if digest == &self.requested {
            return Ok(self.substitute.clone());
        }
        self.inner.resolve_curator_policy(digest)
    }
}

#[test]
fn ledger_append_rejects_unsatisfied_owner_threshold() {
    let station = station();
    let alice = key("alice", 1);
    let alice_b = key("alice", 11);
    let curator = key("reviewer", 9);
    let mut trust = V2TrustStore::new();
    let curator_policy_digest = trust
        .insert_curator_policy(
            CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap(),
        )
        .unwrap();
    let claim = claim_body(KeyPolicy::from_u64(vec![alice.clone(), alice_b], 2).unwrap());
    let envelope = admit_and_sign(
        &mut trust,
        AdmitRequest {
            station: &station,
            sequence: 1,
            prior: None,
            body: claim,
            actor_keys: &[(&alice, AuthorizationRole::Owner)],
            curator: &curator,
            curator_policy_digest: &curator_policy_digest,
        },
    );
    let mut ledger = StationV2Ledger::new(station);
    assert!(append(&mut ledger, envelope, &trust).is_err());
    assert!(ledger.envelopes().is_empty());
}

#[test]
fn ledger_append_rejects_unsatisfied_curator_threshold() {
    let station = station();
    let alice = key("alice", 1);
    let curator = key("reviewer", 9);
    let curator_b = key("reviewer-b", 10);
    let mut trust = V2TrustStore::new();
    let curator_policy_digest = trust
        .insert_curator_policy(
            CuratorPolicy::new(
                vec![curator.clone(), curator_b],
                NonZeroU64::new(2).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let claim = claim_body(KeyPolicy::from_u64(vec![alice.clone()], 1).unwrap());
    let envelope = admit_and_sign(
        &mut trust,
        AdmitRequest {
            station: &station,
            sequence: 1,
            prior: None,
            body: claim,
            actor_keys: &[(&alice, AuthorizationRole::Owner)],
            curator: &curator,
            curator_policy_digest: &curator_policy_digest,
        },
    );
    let mut ledger = StationV2Ledger::new(station);
    assert!(append(&mut ledger, envelope, &trust).is_err());
}

#[test]
fn ledger_append_rejects_unsatisfied_incoming_owner_threshold() {
    let mut harness = Harness::claimed_alice();
    let transfer = EventBodyV2::NamespaceTransfer(
        NamespaceTransferV2::new(
            demo(),
            ActorId::new("alice").unwrap(),
            ActorId::new("bob").unwrap(),
            KeyPolicy::from_u64(vec![harness.bob.clone(), harness.bob_b.clone()], 2).unwrap(),
        )
        .unwrap(),
    );
    let envelope = harness.sign(
        transfer,
        &[
            (&harness.alice.clone(), AuthorizationRole::Owner),
            (&harness.bob.clone(), AuthorizationRole::IncomingOwner),
        ],
    );
    harness.append_err(envelope);
    assert!(
        harness
            .ledger
            .namespace_state(&demo())
            .is_some_and(OwnerAuthorityState::is_active)
    );
}

#[test]
fn ledger_append_frozen_denies_admit_lifecycle_transfer_rotate_and_owner_revoke() {
    let mut harness = Harness::frozen_with_remaining_bob();
    let record = publication_for(PublisherIdentity::new(
        harness.bob.actor().clone(),
        harness.bob.key_id(),
    ));
    let publication_digest = harness.trust.insert_publication(record.clone()).unwrap();
    let admit = EventBodyV2::AdmitPublication {
        publication: record.key(),
        publication_digest,
    };
    let envelope = harness.sign(admit, &[(&harness.bob.clone(), AuthorizationRole::Owner)]);
    harness.append_err(envelope);

    let yank = EventBodyV2::Publication(StationEvent::yank(
        harness.bob.actor().clone(),
        harness.publication_key(),
        Some("yanked".to_owned()),
    ));
    let envelope = harness.sign(yank, &[(&harness.bob.clone(), AuthorizationRole::Owner)]);
    harness.append_err(envelope);

    let transfer = EventBodyV2::NamespaceTransfer(
        NamespaceTransferV2::new(
            demo(),
            ActorId::new("bob").unwrap(),
            ActorId::new("alice").unwrap(),
            KeyPolicy::from_u64(vec![harness.alice.clone()], 1).unwrap(),
        )
        .unwrap(),
    );
    let envelope = harness.sign(
        transfer,
        &[
            (&harness.bob.clone(), AuthorizationRole::Owner),
            (&harness.alice.clone(), AuthorizationRole::IncomingOwner),
        ],
    );
    harness.append_err(envelope);

    let rotation = EventBodyV2::RotateNamespaceKey(
        RotateNamespaceKey::new(
            demo(),
            vec![key("bob", 4)],
            Vec::new(),
            NonZeroU64::new(1).unwrap(),
        )
        .unwrap(),
    );
    let envelope = harness.sign(
        rotation,
        &[(&harness.bob.clone(), AuthorizationRole::Owner)],
    );
    harness.append_err(envelope);

    let owner_revoke = EventBodyV2::RevokeNamespaceKey(
        RevokeNamespaceKey::new(
            demo(),
            vec![harness.bob.key_id()],
            "retire remaining",
            RevokeMode::Owner,
        )
        .unwrap(),
    );
    let envelope = harness.sign(
        owner_revoke,
        &[(&harness.bob.clone(), AuthorizationRole::Owner)],
    );
    harness.append_err(envelope);
    assert!(matches!(
        harness.ledger.namespace_state(&demo()),
        Some(OwnerAuthorityState::Frozen { .. })
    ));
}

#[test]
fn ledger_append_frozen_remaining_keys_confer_zero_authority() {
    let mut harness = Harness::frozen_with_remaining_bob();
    let rotation = EventBodyV2::RotateNamespaceKey(
        RotateNamespaceKey::new(
            demo(),
            vec![key("bob", 4)],
            Vec::new(),
            NonZeroU64::new(1).unwrap(),
        )
        .unwrap(),
    );
    let envelope = harness.sign(
        rotation,
        &[(&harness.bob.clone(), AuthorizationRole::Owner)],
    );
    harness.append_err(envelope);

    let emergency = EventBodyV2::RevokeNamespaceKey(
        RevokeNamespaceKey::new(
            demo(),
            vec![harness.bob.key_id()],
            "attempt owner-key authority after freeze",
            RevokeMode::Emergency,
        )
        .unwrap(),
    );
    let envelope = harness.sign(
        emergency,
        &[(&harness.bob.clone(), AuthorizationRole::Owner)],
    );
    harness.append_err(envelope);
    assert!(matches!(
        harness.ledger.namespace_state(&demo()),
        Some(OwnerAuthorityState::Frozen { remaining_keys, .. })
            if remaining_keys.len() == 1 && remaining_keys[0].key_id() == harness.bob.key_id()
    ));
}

#[test]
fn ledger_append_rejects_owner_revoke_that_breaks_threshold() {
    let mut harness = Harness::claimed_alice_threshold2();
    let revoke = EventBodyV2::RevokeNamespaceKey(
        RevokeNamespaceKey::new(
            demo(),
            vec![harness.alice_b.key_id()],
            "would leave invalid policy",
            RevokeMode::Owner,
        )
        .unwrap(),
    );
    let envelope = harness.sign(
        revoke,
        &[
            (&harness.alice.clone(), AuthorizationRole::Owner),
            (&harness.alice_b.clone(), AuthorizationRole::Owner),
        ],
    );
    harness.append_err(envelope);
    assert!(
        harness
            .ledger
            .namespace_state(&demo())
            .is_some_and(OwnerAuthorityState::is_active)
    );
}

#[test]
fn ledger_append_rejects_missing_historical_curator_policy() {
    let station = station();
    let alice = key("alice", 1);
    let curator = key("reviewer", 9);
    let policy = CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap();
    let curator_policy_digest = policy.digest();
    let mut trust = V2TrustStore::new();
    let claim = claim_body(KeyPolicy::from_u64(vec![alice.clone()], 1).unwrap());
    let envelope = admit_and_sign(
        &mut trust,
        AdmitRequest {
            station: &station,
            sequence: 1,
            prior: None,
            body: claim,
            actor_keys: &[(&alice, AuthorizationRole::Owner)],
            curator: &curator,
            curator_policy_digest: &curator_policy_digest,
        },
    );
    let mut ledger = StationV2Ledger::new(station);
    assert!(append(&mut ledger, envelope, &trust).is_err());
}

#[test]
fn ledger_append_rejects_substituted_curator_policy_digest() {
    let station = station();
    let alice = key("alice", 1);
    let curator = key("reviewer", 9);
    let curator_b = key("reviewer-b", 10);
    let mut trust = V2TrustStore::new();
    let policy = CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap();
    let curator_policy_digest = trust.insert_curator_policy(policy).unwrap();
    let substitute = CuratorPolicy::new(
        vec![curator.clone(), curator_b],
        NonZeroU64::new(1).unwrap(),
    )
    .unwrap();
    let claim = claim_body(KeyPolicy::from_u64(vec![alice.clone()], 1).unwrap());
    let envelope = admit_and_sign(
        &mut trust,
        AdmitRequest {
            station: &station,
            sequence: 1,
            prior: None,
            body: claim,
            actor_keys: &[(&alice, AuthorizationRole::Owner)],
            curator: &curator,
            curator_policy_digest: &curator_policy_digest,
        },
    );
    let policies = SubstitutingPolicies {
        inner: trust.clone(),
        requested: curator_policy_digest,
        substitute,
    };
    let mut ledger = StationV2Ledger::new(station);
    assert!(
        ledger
            .append(
                envelope,
                Some(&DeterministicVerifier),
                &policies,
                &trust,
                &trust,
            )
            .is_err()
    );
}

#[test]
fn ledger_append_rejects_missing_review_receipt() {
    let station = station();
    let alice = key("alice", 1);
    let curator = key("reviewer", 9);
    let mut trust = V2TrustStore::new();
    let curator_policy_digest = trust
        .insert_curator_policy(
            CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap(),
        )
        .unwrap();
    let claim = claim_body(KeyPolicy::from_u64(vec![alice.clone()], 1).unwrap());
    let receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        1,
        &claim,
    );
    let receipt_digest = receipt.digest_for(&claim).unwrap();
    let envelope = signed_envelope(
        &station,
        1,
        None,
        claim,
        &[(&alice, AuthorizationRole::Owner)],
        ReviewContext {
            curator: &curator,
            curator_policy_digest,
            receipt_digest,
        },
    );
    let mut ledger = StationV2Ledger::new(station);
    assert!(append(&mut ledger, envelope, &trust).is_err());
}

#[test]
fn ledger_append_reject_receipt_cannot_authorize() {
    let station = station();
    let alice = key("alice", 1);
    let curator = key("reviewer", 9);
    let mut trust = V2TrustStore::new();
    let curator_policy_digest = trust
        .insert_curator_policy(
            CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap(),
        )
        .unwrap();
    let claim = claim_body(KeyPolicy::from_u64(vec![alice.clone()], 1).unwrap());
    let receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Reject,
        1,
        &claim,
    );
    let receipt_digest = trust.insert_review_receipt(receipt, &claim).unwrap();
    let envelope = signed_envelope(
        &station,
        1,
        None,
        claim,
        &[(&alice, AuthorizationRole::Owner)],
        ReviewContext {
            curator: &curator,
            curator_policy_digest,
            receipt_digest,
        },
    );
    let mut ledger = StationV2Ledger::new(station);
    assert!(append(&mut ledger, envelope, &trust).is_err());
}

#[test]
fn ledger_append_rejects_mismatched_review_receipt() {
    let station = station();
    let alice = key("alice", 1);
    let curator = key("reviewer", 9);
    let mut trust = V2TrustStore::new();
    let curator_policy_digest = trust
        .insert_curator_policy(
            CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap(),
        )
        .unwrap();
    let claim = claim_body(KeyPolicy::from_u64(vec![alice.clone()], 1).unwrap());
    let other = claim_body(KeyPolicy::from_u64(vec![key("alice", 21)], 1).unwrap());
    let wrong_body = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        1,
        &other,
    );
    let receipt_digest = trust.insert_review_receipt(wrong_body, &other).unwrap();
    let envelope = signed_envelope(
        &station,
        1,
        None,
        claim.clone(),
        &[(&alice, AuthorizationRole::Owner)],
        ReviewContext {
            curator: &curator,
            curator_policy_digest: curator_policy_digest.clone(),
            receipt_digest,
        },
    );
    let mut ledger = StationV2Ledger::new(station.clone());
    assert!(append(&mut ledger, envelope, &trust).is_err());

    let wrong_sequence = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        2,
        &claim,
    );
    let receipt_digest = trust.insert_review_receipt(wrong_sequence, &claim).unwrap();
    let envelope = signed_envelope(
        &station,
        1,
        None,
        claim.clone(),
        &[(&alice, AuthorizationRole::Owner)],
        ReviewContext {
            curator: &curator,
            curator_policy_digest: curator_policy_digest.clone(),
            receipt_digest,
        },
    );
    assert!(append(&mut ledger, envelope, &trust).is_err());

    let wrong_reviewer = ReviewReceipt::for_body(
        station.station_id.clone(),
        ActorId::new("other-reviewer").unwrap(),
        ReviewDecision::Admit,
        1,
        &claim,
    );
    let receipt_digest = trust.insert_review_receipt(wrong_reviewer, &claim).unwrap();
    let envelope = signed_envelope(
        &station,
        1,
        None,
        claim,
        &[(&alice, AuthorizationRole::Owner)],
        ReviewContext {
            curator: &curator,
            curator_policy_digest,
            receipt_digest,
        },
    );
    assert!(append(&mut ledger, envelope, &trust).is_err());
}

#[test]
fn ledger_append_rejects_admit_publication_publisher_identity_mismatch() {
    let mut harness = Harness::claimed_alice();
    let record = publication_for(PublisherIdentity::new(
        harness.bob.actor().clone(),
        harness.alice.key_id(),
    ));
    let publication_digest = harness.trust.insert_publication(record.clone()).unwrap();
    let admit = EventBodyV2::AdmitPublication {
        publication: record.key(),
        publication_digest,
    };
    let envelope = harness.sign(admit, &[(&harness.alice.clone(), AuthorizationRole::Owner)]);
    harness.append_err(envelope);
}

#[test]
fn ledger_append_rejects_admit_publication_signing_key_not_admitting_owner() {
    let mut harness = Harness::claimed_alice();
    let record = publication_for(PublisherIdentity::new(
        harness.alice.actor().clone(),
        harness.bob.key_id(),
    ));
    let publication_digest = harness.trust.insert_publication(record.clone()).unwrap();
    let admit = EventBodyV2::AdmitPublication {
        publication: record.key(),
        publication_digest,
    };
    let envelope = harness.sign(admit, &[(&harness.alice.clone(), AuthorizationRole::Owner)]);
    harness.append_err(envelope);
}

#[test]
fn ledger_append_rejects_admit_publication_wrong_digest_or_missing_record() {
    let mut harness = Harness::claimed_alice();
    let record = publication_for(PublisherIdentity::new(
        harness.alice.actor().clone(),
        harness.alice.key_id(),
    ));
    let missing = EventBodyV2::AdmitPublication {
        publication: record.key(),
        publication_digest: record.publication_digest().clone(),
    };
    let envelope = harness.sign(
        missing,
        &[(&harness.alice.clone(), AuthorizationRole::Owner)],
    );
    harness.append_err(envelope);

    let publication_digest = harness.trust.insert_publication(record.clone()).unwrap();
    let wrong_key = PublicationKey::new(
        harness.station.station_id.clone(),
        "@demo/other-capsule".parse().unwrap(),
        "1.0.0".parse().unwrap(),
    );
    let mismatch = EventBodyV2::AdmitPublication {
        publication: wrong_key,
        publication_digest: publication_digest.clone(),
    };
    let envelope = harness.sign(
        mismatch,
        &[(&harness.alice.clone(), AuthorizationRole::Owner)],
    );
    harness.append_err(envelope);

    let wrong_digest = EventBodyV2::AdmitPublication {
        publication: record.key(),
        publication_digest: digest(99),
    };
    let envelope = harness.sign(
        wrong_digest,
        &[(&harness.alice.clone(), AuthorizationRole::Owner)],
    );
    harness.append_err(envelope);
}

#[test]
fn ledger_append_rejects_replay_gap() {
    let harness = Harness::claimed_alice();
    let rotation = EventBodyV2::RotateNamespaceKey(
        RotateNamespaceKey::new(
            demo(),
            vec![harness.alice_b.clone()],
            Vec::new(),
            NonZeroU64::new(1).unwrap(),
        )
        .unwrap(),
    );
    let mut trust = harness.trust.clone();
    let envelope = admit_and_sign(
        &mut trust,
        AdmitRequest {
            station: &harness.station,
            sequence: 3,
            prior: harness.head.clone(),
            body: rotation,
            actor_keys: &[(&harness.alice, AuthorizationRole::Owner)],
            curator: &harness.curator,
            curator_policy_digest: &harness.curator_policy_digest,
        },
    );
    let mut ledger = harness.ledger;
    assert!(append(&mut ledger, envelope, &trust).is_err());
}

#[test]
fn ledger_append_rejects_prior_event_digest_mismatch() {
    let mut harness = Harness::claimed_alice();
    let rotation = EventBodyV2::RotateNamespaceKey(
        RotateNamespaceKey::new(
            demo(),
            vec![harness.alice_b.clone()],
            Vec::new(),
            NonZeroU64::new(1).unwrap(),
        )
        .unwrap(),
    );
    let envelope = admit_and_sign(
        &mut harness.trust,
        AdmitRequest {
            station: &harness.station,
            sequence: 2,
            prior: Some(digest(99)),
            body: rotation,
            actor_keys: &[(&harness.alice.clone(), AuthorizationRole::Owner)],
            curator: &harness.curator,
            curator_policy_digest: &harness.curator_policy_digest,
        },
    );
    harness.append_err(envelope);
}

#[test]
fn ledger_append_rejects_duplicate_or_reordered_sequence() {
    let mut harness = Harness::claimed_alice();
    let first = harness.ledger.envelopes()[0].clone();
    harness.append_err(first);

    let rotation = EventBodyV2::RotateNamespaceKey(
        RotateNamespaceKey::new(
            demo(),
            vec![harness.alice_b.clone()],
            Vec::new(),
            NonZeroU64::new(1).unwrap(),
        )
        .unwrap(),
    );
    let envelope = harness.sign(
        rotation,
        &[(&harness.alice.clone(), AuthorizationRole::Owner)],
    );
    harness.append_ok(envelope.clone());
    harness.append_err(envelope);
}

#[test]
fn ledger_append_rejects_actor_key_mismatch() {
    let mut harness = Harness::claimed_alice();
    let rotation = EventBodyV2::RotateNamespaceKey(
        RotateNamespaceKey::new(
            demo(),
            vec![harness.alice_b.clone()],
            Vec::new(),
            NonZeroU64::new(1).unwrap(),
        )
        .unwrap(),
    );
    let mismatched = ActorSignature::new(
        harness.bob.actor().clone(),
        AuthorizationRole::Owner,
        harness.alice.key_id(),
        [0; 64],
    )
    .unwrap();
    let receipt = ReviewReceipt::for_body(
        harness.station.station_id.clone(),
        harness.curator.actor().clone(),
        ReviewDecision::Admit,
        2,
        &rotation,
    );
    let receipt_digest = harness
        .trust
        .insert_review_receipt(receipt, &rotation)
        .unwrap();
    let mut authorizations = vec![
        DetachedAuthorization::ActorSignature(mismatched),
        DetachedAuthorization::CuratorReview(CuratorReview::new(
            harness.curator.actor().clone(),
            harness.curator.key_id(),
            receipt_digest,
            harness.curator_policy_digest.clone(),
            [0; 64],
        )),
    ];
    authorizations.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
    let mut envelope = EventEnvelopeV2::new(
        harness.station.clone(),
        2,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        harness.head.clone(),
        rotation,
        authorizations.clone(),
    )
    .unwrap();
    for authorization in &mut authorizations {
        let statement_digest = envelope.authorization_statement(authorization).digest();
        match authorization {
            DetachedAuthorization::ActorSignature(entry) => {
                entry.signature = signature_for(&statement_digest, harness.alice.descriptor());
            }
            DetachedAuthorization::CuratorReview(entry) => {
                entry.signature = signature_for(&statement_digest, harness.curator.descriptor());
            }
        }
    }
    envelope = EventEnvelopeV2::new(
        harness.station.clone(),
        2,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        envelope.prior_event_digest().cloned(),
        envelope.body().clone(),
        authorizations,
    )
    .unwrap();
    harness.append_err(envelope);
}

#[test]
fn ledger_append_rejects_role_substitution() {
    let station = station();
    let alice = key("alice", 1);
    let curator = key("reviewer", 9);
    let mut trust = V2TrustStore::new();
    let curator_policy_digest = trust
        .insert_curator_policy(
            CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap(),
        )
        .unwrap();
    let claim = claim_body(KeyPolicy::from_u64(vec![alice.clone()], 1).unwrap());
    let envelope = admit_and_sign(
        &mut trust,
        AdmitRequest {
            station: &station,
            sequence: 1,
            prior: None,
            body: claim,
            actor_keys: &[(&alice, AuthorizationRole::IncomingOwner)],
            curator: &curator,
            curator_policy_digest: &curator_policy_digest,
        },
    );
    let mut ledger = StationV2Ledger::new(station);
    assert!(append(&mut ledger, envelope, &trust).is_err());
}

#[test]
fn ledger_append_rejects_v1_digest_only_curator_and_tuf_only_authority() {
    let v1 = EventAuthorization::new(
        ActorId::new("alice").unwrap(),
        "tuf:role:targets",
        digest(1),
    )
    .unwrap();
    assert_eq!(v1.evidence(), "tuf:role:targets");
    let digest_only = EventAuthorization::new(
        ActorId::new("reviewer").unwrap(),
        "curator-digest-only",
        digest(2),
    )
    .unwrap();
    assert_eq!(digest_only.evidence(), "curator-digest-only");

    let station = station();
    let claim = claim_body(KeyPolicy::from_u64(vec![key("alice", 1)], 1).unwrap());
    let envelope = EventEnvelopeV2::new(
        station.clone(),
        1,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        None,
        claim,
        Vec::new(),
    )
    .unwrap();
    let trust = V2TrustStore::new();
    let mut ledger = StationV2Ledger::new(station);
    assert!(
        ledger
            .append(envelope.clone(), None, &trust, &trust, &trust)
            .is_err()
    );
    assert!(append(&mut ledger, envelope, &trust).is_err());
}

#[test]
fn ledger_append_rejects_ownerchange_v1_body() {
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
    assert!(
        EventEnvelopeV2::new(
            station(),
            1,
            "2026-01-01T00:00:00Z",
            ActorId::new("recorder").unwrap(),
            None,
            body,
            Vec::new(),
        )
        .is_err()
    );
}
