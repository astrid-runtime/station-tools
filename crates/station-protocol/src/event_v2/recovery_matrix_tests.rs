use std::num::NonZeroU64;

use super::super::{ActorId, Namespace, StationId};
use super::{
    CuratorPolicy, CuratorPolicyResolver, EventBodyV2, IncidentEvidence, RecoveryPolicy,
    RecoveryPolicyActivation, ReviewDecision, ReviewReceipt, V2TrustStore,
};

use super::recovery_fixture::*;

#[test]
fn recovery_happy_path_installs_new_owner_and_policy() {
    let mut harness = Harness::frozen();
    let (activation_digest, _) = harness.install_activation();
    let recovery = harness.sign_recovery(activation_digest);
    append(&mut harness.ledger, recovery, &harness.trust).expect("recovery append");
    assert!(matches!(
        harness.ledger.namespace_state(&namespace()),
        Some(super::OwnerAuthorityState::Active { owner, policy })
            if *owner == *harness.incoming.actor()
                && policy.find(&harness.incoming.key_id()).is_some()
    ));
}

#[test]
fn recovery_requires_station_recovery_incoming_owner_and_curator_roles() {
    for missing in ["recovery", "incoming", "curator"] {
        let mut harness = Harness::frozen();
        let (activation_digest, _) = harness.install_activation();
        let body = harness.recovery_body(activation_digest);
        let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
        let review = curator_review(
            &harness.station,
            sequence,
            &body,
            &harness.curator,
            &harness.curator_policy_digest,
            &mut harness.trust,
        );
        let recovery = (missing != "recovery").then(|| harness.recovery.clone());
        let incoming = (missing != "incoming").then(|| harness.incoming.clone());
        let reviews = (missing != "curator").then(|| {
            (
                harness.curator.clone(),
                review.curator_policy_digest().clone(),
                review.review_receipt_digest().clone(),
            )
        });
        let envelope = harness.recovery_envelope(
            body,
            recovery.into_iter().collect(),
            incoming.into_iter().collect(),
            reviews.into_iter().collect(),
        );
        assert_rejected(&mut harness, envelope);
    }
}

#[test]
fn recovery_rejects_role_substitution_between_recovery_and_incoming_authority() {
    let mut harness = Harness::frozen();
    let (activation_digest, _) = harness.install_activation();
    let body = harness.recovery_body(activation_digest);
    let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
    let review = curator_review(
        &harness.station,
        sequence,
        &body,
        &harness.curator,
        &harness.curator_policy_digest,
        &mut harness.trust,
    );
    let envelope = harness.recovery_envelope(
        body,
        vec![harness.incoming.clone()],
        vec![harness.recovery.clone()],
        vec![(
            harness.curator.clone(),
            review.curator_policy_digest().clone(),
            review.review_receipt_digest().clone(),
        )],
    );
    assert_rejected(&mut harness, envelope);
}

#[test]
fn recovery_rejects_tuf_only_recovery_key_and_frozen_remaining_owner_vote() {
    let mut harness = Harness::frozen();
    let (activation_digest, _) = harness.install_activation();
    let body = harness.recovery_body(activation_digest);
    let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
    let review = curator_review(
        &harness.station,
        sequence,
        &body,
        &harness.curator,
        &harness.curator_policy_digest,
        &mut harness.trust,
    );
    let envelope = harness.recovery_envelope(
        body,
        Vec::new(),
        vec![harness.incoming.clone()],
        vec![(
            harness.curator.clone(),
            review.curator_policy_digest().clone(),
            review.review_receipt_digest().clone(),
        )],
    );
    assert_rejected(&mut harness, envelope);

    let remaining = key("owner", 8);
    let mut frozen = Harness::frozen_with_owner_keys(
        vec![key("owner", 1), remaining.clone()],
        vec![key("owner", 1).key_id()],
    );
    let (activation_digest, _) = frozen.install_activation();
    let body = frozen.recovery_body_for(activation_digest, &remaining.clone());
    let sequence = u64::try_from(frozen.ledger.envelopes().len()).unwrap() + 1;
    let review = curator_review(
        &frozen.station,
        sequence,
        &body,
        &frozen.curator,
        &frozen.curator_policy_digest,
        &mut frozen.trust,
    );
    let envelope = frozen.recovery_envelope(
        body,
        vec![frozen.recovery.clone()],
        vec![remaining],
        vec![(
            frozen.curator.clone(),
            review.curator_policy_digest().clone(),
            review.review_receipt_digest().clone(),
        )],
    );
    assert_rejected(&mut frozen, envelope);
}

#[test]
fn recovery_rejects_same_actor_or_key_across_authority_roles() {
    let mut actor_overlap = Harness::frozen();
    let overlapping_recovery = key("incoming", 21);
    let (activation_digest, _) =
        actor_overlap.install_activation_with_policy(vec![overlapping_recovery.clone()], 1);
    let body = actor_overlap.recovery_body(activation_digest);
    let sequence = u64::try_from(actor_overlap.ledger.envelopes().len()).unwrap() + 1;
    let review = curator_review(
        &actor_overlap.station,
        sequence,
        &body,
        &actor_overlap.curator,
        &actor_overlap.curator_policy_digest,
        &mut actor_overlap.trust,
    );
    let incoming = actor_overlap.incoming.clone();
    let curator = actor_overlap.curator.clone();
    let envelope = actor_overlap.recovery_envelope(
        body,
        vec![overlapping_recovery],
        vec![incoming],
        vec![(
            curator,
            review.curator_policy_digest().clone(),
            review.review_receipt_digest().clone(),
        )],
    );
    assert_rejected(&mut actor_overlap, envelope);

    let mut key_overlap = Harness::frozen();
    let recovery_key = key("recovery-shared", 22);
    let incoming_key = key("incoming-shared", 22);
    let (activation_digest, _) =
        key_overlap.install_activation_with_policy(vec![recovery_key.clone()], 1);
    let body = key_overlap.recovery_body_for(activation_digest, &incoming_key);
    let sequence = u64::try_from(key_overlap.ledger.envelopes().len()).unwrap() + 1;
    let review = curator_review(
        &key_overlap.station,
        sequence,
        &body,
        &key_overlap.curator,
        &key_overlap.curator_policy_digest,
        &mut key_overlap.trust,
    );
    let curator = key_overlap.curator.clone();
    let envelope = key_overlap.recovery_envelope(
        body,
        vec![recovery_key],
        vec![incoming_key],
        vec![(
            curator,
            review.curator_policy_digest().clone(),
            review.review_receipt_digest().clone(),
        )],
    );
    assert_rejected(&mut key_overlap, envelope);
}

#[test]
fn recovery_rejects_active_and_revoked_prior_owner_keys() {
    for incoming in [key("owner", 1), key("owner", 1)] {
        let mut harness = Harness::frozen();
        let (activation_digest, _) = harness.install_activation();
        let body = harness.recovery_body_for(activation_digest, &incoming);
        let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
        let review = curator_review(
            &harness.station,
            sequence,
            &body,
            &harness.curator,
            &harness.curator_policy_digest,
            &mut harness.trust,
        );
        let recovery = harness.recovery.clone();
        let curator = harness.curator.clone();
        let envelope = harness.recovery_envelope(
            body,
            vec![recovery],
            vec![incoming],
            vec![(
                curator,
                review.curator_policy_digest().clone(),
                review.review_receipt_digest().clone(),
            )],
        );
        assert_rejected(&mut harness, envelope);
    }
}

#[test]
fn recovery_rejects_missing_reject_and_mismatched_curator_receipts() {
    for kind in ["missing", "reject", "reviewer", "sequence", "body"] {
        let mut harness = Harness::frozen();
        let (activation_digest, _) = harness.install_activation();
        let body = harness.recovery_body(activation_digest);
        let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
        let receipt_digest = match kind {
            "missing" => digest(250),
            "reject" => harness
                .trust
                .insert_review_receipt(
                    ReviewReceipt::for_body(
                        harness.station.station_id.clone(),
                        harness.curator.actor().clone(),
                        ReviewDecision::Reject,
                        sequence,
                        &body,
                    ),
                    &body,
                )
                .unwrap(),
            "reviewer" => harness
                .trust
                .insert_review_receipt(
                    ReviewReceipt::for_body(
                        harness.station.station_id.clone(),
                        ActorId::new("different-curator").unwrap(),
                        ReviewDecision::Admit,
                        sequence,
                        &body,
                    ),
                    &body,
                )
                .unwrap(),
            "sequence" => harness
                .trust
                .insert_review_receipt(
                    ReviewReceipt::for_body(
                        harness.station.station_id.clone(),
                        harness.curator.actor().clone(),
                        ReviewDecision::Admit,
                        sequence + 1,
                        &body,
                    ),
                    &body,
                )
                .unwrap(),
            "body" => {
                let mut other = body.clone();
                if let EventBodyV2::RecoverNamespace { namespace, .. } = &mut other {
                    *namespace = Namespace::new("other-recovery").unwrap();
                }
                harness
                    .trust
                    .insert_review_receipt(
                        ReviewReceipt::for_body(
                            harness.station.station_id.clone(),
                            harness.curator.actor().clone(),
                            ReviewDecision::Admit,
                            sequence,
                            &other,
                        ),
                        &other,
                    )
                    .unwrap()
            }
            _ => unreachable!(),
        };
        let curator = harness.curator.clone();
        let recovery = harness.recovery.clone();
        let incoming = harness.incoming.clone();
        let envelope = harness.recovery_envelope(
            body,
            vec![recovery],
            vec![incoming],
            vec![(
                curator,
                harness.curator_policy_digest.clone(),
                receipt_digest,
            )],
        );
        assert_rejected(&mut harness, envelope);
    }

    let mut stale_policy = Harness::frozen();
    let (activation_digest, _) = stale_policy.install_activation();
    let body = stale_policy.recovery_body(activation_digest);
    let sequence = u64::try_from(stale_policy.ledger.envelopes().len()).unwrap() + 1;
    let review = curator_review(
        &stale_policy.station,
        sequence,
        &body,
        &stale_policy.curator,
        &stale_policy.curator_policy_digest,
        &mut stale_policy.trust,
    );
    let old_policy = stale_policy.curator_policy_digest.clone();
    stale_policy
        .trust
        .insert_curator_policy(
            CuratorPolicy::new(vec![key("curator-new", 31)], NonZeroU64::new(1).unwrap()).unwrap(),
        )
        .unwrap();
    let envelope = stale_policy.recovery_envelope(
        body,
        vec![stale_policy.recovery.clone()],
        vec![stale_policy.incoming.clone()],
        vec![(
            stale_policy.curator.clone(),
            old_policy,
            review.review_receipt_digest().clone(),
        )],
    );
    assert_rejected(&mut stale_policy, envelope);

    let mut mixed_policy = Harness::frozen();
    let (activation_digest, _) = mixed_policy.install_activation();
    let alternate_curator = key("curator-mixed", 36);
    let alternate_policy_digest = mixed_policy
        .trust
        .insert_curator_policy(
            CuratorPolicy::new(vec![alternate_curator.clone()], NonZeroU64::new(1).unwrap())
                .unwrap(),
        )
        .unwrap();
    let original_policy_digest = mixed_policy.curator_policy_digest.clone();
    mixed_policy
        .trust
        .insert_curator_policy(
            CuratorPolicy::new(
                vec![mixed_policy.curator.clone()],
                NonZeroU64::new(1).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    mixed_policy.curator_policy_digest = original_policy_digest.clone();
    let body = mixed_policy.recovery_body(activation_digest);
    let sequence = u64::try_from(mixed_policy.ledger.envelopes().len()).unwrap() + 1;
    let original_review = curator_review(
        &mixed_policy.station,
        sequence,
        &body,
        &mixed_policy.curator,
        &original_policy_digest,
        &mut mixed_policy.trust,
    );
    let alternate_review = curator_review(
        &mixed_policy.station,
        sequence,
        &body,
        &alternate_curator,
        &alternate_policy_digest,
        &mut mixed_policy.trust,
    );
    let envelope = mixed_policy.recovery_envelope(
        body,
        vec![mixed_policy.recovery.clone()],
        vec![mixed_policy.incoming.clone()],
        vec![
            (
                mixed_policy.curator.clone(),
                original_policy_digest,
                original_review.review_receipt_digest().clone(),
            ),
            (
                alternate_curator,
                alternate_policy_digest,
                alternate_review.review_receipt_digest().clone(),
            ),
        ],
    );
    assert_rejected(&mut mixed_policy, envelope);
}

#[test]
fn recovery_rejects_mismatched_incident_evidence_and_invalid_evidence_serde() {
    for kind in ["station", "namespace", "frozen-event"] {
        let mut harness = Harness::frozen();
        let (activation_digest, _) = harness.install_activation();
        let wrong_evidence = match kind {
            "station" => IncidentEvidence::new(
                StationId::new("other-station").unwrap(),
                namespace(),
                harness.ledger.envelopes()[1].event_digest().clone(),
                "owner key compromise",
            ),
            "namespace" => IncidentEvidence::new(
                harness.station.station_id.clone(),
                Namespace::new("other-recovery").unwrap(),
                harness.ledger.envelopes()[1].event_digest().clone(),
                "owner key compromise",
            ),
            "frozen-event" => IncidentEvidence::new(
                harness.station.station_id.clone(),
                namespace(),
                digest(252),
                "owner key compromise",
            ),
            _ => unreachable!(),
        }
        .unwrap();
        let wrong_digest = harness
            .trust
            .insert_incident_evidence(wrong_evidence)
            .unwrap();
        let mut body = harness.recovery_body(activation_digest);
        if let EventBodyV2::RecoverNamespace {
            incident_digest, ..
        } = &mut body
        {
            *incident_digest = wrong_digest;
        }
        let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
        let review = curator_review(
            &harness.station,
            sequence,
            &body,
            &harness.curator,
            &harness.curator_policy_digest,
            &mut harness.trust,
        );
        let recovery = harness.recovery.clone();
        let incoming = harness.incoming.clone();
        let curator = harness.curator.clone();
        let policy = harness.curator_policy_digest.clone();
        let envelope = harness.recovery_envelope(
            body,
            vec![recovery],
            vec![incoming],
            vec![(curator, policy, review.review_receipt_digest().clone())],
        );
        assert_rejected(&mut harness, envelope);
    }

    let valid = IncidentEvidence::new(
        station().station_id.clone(),
        namespace(),
        digest(253),
        "owner key compromise",
    )
    .unwrap();
    assert!(
        IncidentEvidence::new(
            station().station_id.clone(),
            namespace(),
            digest(253),
            " \t",
        )
        .is_err()
    );
    assert!(
        IncidentEvidence::new(
            station().station_id.clone(),
            namespace(),
            digest(253),
            "x".repeat(IncidentEvidence::MAX_REASON_BYTES + 1),
        )
        .is_err()
    );
    for (field, value) in [
        ("schema", serde_json::json!("wrong.schema")),
        ("reason", serde_json::json!("  ")),
        (
            "reason",
            serde_json::json!("x".repeat(IncidentEvidence::MAX_REASON_BYTES + 1)),
        ),
    ] {
        let mut wire = serde_json::to_value(&valid).unwrap();
        wire[field] = value;
        assert!(serde_json::from_value::<IncidentEvidence>(wire).is_err());
    }
}

#[test]
fn recovery_rejects_stale_historical_activation_after_a_new_generation() {
    let mut harness = Harness::frozen();
    let (first_digest, _) = harness.install_activation();
    let newer_recovery = key("recovery-new", 32);
    let newer_policy_digest = harness
        .trust
        .insert_recovery_policy(RecoveryPolicy::from_u64(vec![newer_recovery], 1).unwrap())
        .unwrap();
    let second =
        RecoveryPolicyActivation::new(1, Some(first_digest.clone()), newer_policy_digest).unwrap();
    let second_digest = harness
        .trust
        .insert_recovery_policy_activation(second)
        .unwrap();
    assert_ne!(first_digest, second_digest);

    let body = harness.recovery_body(first_digest);
    let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
    let review = curator_review(
        &harness.station,
        sequence,
        &body,
        &harness.curator,
        &harness.curator_policy_digest,
        &mut harness.trust,
    );
    let recovery = harness.recovery.clone();
    let incoming = harness.incoming.clone();
    let curator = harness.curator.clone();
    let policy = harness.curator_policy_digest.clone();
    let envelope = harness.recovery_envelope(
        body,
        vec![recovery],
        vec![incoming],
        vec![(curator, policy, review.review_receipt_digest().clone())],
    );
    assert_rejected(&mut harness, envelope);
}

#[test]
fn recovery_rejects_activation_epoch_and_prior_chain_gaps() {
    for malformed_prior in [false, true] {
        let mut harness = Harness::frozen();
        let (first_digest, first_policy_digest) = harness.install_activation();
        let newer_recovery = key("recovery-new", 33);
        let newer_policy = RecoveryPolicy::from_u64(vec![newer_recovery.clone()], 1).unwrap();
        let newer_policy_digest = harness.trust.insert_recovery_policy(newer_policy).unwrap();
        let fake_prior = digest(254);
        let prior = if malformed_prior {
            fake_prior.clone()
        } else {
            first_digest.clone()
        };
        let malformed = RecoveryPolicyActivation::new(
            if malformed_prior { 1 } else { 2 },
            Some(prior),
            newer_policy_digest,
        )
        .unwrap();
        let malformed_digest = malformed.digest();
        let mut resolver = RecoveryResolver::from_store(harness.trust.clone())
            .with_current_activation(malformed_digest.clone())
            .override_activation(malformed_digest, malformed);
        if malformed_prior {
            resolver = resolver.override_activation(
                fake_prior,
                RecoveryPolicyActivation::new(0, None, first_policy_digest).unwrap(),
            );
        }
        let mut body = harness.recovery_body(first_digest);
        if let EventBodyV2::RecoverNamespace {
            recovery_policy_activation_digest,
            ..
        } = &mut body
        {
            *recovery_policy_activation_digest = resolver.current_activation.clone().unwrap();
        }
        let sequence = u64::try_from(harness.ledger.envelopes().len()).unwrap() + 1;
        let review = curator_review(
            &harness.station,
            sequence,
            &body,
            &harness.curator,
            &harness.curator_policy_digest,
            &mut harness.trust,
        );
        let recovery = newer_recovery;
        let incoming = harness.incoming.clone();
        let curator = harness.curator.clone();
        let policy = harness.curator_policy_digest.clone();
        let envelope = harness.recovery_envelope(
            body,
            vec![recovery],
            vec![incoming],
            vec![(curator, policy, review.review_receipt_digest().clone())],
        );
        let before = harness.ledger.envelopes().len();
        assert!(
            harness
                .ledger
                .append(
                    envelope,
                    Some(&DeterministicVerifier),
                    &resolver,
                    &harness.trust,
                    &harness.trust,
                )
                .is_err()
        );
        assert_eq!(harness.ledger.envelopes().len(), before);
    }
}

#[test]
fn recovery_policy_activation_constructors_and_serde_reject_invalid_shapes() {
    let policy = RecoveryPolicy::from_u64(vec![key("r", 34)], 1).unwrap();
    let mut policy_wire = serde_json::to_value(&policy).unwrap();
    policy_wire["schema"] = serde_json::json!("wrong.schema");
    assert!(serde_json::from_value::<RecoveryPolicy>(policy_wire).is_err());

    let activation = RecoveryPolicyActivation::new(0, None, policy.digest()).unwrap();
    assert!(RecoveryPolicyActivation::new(0, Some(digest(255)), policy.digest()).is_err());
    assert!(RecoveryPolicyActivation::new(1, None, policy.digest()).is_err());
    let mut activation_wire = serde_json::to_value(&activation).unwrap();
    activation_wire["schema"] = serde_json::json!("wrong.schema");
    assert!(serde_json::from_value::<RecoveryPolicyActivation>(activation_wire).is_err());

    let mut trust = V2TrustStore::new();
    let policy_digest = trust.insert_recovery_policy(policy).unwrap();
    let first = RecoveryPolicyActivation::new(0, None, policy_digest.clone()).unwrap();
    let first_digest = trust
        .insert_recovery_policy_activation(first.clone())
        .unwrap();
    let next_policy = RecoveryPolicy::from_u64(vec![key("r2", 35)], 1).unwrap();
    let next_policy_digest = trust.insert_recovery_policy(next_policy).unwrap();
    trust
        .insert_recovery_policy_activation(
            RecoveryPolicyActivation::new(1, Some(first_digest.clone()), next_policy_digest)
                .unwrap(),
        )
        .unwrap();
    assert!(
        trust
            .insert_recovery_policy_activation(
                RecoveryPolicyActivation::new(
                    2,
                    trust.current_recovery_policy_activation().unwrap(),
                    policy_digest,
                )
                .unwrap(),
            )
            .is_err()
    );
}
