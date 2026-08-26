use std::num::NonZeroU64;

use super::{CuratorPolicy, EventBodyV2, KeyPolicy, RecoveryPolicy, RecoveryPolicyActivation};

use super::recovery_fixture::*;

#[test]
fn recovery_rejects_activation_rollback_and_same_epoch_equivocation() {
    let (mut rollback, first_digest, _, _) = recovered_at_second_activation();
    freeze_recovered_namespace(&mut rollback);
    let incoming = key("incoming-rollback", 39);
    let body = rollback.recovery_body_for(first_digest.clone(), &incoming);
    let sequence = u64::try_from(rollback.ledger.envelopes().len()).expect("sequence") + 1;
    let review = curator_review(
        &rollback.station,
        sequence,
        &body,
        &rollback.curator,
        &rollback.curator_policy_digest,
        &mut rollback.trust,
    );
    let curator = rollback.curator.clone();
    let policy = rollback.curator_policy_digest.clone();
    let envelope = rollback.recovery_envelope(
        body,
        vec![rollback.recovery.clone()],
        vec![incoming],
        vec![(curator, policy, review.review_receipt_digest().clone())],
    );
    let resolver =
        RecoveryResolver::from_store(rollback.trust.clone()).with_current_activation(first_digest);
    assert!(
        rollback
            .ledger
            .append(
                envelope,
                Some(&DeterministicVerifier),
                &resolver,
                &rollback.trust,
                &rollback.trust,
            )
            .is_err()
    );

    let (mut equivocation, first_digest, second_digest, _) = recovered_at_second_activation();
    freeze_recovered_namespace(&mut equivocation);
    let alternate_recovery = key("recovery-equivocation", 40);
    let alternate_policy_digest = equivocation
        .trust
        .insert_recovery_policy(
            RecoveryPolicy::from_u64(vec![alternate_recovery.clone()], 1).unwrap(),
        )
        .unwrap();
    let alternate =
        RecoveryPolicyActivation::new(1, Some(first_digest), alternate_policy_digest).unwrap();
    let alternate_digest = alternate.digest();
    let incoming = key("incoming-equivocation", 41);
    let body = equivocation.recovery_body_for(alternate_digest.clone(), &incoming);
    let sequence = u64::try_from(equivocation.ledger.envelopes().len()).expect("sequence") + 1;
    let review = curator_review(
        &equivocation.station,
        sequence,
        &body,
        &equivocation.curator,
        &equivocation.curator_policy_digest,
        &mut equivocation.trust,
    );
    let curator = equivocation.curator.clone();
    let policy = equivocation.curator_policy_digest.clone();
    let envelope = equivocation.recovery_envelope(
        body,
        vec![alternate_recovery],
        vec![incoming],
        vec![(curator, policy, review.review_receipt_digest().clone())],
    );
    let resolver = RecoveryResolver::from_store(equivocation.trust.clone())
        .with_current_activation(alternate_digest.clone())
        .override_activation(alternate_digest, alternate);
    assert_ne!(second_digest, resolver.current_activation.clone().unwrap());
    assert!(
        equivocation
            .ledger
            .append(
                envelope,
                Some(&DeterministicVerifier),
                &resolver,
                &equivocation.trust,
                &equivocation.trust,
            )
            .is_err()
    );
}

#[test]
fn recovery_installs_exact_policy_and_allows_a_new_freeze_event_to_recover() {
    let (mut harness, _, activation_digest, recovery_key) = recovered_at_second_activation();
    let first_policy = match harness.ledger.namespace_state(&namespace()) {
        Some(super::OwnerAuthorityState::Active { policy, .. }) => policy.clone(),
        state => panic!("recovery did not install active state: {state:?}"),
    };
    let second_freeze = freeze_recovered_namespace(&mut harness);
    assert_ne!(
        second_freeze,
        harness.ledger.envelopes()[1].event_digest().clone()
    );

    let new_incoming = key("incoming-independent", 42);
    let body = harness.recovery_body_for(activation_digest, &new_incoming);
    let expected_policy = match &body {
        EventBodyV2::RecoverNamespace { new_policy, .. } => new_policy.clone(),
        _ => unreachable!(),
    };
    assert_ne!(first_policy, expected_policy);
    let sequence = u64::try_from(harness.ledger.envelopes().len()).expect("sequence") + 1;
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
        vec![recovery_key],
        vec![new_incoming.clone()],
        vec![(curator, policy, review.review_receipt_digest().clone())],
    );
    append(&mut harness.ledger, envelope, &harness.trust).expect("second recovery append");
    assert!(matches!(
        harness.ledger.namespace_state(&namespace()),
        Some(super::OwnerAuthorityState::Active { owner, policy })
            if *owner == *new_incoming.actor() && policy == &expected_policy
    ));
}

#[test]
fn recovery_rejects_a_second_attempt_for_the_same_frozen_event() {
    let mut harness = Harness::frozen();
    let (activation_digest, _) = harness.install_activation();
    let first = harness.sign_recovery(activation_digest.clone());
    append(&mut harness.ledger, first, &harness.trust).expect("first recovery append");

    let incoming = key("incoming-second-attempt", 43);
    let body = harness.recovery_body_for(activation_digest, &incoming);
    let sequence = u64::try_from(harness.ledger.envelopes().len()).expect("sequence") + 1;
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
        vec![harness.recovery.clone()],
        vec![incoming],
        vec![(curator, policy, review.review_receipt_digest().clone())],
    );
    assert_rejected(&mut harness, envelope);
}

#[test]
fn recovery_thresholds_count_distinct_actors_and_fail_independently() {
    let mut recovery = Harness::frozen();
    let recovery_a1 = key("recovery-threshold", 44);
    let recovery_a2 = key("recovery-threshold", 45);
    let recovery_b = key("recovery-threshold-b", 46);
    let (activation_digest, _) = recovery.install_activation_with_policy(
        vec![recovery_a1.clone(), recovery_a2.clone(), recovery_b],
        2,
    );
    let body = recovery.recovery_body(activation_digest);
    let sequence = u64::try_from(recovery.ledger.envelopes().len()).expect("sequence") + 1;
    let review = curator_review(
        &recovery.station,
        sequence,
        &body,
        &recovery.curator,
        &recovery.curator_policy_digest,
        &mut recovery.trust,
    );
    let curator = recovery.curator.clone();
    let policy = recovery.curator_policy_digest.clone();
    let envelope = recovery.recovery_envelope(
        body,
        vec![recovery_a1, recovery_a2],
        vec![recovery.incoming.clone()],
        vec![(curator, policy, review.review_receipt_digest().clone())],
    );
    assert_rejected(&mut recovery, envelope);

    let mut incoming = Harness::frozen();
    let (activation_digest, _) = incoming.install_activation();
    let incoming_a = key("incoming-threshold", 47);
    let incoming_b = key("incoming-threshold", 48);
    let mut body = incoming.recovery_body_for(activation_digest, &incoming_a);
    if let EventBodyV2::RecoverNamespace { new_policy, .. } = &mut body {
        *new_policy = KeyPolicy::from_u64(vec![incoming_a.clone(), incoming_b], 2).unwrap();
    }
    let sequence = u64::try_from(incoming.ledger.envelopes().len()).expect("sequence") + 1;
    let review = curator_review(
        &incoming.station,
        sequence,
        &body,
        &incoming.curator,
        &incoming.curator_policy_digest,
        &mut incoming.trust,
    );
    let curator = incoming.curator.clone();
    let policy = incoming.curator_policy_digest.clone();
    let envelope = incoming.recovery_envelope(
        body,
        vec![incoming.recovery.clone()],
        vec![incoming_a],
        vec![(curator, policy, review.review_receipt_digest().clone())],
    );
    assert_rejected(&mut incoming, envelope);

    let mut curator = Harness::frozen();
    let (activation_digest, _) = curator.install_activation();
    let curator_b = key("curator-threshold-b", 49);
    let curator_policy_digest = curator
        .trust
        .insert_curator_policy(
            CuratorPolicy::new(
                vec![curator.curator.clone(), curator_b],
                NonZeroU64::new(2).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    curator.curator_policy_digest = curator_policy_digest;
    let body = curator.recovery_body(activation_digest);
    let sequence = u64::try_from(curator.ledger.envelopes().len()).expect("sequence") + 1;
    let review = curator_review(
        &curator.station,
        sequence,
        &body,
        &curator.curator,
        &curator.curator_policy_digest,
        &mut curator.trust,
    );
    let curator_key = curator.curator.clone();
    let policy = curator.curator_policy_digest.clone();
    let envelope = curator.recovery_envelope(
        body,
        vec![curator.recovery.clone()],
        vec![curator.incoming.clone()],
        vec![(curator_key, policy, review.review_receipt_digest().clone())],
    );
    assert_rejected(&mut curator, envelope);
}
