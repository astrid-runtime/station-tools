use super::{
    ActorSignature, AuthorizationRole, CuratorPolicyResolver, DetachedAuthorization, EventBodyV2,
    KeyPolicy, RecoveryPolicy, RecoveryPolicyActivation, V2TrustStore,
};

use super::recovery_fixture::*;

#[test]
fn recovery_rejects_missing_activation_and_incident_targets() {
    let mut harness = Harness::frozen();
    let body = EventBodyV2::RecoverNamespace {
        namespace: namespace(),
        frozen_by_event: harness.ledger.envelopes()[1].event_digest().clone(),
        new_owner: harness.incoming.actor().clone(),
        new_policy: KeyPolicy::from_u64(vec![harness.incoming.clone()], 1).expect("policy"),
        recovery_policy_activation_digest: digest(111),
        curator_policy_digest: harness.curator_policy_digest.clone(),
        incident_digest: digest(112),
    };
    let sequence = 3;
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
        vec![
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    harness.recovery.actor().clone(),
                    AuthorizationRole::StationRecovery,
                    harness.recovery.key_id(),
                    [0; 64],
                )
                .expect("recovery auth"),
            ),
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    harness.incoming.actor().clone(),
                    AuthorizationRole::IncomingOwner,
                    harness.incoming.key_id(),
                    [0; 64],
                )
                .expect("incoming auth"),
            ),
            DetachedAuthorization::CuratorReview(review),
        ],
        &[&harness.recovery, &harness.incoming, &harness.curator],
    );
    assert!(append(&mut harness.ledger, envelope, &harness.trust).is_err());
    assert_eq!(harness.ledger.envelopes().len(), 2);
}

#[test]
fn recovery_rejects_wrong_freeze_and_reuses_prior_owner_key() {
    let mut harness = Harness::frozen();
    let (activation_digest, _) = harness.install_activation();
    let mut body = harness.recovery_body(activation_digest);
    if let EventBodyV2::RecoverNamespace {
        frozen_by_event, ..
    } = &mut body
    {
        *frozen_by_event = digest(201);
    }
    let sequence = 3;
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
        vec![
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    harness.recovery.actor().clone(),
                    AuthorizationRole::StationRecovery,
                    harness.recovery.key_id(),
                    [0; 64],
                )
                .expect("recovery auth"),
            ),
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    harness.incoming.actor().clone(),
                    AuthorizationRole::IncomingOwner,
                    harness.incoming.key_id(),
                    [0; 64],
                )
                .expect("incoming auth"),
            ),
            DetachedAuthorization::CuratorReview(review),
        ],
        &[&harness.recovery, &harness.incoming, &harness.curator],
    );
    assert!(append(&mut harness.ledger, envelope, &harness.trust).is_err());
}

#[test]
fn recovery_policy_counts_distinct_actors_and_activation_chain_is_append_only() {
    let first =
        RecoveryPolicy::from_u64(vec![key("r", 1), key("r", 2), key("s", 3)], 2).expect("policy");
    assert!(RecoveryPolicy::from_u64(first.keys().to_vec(), 3).is_err());
    let mut trust = V2TrustStore::new();
    let first_digest = trust
        .insert_recovery_policy(first.clone())
        .expect("policy digest");
    let first_activation =
        RecoveryPolicyActivation::new(0, None, first_digest.clone()).expect("activation");
    let first_activation_digest = trust
        .insert_recovery_policy_activation(first_activation)
        .expect("activation digest");
    let second = RecoveryPolicy::from_u64(vec![key("t", 4)], 1).expect("second policy");
    let second_digest = trust.insert_recovery_policy(second).expect("second digest");
    let second_activation =
        RecoveryPolicyActivation::new(1, Some(first_activation_digest.clone()), second_digest)
            .expect("second activation");
    trust
        .insert_recovery_policy_activation(second_activation)
        .expect("second activation digest");
    let reactivation = RecoveryPolicyActivation::new(
        2,
        trust.current_recovery_policy_activation().expect("pointer"),
        first_digest,
    )
    .expect("reactivation shape");
    assert!(
        trust
            .insert_recovery_policy_activation(reactivation)
            .is_err()
    );
}

#[test]
fn recover_namespace_wire_is_strictly_internally_tagged() {
    let body = serde_json::json!({
        "type": "recover-namespace",
        "namespace": "recovery",
        "frozen_by_event": digest(1),
        "new_owner": "incoming",
        "new_policy": {
            "keys": [{
                "actor": "incoming",
                "descriptor": {"algorithm": "ed25519", "public_key": "03".repeat(32)}
            }],
            "threshold": 1
        },
        "recovery_policy_activation_digest": digest(2),
        "curator_policy_digest": digest(3),
        "incident_digest": digest(4)
    });
    assert!(serde_json::from_value::<EventBodyV2>(body).is_ok());
    let unknown =
        serde_json::json!({"type": "recover-namespace", "namespace": "recovery", "extra": true});
    assert!(serde_json::from_value::<EventBodyV2>(unknown).is_err());
}
