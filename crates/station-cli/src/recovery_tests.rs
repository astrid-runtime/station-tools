use super::*;
use crate::parse_event_filename;
use astrid_station_protocol::{
    AuthorizedKey, CuratorPolicy, DigestAlgorithm, IncidentEvidence, KeyDescriptor, MirrorUrl,
    NamespaceClaimV2, OwnerAuthorityState, RecoveryPolicy, RecoveryPolicyActivation,
    ReviewDecision, ReviewReceipt, RevokeMode, RevokeNamespaceKey, V2TrustStore,
};
use astrid_station_tool::v2::replay_v2_events;
use clap::Parser;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

#[test]
fn proposal_wire_has_no_event_or_signature_fields() {
    let value = serde_json::json!({
        "schema": CEREMONY_SCHEMA,
        "station": { "station_id": "astrid", "trust_root": "sha256:0000000000000000000000000000000000000000000000000000000000000000" },
        "sequence": 1,
        "recorded_at": "2026-08-26T00:00:00Z",
        "actor": "operator",
        "prior_event_digest": null,
        "body": { "type": "recover-namespace" },
        "statements": [],
        "envelope": {}
    });
    assert!(serde_json::from_value::<RecoveryProposal>(value).is_err());
}

#[test]
fn owner_role_cannot_enter_recovery_binding() {
    let binding = PreparedStatement {
        actor: ActorId::new("owner").unwrap(),
        role: AuthorizationRole::Owner,
        key_id: Digest::blake3(b"key"),
        review_receipt_digest: None,
        curator_policy_digest: None,
        statement: AuthorizationStatement {
            station_id: StationId::new("astrid").unwrap(),
            event_schema: "station-event-v2".to_owned(),
            body_digest: Digest::blake3(b"body"),
            actor: ActorId::new("owner").unwrap(),
            role: AuthorizationRole::Owner,
            sequence: 1,
            prior_event_digest: None,
            key_id: Digest::blake3(b"key"),
            recovery_policy_activation_digest: None,
            review_receipt_digest: None,
            curator_policy_digest: None,
        },
        statement_digest: Digest::blake3(b"statement"),
        canonical_bytes_hex: String::new(),
    };
    assert!(binding_authorization(&binding).is_err());
}

#[test]
fn proposal_does_not_deserialize_an_event_envelope() {
    let value = serde_json::json!({
        "schema": CEREMONY_SCHEMA,
        "station": { "station_id": "astrid", "trust_root": "sha256:0000000000000000000000000000000000000000000000000000000000000000" },
        "sequence": 1,
        "recorded_at": "2026-08-26T00:00:00Z",
        "actor": "operator",
        "prior_event_digest": null,
        "body": { "type": "recover-namespace" },
        "statements": [],
        "authority": { "signature": [0] }
    });
    assert!(serde_json::from_value::<RecoveryProposal>(value).is_err());
}

#[test]
fn assemble_is_idempotent_for_existing_target() {
    let fixture = fixture();
    let (body, receipt) = recovery_material(&fixture);
    let receipt_digest = receipt.digest_for(&body).unwrap();
    write_json(
        fixture
            .repository
            .path()
            .join(format!("review-receipts/{}.json", receipt_digest.hex())),
        &receipt,
    );
    let request = request_value(&fixture, &body, &receipt_digest);
    let request_path = fixture.repository.path().join("request.json");
    let proposal_path = fixture.repository.path().join("proposal.json");
    let authorizations_path = fixture.repository.path().join("authorizations.json");
    write_json(&request_path, &request);
    let prepare_command = parse_recovery_command(vec![
        "astrid-station".to_owned(),
        "--json".to_owned(),
        "recovery".to_owned(),
        "prepare".to_owned(),
        "--repository".to_owned(),
        fixture.repository.path().display().to_string(),
        "--request".to_owned(),
        request_path.display().to_string(),
        "--output".to_owned(),
        proposal_path.display().to_string(),
        "--station-id".to_owned(),
        "astrid".to_owned(),
        "--trust-root".to_owned(),
        fixture.station.trust_root.to_string(),
    ]);
    run(prepare_command, true).unwrap();
    let proposal: RecoveryProposal = read_json(&proposal_path, "proposal").unwrap();
    let authorizations = sign_proposal(&proposal, &fixture);
    write_json(&authorizations_path, &authorizations);
    let assemble_command = parse_recovery_command(vec![
        "astrid-station".to_owned(),
        "--json".to_owned(),
        "recovery".to_owned(),
        "assemble".to_owned(),
        "--repository".to_owned(),
        fixture.repository.path().display().to_string(),
        "--proposal".to_owned(),
        proposal_path.display().to_string(),
        "--authorizations".to_owned(),
        authorizations_path.display().to_string(),
    ]);
    run(assemble_command.clone(), true).unwrap();
    // Replaying the same ceremony is safe only when the existing canonical
    // target is byte-identical; a different occupant must still fail closed.
    run(assemble_command, true).unwrap();
    assert_eq!(event_paths(fixture.repository.path()).len(), 3);

    let mut trust = fixture.trust.clone();
    trust.insert_review_receipt(receipt, &body).unwrap();
    let events = load_events(fixture.repository.path(), &fixture.station).unwrap();
    let ledger = replay_v2_events(
        fixture.station.clone(),
        events,
        Some(&Ed25519EventV2Verifier::new()),
        &trust,
    )
    .unwrap();
    assert!(matches!(
        ledger.namespace_state(&Namespace::new("recovery").unwrap()),
        Some(OwnerAuthorityState::Active { owner, policy })
            if *owner == *fixture.incoming.0.actor()
                && policy.find(&fixture.incoming.0.key_id()).is_some()
    ));
}

#[test]
fn assemble_rejects_invalid_signature_before_canonical_write() {
    let fixture = fixture();
    let (body, receipt) = recovery_material(&fixture);
    let receipt_digest = receipt.digest_for(&body).unwrap();
    write_json(
        fixture
            .repository
            .path()
            .join(format!("review-receipts/{}.json", receipt_digest.hex())),
        &receipt,
    );
    let request_path = fixture.repository.path().join("request.json");
    let proposal_path = fixture.repository.path().join("proposal.json");
    let authorizations_path = fixture.repository.path().join("authorizations.json");
    write_json(
        &request_path,
        &request_value(&fixture, &body, &receipt_digest),
    );
    prepare(
        PrepareArgs {
            repository: fixture.repository.path().to_path_buf(),
            request: request_path,
            output: proposal_path.clone(),
            station_id: "astrid".to_owned(),
            trust_root: fixture.station.trust_root.to_string(),
        },
        false,
    )
    .unwrap();
    let proposal: RecoveryProposal = read_json(&proposal_path, "proposal").unwrap();
    let mut authorizations = serde_json::to_value(sign_proposal(&proposal, &fixture)).unwrap();
    authorizations[0]["signature"] = serde_json::json!("00".repeat(64));
    write_json(&authorizations_path, &authorizations);
    assert!(
        assemble(
            AssembleArgs {
                repository: fixture.repository.path().to_path_buf(),
                proposal: proposal_path,
                authorizations: authorizations_path,
            },
            false,
        )
        .is_err()
    );
    assert_eq!(event_paths(fixture.repository.path()).len(), 2);
    assert!(!fixture.repository.path().join("events/events").exists());
}

#[test]
fn assemble_validates_candidate_at_scanned_event_path() {
    // This is deliberately a separate named regression from the invalid
    // signature test: a malformed staged candidate must be observed by the
    // validator at the exact canonical path, not hidden under events/events/.
    let fixture = fixture();
    let (body, receipt) = recovery_material(&fixture);
    let receipt_digest = receipt.digest_for(&body).unwrap();
    write_json(
        fixture
            .repository
            .path()
            .join(format!("review-receipts/{}.json", receipt_digest.hex())),
        &receipt,
    );
    let request_path = fixture.repository.path().join("request.json");
    let proposal_path = fixture.repository.path().join("proposal.json");
    let authorizations_path = fixture.repository.path().join("authorizations.json");
    write_json(
        &request_path,
        &request_value(&fixture, &body, &receipt_digest),
    );
    prepare(
        PrepareArgs {
            repository: fixture.repository.path().to_path_buf(),
            request: request_path,
            output: proposal_path.clone(),
            station_id: "astrid".to_owned(),
            trust_root: fixture.station.trust_root.to_string(),
        },
        false,
    )
    .unwrap();
    let proposal: RecoveryProposal = read_json(&proposal_path, "proposal").unwrap();
    let mut authorizations = serde_json::to_value(sign_proposal(&proposal, &fixture)).unwrap();
    authorizations[0]["signature"] = serde_json::json!("ff".repeat(64));
    write_json(&authorizations_path, &authorizations);
    let result = assemble(
        AssembleArgs {
            repository: fixture.repository.path().to_path_buf(),
            proposal: proposal_path,
            authorizations: authorizations_path,
        },
        false,
    );
    assert!(
        result.is_err(),
        "staged candidate bypassed validation: {result:?}"
    );
    assert_eq!(event_paths(fixture.repository.path()).len(), 2);
}

#[test]
fn assemble_rejects_repository_mutation_between_copy_validation_and_append() {
    let fixture = fixture();
    let (body, receipt) = recovery_material(&fixture);
    let receipt_digest = receipt.digest_for(&body).unwrap();
    write_json(
        fixture
            .repository
            .path()
            .join(format!("review-receipts/{}.json", receipt_digest.hex())),
        &receipt,
    );
    let request_path = fixture.repository.path().join("request.json");
    let proposal_path = fixture.repository.path().join("proposal.json");
    let authorizations_path = fixture.repository.path().join("authorizations.json");
    write_json(
        &request_path,
        &request_value(&fixture, &body, &receipt_digest),
    );
    prepare(
        PrepareArgs {
            repository: fixture.repository.path().to_path_buf(),
            request: request_path,
            output: proposal_path.clone(),
            station_id: "astrid".to_owned(),
            trust_root: fixture.station.trust_root.to_string(),
        },
        false,
    )
    .unwrap();
    let proposal: RecoveryProposal = read_json(&proposal_path, "proposal").unwrap();
    write_json(&authorizations_path, &sign_proposal(&proposal, &fixture));
    let repository = fixture.repository.path().to_path_buf();
    let result = assemble_with_hook(
        AssembleArgs {
            repository: repository.clone(),
            proposal: proposal_path,
            authorizations: authorizations_path,
        },
        false,
        |repository| {
            // Simulate a second writer changing the live tree after the
            // staged copy passed validation. Final live revalidation must
            // reject before the canonical event is persisted.
            fs::write(repository.join("events/legacy.json"), b"{}").map_err(|source| {
                CliError::Io {
                    path: repository.join("events/legacy.json"),
                    source,
                }
            })?;
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(
        event_paths(&repository)
            .iter()
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| parse_event_filename(name).is_ok())
            })
            .count(),
        2
    );
}

#[test]
fn assemble_syncs_event_parent_after_persist_noclobber() {
    let fixture = fixture();
    let assemble_args = prepare_valid_assembly(&fixture, fixture.repository.path());
    let before = PARENT_SYNC_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    assemble(assemble_args, false).unwrap();
    let after = PARENT_SYNC_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        after.saturating_sub(before) >= 2,
        "assemble must sync the staged and live event parent directories"
    );
}

#[cfg(unix)]
#[test]
fn concurrent_assemble_aliases_share_canonical_lock_and_target() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let fixture = fixture();
    let cwd = std::env::current_dir().unwrap();
    let repository_copy = tempfile::Builder::new()
        .prefix(".astrid-recovery-alias-repository-")
        .tempdir_in(&cwd)
        .unwrap();
    copy_tree(fixture.repository.path(), repository_copy.path()).unwrap();
    let assemble_args = prepare_valid_assembly(&fixture, repository_copy.path());
    let canonical = fs::canonicalize(repository_copy.path()).unwrap();
    let _lock_cleanup = RepositoryLockCleanup(repository_recovery_lock_path(&canonical));
    let relative = repository_copy
        .path()
        .strip_prefix(&cwd)
        .unwrap()
        .to_path_buf();
    let alias_holder = tempfile::Builder::new()
        .prefix(".astrid-recovery-alias-parent-")
        .tempdir_in(&cwd)
        .unwrap();
    std::os::unix::fs::symlink(&cwd, alias_holder.path().join("parent")).unwrap();
    let symlink_parent = alias_holder
        .path()
        .strip_prefix(&cwd)
        .unwrap()
        .join("parent")
        .join(repository_copy.path().file_name().unwrap());
    let barrier = Arc::new(Barrier::new(4));
    let aliases = [canonical, relative, symlink_parent];
    let workers = aliases
        .into_iter()
        .map(|repository| {
            let barrier = Arc::clone(&barrier);
            let proposal = assemble_args.proposal.clone();
            let authorizations = assemble_args.authorizations.clone();
            thread::spawn(move || {
                barrier.wait();
                assemble(
                    AssembleArgs {
                        repository,
                        proposal,
                        authorizations,
                    },
                    false,
                )
            })
        })
        .collect::<Vec<_>>();
    barrier.wait();
    for worker in workers {
        assert!(worker.join().unwrap().is_ok());
    }
    let canonical_targets = event_paths(repository_copy.path())
        .into_iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| parse_event_filename(name).ok())
                .is_some_and(|(sequence, _)| sequence == 3)
        })
        .count();
    assert_eq!(canonical_targets, 1);
    assert!(!repository_copy.path().join("events/events").exists());
}

#[test]
fn write_new_file_syncs_parent_and_accepts_identical_existing_target() {
    let parent = tempfile::tempdir().unwrap();
    let target = parent.path().join("target.json");
    write_new_file(&target, br#"{"ok":true}"#).unwrap();
    write_new_file(&target, br#"{"ok":true}"#).unwrap();
    assert_eq!(fs::read(&target).unwrap(), br#"{"ok":true}"#);
}

#[test]
fn prepare_rejects_stale_current_pointer_before_output() {
    let fixture = fixture();
    let (body, receipt) = recovery_material(&fixture);
    let request_path = fixture.repository.path().join("request.json");
    let output_path = fixture.repository.path().join("proposal.json");
    write_json(
        &request_path,
        &request_value(&fixture, &body, &receipt.digest_for(&body).unwrap()),
    );
    write_json(
        fixture
            .repository
            .path()
            .join("keys/recovery-policies/current.json"),
        &serde_json::json!({"activation_digest": Digest::blake3(b"stale")}),
    );
    assert!(
        prepare(
            PrepareArgs {
                repository: fixture.repository.path().to_path_buf(),
                request: request_path,
                output: output_path.clone(),
                station_id: "astrid".to_owned(),
                trust_root: fixture.station.trust_root.to_string(),
            },
            true
        )
        .is_err()
    );
    assert!(!output_path.exists());
}

#[test]
fn prepare_rejects_wrong_frozen_event_before_output() {
    let fixture = fixture();
    let (body, receipt) = recovery_material(&fixture);
    let request_path = fixture.repository.path().join("request.json");
    let output_path = fixture.repository.path().join("proposal.json");
    let mut request = request_value(&fixture, &body, &receipt.digest_for(&body).unwrap());
    request["frozen_by_event"] = serde_json::json!(Digest::blake3(b"wrong"));
    write_json(&request_path, &request);
    assert!(
        prepare(
            PrepareArgs {
                repository: fixture.repository.path().to_path_buf(),
                request: request_path,
                output: output_path.clone(),
                station_id: "astrid".to_owned(),
                trust_root: fixture.station.trust_root.to_string(),
            },
            true
        )
        .is_err()
    );
    assert!(!output_path.exists());
}

#[test]
fn prepare_rejects_incident_mismatch_before_output() {
    let fixture = fixture();
    let (body, receipt) = recovery_material(&fixture);
    let request_path = fixture.repository.path().join("request.json");
    let output_path = fixture.repository.path().join("proposal.json");
    let mut request = request_value(&fixture, &body, &receipt.digest_for(&body).unwrap());
    request["incident_digest"] = serde_json::json!(Digest::blake3(b"substituted"));
    write_json(&request_path, &request);
    assert!(
        prepare(
            PrepareArgs {
                repository: fixture.repository.path().to_path_buf(),
                request: request_path,
                output: output_path.clone(),
                station_id: "astrid".to_owned(),
                trust_root: fixture.station.trust_root.to_string(),
            },
            true
        )
        .is_err()
    );
    assert!(!output_path.exists());
}

#[test]
fn assemble_rejects_missing_role_without_event_output() {
    let fixture = fixture();
    let (body, receipt) = recovery_material(&fixture);
    let receipt_digest = receipt.digest_for(&body).unwrap();
    write_json(
        fixture
            .repository
            .path()
            .join(format!("review-receipts/{}.json", receipt_digest.hex())),
        &receipt,
    );
    let request_path = fixture.repository.path().join("request.json");
    let proposal_path = fixture.repository.path().join("proposal.json");
    let authorizations_path = fixture.repository.path().join("authorizations.json");
    write_json(
        &request_path,
        &request_value(&fixture, &body, &receipt_digest),
    );
    prepare(
        PrepareArgs {
            repository: fixture.repository.path().to_path_buf(),
            request: request_path,
            output: proposal_path.clone(),
            station_id: "astrid".to_owned(),
            trust_root: fixture.station.trust_root.to_string(),
        },
        false,
    )
    .unwrap();
    let proposal: RecoveryProposal = read_json(&proposal_path, "proposal").unwrap();
    let mut authorizations = sign_proposal(&proposal, &fixture);
    authorizations.pop();
    write_json(&authorizations_path, &authorizations);
    assert!(
        assemble(
            AssembleArgs {
                repository: fixture.repository.path().to_path_buf(),
                proposal: proposal_path,
                authorizations: authorizations_path,
            },
            false
        )
        .is_err()
    );
    assert_eq!(event_paths(fixture.repository.path()).len(), 2);
}

#[test]
fn assemble_rejects_tampered_statement_without_event_output() {
    let fixture = fixture();
    let (body, receipt) = recovery_material(&fixture);
    let receipt_digest = receipt.digest_for(&body).unwrap();
    write_json(
        fixture
            .repository
            .path()
            .join(format!("review-receipts/{}.json", receipt_digest.hex())),
        &receipt,
    );
    let request_path = fixture.repository.path().join("request.json");
    let proposal_path = fixture.repository.path().join("proposal.json");
    let authorizations_path = fixture.repository.path().join("authorizations.json");
    write_json(
        &request_path,
        &request_value(&fixture, &body, &receipt_digest),
    );
    prepare(
        PrepareArgs {
            repository: fixture.repository.path().to_path_buf(),
            request: request_path,
            output: proposal_path.clone(),
            station_id: "astrid".to_owned(),
            trust_root: fixture.station.trust_root.to_string(),
        },
        false,
    )
    .unwrap();
    let proposal: RecoveryProposal = read_json(&proposal_path, "proposal").unwrap();
    let authorizations = sign_proposal(&proposal, &fixture);
    let mut proposal: Value = serde_json::to_value(&proposal).unwrap();
    proposal["statements"][0]["canonical_bytes_hex"] = serde_json::json!("00");
    write_json(&proposal_path, &proposal);
    write_json(&authorizations_path, &authorizations);
    assert!(
        assemble(
            AssembleArgs {
                repository: fixture.repository.path().to_path_buf(),
                proposal: proposal_path,
                authorizations: authorizations_path,
            },
            false
        )
        .is_err()
    );
    assert_eq!(event_paths(fixture.repository.path()).len(), 2);
}

#[test]
fn prepare_rejects_v1_or_alias_event_targets_before_output() {
    let fixture = fixture();
    fs::write(fixture.repository.path().join("events/legacy.json"), b"{}").unwrap();
    let (body, receipt) = recovery_material(&fixture);
    let request_path = fixture.repository.path().join("request.json");
    let output_path = fixture.repository.path().join("proposal.json");
    write_json(
        &request_path,
        &request_value(&fixture, &body, &receipt.digest_for(&body).unwrap()),
    );
    assert!(
        prepare(
            PrepareArgs {
                repository: fixture.repository.path().to_path_buf(),
                request: request_path,
                output: output_path.clone(),
                station_id: "astrid".to_owned(),
                trust_root: fixture.station.trust_root.to_string(),
            },
            false
        )
        .is_err()
    );
    assert!(!output_path.exists());
}

struct Fixture {
    repository: tempfile::TempDir,
    station: StationIdentity,
    recovery: (AuthorizedKey, SigningKey),
    incoming: (AuthorizedKey, SigningKey),
    curator: (AuthorizedKey, SigningKey),
    curator_policy: CuratorPolicy,
    activation: RecoveryPolicyActivation,
    trust: V2TrustStore,
    freeze_digest: Digest,
    incident_digest: Digest,
    incoming_policy: KeyPolicy,
}

struct RepositoryLockCleanup(PathBuf);

impl Drop for RepositoryLockCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn fixture() -> Fixture {
    let repository = tempfile::tempdir().unwrap();
    let station = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        TrustRootFingerprint::new(Digest::from_bytes(DigestAlgorithm::Sha256, [90; 32]).unwrap()),
    );
    let owner = test_key("owner", 1);
    let recovery = test_key("recovery", 2);
    let incoming = test_key("incoming", 3);
    let curator = test_key("curator", 4);
    let curator_policy =
        CuratorPolicy::new(vec![curator.0.clone()], NonZeroU64::new(1).unwrap()).unwrap();
    let recovery_policy = RecoveryPolicy::from_u64(vec![recovery.0.clone()], 1).unwrap();
    let activation = RecoveryPolicyActivation::new(0, None, recovery_policy.digest()).unwrap();
    let incoming_policy = KeyPolicy::from_u64(vec![incoming.0.clone()], 1).unwrap();
    let mut trust = V2TrustStore::new();
    trust.insert_curator_policy(curator_policy.clone()).unwrap();
    trust
        .insert_recovery_policy(recovery_policy.clone())
        .unwrap();
    trust
        .insert_recovery_policy_activation(activation.clone())
        .unwrap();

    let namespace = Namespace::new("recovery").unwrap();
    let claim_body = EventBodyV2::NamespaceClaim(
        NamespaceClaimV2::new(
            namespace.clone(),
            owner.0.actor().clone(),
            KeyPolicy::from_u64(vec![owner.0.clone()], 1).unwrap(),
            "security@example.com",
            MirrorUrl::new("https://example.com/recovery").unwrap(),
            1,
            2,
            "MIT",
            None,
        )
        .unwrap(),
    );
    let claim_receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.0.actor().clone(),
        ReviewDecision::Admit,
        1,
        &claim_body,
    );
    let claim_receipt_digest = claim_receipt.digest_for(&claim_body).unwrap();
    trust
        .insert_review_receipt(claim_receipt.clone(), &claim_body)
        .unwrap();
    let claim_review = DetachedAuthorization::CuratorReview(CuratorReview::new(
        curator.0.actor().clone(),
        curator.0.key_id(),
        claim_receipt_digest,
        curator_policy.digest(),
        [0; 64],
    ));
    let claim_auths = vec![
        DetachedAuthorization::ActorSignature(
            ActorSignature::new(
                owner.0.actor().clone(),
                AuthorizationRole::Owner,
                owner.0.key_id(),
                [0; 64],
            )
            .unwrap(),
        ),
        claim_review,
    ];
    let claim = signed_event(
        &station,
        1,
        None,
        claim_body,
        claim_auths,
        &[&owner.0, &curator.0],
        &[&owner.1, &curator.1],
    );
    write_event(repository.path(), &claim);
    write_receipt(repository.path(), &claim, &curator.0, &curator_policy);

    let freeze_body = EventBodyV2::RevokeNamespaceKey(
        RevokeNamespaceKey::new(
            namespace.clone(),
            vec![owner.0.key_id()],
            "incident",
            RevokeMode::Emergency,
        )
        .unwrap(),
    );
    let freeze_receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.0.actor().clone(),
        ReviewDecision::Admit,
        2,
        &freeze_body,
    );
    trust
        .insert_review_receipt(freeze_receipt.clone(), &freeze_body)
        .unwrap();
    let freeze_review = DetachedAuthorization::CuratorReview(CuratorReview::new(
        curator.0.actor().clone(),
        curator.0.key_id(),
        freeze_receipt.digest_for(&freeze_body).unwrap(),
        curator_policy.digest(),
        [0; 64],
    ));
    let freeze = signed_event(
        &station,
        2,
        Some(claim.event_digest().clone()),
        freeze_body,
        vec![freeze_review],
        &[&curator.0],
        &[&curator.1],
    );
    write_event(repository.path(), &freeze);
    write_receipt(repository.path(), &freeze, &curator.0, &curator_policy);

    let incident = IncidentEvidence::new(
        station.station_id.clone(),
        namespace,
        freeze.event_digest().clone(),
        "owner key compromise",
    )
    .unwrap();
    let incident_digest = incident.digest();
    trust.insert_incident_evidence(incident.clone()).unwrap();
    write_json(
        repository
            .path()
            .join(format!("recovery-incidents/{}.json", incident_digest.hex())),
        &incident,
    );
    write_json(
        repository.path().join(format!(
            "keys/curator-policies/{}.json",
            curator_policy.digest().hex()
        )),
        &curator_policy,
    );
    write_json(
        repository.path().join("keys/curator-policies/current.json"),
        &serde_json::json!({"digest": curator_policy.digest()}),
    );
    write_json(
        repository.path().join(format!(
            "keys/recovery-policies/{}.json",
            recovery_policy.digest().hex()
        )),
        &recovery_policy,
    );
    write_json(
        repository.path().join(format!(
            "keys/recovery-policy-activations/{}.json",
            activation.digest().hex()
        )),
        &activation,
    );
    write_json(
        repository
            .path()
            .join("keys/recovery-policies/current.json"),
        &serde_json::json!({"activation_digest": activation.digest()}),
    );
    Fixture {
        repository,
        station,
        recovery,
        incoming,
        curator,
        curator_policy,
        activation,
        trust,
        freeze_digest: freeze.event_digest().clone(),
        incident_digest,
        incoming_policy,
    }
}

fn test_key(actor: &str, seed: u8) -> (AuthorizedKey, SigningKey) {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let key = AuthorizedKey::new(
        ActorId::new(actor).unwrap(),
        KeyDescriptor::ed25519(signing.verifying_key().to_bytes()),
    );
    (key, signing)
}

fn recovery_material(fixture: &Fixture) -> (EventBodyV2, ReviewReceipt) {
    let body = EventBodyV2::RecoverNamespace {
        namespace: Namespace::new("recovery").unwrap(),
        frozen_by_event: fixture.freeze_digest.clone(),
        new_owner: fixture.incoming.0.actor().clone(),
        new_policy: fixture.incoming_policy.clone(),
        recovery_policy_activation_digest: fixture.activation.digest(),
        curator_policy_digest: fixture.curator_policy.digest(),
        incident_digest: fixture.incident_digest.clone(),
    };
    let receipt = ReviewReceipt::for_body(
        fixture.station.station_id.clone(),
        fixture.curator.0.actor().clone(),
        ReviewDecision::Admit,
        3,
        &body,
    );
    (body, receipt)
}

fn parse_recovery_command(arguments: Vec<String>) -> RecoveryCommand {
    let cli = crate::Cli::try_parse_from(arguments).unwrap();
    let crate::Command::Recovery { command } = cli.command else {
        panic!("expected recovery command")
    };
    command
}

fn request_value(fixture: &Fixture, body: &EventBodyV2, receipt_digest: &Digest) -> Value {
    let EventBodyV2::RecoverNamespace {
        namespace,
        frozen_by_event,
        new_owner,
        new_policy,
        recovery_policy_activation_digest,
        curator_policy_digest,
        incident_digest,
    } = body
    else {
        unreachable!("recovery fixture body has a fixed variant")
    };
    serde_json::json!({
        "namespace": namespace,
        "frozen_by_event": frozen_by_event,
        "new_owner": new_owner,
        "new_policy": new_policy,
        "recovery_policy_activation_digest": recovery_policy_activation_digest,
        "curator_policy_digest": curator_policy_digest,
        "incident_digest": incident_digest,
        "proposer": "operator",
        "recorded_at": "2026-08-26T00:00:00Z",
        "station_recovery": [{
            "actor": fixture.recovery.0.actor(),
            "key_id": fixture.recovery.0.key_id(),
        }],
        "incoming_owner": [{
            "actor": fixture.incoming.0.actor(),
            "key_id": fixture.incoming.0.key_id(),
        }],
        "curator_reviews": [{
            "reviewer": fixture.curator.0.actor(),
            "key_id": fixture.curator.0.key_id(),
            "review_receipt_digest": receipt_digest,
            "curator_policy_digest": curator_policy_digest,
        }],
    })
}

fn prepare_valid_assembly(fixture: &Fixture, repository: &Path) -> AssembleArgs {
    let (body, receipt) = recovery_material(fixture);
    let receipt_digest = receipt.digest_for(&body).unwrap();
    write_json(
        repository.join(format!("review-receipts/{}.json", receipt_digest.hex())),
        &receipt,
    );
    let request = repository.join("request.json");
    let proposal = repository.join("proposal.json");
    let authorizations = repository.join("authorizations.json");
    write_json(&request, &request_value(fixture, &body, &receipt_digest));
    prepare(
        PrepareArgs {
            repository: repository.to_path_buf(),
            request,
            output: proposal.clone(),
            station_id: "astrid".to_owned(),
            trust_root: fixture.station.trust_root.to_string(),
        },
        false,
    )
    .unwrap();
    let proposal_value: RecoveryProposal = read_json(&proposal, "proposal").unwrap();
    write_json(&authorizations, &sign_proposal(&proposal_value, fixture));
    AssembleArgs {
        repository: repository.to_path_buf(),
        proposal,
        authorizations,
    }
}

fn sign_proposal(proposal: &RecoveryProposal, fixture: &Fixture) -> Vec<DetachedAuthorization> {
    proposal
        .statements
        .iter()
        .map(|prepared| {
            let signer = if fixture.recovery.0.key_id() == prepared.key_id {
                &fixture.recovery.1
            } else if fixture.incoming.0.key_id() == prepared.key_id {
                &fixture.incoming.1
            } else {
                &fixture.curator.1
            };
            let signature = signer.sign(prepared.statement_digest.as_bytes()).to_bytes();
            match prepared.role {
                AuthorizationRole::StationRecovery | AuthorizationRole::IncomingOwner => {
                    DetachedAuthorization::ActorSignature(
                        ActorSignature::new(
                            prepared.actor.clone(),
                            prepared.role,
                            prepared.key_id.clone(),
                            signature,
                        )
                        .unwrap(),
                    )
                }
                AuthorizationRole::StationCurator => {
                    DetachedAuthorization::CuratorReview(CuratorReview::new(
                        prepared.actor.clone(),
                        prepared.key_id.clone(),
                        prepared.review_receipt_digest.clone().unwrap(),
                        prepared.curator_policy_digest.clone().unwrap(),
                        signature,
                    ))
                }
                AuthorizationRole::Owner => panic!("owner role is not a recovery statement"),
            }
        })
        .collect()
}

fn event_paths(root: &Path) -> Vec<std::path::PathBuf> {
    fs::read_dir(root.join("events"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}

fn signed_event(
    station: &StationIdentity,
    sequence: u64,
    prior: Option<Digest>,
    body: EventBodyV2,
    mut authorizations: Vec<DetachedAuthorization>,
    keys: &[&AuthorizedKey],
    signers: &[&SigningKey],
) -> EventEnvelopeV2 {
    authorizations.sort_by(compare_authorizations);
    let projection = EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-08-26T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        prior.clone(),
        body.clone(),
        authorizations.clone(),
    )
    .unwrap();
    for authorization in &mut authorizations {
        let statement = projection.authorization_statement(authorization);
        let key_id = authorization_key(authorization).clone();
        let key = keys.iter().find(|key| key.key_id() == key_id).unwrap();
        let signer = signers
            .iter()
            .find(|signer| signer.verifying_key().to_bytes() == *key.descriptor().public_key())
            .unwrap();
        let signature = signer.sign(statement.digest().as_bytes()).to_bytes();
        let replacement = match authorization {
            DetachedAuthorization::ActorSignature(entry) => DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    entry.actor().clone(),
                    entry.role(),
                    entry.key_id().clone(),
                    signature,
                )
                .unwrap(),
            ),
            DetachedAuthorization::CuratorReview(entry) => {
                DetachedAuthorization::CuratorReview(CuratorReview::new(
                    entry.reviewer().clone(),
                    entry.key_id().clone(),
                    entry.review_receipt_digest().clone(),
                    entry.curator_policy_digest().clone(),
                    signature,
                ))
            }
        };
        *authorization = replacement;
    }
    EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-08-26T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        prior,
        body,
        authorizations,
    )
    .unwrap()
}

fn write_event(root: &Path, event: &EventEnvelopeV2) {
    write_json(root.join(event_target_path(event)), event);
}

fn write_receipt(
    root: &Path,
    event: &EventEnvelopeV2,
    curator: &AuthorizedKey,
    policy: &CuratorPolicy,
) {
    for authorization in event.authorizations() {
        let DetachedAuthorization::CuratorReview(review) = authorization else {
            continue;
        };
        if review.reviewer() != curator.actor() {
            continue;
        }
        let receipt = ReviewReceipt::new(
            event.station().station_id.clone(),
            curator.actor().clone(),
            ReviewDecision::Admit,
            event.sequence(),
            event.body().body_digest(),
        );
        let digest = review.review_receipt_digest();
        let _ = policy;
        write_json(
            root.join(format!("review-receipts/{}.json", digest.hex())),
            &receipt,
        );
    }
}

fn write_json(path: impl AsRef<Path>, value: &impl serde::Serialize) {
    let path = path.as_ref();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}
