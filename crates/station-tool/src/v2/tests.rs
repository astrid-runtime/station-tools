use super::scan::scan_repository;
use super::*;
use astrid_station_protocol::{
    ActorId, ActorSignature, ArtifactDescriptor, AuthorizationRole, AuthorizedKey, BuildProvenance,
    CanonicalSemVer, CapabilityClaims, CapabilityProjectionV2, CapsuleArtifactV2,
    CapsuleTransportDigests, ComponentClaimsV2, Coordinate, CuratorPolicy, CuratorReview,
    DependencyClaims, DetachedAuthorization, Digest, DigestAlgorithm, EmbeddedPackageIdentity,
    EventAuthorization, EventBody, EventBodyV2, EventEnvelope, EventEnvelopeV2, GitObjectId,
    IncidentEvidence, IpcProjectionV2, KeyDescriptor, KeyPolicy, MirrorUrl, Namespace,
    NamespaceClaimV2, PUBLICATION_SCHEMA_V2, PackageClaimsV2, PublicationKey, PublicationRecord,
    PublicationRecordV2, PublicationRecordV2Input, PublisherIdentity, RecoveryPolicy,
    RecoveryPolicyActivation, ReviewDecision, ReviewReceipt, RuntimeRequirements, SchemaVersion,
    SourceProvenance, StationEvent, StationIdentity, StationV2Ledger, TrustRootFingerprint,
    V2TrustStore, WitFileClaims,
};
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::num::NonZeroU64;
use std::path::Path;
use tempfile::TempDir;

fn station() -> StationIdentity {
    StationIdentity::new(
        astrid_station_protocol::StationId::new("astrid").unwrap(),
        TrustRootFingerprint::new(Digest::from_bytes(DigestAlgorithm::Blake3, [9; 32]).unwrap()),
    )
}

fn key(actor: &str, seed: u8) -> AuthorizedKey {
    AuthorizedKey::new(
        ActorId::new(actor).unwrap(),
        KeyDescriptor::ed25519([seed; 32]),
    )
}

fn publication_v2(identity: &StationIdentity) -> PublicationRecordV2 {
    publication_v2_for_publisher(
        identity,
        PublisherIdentity::new(
            ActorId::new("publisher").unwrap(),
            Digest::blake3(b"publisher"),
        ),
    )
}

fn publication_v2_for_publisher(
    identity: &StationIdentity,
    publisher: PublisherIdentity,
) -> PublicationRecordV2 {
    let coordinate: Coordinate = "@demo/demo".parse().unwrap();
    let version: CanonicalSemVer = "1.0.0".parse().unwrap();
    let digest = Digest::blake3(b"station-tool-v2-publication");
    let artifact_blake3 = Digest::blake3(b"station-tool-v2-artifact");
    let transport = CapsuleTransportDigests::new(
        Digest::from_bytes(DigestAlgorithm::Sha256, [7; 32]).unwrap(),
        artifact_blake3,
    )
    .unwrap();
    let artifact = CapsuleArtifactV2::new(
        32,
        "application/vnd.astrid.capsule",
        vec![MirrorUrl::new("https://example.invalid/demo.capsule").unwrap()],
        transport,
    )
    .unwrap();
    let source = SourceProvenance::new(
        MirrorUrl::new("https://example.invalid/source").unwrap(),
        1,
        1,
        GitObjectId::new("a".repeat(40)).unwrap(),
        GitObjectId::new("b".repeat(40)).unwrap(),
        "v1.0.0",
        None,
        digest.clone(),
    )
    .unwrap();
    let package_seed = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            Digest::blake3(&[0; 32]),
        ),
        manifest_digest: digest.clone(),
        capsule_content_digest: digest.clone(),
        components: ComponentClaimsV2::new(0, digest.clone()).unwrap(),
        wit: WitFileClaims::new(std::collections::BTreeMap::new()).unwrap(),
        capabilities: CapabilityProjectionV2::new(
            false,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            false,
            vec![],
            vec![],
            vec![],
            false,
        )
        .unwrap(),
        ipc: IpcProjectionV2::new(Vec::new()).unwrap(),
        runtime: RuntimeRequirements::new("astrid", "component-model-v1").unwrap(),
        dependencies: DependencyClaims::new(Vec::new()).unwrap(),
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
        schema: PUBLICATION_SCHEMA_V2.to_owned(),
        station_id: identity.station_id.clone(),
        coordinate,
        version,
        artifact,
        metadata: std::collections::BTreeMap::new(),
        publisher,
        source,
        package,
        provenance: BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            digest.clone(),
            MirrorUrl::new("https://example.invalid/builder").unwrap(),
            "test-builder",
        )
        .unwrap(),
        embedded_provenance: None,
    })
    .unwrap()
}

fn publication_v1(identity: &StationIdentity) -> PublicationRecord {
    let coordinate: Coordinate = "@demo/demo".parse().unwrap();
    let version: CanonicalSemVer = "1.0.0".parse().unwrap();
    let digest = Digest::blake3(b"station-tool-v1-publication");
    let capability_digest = Digest::blake3(&[]);
    let source = SourceProvenance::new(
        MirrorUrl::new("https://example.invalid/source").unwrap(),
        1,
        1,
        GitObjectId::new("a".repeat(40)).unwrap(),
        GitObjectId::new("b".repeat(40)).unwrap(),
        "v1.0.0",
        None,
        digest.clone(),
    )
    .unwrap();
    PublicationRecord::builder(
        identity.station_id.clone(),
        coordinate.clone(),
        version.clone(),
    )
    .artifact(
        ArtifactDescriptor::new(
            32,
            "application/vnd.astrid.capsule",
            "https://example.invalid/demo.capsule",
            digest.clone(),
        )
        .unwrap(),
    )
    .publisher(PublisherIdentity::new(
        ActorId::new("publisher").unwrap(),
        digest.clone(),
    ))
    .source(source)
    .runtime(
        RuntimeRequirements::new_with_digest("astrid", "component-model-v1", digest.clone())
            .unwrap(),
    )
    .package(EmbeddedPackageIdentity::new(
        coordinate,
        version,
        digest.clone(),
    ))
    .manifest_digest(digest.clone())
    .component_digest(digest.clone())
    .wit_digest(digest.clone())
    .capabilities(
        CapabilityClaims::new_with_digests(Vec::new(), digest.clone(), capability_digest.clone())
            .unwrap(),
    )
    .dependencies(DependencyClaims::new_with_digest(Vec::new(), digest.clone()).unwrap())
    .capability_digest(capability_digest)
    .dependency_digest(digest.clone())
    .provenance(
        BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            digest.clone(),
            MirrorUrl::new("https://example.invalid/builder").unwrap(),
            "test-builder",
        )
        .unwrap(),
    )
    .provenance_digest(digest.clone())
    .source_digest(digest)
    .seal()
    .unwrap()
}

struct DeterministicVerifier {
    accept: bool,
}

impl EventV2Verifier for DeterministicVerifier {
    fn verify(
        &self,
        _statement_digest: &Digest,
        _signature: &[u8; 64],
        _descriptor: &KeyDescriptor,
    ) -> bool {
        self.accept
    }
}

fn sign_envelope(
    identity: &StationIdentity,
    body: EventBodyV2,
    owner: &AuthorizedKey,
    curator: &AuthorizedKey,
    policy_digest: Digest,
    receipt_digest: Digest,
) -> EventEnvelopeV2 {
    let authorizations = vec![
        DetachedAuthorization::ActorSignature(
            ActorSignature::new(
                owner.actor().clone(),
                AuthorizationRole::Owner,
                owner.key_id(),
                [0; 64],
            )
            .unwrap(),
        ),
        DetachedAuthorization::CuratorReview(CuratorReview::new(
            curator.actor().clone(),
            curator.key_id(),
            receipt_digest,
            policy_digest,
            [0; 64],
        )),
    ];
    EventEnvelopeV2::new(
        identity.clone(),
        1,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        None,
        body,
        authorizations,
    )
    .unwrap()
}

fn fixture() -> (
    StationIdentity,
    CuratorPolicy,
    ReviewReceipt,
    EventEnvelopeV2,
    V2TrustStore,
) {
    let identity = station();
    let owner = key("owner", 1);
    let curator = key("curator", 2);
    let owner_policy = KeyPolicy::new(vec![owner.clone()], NonZeroU64::new(1).unwrap()).unwrap();
    let curator_policy =
        CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap()).unwrap();
    let body = EventBodyV2::NamespaceClaim(
        NamespaceClaimV2::new(
            Namespace::new("demo").unwrap(),
            owner.actor().clone(),
            owner_policy,
            "security@example.invalid",
            MirrorUrl::new("https://example.invalid/demo").unwrap(),
            1,
            1,
            "MIT",
            None,
        )
        .unwrap(),
    );
    let receipt = ReviewReceipt::for_body(
        identity.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        1,
        &body,
    );
    let receipt_digest = receipt.digest_for(&body).unwrap();
    let envelope = sign_envelope(
        &identity,
        body.clone(),
        &owner,
        &curator,
        curator_policy.digest(),
        receipt_digest,
    );
    let mut trust = V2TrustStore::new();
    trust.insert_curator_policy(curator_policy.clone()).unwrap();
    trust.insert_review_receipt(receipt.clone(), &body).unwrap();
    (identity, curator_policy, receipt, envelope, trust)
}

#[test]
fn prepared_event_is_explicitly_untrusted() {
    let (_, _, _, envelope, _) = fixture();
    let prepared = prepare_v2_event(envelope).unwrap();
    assert!(!prepared.trusted());
}

#[test]
fn missing_verifier_refuses_authority() {
    let (identity, _, _, envelope, trust) = fixture();
    let mut ledger = StationV2Ledger::new(identity);
    let error = admit_v2_event(&mut ledger, envelope, None, &trust).unwrap_err();
    assert!(error.to_string().contains("EventV2Verifier"));
}

#[test]
fn false_verifier_refuses_authority() {
    let (identity, _, _, envelope, trust) = fixture();
    let mut ledger = StationV2Ledger::new(identity);
    let error = admit_v2_event(
        &mut ledger,
        envelope,
        Some(&DeterministicVerifier { accept: false }),
        &trust,
    )
    .unwrap_err();
    assert!(error.to_string().contains("signature verification failed"));
}

#[test]
fn missing_receipt_is_refused_during_repository_replay() {
    let (identity, policy, receipt, envelope, _) = fixture();
    let root = TempDir::new().unwrap();
    write_file(root.path(), &event_target_path(&envelope), &envelope);
    write_file(root.path(), &curator_policy_target_path(&policy), &policy);
    let receipt_target =
        review_receipt_target_path(&receipt.digest_for(envelope.body()).unwrap()).unwrap();
    assert!(!root.path().join(receipt_target).exists());
    let config =
        V2ValidationConfig::new(identity).with_verifier(DeterministicVerifier { accept: true });
    let report = validate_v2_repository(root.path(), &config).unwrap();
    assert!(!report.accepted);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|message| message.contains("receipt target is missing"))
    );
}

#[test]
fn rejecting_receipt_never_authorizes_event() {
    let (identity, policy, _, original, _) = fixture();
    let reject = ReviewReceipt::new(
        identity.station_id.clone(),
        ActorId::new("curator").unwrap(),
        ReviewDecision::Reject,
        original.sequence(),
        original.body_digest(),
    );
    let reject_digest = reject.digest_for(original.body()).unwrap();
    let envelope = sign_envelope(
        &identity,
        original.body().clone(),
        &key("owner", 1),
        &key("curator", 2),
        policy.digest(),
        reject_digest.clone(),
    );
    let root = TempDir::new().unwrap();
    write_file(root.path(), &event_target_path(&envelope), &envelope);
    write_file(root.path(), &curator_policy_target_path(&policy), &policy);
    write_file(
        root.path(),
        &review_receipt_target_path(&reject_digest).unwrap(),
        &reject,
    );
    let config =
        V2ValidationConfig::new(identity).with_verifier(DeterministicVerifier { accept: true });
    let report = validate_v2_repository(root.path(), &config).unwrap();
    assert!(!report.accepted);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|message| message.contains("reject review receipt"))
    );
}

#[test]
fn generated_targets_include_event_policy_and_receipt() {
    let (identity, policy, receipt, envelope, _) = fixture();
    let root = TempDir::new().unwrap();
    write_file(root.path(), &event_target_path(&envelope), &envelope);
    write_file(root.path(), &curator_policy_target_path(&policy), &policy);
    let receipt_path =
        review_receipt_target_path(&receipt.digest_for(envelope.body()).unwrap()).unwrap();
    write_file(root.path(), &receipt_path, &receipt);
    let output_parent = TempDir::new().unwrap();
    let output = output_parent.path().join("pages");
    let config =
        V2ValidationConfig::new(identity).with_verifier(DeterministicVerifier { accept: true });
    let report = generate_v2_pages(root.path(), &output, &config).unwrap();
    assert_eq!(report.event_count, 1);
    assert_eq!(report.policy_count, 1);
    assert_eq!(report.receipt_count, 1);
    assert_eq!(report.publication_count, 0);
    let targets: Value =
        serde_json::from_slice(&fs::read(output.join("_tuf-input/targets.json")).unwrap()).unwrap();
    let map = targets["targets"].as_object().unwrap();
    assert!(map.contains_key(&event_target_path(&envelope)));
    assert!(map.contains_key(&curator_policy_target_path(&policy)));
    assert!(map.contains_key(&receipt_path));
}

#[test]
fn generation_rejects_publication_without_authenticated_admission() {
    let (identity, policy, receipt, envelope, _) = fixture();
    let publication = publication_v2(&identity);
    let root = TempDir::new().unwrap();
    write_file(root.path(), &event_target_path(&envelope), &envelope);
    write_file(root.path(), &curator_policy_target_path(&policy), &policy);
    let receipt_path =
        review_receipt_target_path(&receipt.digest_for(envelope.body()).unwrap()).unwrap();
    write_file(root.path(), &receipt_path, &receipt);
    write_file(
        root.path(),
        &publication_target_path(&publication),
        &publication,
    );
    let output_parent = TempDir::new().unwrap();
    let output = output_parent.path().join("pages");
    let config =
        V2ValidationConfig::new(identity).with_verifier(DeterministicVerifier { accept: true });
    let error = generate_v2_pages(root.path(), &output, &config).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("publication record has no authenticated admission event")
    );
    assert!(!output.exists());
}

#[test]
fn generation_rejects_publication_event_before_authenticated_admission() {
    let (identity, policy, claim_receipt, claim, _) = fixture();
    let owner = key("owner", 1);
    let curator = key("curator", 2);
    let publication = publication_v2_for_publisher(
        &identity,
        PublisherIdentity::new(owner.actor().clone(), owner.key_id()),
    );

    let mirror_body = EventBodyV2::Publication(StationEvent::add_mirror(
        owner.actor().clone(),
        publication.key(),
        MirrorUrl::new("https://mirror.example.invalid/demo.capsule").unwrap(),
    ));
    let mirror = EventEnvelopeV2::new(
        identity.clone(),
        2,
        "2026-01-01T00:00:01Z",
        ActorId::new("recorder").unwrap(),
        Some(claim.event_digest().clone()),
        mirror_body,
        vec![DetachedAuthorization::ActorSignature(
            ActorSignature::new(
                owner.actor().clone(),
                AuthorizationRole::Owner,
                owner.key_id(),
                [0; 64],
            )
            .unwrap(),
        )],
    )
    .unwrap();

    let admission_body = EventBodyV2::AdmitPublication {
        publication: publication.key(),
        publication_digest: publication.publication_digest().clone(),
    };
    let admission_receipt = ReviewReceipt::for_body(
        identity.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        3,
        &admission_body,
    );
    let admission_receipt_digest = admission_receipt.digest_for(&admission_body).unwrap();
    let admission = EventEnvelopeV2::new(
        identity.clone(),
        3,
        "2026-01-01T00:00:02Z",
        ActorId::new("recorder").unwrap(),
        Some(mirror.event_digest().clone()),
        admission_body,
        vec![
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    owner.actor().clone(),
                    AuthorizationRole::Owner,
                    owner.key_id(),
                    [0; 64],
                )
                .unwrap(),
            ),
            DetachedAuthorization::CuratorReview(CuratorReview::new(
                curator.actor().clone(),
                curator.key_id(),
                admission_receipt_digest.clone(),
                policy.digest(),
                [0; 64],
            )),
        ],
    )
    .unwrap();

    let root = TempDir::new().unwrap();
    for envelope in [&claim, &mirror, &admission] {
        write_file(root.path(), &event_target_path(envelope), envelope);
    }
    write_file(root.path(), &curator_policy_target_path(&policy), &policy);
    for (receipt, body) in [
        (&claim_receipt, claim.body()),
        (&admission_receipt, admission.body()),
    ] {
        let path = review_receipt_target_path(&receipt.digest_for(body).unwrap()).unwrap();
        write_file(root.path(), &path, receipt);
    }
    write_file(
        root.path(),
        &publication_target_path(&publication),
        &publication,
    );

    let output_parent = TempDir::new().unwrap();
    let output = output_parent.path().join("pages");
    let config =
        V2ValidationConfig::new(identity).with_verifier(DeterministicVerifier { accept: true });
    let error = generate_v2_pages(root.path(), &output, &config).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("publication event precedes its authenticated admission event")
    );
    assert!(!output.exists());
}

#[test]
fn recovery_targets_are_canonical_validated_and_generated() {
    let identity = station();
    let policy = RecoveryPolicy::from_u64(vec![key("recovery", 17)], 1).unwrap();
    let activation = RecoveryPolicyActivation::new(0, None, policy.digest()).unwrap();
    let incident = IncidentEvidence::new(
        identity.station_id.clone(),
        Namespace::new("demo").unwrap(),
        Digest::blake3(b"frozen-event"),
        "operator-reviewed recovery incident",
    )
    .unwrap();
    let root = TempDir::new().unwrap();
    let policy_path = recovery_policy_target_path(&policy);
    let activation_path = recovery_activation_target_path(&activation);
    let incident_path = recovery_incident_target_path(&incident);
    write_file(root.path(), &policy_path, &policy);
    write_file(root.path(), &activation_path, &activation);
    write_file(root.path(), &incident_path, &incident);
    write_file(
        root.path(),
        "keys/recovery-policies/current.json",
        &serde_json::json!({ "activation_digest": activation.digest() }),
    );

    let output_parent = TempDir::new().unwrap();
    let output = output_parent.path().join("pages");
    let report =
        generate_v2_pages(root.path(), &output, &V2ValidationConfig::new(identity)).unwrap();
    assert_eq!(report.recovery_policy_count, 1);
    assert_eq!(report.recovery_activation_count, 1);
    assert_eq!(report.recovery_incident_count, 1);
    let validation =
        validate_v2_repository(root.path(), &V2ValidationConfig::new(station())).unwrap();
    assert_eq!(validation.recovery_policy_count, 1);
    assert_eq!(validation.recovery_activation_count, 1);
    assert_eq!(validation.recovery_incident_count, 1);
    let targets: Value =
        serde_json::from_slice(&fs::read(output.join("_tuf-input/targets.json")).unwrap()).unwrap();
    let map = targets["targets"].as_object().unwrap();
    for path in [
        policy_path,
        activation_path,
        incident_path,
        "keys/recovery-policies/current.json".to_owned(),
    ] {
        assert!(map.contains_key(&path), "missing generated target {path}");
    }
}

#[test]
fn recovery_pointer_and_aliases_fail_closed() {
    let identity = station();
    let policy = RecoveryPolicy::from_u64(vec![key("recovery", 18)], 1).unwrap();
    let activation = RecoveryPolicyActivation::new(0, None, policy.digest()).unwrap();
    let root = TempDir::new().unwrap();
    write_file(root.path(), &recovery_policy_target_path(&policy), &policy);
    write_file(
        root.path(),
        &recovery_activation_target_path(&activation),
        &activation,
    );
    write_file(
        root.path(),
        "keys/recovery-policies/current.json",
        &serde_json::json!({ "activation_digest": Digest::blake3(b"wrong") }),
    );
    let error = validate_v2_repository(root.path(), &V2ValidationConfig::new(identity.clone()))
        .unwrap_err();
    assert!(error.to_string().contains("does not name the latest"));

    let alias = TempDir::new().unwrap();
    let uppercase = recovery_policy_target_path(&policy).to_ascii_uppercase();
    write_file(alias.path(), &uppercase, &policy);
    let error =
        validate_v2_repository(alias.path(), &V2ValidationConfig::new(identity)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("non-canonical Station target path")
    );

    let alias = TempDir::new().unwrap();
    write_file(
        alias.path(),
        &format!("recovery-policies/{}.json", policy.digest().hex()),
        &policy,
    );
    let error =
        validate_v2_repository(alias.path(), &V2ValidationConfig::new(station())).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("non-canonical Station target path")
    );
}

#[test]
fn recovery_substituted_object_bytes_are_rejected() {
    let expected = RecoveryPolicy::from_u64(vec![key("expected", 19)], 1).unwrap();
    let substituted = RecoveryPolicy::from_u64(vec![key("substituted", 20)], 1).unwrap();
    let root = TempDir::new().unwrap();
    write_file(
        root.path(),
        &recovery_policy_target_path(&expected),
        &substituted,
    );
    let error =
        validate_v2_repository(root.path(), &V2ValidationConfig::new(station())).unwrap_err();
    assert!(error.to_string().contains("content-addressed path"));
}

#[test]
fn legacy_event_envelope_is_non_authoritative() {
    let identity = station();
    let actor = ActorId::new("owner").unwrap();
    let authorization = EventAuthorization::new(
        actor.clone(),
        "digest-only-review",
        Digest::blake3(b"digest-only-review"),
    )
    .unwrap();
    let event = EventEnvelope::seal(
        SchemaVersion::event_v1(),
        identity.clone(),
        1,
        "2026-01-01T00:00:00Z",
        actor.clone(),
        authorization,
        None,
        EventBody::Publication(StationEvent::yank(
            actor,
            PublicationKey::new(
                identity.station_id.clone(),
                "@demo/demo".parse().unwrap(),
                "1.0.0".parse().unwrap(),
            ),
            Some("legacy".to_owned()),
        )),
    )
    .unwrap();
    let root = TempDir::new().unwrap();
    fs::create_dir_all(root.path().join("events")).unwrap();
    fs::write(
        root.path().join("events/legacy.json"),
        serde_json::to_vec(&event).unwrap(),
    )
    .unwrap();
    let error =
        validate_v2_repository(root.path(), &V2ValidationConfig::new(identity)).unwrap_err();
    assert!(error.to_string().contains("non-authoritative"));
}

#[test]
fn historical_policy_path_digest_mismatch_is_rejected() {
    let (_, policy, _, _, _) = fixture();
    let root = TempDir::new().unwrap();
    let wrong = "keys/curator-policies/0000000000000000000000000000000000000000000000000000000000000000.json";
    write_file(root.path(), wrong, &policy);
    let error = scan_repository(root.path(), &V2ValidationConfig::new(station())).unwrap_err();
    assert!(error.to_string().contains("content-addressed path"));
}

#[test]
fn event_target_path_mismatch_is_rejected() {
    let (identity, _, _, envelope, _) = fixture();
    let root = TempDir::new().unwrap();
    write_file(
        root.path(),
        "events/00000000000000000001-deadbeef.json",
        &envelope,
    );
    let error = scan_repository(root.path(), &V2ValidationConfig::new(identity)).unwrap_err();
    assert!(error.to_string().contains("event target path"));
}

#[test]
fn v1_publication_is_rejected_by_v2_scanner() {
    let identity = station();
    let publication = publication_v1(&identity);
    let root = TempDir::new().unwrap();
    write_file(root.path(), "records/demo/demo/1.0.0.json", &publication);
    let error = scan_repository(root.path(), &V2ValidationConfig::new(identity)).unwrap_err();
    assert!(error.to_string().contains("v1 publication"));
}

#[test]
fn v1_publication_is_rejected_before_v2_generation() {
    let identity = station();
    let publication = publication_v1(&identity);
    let root = TempDir::new().unwrap();
    write_file(root.path(), "records/demo/demo/1.0.0.json", &publication);
    let destination = root.path().join("pages");
    let error = generate_v2_pages(
        root.path(),
        &destination,
        &V2ValidationConfig::new(identity),
    )
    .unwrap_err();
    assert!(error.to_string().contains("v1 publication"));
    assert!(!destination.exists());
}

#[test]
fn publication_alias_path_is_rejected_before_admission() {
    let identity = station();
    let publication = publication_v2(&identity);
    let root = TempDir::new().unwrap();
    write_file(root.path(), "releases/demo/demo/1.0.0.json", &publication);
    let error = scan_repository(root.path(), &V2ValidationConfig::new(identity)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("non-canonical Station target path")
    );
}

#[test]
fn publication_case_variant_path_is_rejected_before_admission() {
    let identity = station();
    let publication = publication_v2(&identity);
    let root = TempDir::new().unwrap();
    write_file(root.path(), "records/demo/Demo/1.0.0.json", &publication);
    let error = scan_repository(root.path(), &V2ValidationConfig::new(identity)).unwrap_err();
    assert!(error.to_string().contains("publication target path"));
}

#[test]
fn publication_target_path_is_canonical_and_counted() {
    let identity = station();
    let publication = publication_v2(&identity);
    let target = publication_target_path(&publication);
    assert_eq!(target, "records/demo/demo/1.0.0.json");
    let root = TempDir::new().unwrap();
    write_file(root.path(), &target, &publication);
    let report = validate_v2_repository(root.path(), &V2ValidationConfig::new(identity)).unwrap();
    assert!(report.accepted);
    assert_eq!(report.publication_count, 1);
}

#[test]
fn immutable_policy_edit_is_reported_append_only() {
    let (identity, policy, _, _, _) = fixture();
    let base = TempDir::new().unwrap();
    let candidate = TempDir::new().unwrap();
    let path = curator_policy_target_path(&policy);
    write_file(base.path(), &path, &policy);
    let candidate_path = candidate.path().join(&path);
    fs::create_dir_all(candidate_path.parent().unwrap()).unwrap();
    fs::write(candidate_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    let report = validate_v2_trees(
        base.path(),
        candidate.path(),
        &V2ValidationConfig::new(identity),
    )
    .unwrap();
    assert!(!report.accepted);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|message| message.contains("APPEND_ONLY_EDIT"))
    );
}

#[test]
fn receipt_alias_path_is_rejected() {
    let (_, _, receipt, envelope, _) = fixture();
    let digest = receipt.digest_for(envelope.body()).unwrap();
    let root = TempDir::new().unwrap();
    write_file(
        root.path(),
        &format!("receipts/{}.json", digest.hex()),
        &receipt,
    );
    let error = scan_repository(root.path(), &V2ValidationConfig::new(station())).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("non-canonical Station target path")
    );
}

#[test]
fn mixed_publication_root_alias_is_rejected() {
    let root = TempDir::new().unwrap();
    write_file(
        root.path(),
        "releases/demo/demo/1.0.0.json",
        &serde_json::json!({}),
    );
    let error = scan_repository(root.path(), &V2ValidationConfig::new(station())).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("non-canonical Station target path")
    );
}

#[test]
fn duplicate_receipt_digest_representation_is_rejected() {
    let (_, _, receipt, envelope, _) = fixture();
    let digest = receipt.digest_for(envelope.body()).unwrap();
    let root = TempDir::new().unwrap();
    write_file(
        root.path(),
        &format!("review-receipts/{}.json", digest.hex()),
        &receipt,
    );
    write_file(
        root.path(),
        &format!("reviews/{}.json", digest.hex()),
        &receipt,
    );
    let error = scan_repository(root.path(), &V2ValidationConfig::new(station())).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("non-canonical Station target path")
    );
}

#[test]
fn receipt_case_variant_is_rejected() {
    let (_, _, receipt, envelope, _) = fixture();
    let digest = receipt.digest_for(envelope.body()).unwrap();
    let root = TempDir::new().unwrap();
    write_file(
        root.path(),
        &format!("review-receipts/{}.json", digest.hex().to_uppercase()),
        &receipt,
    );
    let error = scan_repository(root.path(), &V2ValidationConfig::new(station())).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("non-canonical Station target path")
    );
}

fn write_file<T: Serialize>(root: &Path, relative: &str, value: &T) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}
