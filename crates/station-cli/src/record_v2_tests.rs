use super::*;
use astrid_station_client::StationClient;
use astrid_station_protocol::{
    ActorSignature, AuthorizationRole, CapsuleArtifactV2, CapsuleTransportDigests, CuratorReview,
    DetachedAuthorization, EventBodyV2, EventEnvelopeV2, GitObjectId, KeyDescriptor, LockRecord,
    LockRecordV2, PublicationRecord, PublicationRecordV2, PublicationRecordV2Input,
    PublisherIdentity, ReviewReceipt, SourceProvenance, TrustRootFingerprint,
};
use astrid_station_publish::{EmptyPreflightV2, PublishOptions, prepare_v2};
use astrid_station_tuf::{MemoryTransport, TrustConfig};
use ed25519_dalek::{Signer, SigningKey};
use flate2::{Compression, write::GzEncoder};
use serde_json::json;
use sha2::{Digest as Sha2Digest, Sha256};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use tar::Builder;
use tempfile::tempdir_in;
use url::Url;

struct AdmittedFixture {
    repo: RepoFixture,
    artifact_bytes: Vec<u8>,
    coordinate: Coordinate,
}

fn scratch() -> tempfile::TempDir {
    tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

fn fixture_client_config(fixture: &RepoFixture, dir: &Path) -> astrid_station_client::ClientConfig {
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        astrid_station_tuf::root_fingerprint_from_bytes(&fixture.root_bytes).unwrap(),
    );
    let trust = TrustConfig::new(
        identity,
        fixture.root_bytes.clone(),
        Url::parse(BASE).unwrap(),
        Url::parse(BASE).unwrap(),
        dir.join("state.json"),
        dir.join("datastore"),
    )
    .unwrap();
    astrid_station_client::ClientConfig::new(trust, dir.join("cache"))
}

fn capsule_archive(component: &[u8]) -> Vec<u8> {
    let manifest = br#"[package]
name = "demo-capsule"
version = "1.0.0"
astrid-version = "*"
repository = "https://example.com/repo"
publish = true

[[component]]
file = "demo.wasm"

[publish]
"demo/events" = "opaque"
"#;
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = Builder::new(encoder);
    for (name, bytes) in [
        ("Capsule.toml", manifest.as_slice()),
        ("demo.wasm", component),
        ("wit/demo.wit", b"package demo:demo;".as_slice()),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, name, Cursor::new(bytes))
            .unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

fn prepared_record(owner: &SigningKey) -> (PublicationRecordV2, Vec<u8>) {
    let temp = scratch();
    let artifact_path = temp.path().join("demo.capsule");
    let component = b"\0asm\x01\0\0\0station-v2-fixture";
    let artifact_bytes = capsule_archive(component);
    std::fs::write(&artifact_path, &artifact_bytes).unwrap();
    let coordinate: Coordinate = "@demo/demo-capsule".parse().unwrap();
    let version = "1.0.0".parse().unwrap();
    let publisher = PublisherIdentity::new(
        ActorId::new("alice").unwrap(),
        KeyDescriptor::ed25519(owner.verifying_key().to_bytes()).key_id(),
    );
    let options = PublishOptions::new(
        &artifact_path,
        StationId::new("astrid").unwrap(),
        MirrorUrl::new(BASE.trim_end_matches('/')).unwrap(),
        coordinate,
        version,
        Vec::new(),
        publisher,
        SourceProvenance::new(
            MirrorUrl::new("https://example.com/repo").unwrap(),
            1,
            2,
            GitObjectId::new("a".repeat(40)).unwrap(),
            GitObjectId::new("b".repeat(40)).unwrap(),
            "v1.0.0",
            None,
            Digest::blake3(b"station-v2-fixture-source"),
        )
        .unwrap(),
        BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            Digest::blake3(b"station-v2-fixture-statement"),
            MirrorUrl::new("https://station.example/builder").unwrap(),
            "station-v2-fixture-attestation",
        )
        .unwrap(),
        "*",
        "component-model-v1",
        temp.path(),
    );
    let prepared = prepare_v2(&options, &EmptyPreflightV2).unwrap();
    (
        prepared.record().clone(),
        prepared.artifact_bytes().to_vec(),
    )
}

fn signed_admission(
    station: &StationIdentity,
    owner: &SigningKey,
    reviewer: &SigningKey,
    policy: &CuratorPolicy,
    prior_event: &EventEnvelopeV2,
    record: &PublicationRecordV2,
    digest: Digest,
) -> (EventEnvelopeV2, ReviewReceipt) {
    let sequence = prior_event.sequence() + 1;
    let owner_key = AuthorizedKey::new(
        ActorId::new("alice").unwrap(),
        KeyDescriptor::ed25519(owner.verifying_key().to_bytes()),
    );
    let reviewer_key = AuthorizedKey::new(
        ActorId::new("reviewer").unwrap(),
        KeyDescriptor::ed25519(reviewer.verifying_key().to_bytes()),
    );
    let body = EventBodyV2::AdmitPublication {
        publication: record.key(),
        publication_digest: digest,
    };
    let receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        reviewer_key.actor().clone(),
        ReviewDecision::Admit,
        sequence,
        &body,
    );
    let receipt_digest = receipt.digest_for(&body).unwrap();
    let unsigned_owner = DetachedAuthorization::ActorSignature(
        ActorSignature::new(
            owner_key.actor().clone(),
            AuthorizationRole::Owner,
            owner_key.key_id(),
            [0; 64],
        )
        .unwrap(),
    );
    let unsigned_review = DetachedAuthorization::CuratorReview(CuratorReview::new(
        reviewer_key.actor().clone(),
        reviewer_key.key_id(),
        receipt_digest.clone(),
        policy.digest(),
        [0; 64],
    ));
    let unsigned = EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        Some(prior_event.event_digest().clone()),
        body.clone(),
        vec![unsigned_owner.clone(), unsigned_review.clone()],
    )
    .unwrap();
    let owner_signature = owner
        .sign(
            unsigned
                .authorization_statement(&unsigned_owner)
                .digest()
                .as_bytes(),
        )
        .to_bytes();
    let reviewer_signature = reviewer
        .sign(
            unsigned
                .authorization_statement(&unsigned_review)
                .digest()
                .as_bytes(),
        )
        .to_bytes();
    let envelope = EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        Some(prior_event.event_digest().clone()),
        body,
        vec![
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    owner_key.actor().clone(),
                    AuthorizationRole::Owner,
                    owner_key.key_id(),
                    owner_signature,
                )
                .unwrap(),
            ),
            DetachedAuthorization::CuratorReview(CuratorReview::new(
                reviewer_key.actor().clone(),
                reviewer_key.key_id(),
                receipt_digest,
                policy.digest(),
                reviewer_signature,
            )),
        ],
    )
    .unwrap();
    (envelope, receipt)
}

fn seal_record_targets(
    tuf_key: &SigningKey,
    targets: BTreeMap<String, Vec<u8>>,
    record: PublicationRecordV2,
) -> RepoFixture {
    let root_bytes = root_bytes(tuf_key);
    let base = Url::parse(BASE).unwrap();
    let transport = MemoryTransport::new();
    let mut target_meta = serde_json::Map::new();
    for (path, bytes) in &targets {
        let sha = hex::encode(Sha256::digest(bytes));
        target_meta.insert(
            path.clone(),
            json!({ "length": bytes.len(), "hashes": { "sha256": sha } }),
        );
        transport
            .insert_path(&base, &format!("{sha}.{path}"), bytes.clone())
            .unwrap();
    }
    let metadata = signed(
        &json!({
            "_type": "targets", "spec_version": "1.0.0", "version": 1,
            "expires": EXPIRES, "targets": target_meta
        }),
        tuf_key,
    );
    let targets_sha = hex::encode(Sha256::digest(&metadata));
    let snapshot = signed(
        &json!({
            "_type": "snapshot", "spec_version": "1.0.0", "version": 1,
            "expires": EXPIRES, "meta": { "targets.json": {
                "version": 1, "length": metadata.len(),
                "hashes": { "sha256": targets_sha }
            }}
        }),
        tuf_key,
    );
    let snapshot_sha = hex::encode(Sha256::digest(&snapshot));
    let timestamp = signed(
        &json!({
            "_type": "timestamp", "spec_version": "1.0.0", "version": 1,
            "expires": EXPIRES, "meta": { "snapshot.json": {
                "version": 1, "length": snapshot.len(),
                "hashes": { "sha256": snapshot_sha }
            }}
        }),
        tuf_key,
    );
    transport
        .insert_path(&base, "timestamp.json", timestamp)
        .unwrap();
    transport
        .insert_path(&base, "1.snapshot.json", snapshot)
        .unwrap();
    transport
        .insert_path(&base, "1.targets.json", metadata)
        .unwrap();
    RepoFixture {
        root_bytes,
        transport,
        record,
    }
}

fn admitted_fixture(missing_record: bool, mismatched_admit_digest: bool) -> AdmittedFixture {
    let tuf_key = SigningKey::from_bytes(&[17; 32]);
    let owner = SigningKey::from_bytes(&[21; 32]);
    let reviewer = SigningKey::from_bytes(&[22; 32]);
    let root = root_bytes(&tuf_key);
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        astrid_station_tuf::root_fingerprint_from_bytes(&root).unwrap(),
    );
    let (record, artifact_bytes) = prepared_record(&owner);
    let (claim, claim_receipt, policy) = signed_namespace_claim(&identity, &owner, &reviewer);
    let admission_digest = if mismatched_admit_digest {
        Digest::blake3(b"wrong-admission-digest")
    } else {
        record.publication_digest().clone()
    };
    let (admit, admit_receipt) = signed_admission(
        &identity,
        &owner,
        &reviewer,
        &policy,
        &claim,
        &record,
        admission_digest,
    );
    let mut targets = empty_shards(false);
    let identity_text = format!("{}@{}", record.coordinate(), record.version());
    let shard = blake3::hash(identity_text.as_bytes()).as_bytes()[0];
    let entry = json!({
        "identity": identity_text,
        "namespace": record.coordinate().namespace.as_str(),
        "name": record.coordinate().name.as_str(),
        "version": record.version().to_string(),
        "release_digest": record.publication_digest().to_string(),
        "object": format!("records/{}/{}/{}.json", record.coordinate().namespace, record.coordinate().name, record.version()),
        "status": "active",
        "authoritative": true,
        "artifact_locations": record.artifact().locations.iter().map(ToString::to_string).collect::<Vec<_>>()
    });
    targets.insert(
        format!("shards/{shard:02x}.json"),
        canonical(&json!({
            "schema": IDENTITY_SHARD_SCHEMA,
            "shard": format!("{shard:02x}"),
            "entries": [entry]
        })),
    );
    for envelope in [&claim, &admit] {
        targets.insert(
            format!(
                "{}{:020}-{}.json",
                v2::EVENT_TARGET_PREFIX,
                envelope.sequence(),
                envelope.event_digest().hex()
            ),
            serde_json::to_vec(envelope).unwrap(),
        );
    }
    targets.insert(
        format!(
            "{}{}.json",
            v2::CURATOR_POLICY_TARGET_PREFIX,
            policy.digest().hex()
        ),
        serde_json::to_vec(&policy).unwrap(),
    );
    for receipt in [&claim_receipt, &admit_receipt] {
        let body = if receipt.sequence() == 1 {
            claim.body()
        } else {
            admit.body()
        };
        let digest = receipt.digest_for(body).unwrap();
        targets.insert(
            format!("{}{}.json", v2::REVIEW_RECEIPT_TARGET_PREFIX, digest.hex()),
            serde_json::to_vec(receipt).unwrap(),
        );
    }
    if !missing_record {
        targets.insert(
            format!(
                "records/{}/{}/{}.json",
                record.coordinate().namespace,
                record.coordinate().name,
                record.version()
            ),
            serde_json::to_vec(&record).unwrap(),
        );
    }
    let repo = seal_record_targets(&tuf_key, targets, record.clone());
    let artifact_location = Url::parse(record.artifact().locations[0].as_str()).unwrap();
    repo.transport
        .insert(&artifact_location, artifact_bytes.clone());
    AdmittedFixture {
        repo,
        artifact_bytes,
        coordinate: record.coordinate().clone(),
    }
}

fn write_generated_input(path: &Path, value: &impl Serialize) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

fn insert_signed_tree(transport: &MemoryTransport, base: &Url, root: &Path, directory: &Path) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            insert_signed_tree(transport, base, root, &path);
        } else {
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            transport
                .insert_path(base, &relative, std::fs::read(&path).unwrap())
                .unwrap();
        }
    }
}

async fn generated_signed_admitted_fixture() -> AdmittedFixture {
    let temp = scratch();
    let input = temp.path().join("input");
    let generated = temp.path().join("generated");
    let signed_pages = temp.path().join("signed");
    std::fs::create_dir(&input).unwrap();

    let tuf_key = SigningKey::from_bytes(&[17; 32]);
    let owner = SigningKey::from_bytes(&[21; 32]);
    let reviewer = SigningKey::from_bytes(&[22; 32]);
    let root = root_bytes(&tuf_key);
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        astrid_station_tuf::root_fingerprint_from_bytes(&root).unwrap(),
    );
    let (record, artifact_bytes) = prepared_record(&owner);
    let (claim, claim_receipt, policy) = signed_namespace_claim(&identity, &owner, &reviewer);
    let (admit, admit_receipt) = signed_admission(
        &identity,
        &owner,
        &reviewer,
        &policy,
        &claim,
        &record,
        record.publication_digest().clone(),
    );

    for envelope in [&claim, &admit] {
        write_generated_input(
            &input.join(format!(
                "{}{:020}-{}.json",
                v2::EVENT_TARGET_PREFIX,
                envelope.sequence(),
                envelope.event_digest().hex()
            )),
            envelope,
        );
    }
    write_generated_input(
        &input.join(format!(
            "{}{}.json",
            v2::CURATOR_POLICY_TARGET_PREFIX,
            policy.digest().hex()
        )),
        &policy,
    );
    for (receipt, body) in [
        (&claim_receipt, claim.body()),
        (&admit_receipt, admit.body()),
    ] {
        write_generated_input(
            &input.join(format!(
                "{}{}.json",
                v2::REVIEW_RECEIPT_TARGET_PREFIX,
                receipt.digest_for(body).unwrap().hex()
            )),
            receipt,
        );
    }
    write_generated_input(
        &input.join(format!(
            "records/{}/{}/{}.json",
            record.coordinate().namespace,
            record.coordinate().name,
            record.version()
        )),
        &record,
    );
    let artifact_digest = record.artifact().transport.blake3.digest.hex();
    let artifact_path = input.join(format!(
        "artifacts/blake3/{}/{}.capsule",
        &artifact_digest[..2],
        artifact_digest
    ));
    std::fs::create_dir_all(artifact_path.parent().unwrap()).unwrap();
    std::fs::write(&artifact_path, &artifact_bytes).unwrap();

    let validation = astrid_station_tool::v2::V2ValidationConfig::new(identity.clone())
        .with_verifier(astrid_station_client::v2::Ed25519EventVerifier);
    let generated_report =
        astrid_station_tool::v2::generate_v2_pages(&input, &generated, &validation).unwrap();
    assert_eq!(generated_report.target_count, 262);

    let root_path = temp.path().join("root.json");
    std::fs::write(&root_path, &root).unwrap();
    let key_path = temp.path().join("role-key.der");
    let key_der = [
        vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ],
        tuf_key.to_bytes().to_vec(),
    ]
    .concat();
    std::fs::write(&key_path, key_der).unwrap();
    let signing = astrid_station_tool::SignConfig {
        station_id: "astrid".to_owned(),
        root_path,
        targets_keys: vec![key_path.clone()],
        snapshot_keys: vec![key_path.clone()],
        timestamp_keys: vec![key_path],
        targets_version: 1,
        snapshot_version: 1,
        timestamp_version: 1,
        targets_expires: EXPIRES.to_owned(),
        snapshot_expires: EXPIRES.to_owned(),
        timestamp_expires: EXPIRES.to_owned(),
        previous: None,
        bootstrap_not_deployed: true,
        event_authorization: None,
    };
    let signed_report = astrid_station_tool::sign_pages_async(&generated, &signed_pages, &signing)
        .await
        .unwrap();
    assert!(signed_report.deployment_ready);

    let base = Url::parse(BASE).unwrap();
    let transport = MemoryTransport::new();
    insert_signed_tree(
        &transport,
        &base,
        &signed_pages.join("v1"),
        &signed_pages.join("v1"),
    );
    let artifact_location = Url::parse(record.artifact().locations[0].as_str()).unwrap();
    transport.insert(&artifact_location, artifact_bytes.clone());

    AdmittedFixture {
        repo: RepoFixture {
            root_bytes: root,
            transport,
            record: record.clone(),
        },
        artifact_bytes,
        coordinate: record.coordinate().clone(),
    }
}

#[tokio::test]
async fn generated_signed_repository_replays_and_resolves_in_production_client() {
    let fixture = generated_signed_admitted_fixture().await;
    let home = scratch();
    let client = StationClient::new(fixture_client_config(&fixture.repo, home.path()));
    let resolved = client
        .resolve(
            fixture.repo.transport.clone(),
            &fixture.coordinate,
            &semver::VersionReq::STAR,
        )
        .await
        .unwrap();
    assert_eq!(resolved.record, fixture.repo.record);
}

#[tokio::test]
async fn public_client_resolve_and_cli_fetch_install_use_admitted_v2_record() {
    let fixture = admitted_fixture(false, false);
    let home = scratch();
    let client = StationClient::new(fixture_client_config(&fixture.repo, home.path()));
    let resolved = client
        .resolve(
            fixture.repo.transport.clone(),
            &fixture.coordinate,
            &semver::VersionReq::STAR,
        )
        .await
        .unwrap();
    assert_eq!(resolved.record, fixture.repo.record);

    let _guard = install_fixture(&fixture.repo);
    let (store, paths) = configured_store(home.path(), &fixture.repo);
    let output = home.path().join("download.capsule");
    let exit = run_fetch(
        &cli_json(),
        &store,
        &paths,
        FetchArgs {
            source_id: "astrid".to_owned(),
            coordinate: fixture.coordinate.to_string(),
            requirement: "*".to_owned(),
            version: None,
            prerelease: false,
            lock: None,
            output: output.clone(),
            write_lock: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(exit, ExitCode::SUCCESS);
    assert_eq!(std::fs::read(&output).unwrap(), fixture.artifact_bytes);

    let install_exit = run_install(
        &cli_json(),
        &store,
        &paths,
        InstallArgs {
            source_id: "astrid".to_owned(),
            coordinate: fixture.coordinate.to_string(),
            requirement: "*".to_owned(),
            version: None,
            prerelease: false,
            lock: None,
            astrid_bin: PathBuf::from("/usr/bin/true"),
            approve_untrusted: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(install_exit, ExitCode::SUCCESS);
    let handoff = paths
        .source_state("astrid")
        .join(crate::v2::PRIVATE_HANDOFF_DIR)
        .join(format!(
            "{}.capsule",
            fixture.repo.record.publication_digest().hex()
        ));
    assert_eq!(std::fs::read(handoff).unwrap(), fixture.artifact_bytes);
}

#[tokio::test]
async fn public_resolve_rejects_missing_record_target_and_admission_digest_mismatch() {
    for (missing_record, mismatched_digest) in [(true, false), (false, true)] {
        let fixture = admitted_fixture(missing_record, mismatched_digest);
        let home = scratch();
        let client = StationClient::new(fixture_client_config(&fixture.repo, home.path()));
        let error = client
            .resolve(
                fixture.repo.transport.clone(),
                &fixture.coordinate,
                &semver::VersionReq::STAR,
            )
            .await
            .expect_err("malformed authenticated publication unexpectedly resolved");
        assert!(error.to_string().contains("record") || error.to_string().contains("admission"));
    }
}

#[tokio::test]
async fn public_fetch_rejects_archive_mutation_with_recomputed_transport() {
    let fixture = admitted_fixture(false, false);
    let mutated_bytes = capsule_archive(b"\0asm\x01\0\0\0mutated-component");
    let record = &fixture.repo.record;
    let transport = CapsuleTransportDigests::new(
        Digest::from_bytes(DigestAlgorithm::Sha256, Sha256::digest(&mutated_bytes)).unwrap(),
        Digest::blake3(&mutated_bytes),
    )
    .unwrap();
    let artifact = CapsuleArtifactV2::new(
        mutated_bytes.len() as u64,
        record.artifact().media_type.clone(),
        record.artifact().locations.clone(),
        transport,
    )
    .unwrap();
    let mutated_record = PublicationRecordV2::seal(PublicationRecordV2Input {
        schema: record.schema().to_owned(),
        station_id: record.station_id().clone(),
        coordinate: record.coordinate().clone(),
        version: record.version().clone(),
        artifact,
        metadata: record.metadata().clone(),
        publisher: record.publisher().clone(),
        source: record.source().clone(),
        package: record.package().clone(),
        provenance: record.provenance().clone(),
        embedded_provenance: record.embedded_provenance().cloned(),
    })
    .unwrap();
    let transport = MemoryTransport::new();
    transport.insert(
        &Url::parse(mutated_record.artifact().locations[0].as_str()).unwrap(),
        mutated_bytes,
    );
    network::install_test_artifact_transport(transport);
    let output_dir = scratch();
    let output = output_dir.path().join("mutated.capsule");
    let error = network::fetch_artifact(&mutated_record, &output)
        .await
        .expect_err("archive content mutation passed recomputed raw transport");
    assert!(matches!(error, CliError::Publish(_)));
    network::clear_test_transport();
}

#[tokio::test]
async fn public_read_lock_rejects_tampered_v2_and_real_v1_locks() {
    let fixture = admitted_fixture(false, false);
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        astrid_station_tuf::root_fingerprint_from_bytes(&fixture.repo.root_bytes).unwrap(),
    );
    let lock = LockRecordV2::from_publication(&identity, &fixture.repo.record).unwrap();
    let dir = scratch();
    let tampered = dir.path().join("tampered.lock.json");
    let mut value = serde_json::to_value(&lock).unwrap();
    value["publication_digest"] = json!(Digest::blake3(b"tampered").to_string());
    std::fs::write(&tampered, serde_json::to_vec(&value).unwrap()).unwrap();
    let parsed = network::read_lock(&tampered).unwrap();
    let home = scratch();
    let _guard = install_fixture(&fixture.repo);
    let (store, paths) = configured_store(home.path(), &fixture.repo);
    let error = network::resolve(
        &store,
        &paths,
        "astrid",
        &fixture.coordinate,
        &semver::VersionReq::STAR,
        false,
        Some(&parsed),
    )
    .await
    .expect_err("tampered v2 lock was accepted by public resolve");
    assert!(error.to_string().contains("lock"));

    let legacy = dir.path().join("legacy.lock.json");
    let legacy_publication: PublicationRecord = serde_json::from_str(include_str!(
        "../../station-protocol/tests/fixtures/valid-publication.json"
    ))
    .unwrap();
    let legacy_identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        TrustRootFingerprint::new(Digest::blake3(b"legacy-root")),
    );
    let legacy_lock = LockRecord::from_publication(&legacy_identity, &legacy_publication);
    std::fs::write(&legacy, serde_json::to_vec(&legacy_lock).unwrap()).unwrap();
    let error = network::read_lock(&legacy).expect_err("legacy v1 lock entered the v2 reader");
    assert!(matches!(error, CliError::Json { .. }));
}
