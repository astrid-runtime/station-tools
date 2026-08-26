//! Production CLI fail-closed tests for event-v2 authority.
//!
//! Ordinary resolve, exact, lock, offline, fetch, and install must use the
//! authenticated event chain. Shards remain lookup hints; missing or
//! disagreeing events cannot fall back to shard lifecycle.

use crate::model::{PinnedRoot, root_fingerprint};
use crate::network::{self, clear_test_transport, install_test_transport};
use crate::storage::{SourceStore, StationPaths, build_source};
use crate::{Cli, CliError, Command, FetchArgs, InstallArgs, run_fetch, run_install};
use astrid_station_client::{IDENTITY_SHARD_COUNT, IDENTITY_SHARD_SCHEMA, v2};
use astrid_station_protocol::{
    ActorId, ActorSignature, AuthorizationRole, AuthorizedKey, BuildProvenance,
    CapabilityProjectionV2, CapsuleArtifactV2, CapsuleTransportDigests, ComponentClaimsV2,
    Coordinate, CuratorPolicy, CuratorReview, DependencyClaims, DetachedAuthorization, Digest,
    DigestAlgorithm, EmbeddedPackageIdentity, EventBodyV2, EventEnvelopeV2, GitObjectId,
    IpcProjectionV2, KeyDescriptor, KeyPolicy, LockRecordV2, MirrorUrl, Namespace,
    NamespaceClaimV2, PackageClaimsV2, PublicationRecordV2, PublicationRecordV2Input,
    PublisherIdentity, ReviewDecision, ReviewReceipt, RuntimeRequirements, SourceProvenance,
    StationId, StationIdentity, WitFileClaims,
};
use astrid_station_tuf::{MemoryTransport, sparse_object_path_from_digest};
use ed25519_dalek::{Signer, SigningKey};
use olpc_cjson::CanonicalFormatter;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use url::Url;

const EXPIRES: &str = "2999-01-01T00:00:00Z";
const BASE: &str = "https://station.example/v1/";

struct RepoFixture {
    root_bytes: Vec<u8>,
    transport: MemoryTransport,
    record: PublicationRecordV2,
}

struct TestTransportGuard;

impl Drop for TestTransportGuard {
    fn drop(&mut self) {
        clear_test_transport();
    }
}

fn canonical(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut bytes, CanonicalFormatter::new());
    value.serialize(&mut serializer).unwrap();
    bytes
}

fn key_object(key: &SigningKey) -> Value {
    json!({
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyval": { "public": hex::encode(key.verifying_key().to_bytes()) }
    })
}

fn key_id(key: &SigningKey) -> String {
    hex::encode(Sha256::digest(canonical(&key_object(key))))
}

fn signed(role: &Value, key: &SigningKey) -> Vec<u8> {
    let message = canonical(role);
    serde_json::to_vec(&json!({
        "signed": role,
        "signatures": [{
            "keyid": key_id(key),
            "sig": hex::encode(key.sign(&message).to_bytes())
        }]
    }))
    .unwrap()
}

fn root_bytes(key: &SigningKey) -> Vec<u8> {
    let id = key_id(key);
    signed(
        &json!({
            "_type": "root",
            "spec_version": "1.0.0",
            "consistent_snapshot": true,
            "version": 1,
            "expires": EXPIRES,
            "keys": { id.clone(): key_object(key) },
            "roles": {
                "root": { "keyids": [id.clone()], "threshold": 1 },
                "snapshot": { "keyids": [id.clone()], "threshold": 1 },
                "targets": { "keyids": [id.clone()], "threshold": 1 },
                "timestamp": { "keyids": [id], "threshold": 1 }
            }
        }),
        key,
    )
}

pub(crate) fn sample_record() -> PublicationRecordV2 {
    let coordinate = coordinate();
    let version: astrid_station_protocol::CanonicalSemVer = "1.0.0".parse().unwrap();
    let artifact_bytes = b"station-v2-fixture-artifact";
    let artifact_digest = Digest::blake3(artifact_bytes);
    let artifact = CapsuleArtifactV2::new(
        artifact_bytes.len() as u64,
        "application/vnd.astrid.capsule",
        vec![MirrorUrl::new("https://station.example/demo.capsule").unwrap()],
        CapsuleTransportDigests::new(
            Digest::from_bytes(DigestAlgorithm::Sha256, Sha256::digest(artifact_bytes)).unwrap(),
            artifact_digest.clone(),
        )
        .unwrap(),
    )
    .unwrap();
    let package_digest = Digest::blake3(b"station-v2-fixture-package");
    let package = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            package_digest,
        ),
        manifest_digest: Digest::blake3(b"station-v2-fixture-manifest"),
        capsule_content_digest: Digest::blake3(b"station-v2-fixture-content"),
        components: ComponentClaimsV2::new(1, Digest::blake3(b"station-v2-fixture-component"))
            .unwrap(),
        wit: WitFileClaims::new(BTreeMap::new()).unwrap(),
        capabilities: CapabilityProjectionV2::new(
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
        .unwrap(),
        ipc: IpcProjectionV2::new(Vec::new()).unwrap(),
        runtime: RuntimeRequirements::new("astrid", "component-model-v1").unwrap(),
        dependencies: DependencyClaims::new(Vec::new()).unwrap(),
    };
    let package_digest = package.derived_package_digest(&coordinate, &version);
    let package = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            package_digest,
        ),
        ..package
    };
    PublicationRecordV2::seal(PublicationRecordV2Input {
        schema: astrid_station_protocol::PUBLICATION_SCHEMA_V2.to_owned(),
        station_id: StationId::new("astrid").unwrap(),
        coordinate,
        version,
        artifact,
        metadata: BTreeMap::new(),
        publisher: PublisherIdentity::new(
            ActorId::new("publisher").unwrap(),
            Digest::blake3(b"station-v2-fixture-signing-key"),
        ),
        source: SourceProvenance::new(
            MirrorUrl::new("https://github.com/astrid-runtime/demo").unwrap(),
            1,
            2,
            GitObjectId::new("a".repeat(40)).unwrap(),
            GitObjectId::new("b".repeat(40)).unwrap(),
            "v1.0.0",
            None,
            Digest::blake3(b"station-v2-fixture-source"),
        )
        .unwrap(),
        package,
        provenance: BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            Digest::blake3(b"station-v2-fixture-statement"),
            MirrorUrl::new("https://station.example/builder").unwrap(),
            "station-v2-fixture-attestation",
        )
        .unwrap(),
        embedded_provenance: None,
    })
    .unwrap()
}

fn empty_shards(wrong_declared: bool) -> BTreeMap<String, Vec<u8>> {
    let mut targets = BTreeMap::new();
    for shard_number in 0..IDENTITY_SHARD_COUNT {
        let declared = if wrong_declared && shard_number == 0 {
            "01".to_owned()
        } else {
            format!("{shard_number:02x}")
        };
        targets.insert(
            format!("shards/{shard_number:02x}.json"),
            canonical(&json!({
                "schema": IDENTITY_SHARD_SCHEMA,
                "shard": declared,
                "entries": []
            })),
        );
    }
    targets
}

fn publication_shards(record: &PublicationRecordV2) -> BTreeMap<String, Vec<u8>> {
    let key = record.key();
    let identity = format!("{}@{}", key.coordinate, key.version);
    let shard = blake3::hash(identity.as_bytes()).as_bytes()[0];
    let object = sparse_object_path_from_digest(record.publication_digest());
    let entry = json!({
        "identity": identity,
        "namespace": key.coordinate.namespace.as_str(),
        "name": key.coordinate.name.as_str(),
        "version": key.version.to_string(),
        "release_digest": record.publication_digest().to_string(),
        "object": object,
        "status": "active",
        "authoritative": true,
        "artifact_locations": record.artifact().locations
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    });
    let mut targets = BTreeMap::new();
    for shard_number in 0..IDENTITY_SHARD_COUNT {
        let entries = if shard_number == usize::from(shard) {
            vec![entry.clone()]
        } else {
            Vec::new()
        };
        targets.insert(
            format!("shards/{shard_number:02x}.json"),
            canonical(&json!({
                "schema": IDENTITY_SHARD_SCHEMA,
                "shard": format!("{shard_number:02x}"),
                "entries": entries
            })),
        );
    }
    targets.insert(object, serde_json::to_vec(record).unwrap());
    targets
}

fn signed_namespace_claim(
    station: &StationIdentity,
    owner: &SigningKey,
    reviewer: &SigningKey,
) -> (EventEnvelopeV2, ReviewReceipt, CuratorPolicy) {
    let owner_key = AuthorizedKey::new(
        ActorId::new("alice").unwrap(),
        KeyDescriptor::ed25519(owner.verifying_key().to_bytes()),
    );
    let reviewer_key = AuthorizedKey::new(
        ActorId::new("reviewer").unwrap(),
        KeyDescriptor::ed25519(reviewer.verifying_key().to_bytes()),
    );
    let owner_policy = KeyPolicy::from_u64(vec![owner_key.clone()], 1).unwrap();
    let policy =
        CuratorPolicy::new(vec![reviewer_key.clone()], NonZeroU64::new(1).unwrap()).unwrap();
    let body = EventBodyV2::NamespaceClaim(
        NamespaceClaimV2::new(
            Namespace::new("demo").unwrap(),
            ActorId::new("alice").unwrap(),
            owner_policy,
            "reviewer@example.com",
            MirrorUrl::new("https://example.com/demo").unwrap(),
            1,
            2,
            "MIT",
            None,
        )
        .unwrap(),
    );
    let receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        reviewer_key.actor().clone(),
        ReviewDecision::Admit,
        1,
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
        1,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        None,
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
        1,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        None,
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
    (envelope, receipt, policy)
}

fn seal_targets(tuf_key: &SigningKey, targets: BTreeMap<String, Vec<u8>>) -> RepoFixture {
    let record = sample_record();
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
            "_type": "targets",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "targets": target_meta
        }),
        tuf_key,
    );
    let targets_sha = hex::encode(Sha256::digest(&metadata));
    let snapshot = signed(
        &json!({
            "_type": "snapshot",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "meta": { "targets.json": {
                "version": 1,
                "length": metadata.len(),
                "hashes": { "sha256": targets_sha }
            }}
        }),
        tuf_key,
    );
    let snapshot_sha = hex::encode(Sha256::digest(&snapshot));
    let timestamp = signed(
        &json!({
            "_type": "timestamp",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "meta": { "snapshot.json": {
                "version": 1,
                "length": snapshot.len(),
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

fn shard_only_repo() -> RepoFixture {
    let tuf_key = SigningKey::from_bytes(&[17; 32]);
    let record = sample_record();
    seal_targets(&tuf_key, publication_shards(&record))
}

fn event_repo(wrong_shard: bool, gap: bool) -> RepoFixture {
    let tuf_key = SigningKey::from_bytes(&[17; 32]);
    let owner = SigningKey::from_bytes(&[21; 32]);
    let reviewer = SigningKey::from_bytes(&[22; 32]);
    let root = root_bytes(&tuf_key);
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        astrid_station_tuf::root_fingerprint_from_bytes(&root).unwrap(),
    );
    let (envelope, receipt, policy) = signed_namespace_claim(&identity, &owner, &reviewer);
    let mut targets = empty_shards(wrong_shard);
    let event_bytes = serde_json::to_vec(&envelope).unwrap();
    targets.insert(
        format!(
            "{}{:020}-{}.json",
            v2::EVENT_TARGET_PREFIX,
            envelope.sequence(),
            envelope.event_digest().hex()
        ),
        event_bytes.clone(),
    );
    if gap {
        targets.insert(
            format!(
                "{}00000000000000000003-{}.json",
                v2::EVENT_TARGET_PREFIX,
                envelope.event_digest().hex()
            ),
            event_bytes,
        );
    }
    targets.insert(
        format!(
            "{}{}.json",
            v2::CURATOR_POLICY_TARGET_PREFIX,
            policy.digest()
        ),
        serde_json::to_vec(&policy).unwrap(),
    );
    let receipt_digest: Digest = receipt.digest_for(envelope.body()).unwrap();
    targets.insert(
        format!(
            "{}{}.json",
            v2::REVIEW_RECEIPT_TARGET_PREFIX,
            receipt_digest.hex()
        ),
        serde_json::to_vec(&receipt).unwrap(),
    );
    seal_targets(&tuf_key, targets)
}

fn configured_store(home: &Path, fixture: &RepoFixture) -> (SourceStore, StationPaths) {
    let paths = StationPaths::from_home(home).unwrap();
    let store = SourceStore::new(paths.clone());
    let root = PinnedRoot::from_bytes(&fixture.root_bytes, &root_fingerprint(&fixture.root_bytes))
        .unwrap();
    store
        .add(build_source("astrid".to_owned(), BASE.to_owned(), root, true, 100).unwrap())
        .unwrap();
    (store, paths)
}

fn install_fixture(fixture: &RepoFixture) -> TestTransportGuard {
    install_test_transport(fixture.transport.clone());
    network::install_test_artifact_transport(fixture.transport.clone());
    TestTransportGuard
}

fn cli_json() -> Cli {
    Cli {
        home: PathBuf::from(".astrid-station"),
        config: None,
        state: None,
        json: true,
        command: Command::Source {
            command: crate::SourceCommand::List,
        },
    }
}

fn coordinate() -> Coordinate {
    "@official/demo-capsule".parse().unwrap()
}

fn assert_events_missing(error: CliError) {
    match error {
        CliError::Client(astrid_station_client::Error::EventReplay(v2::Error::EventsMissing)) => {}
        other => panic!("expected EventsMissing, got {other}"),
    }
}

fn assert_invariant(error: CliError, needle: Option<&str>) {
    match error {
        CliError::Client(astrid_station_client::Error::EventReplay(v2::Error::Invariant {
            detail,
        })) => {
            if let Some(needle) = needle {
                assert!(detail.contains(needle), "{detail}");
            }
        }
        other => panic!("expected invariant fail-closed, got {other}"),
    }
}

async fn resolve_star(
    store: &SourceStore,
    paths: &StationPaths,
    lock: Option<&LockRecordV2>,
) -> Result<network::Resolution, CliError> {
    network::resolve(
        store,
        paths,
        "astrid",
        &coordinate(),
        &semver::VersionReq::STAR,
        false,
        lock,
    )
    .await
}

#[tokio::test]
async fn ordinary_resolve_fails_closed_without_authenticated_events() {
    let home = tempdir().unwrap();
    let fixture = shard_only_repo();
    let _guard = install_fixture(&fixture);
    let (store, paths) = configured_store(home.path(), &fixture);
    assert_events_missing(resolve_star(&store, &paths, None).await.unwrap_err());
}

#[tokio::test]
async fn exact_resolve_fails_closed_without_authenticated_events() {
    let home = tempdir().unwrap();
    let fixture = shard_only_repo();
    let _guard = install_fixture(&fixture);
    let (store, paths) = configured_store(home.path(), &fixture);
    let version = fixture.record.key().version;
    assert_events_missing(
        network::resolve_exact(&store, &paths, "astrid", &coordinate(), &version, None)
            .await
            .unwrap_err(),
    );
}

#[tokio::test]
async fn lock_resolve_fails_closed_without_authenticated_events() {
    let home = tempdir().unwrap();
    let fixture = shard_only_repo();
    let _guard = install_fixture(&fixture);
    let (store, paths) = configured_store(home.path(), &fixture);
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        astrid_station_tuf::root_fingerprint_from_bytes(&fixture.root_bytes).unwrap(),
    );
    let lock = LockRecordV2::from_publication(&identity, &fixture.record).unwrap();
    assert_events_missing(resolve_star(&store, &paths, Some(&lock)).await.unwrap_err());
}

#[tokio::test]
async fn offline_resolve_fails_closed_without_cached_event_chain() {
    let home = tempdir().unwrap();
    let fixture = shard_only_repo();
    let (store, paths) = configured_store(home.path(), &fixture);
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        astrid_station_tuf::root_fingerprint_from_bytes(&fixture.root_bytes).unwrap(),
    );
    let lock = LockRecordV2::from_publication(&identity, &fixture.record).unwrap();
    let error = network::resolve_offline(
        &store,
        &paths,
        "astrid",
        &coordinate(),
        &semver::VersionReq::STAR,
        &lock,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        CliError::Client(astrid_station_client::Error::CacheMiss { .. })
    ));
}

#[tokio::test]
async fn fetch_fails_closed_without_authenticated_events() {
    let home = tempdir().unwrap();
    let fixture = shard_only_repo();
    let _guard = install_fixture(&fixture);
    let (store, paths) = configured_store(home.path(), &fixture);
    let output = home.path().join("out.capsule");
    let error = run_fetch(
        &cli_json(),
        &store,
        &paths,
        FetchArgs {
            source_id: "astrid".to_owned(),
            coordinate: "@official/demo-capsule".to_owned(),
            requirement: "*".to_owned(),
            version: None,
            prerelease: false,
            lock: None,
            output,
            write_lock: None,
        },
    )
    .await
    .unwrap_err();
    assert_events_missing(error);
}

#[tokio::test]
async fn install_fails_closed_without_authenticated_events() {
    let home = tempdir().unwrap();
    let fixture = shard_only_repo();
    let _guard = install_fixture(&fixture);
    let (store, paths) = configured_store(home.path(), &fixture);
    let error = run_install(
        &cli_json(),
        &store,
        &paths,
        InstallArgs {
            source_id: "astrid".to_owned(),
            coordinate: "@official/demo-capsule".to_owned(),
            requirement: "*".to_owned(),
            version: None,
            prerelease: false,
            lock: None,
            astrid_bin: PathBuf::from("astrid"),
            approve_untrusted: false,
        },
    )
    .await
    .unwrap_err();
    assert_events_missing(error);
}

#[test]
fn v1_record_fails_closed_for_fetch_and_install() {
    let v1 = include_str!("../../station-protocol/tests/fixtures/valid-publication.json");
    assert!(serde_json::from_str::<PublicationRecordV2>(v1).is_err());
}

#[tokio::test]
async fn resolve_fails_closed_on_shard_index_disagreement() {
    let home = tempdir().unwrap();
    let fixture = event_repo(true, false);
    let _guard = install_fixture(&fixture);
    let (store, paths) = configured_store(home.path(), &fixture);
    assert_invariant(resolve_star(&store, &paths, None).await.unwrap_err(), None);
}

#[tokio::test]
async fn resolve_fails_closed_on_event_gap() {
    let home = tempdir().unwrap();
    let fixture = event_repo(false, true);
    let _guard = install_fixture(&fixture);
    let (store, paths) = configured_store(home.path(), &fixture);
    assert_invariant(
        resolve_star(&store, &paths, None).await.unwrap_err(),
        Some("gap or reorder"),
    );
}

#[cfg(test)]
#[path = "record_v2_tests.rs"]
mod record_v2_tests;
