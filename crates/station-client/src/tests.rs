use super::*;
use astrid_station_protocol::StationIdentity;
use astrid_station_protocol::{
    ActorId, BuildProvenance, CapabilityClaims, DependencyClaims, DigestAlgorithm,
    EmbeddedPackageIdentity, GitObjectId, MirrorUrl, PublicationRecord, PublisherIdentity,
    RuntimeRequirements, SourceProvenance, StationId,
};
use astrid_station_tuf::{
    MemoryTransport, TrustConfig, root_fingerprint_from_bytes, sparse_object_path,
};
use ed25519_dalek::{Signer, SigningKey};
use olpc_cjson::CanonicalFormatter;
use semver::VersionReq;
use serde_json::{Value, json};
use sha2::Digest as Sha2Digest;
use std::collections::BTreeMap;
use std::path::Path;
use tempfile::tempdir;
use url::Url;

const EXPIRES: &str = "2999-01-01T00:00:00Z";

fn digest(seed: u8) -> Digest {
    Digest::from_bytes(DigestAlgorithm::Blake3, [seed; 32]).unwrap()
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
    hex::encode(sha2::Sha256::digest(canonical(&key_object(key))))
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

fn root_version(key: &SigningKey, version: u64) -> Vec<u8> {
    let id = key_id(key);
    signed(
        &json!({
            "_type": "root",
            "spec_version": "1.0.0",
            "consistent_snapshot": true,
            "version": version,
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

fn root(key: &SigningKey) -> Vec<u8> {
    root_version(key, 1)
}

fn record(station_id: &str, version: &str) -> PublicationRecord {
    let station_id: StationId = station_id.parse().unwrap();
    let coordinate: Coordinate = "@official/demo-capsule".parse().unwrap();
    let version: CanonicalSemVer = version.parse().unwrap();
    let capabilities = CapabilityClaims::new_with_digests(
        vec!["ipc.publish:reply".to_owned()],
        digest(5),
        digest(6),
    )
    .unwrap();
    let dependencies = DependencyClaims::new_with_digest(Vec::new(), digest(7)).unwrap();
    let package_identity =
        EmbeddedPackageIdentity::new(coordinate.clone(), version.clone(), digest(8));
    PublicationRecord::builder(station_id, coordinate, version)
        .artifact_locations(
            42,
            "application/vnd.astrid.capsule",
            vec![MirrorUrl::new("https://example.com/capsule").unwrap()],
            digest(1),
        )
        .unwrap()
        .publisher(PublisherIdentity::new(
            ActorId::new("publisher:test").unwrap(),
            digest(2),
        ))
        .source(
            SourceProvenance::new(
                MirrorUrl::new("https://example.com/source").unwrap(),
                1,
                2,
                GitObjectId::new("a".repeat(40)).unwrap(),
                GitObjectId::new("b".repeat(40)).unwrap(),
                "v1.0.0",
                None,
                digest(3),
            )
            .unwrap(),
        )
        .runtime(
            RuntimeRequirements::new_with_digest("astrid", "wasm32-unknown-unknown", digest(4))
                .unwrap(),
        )
        .package(package_identity)
        .manifest_digest(digest(10))
        .component_digest(digest(11))
        .wit_digest(digest(12))
        .capabilities(capabilities)
        .dependencies(dependencies)
        .provenance(
            BuildProvenance::new(
                "https://slsa.dev/provenance/v1",
                digest(13),
                MirrorUrl::new("https://example.com/builder").unwrap(),
                "attestation:test",
            )
            .unwrap(),
        )
        .seal()
        .unwrap()
}

#[derive(Debug)]
struct Fixture {
    identity: StationIdentity,
    record: PublicationRecord,
    transport: MemoryTransport,
    base: Url,
}

#[allow(
    clippy::too_many_lines,
    reason = "Fixture builds a complete signed repository generation"
)]
fn fixture(status: &str, record_station_id: &str) -> Fixture {
    let key = SigningKey::from_bytes(&[17; 32]);
    let root_bytes = root(&key);
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        root_fingerprint_from_bytes(&root_bytes).unwrap(),
    );
    let record = record(record_station_id, "1.0.0");
    let object_bytes = serde_json::to_vec(&record).unwrap();
    let release_digest = record.publication_digest().to_string();
    let object_path = sparse_object_path(
        release_digest.split_once(':').unwrap().0,
        release_digest.split_once(':').unwrap().1,
    )
    .unwrap();
    let identity_string = format!("{}@{}", record.coordinate(), record.version());
    let shard = blake3::hash(identity_string.as_bytes()).as_bytes()[0];
    let entry = json!({
        "identity": identity_string,
        "namespace": record.coordinate().namespace.as_str(),
        "name": record.coordinate().name.as_str(),
        "version": record.version().to_string(),
        "release_digest": release_digest,
        "object": format!("v1/{object_path}"),
        "status": status,
        "authoritative": true,
        "artifact_locations": record.artifact().locations()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    });
    let base = Url::parse("memory://station/v1/").unwrap();
    let transport = MemoryTransport::new();
    let mut target_bytes = BTreeMap::<String, Vec<u8>>::new();
    for shard_number in 0..IDENTITY_SHARD_COUNT {
        let entries = if shard_number == usize::from(shard) {
            vec![entry.clone()]
        } else {
            Vec::new()
        };
        target_bytes.insert(
            format!("shards/{shard_number:02x}.json"),
            canonical(&json!({
                "schema": IDENTITY_SHARD_SCHEMA,
                "shard": format!("{shard_number:02x}"),
                "entries": entries
            })),
        );
    }
    target_bytes.insert(object_path.clone(), object_bytes);
    let mut target_meta = serde_json::Map::new();
    for (path, bytes) in &target_bytes {
        let sha = hex::encode(sha2::Sha256::digest(bytes));
        target_meta.insert(
            path.clone(),
            json!({
                "length": bytes.len(),
                "hashes": { "sha256": sha }
            }),
        );
        let url = base.join(&format!("{sha}.{path}")).unwrap();
        transport.insert(&url, bytes.clone());
    }
    let targets = signed(
        &json!({
            "_type": "targets",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "targets": target_meta
        }),
        &key,
    );
    let targets_sha = hex::encode(sha2::Sha256::digest(&targets));
    let snapshot = signed(
        &json!({
            "_type": "snapshot",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "meta": {
                "targets.json": {
                    "version": 1,
                    "length": targets.len(),
                    "hashes": { "sha256": targets_sha }
                }
            }
        }),
        &key,
    );
    let snapshot_sha = hex::encode(sha2::Sha256::digest(&snapshot));
    let timestamp = signed(
        &json!({
            "_type": "timestamp",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "meta": {
                "snapshot.json": {
                    "version": 1,
                    "length": snapshot.len(),
                    "hashes": { "sha256": snapshot_sha }
                }
            }
        }),
        &key,
    );
    transport
        .insert_path(&base, "timestamp.json", timestamp)
        .unwrap();
    transport
        .insert_path(&base, "1.snapshot.json", snapshot)
        .unwrap();
    transport
        .insert_path(&base, "1.targets.json", targets)
        .unwrap();
    Fixture {
        identity,
        record,
        transport,
        base,
    }
}

fn client_config(fixture: &Fixture, dir: &Path) -> ClientConfig {
    let trust = TrustConfig::new(
        fixture.identity.clone(),
        root(&SigningKey::from_bytes(&[17; 32])),
        fixture.base.clone(),
        fixture.base.clone(),
        dir.join("state.json"),
        dir.join("datastore"),
    )
    .unwrap();
    ClientConfig::new(trust, dir.join("cache"))
}

#[test]
fn shard_parser_rejects_object_mismatch() {
    let fixture = fixture("active", "astrid");
    let shard = blake3::hash(
        format!(
            "{}@{}",
            fixture.record.coordinate(),
            fixture.record.version()
        )
        .as_bytes(),
    )
    .as_bytes()[0];
    let bytes = canonical(&json!({
        "schema": IDENTITY_SHARD_SCHEMA,
        "shard": format!("{shard:02x}"),
        "entries": [{
            "identity": format!("{}@{}", fixture.record.coordinate(), fixture.record.version()),
            "namespace": fixture.record.coordinate().namespace.as_str(),
            "name": fixture.record.coordinate().name.as_str(),
            "version": fixture.record.version().to_string(),
            "release_digest": fixture.record.publication_digest().to_string(),
            "object": "v1/objects/blake3/00/00.json",
            "status": "active",
            "authoritative": true,
            "artifact_locations": fixture.record.artifact().locations()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        }]
    }));
    assert!(matches!(
        IdentityShard::parse(&bytes, 1024 * 1024),
        Err(Error::ObjectPathMismatch { .. })
    ));
}

#[tokio::test]
async fn ordinary_resolve_rejects_repository_without_authenticated_events() {
    let dir = tempdir().unwrap();
    let fixture = fixture("active", "astrid");
    let client = StationClient::new(client_config(&fixture, dir.path()));
    let coordinate: Coordinate = "@official/demo-capsule".parse().unwrap();
    let result = client
        .resolve(
            fixture.transport.clone(),
            &coordinate,
            &VersionReq::parse("^1").unwrap(),
        )
        .await;
    assert!(matches!(
        result,
        Err(Error::EventReplay(v2::Error::EventsMissing))
    ));
}

#[tokio::test]
async fn ordinary_resolve_does_not_fallback_to_legacy_shard_authority() {
    let dir = tempdir().unwrap();
    let fixture = fixture("active", "aos");
    let client = StationClient::new(client_config(&fixture, dir.path()));
    let coordinate: Coordinate = "@official/demo-capsule".parse().unwrap();
    assert!(matches!(
        client
            .resolve(
                fixture.transport,
                &coordinate,
                &VersionReq::parse("*").unwrap()
            )
            .await,
        Err(Error::EventReplay(v2::Error::EventsMissing))
    ));
}

#[tokio::test]
async fn exact_resolve_rejects_repository_without_authenticated_events() {
    let dir = tempdir().unwrap();
    let fixture = fixture("active", "astrid");
    let client = StationClient::new(client_config(&fixture, dir.path()));
    let coordinate: Coordinate = "@official/demo-capsule".parse().unwrap();
    let version: CanonicalSemVer = "1.0.0".parse().unwrap();
    let result = client
        .resolve_exact(fixture.transport, &coordinate, &version)
        .await;
    assert!(matches!(
        result,
        Err(Error::EventReplay(v2::Error::EventsMissing))
    ));
}

#[tokio::test]
async fn prerelease_resolve_rejects_repository_without_authenticated_events() {
    let dir = tempdir().unwrap();
    let fixture = fixture("active", "astrid");
    let client = StationClient::new(client_config(&fixture, dir.path()));
    let coordinate: Coordinate = "@official/demo-capsule".parse().unwrap();
    let result = client
        .resolve_prerelease(fixture.transport, &coordinate, &VersionReq::STAR)
        .await;
    assert!(matches!(
        result,
        Err(Error::EventReplay(v2::Error::EventsMissing))
    ));
}

#[test]
fn shard_parser_rejects_duplicate_mirror_locations() {
    let fixture = fixture("active", "astrid");
    let identity = format!(
        "{}@{}",
        fixture.record.coordinate(),
        fixture.record.version()
    );
    let shard = shard_for_identity(&identity);
    let location = fixture.record.artifact().locator().to_string();
    let bytes = canonical(&json!({
        "schema": IDENTITY_SHARD_SCHEMA,
        "shard": format!("{shard:02x}"),
        "entries": [{
            "identity": identity,
            "namespace": fixture.record.coordinate().namespace.as_str(),
            "name": fixture.record.coordinate().name.as_str(),
            "version": fixture.record.version().to_string(),
            "release_digest": fixture.record.publication_digest().to_string(),
            "object": format!(
                "records/{}/{}/{}.json",
                fixture.record.coordinate().namespace,
                fixture.record.coordinate().name,
                fixture.record.version()
            ),
            "status": "active",
            "authoritative": true,
            "artifact_locations": [location, location]
        }]
    }));
    assert!(matches!(
        IdentityShard::parse(&bytes, 1024 * 1024),
        Err(Error::ShardInvalid { .. })
    ));
}
