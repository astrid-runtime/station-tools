use super::*;
use crate::{ClientConfig, Error as ClientError, IDENTITY_SHARD_SCHEMA, StationClient};
use astrid_station_protocol::{
    ActorId, AuthorizedKey, BuildProvenance, CanonicalSemVer, CapabilityProjectionV2,
    CapsuleArtifactV2, CapsuleTransportDigests, ComponentClaimsV2, Coordinate, CuratorPolicy,
    DependencyClaims, DetachedAuthorization, Digest, DigestAlgorithm, EmbeddedPackageIdentity,
    EventBodyV2, EventEnvelopeV2, GitObjectId, IpcProjectionV2, KeyDescriptor, MirrorUrl,
    Namespace, NamespaceClaimV2, PackageClaimsV2, PublicationRecordV2, PublicationRecordV2Input,
    PublisherIdentity, ReviewDecision, ReviewReceipt, RuntimeRequirements, SourceProvenance,
    StationId, StationIdentity,
};
use astrid_station_tuf::{MemoryTransport, TrustConfig, root_fingerprint_from_bytes};
use ed25519_dalek::{Signer, SigningKey};
use olpc_cjson::CanonicalFormatter;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::Path;
use tempfile::tempdir;
use url::Url;

const EXPIRES: &str = "2999-01-01T00:00:00Z";

#[derive(Debug)]
struct Fixture {
    identity: StationIdentity,
    root_bytes: Vec<u8>,
    base: Url,
    transport: MemoryTransport,
    target_set_bytes: u64,
    shard_bytes: u64,
    admitted_records: usize,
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

fn root(key: &SigningKey) -> Vec<u8> {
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

fn signed_namespace_event(
    station: &StationIdentity,
    owner: &SigningKey,
    reviewer: &SigningKey,
    policy: &CuratorPolicy,
    body: EventBodyV2,
    decision: ReviewDecision,
    receipt_body: &EventBodyV2,
) -> (EventEnvelopeV2, ReviewReceipt, String) {
    let owner_key = AuthorizedKey::new(
        ActorId::new("alice").unwrap(),
        KeyDescriptor::ed25519(owner.verifying_key().to_bytes()),
    );
    let reviewer_key = AuthorizedKey::new(
        ActorId::new("reviewer").unwrap(),
        KeyDescriptor::ed25519(reviewer.verifying_key().to_bytes()),
    );
    let receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        reviewer_key.actor().clone(),
        decision,
        1,
        receipt_body,
    );
    let receipt_digest = receipt.digest_for(receipt_body).unwrap();
    let curator_auth =
        DetachedAuthorization::CuratorReview(astrid_station_protocol::CuratorReview::new(
            reviewer_key.actor().clone(),
            reviewer_key.key_id(),
            receipt_digest.clone(),
            policy.digest(),
            [0; 64],
        ));
    let owner_auth = DetachedAuthorization::ActorSignature(
        astrid_station_protocol::ActorSignature::new(
            owner_key.actor().clone(),
            astrid_station_protocol::AuthorizationRole::Owner,
            owner_key.key_id(),
            [0; 64],
        )
        .unwrap(),
    );
    let unsigned = EventEnvelopeV2::new(
        station.clone(),
        1,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        None,
        body.clone(),
        vec![owner_auth.clone(), curator_auth.clone()],
    )
    .unwrap();
    let owner_signature = owner
        .sign(
            unsigned
                .authorization_statement(&owner_auth)
                .digest()
                .as_bytes(),
        )
        .to_bytes();
    let reviewer_signature = reviewer
        .sign(
            unsigned
                .authorization_statement(&curator_auth)
                .digest()
                .as_bytes(),
        )
        .to_bytes();
    let authorizations = vec![
        DetachedAuthorization::ActorSignature(
            astrid_station_protocol::ActorSignature::new(
                owner_key.actor().clone(),
                astrid_station_protocol::AuthorizationRole::Owner,
                owner_key.key_id(),
                owner_signature,
            )
            .unwrap(),
        ),
        DetachedAuthorization::CuratorReview(astrid_station_protocol::CuratorReview::new(
            reviewer_key.actor().clone(),
            reviewer_key.key_id(),
            receipt_digest.clone(),
            policy.digest(),
            reviewer_signature,
        )),
    ];
    let envelope = EventEnvelopeV2::new(
        station.clone(),
        1,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        None,
        body,
        authorizations,
    )
    .unwrap();
    (envelope, receipt, receipt_digest.to_string())
}

fn publication_record_for(
    station: &StationIdentity,
    owner: &SigningKey,
    index: usize,
) -> PublicationRecordV2 {
    let coordinate: Coordinate = format!("@demo/pkg{index}").parse().unwrap();
    let version: CanonicalSemVer = format!("1.0.{}", index + 1).parse().unwrap();
    let transport = CapsuleTransportDigests::new(
        Digest::from_bytes(DigestAlgorithm::Sha256, [index as u8 + 1; 32]).unwrap(),
        Digest::blake3(format!("capsule-{index}").as_bytes()),
    )
    .unwrap();
    let artifact = CapsuleArtifactV2::new(
        42,
        "application/vnd.astrid.capsule",
        vec![
            MirrorUrl::new(format!(
                "https://example.com/capsules/pkg{index}-{}.capsule",
                version
            ))
            .unwrap(),
        ],
        transport,
    )
    .unwrap();
    let wit = astrid_station_protocol::WitFileClaims::new(BTreeMap::new()).unwrap();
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
            Digest::blake3(format!("embedded-{index}").as_bytes()),
        ),
        manifest_digest: Digest::blake3(format!("manifest-{index}").as_bytes()),
        capsule_content_digest: Digest::blake3(format!("content-{index}").as_bytes()),
        components: ComponentClaimsV2::new(
            1,
            Digest::blake3(format!("component-{index}").as_bytes()),
        )
        .unwrap(),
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
        schema: astrid_station_protocol::PUBLICATION_SCHEMA_V2.to_owned(),
        station_id: station.station_id.clone(),
        coordinate: coordinate.clone(),
        version: version.clone(),
        artifact,
        metadata: BTreeMap::new(),
        publisher: PublisherIdentity::new(
            ActorId::new("alice").unwrap(),
            AuthorizedKey::new(
                ActorId::new("alice").unwrap(),
                KeyDescriptor::ed25519(owner.verifying_key().to_bytes()),
            )
            .key_id(),
        ),
        source: SourceProvenance::new(
            MirrorUrl::new("https://example.com/demo".to_owned()).unwrap(),
            1,
            2,
            GitObjectId::new(format!("{:040x}", index + 1)).unwrap(),
            GitObjectId::new(format!("{:040x}", index + 100)).unwrap(),
            format!("v1.0.{}", index + 1),
            Some("capsule".to_owned()),
            Digest::blake3(format!("source-{index}").as_bytes()),
        )
        .unwrap(),
        package,
        provenance: BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            Digest::blake3(format!("provenance-{index}").as_bytes()),
            MirrorUrl::new("https://example.com/builder".to_owned()).unwrap(),
            format!("attestation:pkg{index}"),
        )
        .unwrap(),
        embedded_provenance: None,
    })
    .unwrap()
}

fn signed_admit_event(
    station: &StationIdentity,
    owner: &SigningKey,
    reviewer: &SigningKey,
    policy: &CuratorPolicy,
    record: &PublicationRecordV2,
    sequence: u64,
    prior: Option<Digest>,
) -> (EventEnvelopeV2, ReviewReceipt) {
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
        publication_digest: record.publication_digest().clone(),
    };
    let receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        reviewer_key.actor().clone(),
        ReviewDecision::Admit,
        sequence,
        &body,
    );
    let receipt_digest = receipt.digest_for(&body).unwrap();
    let owner_auth = DetachedAuthorization::ActorSignature(
        astrid_station_protocol::ActorSignature::new(
            owner_key.actor().clone(),
            astrid_station_protocol::AuthorizationRole::Owner,
            owner_key.key_id(),
            [0; 64],
        )
        .unwrap(),
    );
    let curator_auth =
        DetachedAuthorization::CuratorReview(astrid_station_protocol::CuratorReview::new(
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
        prior,
        body.clone(),
        vec![owner_auth.clone(), curator_auth.clone()],
    )
    .unwrap();
    let owner_signature = owner
        .sign(
            unsigned
                .authorization_statement(&owner_auth)
                .digest()
                .as_bytes(),
        )
        .to_bytes();
    let reviewer_signature = reviewer
        .sign(
            unsigned
                .authorization_statement(&curator_auth)
                .digest()
                .as_bytes(),
        )
        .to_bytes();
    let authorizations = vec![
        DetachedAuthorization::ActorSignature(
            astrid_station_protocol::ActorSignature::new(
                owner_key.actor().clone(),
                astrid_station_protocol::AuthorizationRole::Owner,
                owner_key.key_id(),
                owner_signature,
            )
            .unwrap(),
        ),
        DetachedAuthorization::CuratorReview(astrid_station_protocol::CuratorReview::new(
            reviewer_key.actor().clone(),
            reviewer_key.key_id(),
            receipt_digest,
            policy.digest(),
            reviewer_signature,
        )),
    ];
    let envelope = EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").unwrap(),
        unsigned.prior_event_digest().cloned(),
        body,
        authorizations,
    )
    .unwrap();
    (envelope, receipt)
}

#[derive(Clone, Copy)]
enum PolicyPath {
    Canonical,
    AlgorithmPrefixed,
}

fn fixture(
    include_policy: bool,
    include_receipt: bool,
    decision: ReviewDecision,
    mismatched_receipt: bool,
    wrong_shard_number: bool,
    gap_events: bool,
) -> Fixture {
    fixture_with(
        include_policy,
        include_receipt,
        decision,
        mismatched_receipt,
        wrong_shard_number,
        gap_events,
        PolicyPath::Canonical,
    )
}

fn fixture_with(
    include_policy: bool,
    include_receipt: bool,
    decision: ReviewDecision,
    mismatched_receipt: bool,
    wrong_shard_number: bool,
    gap_events: bool,
    policy_path: PolicyPath,
) -> Fixture {
    let tuf_key = SigningKey::from_bytes(&[17; 32]);
    let owner = SigningKey::from_bytes(&[21; 32]);
    let reviewer = SigningKey::from_bytes(&[22; 32]);
    let root_bytes = root(&tuf_key);
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        root_fingerprint_from_bytes(&root_bytes).unwrap(),
    );
    let owner_key = AuthorizedKey::new(
        ActorId::new("alice").unwrap(),
        KeyDescriptor::ed25519(owner.verifying_key().to_bytes()),
    );
    let reviewer_key = AuthorizedKey::new(
        ActorId::new("reviewer").unwrap(),
        KeyDescriptor::ed25519(reviewer.verifying_key().to_bytes()),
    );
    let owner_policy = astrid_station_protocol::KeyPolicy::from_u64(vec![owner_key], 1).unwrap();
    let policy = CuratorPolicy::new(vec![reviewer_key], NonZeroU64::new(1).unwrap()).unwrap();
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
    let receipt_body = if mismatched_receipt {
        EventBodyV2::NamespaceClaim(
            NamespaceClaimV2::new(
                Namespace::new("other").unwrap(),
                ActorId::new("alice").unwrap(),
                astrid_station_protocol::KeyPolicy::from_u64(
                    vec![AuthorizedKey::new(
                        ActorId::new("alice").unwrap(),
                        KeyDescriptor::ed25519(owner.verifying_key().to_bytes()),
                    )],
                    1,
                )
                .unwrap(),
                "reviewer@example.com",
                MirrorUrl::new("https://example.com/other").unwrap(),
                1,
                2,
                "MIT",
                None,
            )
            .unwrap(),
        )
    } else {
        body.clone()
    };
    let (envelope, receipt, receipt_digest) = signed_namespace_event(
        &identity,
        &owner,
        &reviewer,
        &policy,
        body,
        decision,
        &receipt_body,
    );
    let event_path = format!(
        "events/{:020}-{}.json",
        envelope.sequence(),
        envelope.event_digest().hex()
    );
    let policy_path = match policy_path {
        PolicyPath::Canonical => {
            format!(
                "{CURATOR_POLICY_TARGET_PREFIX}{}.json",
                policy.digest().hex()
            )
        }
        PolicyPath::AlgorithmPrefixed => {
            format!("{CURATOR_POLICY_TARGET_PREFIX}{}.json", policy.digest())
        }
    };
    let receipt_digest_value: Digest = receipt_digest.parse().unwrap();
    let receipt_path = format!(
        "{REVIEW_RECEIPT_TARGET_PREFIX}{}.json",
        receipt_digest_value.hex()
    );
    let base = Url::parse("memory://station/v1/").unwrap();
    let transport = MemoryTransport::new();
    let mut target_bytes = BTreeMap::<String, Vec<u8>>::new();
    for shard_number in 0..crate::IDENTITY_SHARD_COUNT {
        let declared = if wrong_shard_number && shard_number == 0 {
            "01".to_owned()
        } else {
            format!("{shard_number:02x}")
        };
        target_bytes.insert(
            format!("shards/{shard_number:02x}.json"),
            canonical(&json!({
                "schema": IDENTITY_SHARD_SCHEMA,
                "shard": declared,
                "entries": []
            })),
        );
    }
    let event_bytes = serde_json::to_vec(&envelope).unwrap();
    target_bytes.insert(event_path, event_bytes.clone());
    if gap_events {
        target_bytes.insert(
            format!(
                "events/00000000000000000003-{}.json",
                envelope.event_digest().hex()
            ),
            event_bytes,
        );
    }
    if include_policy {
        target_bytes.insert(policy_path, serde_json::to_vec(&policy).unwrap());
    }
    if include_receipt {
        target_bytes.insert(receipt_path, serde_json::to_vec(&receipt).unwrap());
    }
    let mut target_meta = serde_json::Map::new();
    for (path, bytes) in &target_bytes {
        let sha = hex::encode(Sha256::digest(bytes));
        target_meta.insert(
            path.clone(),
            json!({ "length": bytes.len(), "hashes": { "sha256": sha } }),
        );
        transport
            .insert_path(&base, &format!("{sha}.{path}"), bytes.clone())
            .unwrap();
    }
    let targets = signed(
        &json!({
            "_type": "targets",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "targets": target_meta
        }),
        &tuf_key,
    );
    let targets_sha = hex::encode(Sha256::digest(&targets));
    let snapshot = signed(
        &json!({
            "_type": "snapshot",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "meta": { "targets.json": {
                "version": 1, "length": targets.len(), "hashes": { "sha256": targets_sha }
            }}
        }),
        &tuf_key,
    );
    let snapshot_sha = hex::encode(Sha256::digest(&snapshot));
    let timestamp = signed(
        &json!({
            "_type": "timestamp",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "meta": { "snapshot.json": {
                "version": 1, "length": snapshot.len(), "hashes": { "sha256": snapshot_sha }
            }}
        }),
        &tuf_key,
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
    let target_set_bytes = target_bytes
        .values()
        .try_fold(0_u64, |total, bytes| total.checked_add(bytes.len() as u64))
        .expect("fixture target bytes fit in u64");
    let shard_bytes = target_bytes
        .iter()
        .filter(|(path, _)| path.starts_with("shards/"))
        .try_fold(0_u64, |total, (_, bytes)| {
            total.checked_add(bytes.len() as u64)
        })
        .expect("fixture shard bytes fit in u64");
    Fixture {
        identity,
        root_bytes,
        base,
        transport,
        target_set_bytes,
        shard_bytes,
        admitted_records: 0,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Fixture builds several individually valid records and signed admission events"
)]
fn admitted_fixture(record_count: usize) -> Fixture {
    assert!(
        record_count >= 2,
        "aggregate regression needs multiple records"
    );
    let tuf_key = SigningKey::from_bytes(&[17; 32]);
    let owner = SigningKey::from_bytes(&[21; 32]);
    let reviewer = SigningKey::from_bytes(&[22; 32]);
    let root_bytes = root(&tuf_key);
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        root_fingerprint_from_bytes(&root_bytes).unwrap(),
    );
    let owner_key = AuthorizedKey::new(
        ActorId::new("alice").unwrap(),
        KeyDescriptor::ed25519(owner.verifying_key().to_bytes()),
    );
    let reviewer_key = AuthorizedKey::new(
        ActorId::new("reviewer").unwrap(),
        KeyDescriptor::ed25519(reviewer.verifying_key().to_bytes()),
    );
    let owner_policy = astrid_station_protocol::KeyPolicy::from_u64(vec![owner_key], 1).unwrap();
    let policy = CuratorPolicy::new(vec![reviewer_key], NonZeroU64::new(1).unwrap()).unwrap();
    let claim = EventBodyV2::NamespaceClaim(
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
    let (claim_envelope, claim_receipt, claim_receipt_digest) = signed_namespace_event(
        &identity,
        &owner,
        &reviewer,
        &policy,
        claim,
        ReviewDecision::Admit,
        &EventBodyV2::NamespaceClaim(
            NamespaceClaimV2::new(
                Namespace::new("demo").unwrap(),
                ActorId::new("alice").unwrap(),
                astrid_station_protocol::KeyPolicy::from_u64(
                    vec![AuthorizedKey::new(
                        ActorId::new("alice").unwrap(),
                        KeyDescriptor::ed25519(owner.verifying_key().to_bytes()),
                    )],
                    1,
                )
                .unwrap(),
                "reviewer@example.com",
                MirrorUrl::new("https://example.com/demo").unwrap(),
                1,
                2,
                "MIT",
                None,
            )
            .unwrap(),
        ),
    );
    let mut envelopes = vec![claim_envelope];
    let mut receipts = vec![(claim_receipt_digest, claim_receipt)];
    let mut records = Vec::with_capacity(record_count);
    let mut previous = envelopes[0].event_digest().clone();
    for index in 0..record_count {
        let record = publication_record_for(&identity, &owner, index);
        let (envelope, receipt) = signed_admit_event(
            &identity,
            &owner,
            &reviewer,
            &policy,
            &record,
            index as u64 + 2,
            Some(previous),
        );
        previous = envelope.event_digest().clone();
        let receipt_digest = receipt
            .digest_for(envelope.body())
            .expect("admission receipt digest");
        receipts.push((receipt_digest.to_string(), receipt));
        envelopes.push(envelope);
        records.push(record);
    }

    let base = Url::parse("memory://station/v1/").unwrap();
    let transport = MemoryTransport::new();
    let mut shard_entries = BTreeMap::<usize, Vec<Value>>::new();
    for shard_number in 0..crate::IDENTITY_SHARD_COUNT {
        shard_entries.insert(shard_number, Vec::new());
    }
    for record in &records {
        let identity_string = format!("{}@{}", record.coordinate(), record.version());
        let shard = blake3::hash(identity_string.as_bytes()).as_bytes()[0] as usize;
        let object = format!(
            "records/{}/{}/{}.json",
            record.coordinate().namespace,
            record.coordinate().name,
            record.version()
        );
        shard_entries.get_mut(&shard).unwrap().push(json!({
            "identity": identity_string,
            "namespace": record.coordinate().namespace.as_str(),
            "name": record.coordinate().name.as_str(),
            "version": record.version().to_string(),
            "release_digest": record.publication_digest().to_string(),
            "object": object,
            "status": "active",
            "authoritative": true,
            "artifact_locations": record.artifact().locations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        }));
    }
    let mut target_bytes = BTreeMap::<String, Vec<u8>>::new();
    for shard_number in 0..crate::IDENTITY_SHARD_COUNT {
        target_bytes.insert(
            format!("shards/{shard_number:02x}.json"),
            canonical(&json!({
                "schema": IDENTITY_SHARD_SCHEMA,
                "shard": format!("{shard_number:02x}"),
                "entries": shard_entries.remove(&shard_number).unwrap()
            })),
        );
    }
    for envelope in &envelopes {
        target_bytes.insert(
            format!(
                "events/{:020}-{}.json",
                envelope.sequence(),
                envelope.event_digest().hex()
            ),
            serde_json::to_vec(envelope).unwrap(),
        );
    }
    let policy_path = format!(
        "{CURATOR_POLICY_TARGET_PREFIX}{}.json",
        policy.digest().hex()
    );
    target_bytes.insert(policy_path, serde_json::to_vec(&policy).unwrap());
    for (digest, receipt) in receipts {
        target_bytes.insert(
            format!("{REVIEW_RECEIPT_TARGET_PREFIX}{digest}.json"),
            serde_json::to_vec(&receipt).unwrap(),
        );
    }
    for record in &records {
        target_bytes.insert(
            format!(
                "records/{}/{}/{}.json",
                record.coordinate().namespace,
                record.coordinate().name,
                record.version()
            ),
            serde_json::to_vec(record).unwrap(),
        );
    }
    let mut target_meta = serde_json::Map::new();
    for (path, bytes) in &target_bytes {
        let sha = hex::encode(Sha256::digest(bytes));
        target_meta.insert(
            path.clone(),
            json!({ "length": bytes.len(), "hashes": { "sha256": sha } }),
        );
        transport
            .insert_path(&base, &format!("{sha}.{path}"), bytes.clone())
            .unwrap();
    }
    let targets = signed(
        &json!({
            "_type": "targets",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "targets": target_meta
        }),
        &tuf_key,
    );
    let targets_sha = hex::encode(Sha256::digest(&targets));
    let snapshot = signed(
        &json!({
            "_type": "snapshot",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "meta": { "targets.json": {
                "version": 1, "length": targets.len(), "hashes": { "sha256": targets_sha }
            }}
        }),
        &tuf_key,
    );
    let snapshot_sha = hex::encode(Sha256::digest(&snapshot));
    let timestamp = signed(
        &json!({
            "_type": "timestamp",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": EXPIRES,
            "meta": { "snapshot.json": {
                "version": 1, "length": snapshot.len(), "hashes": { "sha256": snapshot_sha }
            }}
        }),
        &tuf_key,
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
    let target_set_bytes = target_bytes
        .values()
        .try_fold(0_u64, |total, bytes| total.checked_add(bytes.len() as u64))
        .expect("admitted target bytes fit in u64");
    let shard_bytes = target_bytes
        .iter()
        .filter(|(path, _)| path.starts_with("shards/"))
        .try_fold(0_u64, |total, (_, bytes)| {
            total.checked_add(bytes.len() as u64)
        })
        .expect("admitted shard bytes fit in u64");
    Fixture {
        identity,
        root_bytes,
        base,
        transport,
        target_set_bytes,
        shard_bytes,
        admitted_records: records.len(),
    }
}

fn client_config(fixture: &Fixture, dir: &Path) -> ClientConfig {
    let trust = TrustConfig::new(
        fixture.identity.clone(),
        fixture.root_bytes.clone(),
        fixture.base.clone(),
        fixture.base.clone(),
        dir.join("state.json"),
        dir.join("datastore"),
    )
    .unwrap();
    ClientConfig::new(trust, dir.join("cache"))
}

async fn public_resolve_family_error(fixture: Fixture) -> Vec<ClientError> {
    let dir = tempdir().unwrap();
    let client = StationClient::new(client_config(&fixture, dir.path()));
    let coordinate: astrid_station_protocol::Coordinate = "@demo/none".parse().unwrap();
    let version: astrid_station_protocol::CanonicalSemVer = "1.0.0".parse().unwrap();
    let resolve = client
        .resolve(
            fixture.transport.clone(),
            &coordinate,
            &semver::VersionReq::STAR,
        )
        .await
        .expect_err("resolve must fail closed");
    let exact = client
        .resolve_exact(fixture.transport.clone(), &coordinate, &version)
        .await
        .expect_err("resolve_exact must fail closed");
    let prerelease = client
        .resolve_prerelease(fixture.transport, &coordinate, &semver::VersionReq::STAR)
        .await
        .expect_err("resolve_prerelease must fail closed");
    vec![resolve, exact, prerelease]
}

#[tokio::test]
async fn full_replay_reads_authenticated_event_targets_and_uses_ledger() {
    let fixture = fixture(true, true, ReviewDecision::Admit, false, false, false);
    let dir = tempdir().unwrap();
    let client = StationClient::new(client_config(&fixture, dir.path()));
    let replay = client.replay_events(fixture.transport).await.unwrap();
    assert_eq!(replay.envelopes().len(), 1);
    let namespace: Namespace = "demo".parse().unwrap();
    assert!(replay.ledger().namespace_state(&namespace).is_some());
}

#[tokio::test]
async fn missing_historical_curator_policy_fails_closed() {
    let fixture = fixture(false, true, ReviewDecision::Admit, false, false, false);
    let dir = tempdir().unwrap();
    let client = StationClient::new(client_config(&fixture, dir.path()));
    assert!(matches!(
        client.replay_events(fixture.transport).await,
        Err(ClientError::EventReplay(Error::CuratorPolicyMissing { .. }))
    ));
}

#[tokio::test]
async fn missing_review_receipt_fails_closed() {
    let fixture = fixture(true, false, ReviewDecision::Admit, false, false, false);
    let dir = tempdir().unwrap();
    let client = StationClient::new(client_config(&fixture, dir.path()));
    assert!(matches!(
        client.replay_events(fixture.transport).await,
        Err(ClientError::EventReplay(Error::ReviewReceiptMissing { .. }))
    ));
}

#[tokio::test]
async fn reject_review_receipt_never_authorizes() {
    let fixture = fixture(true, true, ReviewDecision::Reject, false, false, false);
    let dir = tempdir().unwrap();
    let client = StationClient::new(client_config(&fixture, dir.path()));
    assert!(matches!(
        client.replay_events(fixture.transport).await,
        Err(ClientError::EventReplay(Error::Protocol(_)))
    ));
}

#[tokio::test]
async fn mismatched_review_receipt_fails_closed() {
    let fixture = fixture(true, true, ReviewDecision::Admit, true, false, false);
    let dir = tempdir().unwrap();
    let client = StationClient::new(client_config(&fixture, dir.path()));
    assert!(matches!(
        client.replay_events(fixture.transport).await,
        Err(ClientError::EventReplay(
            Error::ReviewReceiptDigestMismatch { .. }
        ))
    ));
}

#[tokio::test]
async fn shard_index_mismatch_fails_closed() {
    let fixture = fixture(true, true, ReviewDecision::Admit, false, true, false);
    let dir = tempdir().unwrap();
    let client = StationClient::new(client_config(&fixture, dir.path()));
    assert!(matches!(
        client.replay_events(fixture.transport).await,
        Err(ClientError::EventReplay(Error::Invariant { .. }))
    ));
}

#[tokio::test]
async fn public_resolve_fails_closed_on_shard_disagreement() {
    let errors = public_resolve_family_error(fixture(
        true,
        true,
        ReviewDecision::Admit,
        false,
        true,
        false,
    ))
    .await;
    assert!(
        errors
            .iter()
            .all(|error| matches!(error, ClientError::EventReplay(Error::Invariant { .. })))
    );
}

#[tokio::test]
async fn public_resolve_fails_closed_on_missing_historical_curator_policy() {
    let errors = public_resolve_family_error(fixture(
        false,
        true,
        ReviewDecision::Admit,
        false,
        false,
        false,
    ))
    .await;
    assert!(errors.iter().all(|error| matches!(
        error,
        ClientError::EventReplay(Error::CuratorPolicyMissing { .. })
    )));
}

#[tokio::test]
async fn public_resolve_fails_closed_on_unauthorized_reject_receipt() {
    let errors = public_resolve_family_error(fixture(
        true,
        true,
        ReviewDecision::Reject,
        false,
        false,
        false,
    ))
    .await;
    assert!(
        errors
            .iter()
            .all(|error| matches!(error, ClientError::EventReplay(Error::Protocol(_))))
    );
}

#[tokio::test]
async fn public_resolve_fails_closed_on_event_gap() {
    let errors = public_resolve_family_error(fixture(
        true,
        true,
        ReviewDecision::Admit,
        false,
        false,
        true,
    ))
    .await;
    assert!(errors.iter().all(|error| matches!(
        error,
        ClientError::EventReplay(Error::Invariant { detail })
            if detail.contains("gap or reorder")
    )));
}

#[tokio::test]
async fn active_at_publication_does_not_create_synthetic_event() {
    let fixture = fixture(true, true, ReviewDecision::Admit, false, false, false);
    let dir = tempdir().unwrap();
    let client = StationClient::new(client_config(&fixture, dir.path()));
    let replay = client.replay_events(fixture.transport).await.unwrap();
    assert_eq!(replay.envelopes().len(), 1);
    assert!(
        replay
            .lifecycle(&astrid_station_protocol::PublicationKey::new(
                client.identity().station_id.clone(),
                "@demo/unused".parse().unwrap(),
                "1.0.0".parse().unwrap(),
            ))
            .is_none()
    );
}

#[tokio::test]
async fn curator_policy_algorithm_prefixed_path_rejected() {
    let fixture = fixture_with(
        true,
        true,
        ReviewDecision::Admit,
        false,
        false,
        false,
        PolicyPath::AlgorithmPrefixed,
    );
    let dir = tempdir().unwrap();
    let client = StationClient::new(client_config(&fixture, dir.path()));
    assert!(matches!(
        client.replay_events(fixture.transport).await,
        Err(ClientError::EventReplay(
            Error::CuratorPolicyAmbiguous { .. }
        ))
    ));
}

#[tokio::test]
async fn public_resolve_fails_closed_on_algorithm_prefixed_curator_policy_path() {
    let errors = public_resolve_family_error(fixture_with(
        true,
        true,
        ReviewDecision::Admit,
        false,
        false,
        false,
        PolicyPath::AlgorithmPrefixed,
    ))
    .await;
    assert!(errors.iter().all(|error| matches!(
        error,
        ClientError::EventReplay(Error::CuratorPolicyAmbiguous { .. })
    )));
}

#[tokio::test]
async fn public_resolve_rejects_authenticated_target_set_aggregate_limit() {
    let fixture = fixture(true, true, ReviewDecision::Admit, false, false, false);
    let dir = tempdir().unwrap();
    let limits = crate::ClientLimits {
        max_target_set_bytes: 128,
        ..Default::default()
    };
    let client = StationClient::new(client_config(&fixture, dir.path()).limits(limits));
    let coordinate: astrid_station_protocol::Coordinate = "@demo/none".parse().unwrap();
    let error = client
        .resolve(fixture.transport, &coordinate, &semver::VersionReq::STAR)
        .await
        .expect_err("target-set budget must fail before replay materializes targets");
    assert!(matches!(
        error,
        ClientError::EventReplay(Error::TargetSetTooLarge { .. })
    ));
    assert!(
        !dir.path().join("cache").exists(),
        "aggregate preflight must reject before cache materialization"
    );
}

#[tokio::test]
async fn cache_write_v2_rejects_target_set_aggregate_before_writes() {
    let fixture = fixture(true, true, ReviewDecision::Admit, false, false, false);
    let dir = tempdir().unwrap();
    let limits = crate::ClientLimits {
        max_target_set_bytes: 128,
        ..Default::default()
    };
    let config = client_config(&fixture, dir.path()).limits(limits);
    let verified = astrid_station_tuf::load(config.trust.clone(), fixture.transport)
        .await
        .unwrap();
    let cache = crate::cache::Cache::new(&config.cache_root, config.limits, config.trust.limits);
    let digest = Digest::blake3(b"aggregate cache regression");
    let error = cache
        .write_v2(&digest, b"{}", &verified)
        .await
        .expect_err("cache target-set aggregate must fail before writes");
    assert!(matches!(error, ClientError::TargetSetTooLarge { .. }));
    assert!(
        !config.cache_root.exists(),
        "aggregate preflight must leave no partially materialized cache"
    );
}

#[tokio::test]
async fn public_resolve_rejects_admitted_record_target_set_aggregate_limit() {
    let fixture = admitted_fixture(4);
    assert_eq!(fixture.admitted_records, 4);
    assert!(fixture.target_set_bytes > fixture.shard_bytes);
    let dir = tempdir().unwrap();
    // Leave room for every shard but charge the individually valid records,
    // admission events, policies, and receipts as one authenticated set.
    let limits = crate::ClientLimits {
        max_target_set_bytes: fixture.shard_bytes
            + (fixture.target_set_bytes - fixture.shard_bytes) / 2,
        ..Default::default()
    };
    assert!(limits.max_target_set_bytes < fixture.target_set_bytes);
    let client = StationClient::new(client_config(&fixture, dir.path()).limits(limits));
    let coordinate: astrid_station_protocol::Coordinate = "@demo/pkg0".parse().unwrap();
    let error = client
        .resolve(fixture.transport, &coordinate, &semver::VersionReq::STAR)
        .await
        .expect_err("admitted event/record aggregate must fail before materialization");
    assert!(matches!(
        error,
        ClientError::EventReplay(Error::TargetSetTooLarge { .. })
    ));
    assert!(
        !dir.path().join("cache").exists(),
        "aggregate preflight must reject before cache writes"
    );
}

#[test]
fn v1_record_cannot_be_admission_or_install_evidence() {
    let legacy = serde_json::json!({"schema": "station-v1"});
    assert!(
        serde_json::from_value::<astrid_station_protocol::PublicationRecordV2>(legacy).is_err(),
        "legacy station-v1 records must never satisfy the v2 record parser"
    );
}

#[test]
fn default_client_verifier_is_protocol_strict_ed25519() {
    use super::Ed25519EventVerifier;
    use astrid_station_protocol::{EventV2Verifier, KeyDescriptor};
    use ed25519_dalek::{Signer, SigningKey};

    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let statement_digest = Digest::blake3(b"event-v2 independent Ed25519 vector");
    let mut signature = signing_key.sign(statement_digest.as_bytes()).to_bytes();
    let descriptor = KeyDescriptor::ed25519(signing_key.verifying_key().to_bytes());
    let verifier = Ed25519EventVerifier::new();

    assert!(verifier.verify(&statement_digest, &signature, &descriptor));
    signature[17] ^= 1;
    assert!(!verifier.verify(&statement_digest, &signature, &descriptor));
    assert!(!verifier.verify_bytes(&statement_digest, &signature[..63], &descriptor));
}
