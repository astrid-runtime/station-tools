use super::{
    CURRENT_RECOVERY_ACTIVATION_TARGET, INCIDENT_TARGET_PREFIX, RECOVERY_ACTIVATION_TARGET_PREFIX,
    RECOVERY_POLICY_TARGET_PREFIX,
};
use crate::{ClientConfig, Error as ClientError, StationClient};
use astrid_station_protocol::{
    ActorId, ActorSignature, AuthorizedKey, BuildProvenance, CanonicalSemVer,
    CapabilityProjectionV2, CapsuleArtifactV2, CapsuleTransportDigests, ComponentClaimsV2,
    Coordinate, CuratorPolicy, DependencyClaims, DetachedAuthorization, Digest, EventBodyV2,
    EventEnvelopeV2, GitObjectId, IncidentEvidence, IpcProjectionV2, KeyDescriptor, KeyPolicy,
    MirrorUrl, Namespace, NamespaceClaimV2, PackageClaimsV2, PublicationRecordV2,
    PublicationRecordV2Input, PublisherIdentity, RecoveryPolicy, RecoveryPolicyActivation,
    ReviewDecision, ReviewReceipt, RevokeMode, RevokeNamespaceKey, RuntimeRequirements,
    SourceProvenance, StationId, StationIdentity,
};
use astrid_station_tuf::{MemoryTransport, TrustConfig, root_fingerprint_from_bytes};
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
const CURRENT_CURATOR_POLICY_TARGET: &str = "keys/curator-policies/current.json";

struct DeterministicVerifier;

impl astrid_station_protocol::EventV2Verifier for DeterministicVerifier {
    fn verify(
        &self,
        statement_digest: &Digest,
        signature: &[u8; 64],
        descriptor: &KeyDescriptor,
    ) -> bool {
        signature == &signature_for(statement_digest, descriptor)
    }
}

fn signature_for(statement_digest: &Digest, descriptor: &KeyDescriptor) -> [u8; 64] {
    let mut signature = [0_u8; 64];
    signature[..32].copy_from_slice(statement_digest.as_bytes());
    signature[32..].copy_from_slice(descriptor.key_id().as_bytes());
    signature
}

fn canonical(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut bytes, CanonicalFormatter::new());
    value.serialize(&mut serializer).expect("canonical JSON");
    bytes
}

fn key(actor: &str, seed: u8) -> AuthorizedKey {
    AuthorizedKey::new(
        ActorId::new(actor).expect("actor"),
        KeyDescriptor::ed25519([seed; 32]),
    )
}

fn key_object(key: &ed25519_dalek::SigningKey) -> Value {
    json!({
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyval": { "public": hex::encode(key.verifying_key().to_bytes()) }
    })
}

fn key_id(key: &ed25519_dalek::SigningKey) -> String {
    hex::encode(Sha256::digest(canonical(&key_object(key))))
}

fn signed(role: &Value, key: &ed25519_dalek::SigningKey) -> Vec<u8> {
    let message = canonical(role);
    serde_json::to_vec(&json!({
        "signed": role,
        "signatures": [{
            "keyid": key_id(key),
            "sig": hex::encode(ed25519_dalek::Signer::sign(key, &message).to_bytes())
        }]
    }))
    .expect("signed metadata")
}

fn station(root: &[u8]) -> StationIdentity {
    StationIdentity::new(
        StationId::new("astrid").expect("station"),
        root_fingerprint_from_bytes(root).expect("root fingerprint"),
    )
}

fn signed_event(
    station: &StationIdentity,
    sequence: u64,
    prior: Option<Digest>,
    body: EventBodyV2,
    authorizations: Vec<DetachedAuthorization>,
    keys: &[&AuthorizedKey],
) -> EventEnvelopeV2 {
    let unsigned = EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").expect("recorder"),
        prior.clone(),
        body.clone(),
        authorizations.clone(),
    )
    .expect("unsigned event");
    let mut signed_authorizations = Vec::with_capacity(authorizations.len());
    for authorization in &authorizations {
        let statement_digest = unsigned.authorization_statement(authorization).digest();
        let key_id = match authorization {
            DetachedAuthorization::ActorSignature(entry) => entry.key_id(),
            DetachedAuthorization::CuratorReview(entry) => entry.key_id(),
        };
        let descriptor = keys
            .iter()
            .find(|key| key.key_id() == *key_id)
            .expect("authorization descriptor")
            .descriptor();
        let signature = signature_for(&statement_digest, descriptor);
        let authorization = match authorization {
            DetachedAuthorization::ActorSignature(entry) => DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    entry.actor().clone(),
                    entry.role(),
                    entry.key_id().clone(),
                    signature,
                )
                .expect("actor authorization"),
            ),
            DetachedAuthorization::CuratorReview(entry) => {
                DetachedAuthorization::CuratorReview(astrid_station_protocol::CuratorReview::new(
                    entry.reviewer().clone(),
                    entry.key_id().clone(),
                    entry.review_receipt_digest().clone(),
                    entry.curator_policy_digest().clone(),
                    signature,
                ))
            }
        };
        signed_authorizations.push(authorization);
    }
    EventEnvelopeV2::new(
        station.clone(),
        sequence,
        "2026-01-01T00:00:00Z",
        ActorId::new("recorder").expect("recorder"),
        prior,
        body,
        signed_authorizations,
    )
    .expect("signed event")
}

fn curator_review(
    station: &StationIdentity,
    sequence: u64,
    body: &EventBodyV2,
    curator: &AuthorizedKey,
    policy_digest: &Digest,
) -> (DetachedAuthorization, ReviewReceipt) {
    let receipt = ReviewReceipt::for_body(
        station.station_id.clone(),
        curator.actor().clone(),
        ReviewDecision::Admit,
        sequence,
        body,
    );
    let receipt_digest = receipt.digest_for(body).expect("receipt digest");
    (
        DetachedAuthorization::CuratorReview(astrid_station_protocol::CuratorReview::new(
            curator.actor().clone(),
            curator.key_id(),
            receipt_digest,
            policy_digest.clone(),
            [0; 64],
        )),
        receipt,
    )
}

fn publication_record(station: &StationIdentity, owner: &AuthorizedKey) -> PublicationRecordV2 {
    let coordinate: Coordinate = "@demo/recovered".parse().expect("coordinate");
    let version: CanonicalSemVer = "1.0.0".parse().expect("version");
    let transport = CapsuleTransportDigests::new(
        Digest::from_bytes(astrid_station_protocol::DigestAlgorithm::Sha256, [1; 32])
            .expect("sha digest"),
        Digest::blake3(b"capsule-recovered"),
    )
    .expect("transport digests");
    let artifact = CapsuleArtifactV2::new(
        42,
        "application/vnd.astrid.capsule",
        vec![MirrorUrl::new("https://example.com/recovered.capsule").expect("mirror")],
        transport,
    )
    .expect("artifact");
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
    .expect("capabilities");
    let package_seed = PackageClaimsV2 {
        embedded_identity: astrid_station_protocol::EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            Digest::blake3(b"embedded-recovered"),
        ),
        manifest_digest: Digest::blake3(b"manifest-recovered"),
        capsule_content_digest: Digest::blake3(b"content-recovered"),
        components: ComponentClaimsV2::new(1, Digest::blake3(b"component-recovered"))
            .expect("components"),
        wit: astrid_station_protocol::WitFileClaims::new(BTreeMap::new()).expect("wit"),
        capabilities,
        ipc: IpcProjectionV2::new(Vec::new()).expect("ipc"),
        runtime: RuntimeRequirements::new("astrid", "wasm32-unknown-unknown").expect("runtime"),
        dependencies: DependencyClaims::new(Vec::new()).expect("dependencies"),
    };
    let package_digest = package_seed.derived_package_digest(&coordinate, &version);
    let package = PackageClaimsV2 {
        embedded_identity: astrid_station_protocol::EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            package_digest,
        ),
        ..package_seed
    };
    PublicationRecordV2::seal(PublicationRecordV2Input {
        schema: astrid_station_protocol::PUBLICATION_SCHEMA_V2.to_owned(),
        station_id: station.station_id.clone(),
        coordinate,
        version,
        artifact,
        metadata: BTreeMap::new(),
        publisher: PublisherIdentity::new(owner.actor().clone(), owner.key_id()),
        source: SourceProvenance::new(
            MirrorUrl::new("https://example.com/recovered").expect("source"),
            1,
            2,
            GitObjectId::new("1".repeat(40)).expect("commit"),
            GitObjectId::new("2".repeat(40)).expect("tree"),
            "v1.0.0",
            Some("recovered".to_owned()),
            Digest::blake3(b"source-recovered"),
        )
        .expect("source provenance"),
        package,
        provenance: BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            Digest::blake3(b"provenance-recovered"),
            MirrorUrl::new("https://example.com/builder").expect("builder"),
            "attestation:recovered",
        )
        .expect("provenance"),
        embedded_provenance: None,
    })
    .expect("publication record")
}

#[allow(
    clippy::too_many_lines,
    reason = "builds one complete recovery TUF generation"
)]
fn fixture() -> (
    StationIdentity,
    Vec<u8>,
    Url,
    MemoryTransport,
    Coordinate,
    PublicationRecordV2,
) {
    fixture_with(|_| {})
}

#[allow(
    clippy::too_many_lines,
    reason = "builds one complete recovery TUF generation"
)]
fn fixture_with<F>(
    mutate: F,
) -> (
    StationIdentity,
    Vec<u8>,
    Url,
    MemoryTransport,
    Coordinate,
    PublicationRecordV2,
)
where
    F: FnOnce(&mut BTreeMap<String, Vec<u8>>),
{
    let tuf_key = ed25519_dalek::SigningKey::from_bytes(&[17; 32]);
    let root_bytes = signed(
        &json!({
            "_type": "root", "spec_version": "1.0.0", "consistent_snapshot": true,
            "version": 1, "expires": EXPIRES,
            "keys": { key_id(&tuf_key): key_object(&tuf_key) },
            "roles": {
                "root": { "keyids": [key_id(&tuf_key)], "threshold": 1 },
                "snapshot": { "keyids": [key_id(&tuf_key)], "threshold": 1 },
                "targets": { "keyids": [key_id(&tuf_key)], "threshold": 1 },
                "timestamp": { "keyids": [key_id(&tuf_key)], "threshold": 1 }
            }
        }),
        &tuf_key,
    );
    let station = station(&root_bytes);
    let owner = key("owner", 1);
    let incoming = key("incoming", 2);
    let recovery = key("recovery", 3);
    let curator = key("curator", 4);
    let curator_policy = CuratorPolicy::new(vec![curator.clone()], NonZeroU64::new(1).unwrap())
        .expect("curator policy");
    let recovery_policy =
        RecoveryPolicy::from_u64(vec![recovery.clone()], 1).expect("recovery policy");
    let recovery_policy_digest = recovery_policy.digest();
    let activation =
        RecoveryPolicyActivation::new(0, None, recovery_policy_digest).expect("activation");
    let activation_digest = activation.digest();
    let claim = EventBodyV2::NamespaceClaim(
        NamespaceClaimV2::new(
            Namespace::new("demo").unwrap(),
            owner.actor().clone(),
            KeyPolicy::from_u64(vec![owner.clone()], 1).unwrap(),
            "security@example.com",
            MirrorUrl::new("https://example.com/demo").unwrap(),
            1,
            2,
            "MIT",
            None,
        )
        .unwrap(),
    );
    let (claim_review, claim_receipt) =
        curator_review(&station, 1, &claim, &curator, &curator_policy.digest());
    let claim = signed_event(
        &station,
        1,
        None,
        claim,
        vec![
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    owner.actor().clone(),
                    astrid_station_protocol::AuthorizationRole::Owner,
                    owner.key_id(),
                    [0; 64],
                )
                .unwrap(),
            ),
            claim_review,
        ],
        &[&owner, &curator],
    );
    let freeze_body = EventBodyV2::RevokeNamespaceKey(
        RevokeNamespaceKey::new(
            Namespace::new("demo").unwrap(),
            vec![owner.key_id()],
            "incident",
            RevokeMode::Emergency,
        )
        .unwrap(),
    );
    let (freeze_review, freeze_receipt) = curator_review(
        &station,
        2,
        &freeze_body,
        &curator,
        &curator_policy.digest(),
    );
    let freeze = signed_event(
        &station,
        2,
        Some(claim.event_digest().clone()),
        freeze_body,
        vec![freeze_review],
        &[&curator],
    );
    let incident = IncidentEvidence::new(
        station.station_id.clone(),
        Namespace::new("demo").unwrap(),
        freeze.event_digest().clone(),
        "owner key compromise",
    )
    .unwrap();
    let recovery_body = EventBodyV2::RecoverNamespace {
        namespace: Namespace::new("demo").unwrap(),
        frozen_by_event: freeze.event_digest().clone(),
        new_owner: incoming.actor().clone(),
        new_policy: KeyPolicy::from_u64(vec![incoming.clone()], 1).unwrap(),
        recovery_policy_activation_digest: activation_digest.clone(),
        curator_policy_digest: curator_policy.digest(),
        incident_digest: incident.digest(),
    };
    let (recovery_review, recovery_receipt) = curator_review(
        &station,
        3,
        &recovery_body,
        &curator,
        &curator_policy.digest(),
    );
    let recovery = signed_event(
        &station,
        3,
        Some(freeze.event_digest().clone()),
        recovery_body,
        vec![
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    incoming.actor().clone(),
                    astrid_station_protocol::AuthorizationRole::IncomingOwner,
                    incoming.key_id(),
                    [0; 64],
                )
                .unwrap(),
            ),
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    recovery.actor().clone(),
                    astrid_station_protocol::AuthorizationRole::StationRecovery,
                    recovery.key_id(),
                    [0; 64],
                )
                .unwrap(),
            ),
            recovery_review,
        ],
        &[&incoming, &recovery, &curator],
    );
    let record = publication_record(&station, &incoming);
    let admission_body = EventBodyV2::AdmitPublication {
        publication: record.key(),
        publication_digest: record.publication_digest().clone(),
    };
    let (admission_review, admission_receipt) = curator_review(
        &station,
        4,
        &admission_body,
        &curator,
        &curator_policy.digest(),
    );
    let admission = signed_event(
        &station,
        4,
        Some(recovery.event_digest().clone()),
        admission_body,
        vec![
            DetachedAuthorization::ActorSignature(
                ActorSignature::new(
                    incoming.actor().clone(),
                    astrid_station_protocol::AuthorizationRole::Owner,
                    incoming.key_id(),
                    [0; 64],
                )
                .unwrap(),
            ),
            admission_review,
        ],
        &[&incoming, &curator],
    );

    let base = Url::parse("memory://station/v1/").unwrap();
    let transport = MemoryTransport::new();
    let mut targets = BTreeMap::<String, Vec<u8>>::new();
    let events = [claim, freeze, recovery, admission];
    for event in &events {
        targets.insert(
            format!(
                "events/{:020}-{}.json",
                event.sequence(),
                event.event_digest().hex()
            ),
            serde_json::to_vec(event).unwrap(),
        );
    }
    targets.insert(
        format!(
            "keys/curator-policies/{}.json",
            curator_policy.digest().hex()
        ),
        serde_json::to_vec(&curator_policy).unwrap(),
    );
    targets.insert(
        "keys/curator-policies/current.json".to_owned(),
        serde_json::to_vec(&json!({"digest": curator_policy.digest()})).unwrap(),
    );
    for (digest, receipt) in [
        (
            claim_receipt.digest_for(events[0].body()).unwrap(),
            claim_receipt,
        ),
        (
            freeze_receipt.digest_for(events[1].body()).unwrap(),
            freeze_receipt,
        ),
        (
            recovery_receipt.digest_for(events[2].body()).unwrap(),
            recovery_receipt,
        ),
        (
            admission_receipt.digest_for(events[3].body()).unwrap(),
            admission_receipt,
        ),
    ] {
        targets.insert(
            format!("review-receipts/{}.json", digest.hex()),
            serde_json::to_vec(&receipt).unwrap(),
        );
    }
    targets.insert(
        format!(
            "{RECOVERY_POLICY_TARGET_PREFIX}{}.json",
            recovery_policy.digest().hex()
        ),
        serde_json::to_vec(&recovery_policy).unwrap(),
    );
    targets.insert(
        format!(
            "{RECOVERY_ACTIVATION_TARGET_PREFIX}{}.json",
            activation.digest().hex()
        ),
        serde_json::to_vec(&activation).unwrap(),
    );
    targets.insert(
        CURRENT_RECOVERY_ACTIVATION_TARGET.to_owned(),
        serde_json::to_vec(&json!({"activation_digest": activation.digest()})).unwrap(),
    );
    targets.insert(
        format!("{INCIDENT_TARGET_PREFIX}{}.json", incident.digest().hex()),
        serde_json::to_vec(&incident).unwrap(),
    );
    let identity_string = format!("{}@{}", record.coordinate(), record.version());
    let shard = blake3::hash(identity_string.as_bytes()).as_bytes()[0];
    for shard_number in 0..crate::IDENTITY_SHARD_COUNT {
        let entries = if shard_number == usize::from(shard) {
            vec![json!({
                "identity": identity_string,
                "namespace": record.coordinate().namespace.as_str(),
                "name": record.coordinate().name.as_str(),
                "version": record.version().to_string(),
                "release_digest": record.publication_digest(),
                "object": format!("records/{}/{}/{}.json", record.coordinate().namespace, record.coordinate().name, record.version()),
                "status": "active",
                "authoritative": true,
                "artifact_locations": record.artifact().locations.iter().map(ToString::to_string).collect::<Vec<_>>()
            })]
        } else {
            Vec::new()
        };
        targets.insert(
            format!("shards/{shard_number:02x}.json"),
            canonical(&json!({
                "schema": crate::IDENTITY_SHARD_SCHEMA,
                "shard": format!("{shard_number:02x}"),
                "entries": entries
            })),
        );
    }
    targets.insert(
        format!(
            "records/{}/{}/{}.json",
            record.coordinate().namespace,
            record.coordinate().name,
            record.version()
        ),
        serde_json::to_vec(&record).unwrap(),
    );
    mutate(&mut targets);
    let mut target_meta = serde_json::Map::new();
    for (path, bytes) in &targets {
        let sha = hex::encode(Sha256::digest(bytes));
        target_meta.insert(
            path.clone(),
            json!({"length": bytes.len(), "hashes": {"sha256": sha}}),
        );
        transport
            .insert_path(&base, &format!("{sha}.{path}"), bytes.clone())
            .unwrap();
    }
    let targets_bytes = signed(
        &json!({
            "_type": "targets", "spec_version": "1.0.0", "version": 1,
            "expires": EXPIRES, "targets": target_meta
        }),
        &tuf_key,
    );
    let targets_sha = hex::encode(Sha256::digest(&targets_bytes));
    let snapshot_bytes = signed(
        &json!({
            "_type": "snapshot", "spec_version": "1.0.0", "version": 1,
            "expires": EXPIRES,
            "meta": {"targets.json": {"version": 1, "length": targets_bytes.len(), "hashes": {"sha256": targets_sha}}}
        }),
        &tuf_key,
    );
    let snapshot_sha = hex::encode(Sha256::digest(&snapshot_bytes));
    let timestamp_bytes = signed(
        &json!({
            "_type": "timestamp", "spec_version": "1.0.0", "version": 1,
            "expires": EXPIRES,
            "meta": {"snapshot.json": {"version": 1, "length": snapshot_bytes.len(), "hashes": {"sha256": snapshot_sha}}}
        }),
        &tuf_key,
    );
    transport
        .insert_path(&base, "timestamp.json", timestamp_bytes)
        .unwrap();
    transport
        .insert_path(&base, "1.snapshot.json", snapshot_bytes)
        .unwrap();
    transport
        .insert_path(&base, "1.targets.json", targets_bytes)
        .unwrap();
    (
        station,
        root_bytes,
        base,
        transport,
        "@demo/recovered".parse().unwrap(),
        record,
    )
}

fn config(station: StationIdentity, root: Vec<u8>, base: Url, dir: &Path) -> ClientConfig {
    let trust = TrustConfig::new(
        station,
        root,
        base.clone(),
        base,
        dir.join("state.json"),
        dir.join("datastore"),
    )
    .unwrap();
    ClientConfig::new(trust, dir.join("cache"))
}

async fn replay_failure<F>(mutate: F) -> ClientError
where
    F: FnOnce(&mut BTreeMap<String, Vec<u8>>),
{
    let (station, root, base, transport, _, _) = fixture_with(mutate);
    let dir = tempdir().unwrap();
    StationClient::new(config(station, root, base, dir.path()))
        .replay_events_with_verifier(transport, &DeterministicVerifier)
        .await
        .expect_err("mutated recovery generation must fail closed")
}

fn target_with_prefix(targets: &BTreeMap<String, Vec<u8>>, prefix: &str) -> String {
    targets
        .keys()
        .find(|path| path.starts_with(prefix) && path.ends_with(".json"))
        .cloned()
        .expect("target with requested prefix")
}

fn immutable_target_with_prefix(targets: &BTreeMap<String, Vec<u8>>, prefix: &str) -> String {
    targets
        .keys()
        .find(|path| {
            path.starts_with(prefix) && path.ends_with(".json") && !path.ends_with("current.json")
        })
        .cloned()
        .expect("immutable target with requested prefix")
}

fn move_target(targets: &mut BTreeMap<String, Vec<u8>>, from: String, to: String) {
    let bytes = targets.remove(&from).expect("source target");
    assert!(
        targets.insert(to, bytes).is_none(),
        "target destination exists"
    );
}

fn add_next_activation(targets: &mut BTreeMap<String, Vec<u8>>) -> Digest {
    let root_path = immutable_target_with_prefix(targets, RECOVERY_ACTIVATION_TARGET_PREFIX);
    let root: RecoveryPolicyActivation =
        serde_json::from_slice(&targets[&root_path]).expect("root activation");
    let policy = RecoveryPolicy::from_u64(vec![key("recovery-next", 9)], 1).expect("policy");
    let activation =
        RecoveryPolicyActivation::new(1, Some(root.digest()), policy.digest()).expect("activation");
    targets.insert(
        format!(
            "{RECOVERY_POLICY_TARGET_PREFIX}{}.json",
            policy.digest().hex()
        ),
        serde_json::to_vec(&policy).expect("policy bytes"),
    );
    targets.insert(
        format!(
            "{RECOVERY_ACTIVATION_TARGET_PREFIX}{}.json",
            activation.digest().hex()
        ),
        serde_json::to_vec(&activation).expect("activation bytes"),
    );
    targets.insert(
        CURRENT_RECOVERY_ACTIVATION_TARGET.to_owned(),
        serde_json::to_vec(&json!({"activation_digest": activation.digest()}))
            .expect("pointer bytes"),
    );
    activation.digest()
}

#[tokio::test]
async fn recovery_replay_materializes_current_chain_and_resolves_after_freeze() {
    let (station, root, base, transport, coordinate, record) = fixture();
    let dir = tempdir().unwrap();
    let client = StationClient::new(config(station, root, base, dir.path()));
    let replay = client
        .replay_events_with_verifier(transport, &DeterministicVerifier)
        .await
        .expect("recovery replay");
    assert_eq!(replay.envelopes().len(), 4);
    let resolved = replay
        .resolve(&coordinate, &semver::VersionReq::STAR)
        .expect("post-recovery publication");
    assert_eq!(
        resolved.record.publication_digest(),
        record.publication_digest()
    );
    let namespace: Namespace = "demo".parse().unwrap();
    assert!(matches!(
        replay.ledger().namespace_state(&namespace),
        Some(astrid_station_protocol::OwnerAuthorityState::Active { owner, .. })
            if owner.as_str() == "incoming"
    ));
}

#[tokio::test]
async fn recovery_replay_rejects_stale_current_activation_pointer() {
    let error = replay_failure(|targets| {
        let stale = Digest::blake3(b"stale recovery activation");
        targets.insert(
            CURRENT_RECOVERY_ACTIVATION_TARGET.to_owned(),
            serde_json::to_vec(&json!({"activation_digest": stale})).unwrap(),
        );
    })
    .await;
    assert!(error.to_string().contains("current activation pointer"));
}

#[tokio::test]
async fn recovery_replay_rejects_event_activation_older_than_current_chain() {
    let error = replay_failure(|targets| {
        let _ = add_next_activation(targets);
    })
    .await;
    assert!(error.to_string().contains("uses activation"));
}

#[tokio::test]
async fn recovery_replay_rejects_retired_policy_reactivation() {
    let error = replay_failure(|targets| {
        let activation_path =
            immutable_target_with_prefix(targets, RECOVERY_ACTIVATION_TARGET_PREFIX);
        let root: RecoveryPolicyActivation =
            serde_json::from_slice(&targets[&activation_path]).unwrap();
        let policy_path = immutable_target_with_prefix(targets, RECOVERY_POLICY_TARGET_PREFIX);
        let policy: RecoveryPolicy = serde_json::from_slice(&targets[&policy_path]).unwrap();
        let reactivated =
            RecoveryPolicyActivation::new(1, Some(root.digest()), policy.digest()).unwrap();
        targets.insert(
            format!(
                "{RECOVERY_ACTIVATION_TARGET_PREFIX}{}.json",
                reactivated.digest().hex()
            ),
            serde_json::to_vec(&reactivated).unwrap(),
        );
        targets.insert(
            CURRENT_RECOVERY_ACTIVATION_TARGET.to_owned(),
            serde_json::to_vec(&json!({"activation_digest": reactivated.digest()})).unwrap(),
        );
    })
    .await;
    assert!(error.to_string().contains("reactivated"));
}

#[tokio::test]
async fn recovery_replay_rejects_activation_epoch_gap_and_prior_mismatch() {
    let error = replay_failure(|targets| {
        let root_path = immutable_target_with_prefix(targets, RECOVERY_ACTIVATION_TARGET_PREFIX);
        let root: RecoveryPolicyActivation = serde_json::from_slice(&targets[&root_path]).unwrap();
        let policy = RecoveryPolicy::from_u64(vec![key("recovery-gap", 10)], 1).unwrap();
        let gap = RecoveryPolicyActivation::new(2, Some(root.digest()), policy.digest()).unwrap();
        targets.insert(
            format!(
                "{RECOVERY_POLICY_TARGET_PREFIX}{}.json",
                policy.digest().hex()
            ),
            serde_json::to_vec(&policy).unwrap(),
        );
        targets.insert(
            format!(
                "{RECOVERY_ACTIVATION_TARGET_PREFIX}{}.json",
                gap.digest().hex()
            ),
            serde_json::to_vec(&gap).unwrap(),
        );
        targets.insert(
            CURRENT_RECOVERY_ACTIVATION_TARGET.to_owned(),
            serde_json::to_vec(&json!({"activation_digest": gap.digest()})).unwrap(),
        );
    })
    .await;
    assert!(error.to_string().contains("expected 1"));
}

#[tokio::test]
async fn recovery_replay_rejects_missing_and_substituted_policy_bytes() {
    let missing = replay_failure(|targets| {
        let path = immutable_target_with_prefix(targets, RECOVERY_POLICY_TARGET_PREFIX);
        targets.remove(&path);
    })
    .await;
    assert!(missing.to_string().contains("recovery policy"));

    let substituted = replay_failure(|targets| {
        let path = immutable_target_with_prefix(targets, RECOVERY_POLICY_TARGET_PREFIX);
        let replacement = RecoveryPolicy::from_u64(vec![key("substituted", 11)], 1).unwrap();
        targets.insert(path, serde_json::to_vec(&replacement).unwrap());
    })
    .await;
    assert!(substituted.to_string().contains("does not match digest"));
}

#[tokio::test]
async fn recovery_replay_rejects_missing_activation_bytes() {
    let error = replay_failure(|targets| {
        let path = immutable_target_with_prefix(targets, RECOVERY_ACTIVATION_TARGET_PREFIX);
        targets.remove(&path);
    })
    .await;
    assert!(error.to_string().contains("epoch-zero root"));
}

#[tokio::test]
async fn recovery_replay_rejects_strict_pointer_and_path_aliases() {
    let pointer = replay_failure(|targets| {
        let path = immutable_target_with_prefix(targets, RECOVERY_ACTIVATION_TARGET_PREFIX);
        let activation: RecoveryPolicyActivation = serde_json::from_slice(&targets[&path]).unwrap();
        targets.insert(
            CURRENT_RECOVERY_ACTIVATION_TARGET.to_owned(),
            serde_json::to_vec(&json!({"activation_digest": activation.digest().hex()})).unwrap(),
        );
    })
    .await;
    assert!(pointer.to_string().contains("pointer"));

    let alias = replay_failure(|targets| {
        let path = immutable_target_with_prefix(targets, RECOVERY_POLICY_TARGET_PREFIX);
        let name = path
            .strip_prefix(RECOVERY_POLICY_TARGET_PREFIX)
            .unwrap()
            .strip_suffix(".json")
            .unwrap()
            .to_owned();
        move_target(
            targets,
            path,
            format!(
                "{RECOVERY_POLICY_TARGET_PREFIX}{}.json",
                name.to_ascii_uppercase()
            ),
        );
    })
    .await;
    assert!(alias.to_string().contains("lowercase"));
}

#[tokio::test]
async fn recovery_replay_rejects_missing_and_mismatched_incident() {
    let missing = replay_failure(|targets| {
        let path = immutable_target_with_prefix(targets, INCIDENT_TARGET_PREFIX);
        targets.remove(&path);
    })
    .await;
    assert!(missing.to_string().contains("incident"));

    let mismatched = replay_failure(|targets| {
        let path = immutable_target_with_prefix(targets, INCIDENT_TARGET_PREFIX);
        let original: IncidentEvidence = serde_json::from_slice(&targets[&path]).unwrap();
        let replacement = IncidentEvidence::new(
            original.station_id().clone(),
            original.namespace().clone(),
            original.frozen_by_event().clone(),
            "substituted incident",
        )
        .unwrap();
        targets.insert(path, serde_json::to_vec(&replacement).unwrap());
    })
    .await;
    assert!(mismatched.to_string().contains("does not match digest"));
}

#[tokio::test]
async fn recovery_replay_rejects_stale_current_curator_pointer() {
    let error = replay_failure(|targets| {
        let policy =
            CuratorPolicy::new(vec![key("curator-next", 12)], NonZeroU64::new(1).unwrap()).unwrap();
        targets.insert(
            format!("keys/curator-policies/{}.json", policy.digest().hex()),
            serde_json::to_vec(&policy).unwrap(),
        );
        targets.insert(
            CURRENT_CURATOR_POLICY_TARGET.to_owned(),
            serde_json::to_vec(&json!({"digest": policy.digest()})).unwrap(),
        );
    })
    .await;
    assert!(error.to_string().contains("curator policy"));
}

#[tokio::test]
async fn recovery_replay_rejects_missing_and_reject_receipts() {
    let missing = replay_failure(|targets| {
        let path = target_with_prefix(targets, "review-receipts/");
        targets.remove(&path);
    })
    .await;
    assert!(missing.to_string().contains("review receipt"));

    let rejected = replay_failure(|targets| {
        let event_path = target_with_prefix(targets, "events/");
        let event: EventEnvelopeV2 = serde_json::from_slice(&targets[&event_path]).unwrap();
        let receipt_digest = event
            .authorizations()
            .iter()
            .find_map(|authorization| match authorization {
                DetachedAuthorization::CuratorReview(review) => {
                    Some(review.review_receipt_digest().clone())
                }
                DetachedAuthorization::ActorSignature(_) => None,
            })
            .unwrap();
        let receipt_path = format!("review-receipts/{}.json", receipt_digest.hex());
        let receipt: ReviewReceipt = serde_json::from_slice(&targets[&receipt_path]).unwrap();
        let rejected = ReviewReceipt::for_body(
            event.station().station_id.clone(),
            receipt.reviewer().clone(),
            ReviewDecision::Reject,
            event.sequence(),
            event.body(),
        );
        targets.insert(receipt_path, serde_json::to_vec(&rejected).unwrap());
    })
    .await;
    assert!(rejected.to_string().contains("receipt"));
}

#[tokio::test]
async fn recovery_resolve_budget_rejects_before_cache_writes() {
    let (station, root, base, transport, coordinate, _) = fixture();
    let dir = tempdir().unwrap();
    let config = config(station, root, base, dir.path()).limits(crate::ClientLimits {
        max_target_set_bytes: 1,
        ..Default::default()
    });
    let client = StationClient::new(config);
    let error = client
        .resolve_v2_with_verifier(
            transport,
            &coordinate,
            &semver::VersionReq::STAR,
            &DeterministicVerifier,
        )
        .await
        .expect_err("aggregate recovery target budget must fail");
    assert!(matches!(
        error,
        ClientError::EventReplay(crate::v2::Error::TargetSetTooLarge { .. })
    ));
    assert!(!dir.path().join("cache").exists());
}
