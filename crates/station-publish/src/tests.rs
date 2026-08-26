use crate::manifest::{
    CAPSULE_MANIFEST_CONTRACT, CAPSULE_MANIFEST_SOURCE_COMMIT, CAPSULE_MANIFEST_WORKSPACE_VERSION,
    CapabilitiesManifest, manifest_digest, parse_capsule_manifest,
};
use crate::*;
use astrid_station_protocol::CapsuleTransportDigests;
use astrid_station_protocol::{ActorId, GitObjectId};
use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::Cursor;
use tar::Builder;

fn digest(seed: u8) -> Digest {
    Digest::blake3(&[seed; 3])
}

fn archive_with_manifest(path: &Path, manifest: &str, entries: &[(&str, &[u8])]) {
    let file = File::create(path).unwrap();
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(encoder);
    let mut files = vec![("Capsule.toml", manifest.as_bytes())];
    files.extend_from_slice(entries);
    for (name, bytes) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, name, Cursor::new(bytes))
            .unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap();
}

fn archive(path: &Path, publish: bool, component: &[u8]) {
    let manifest = format!(
        "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = {publish}\n\n[[component]]\nfile = \"demo.wasm\"\n\n[capabilities]\nnet = [\"example.com\"]\n\n[imports.astrid]\nfoo = \"^1.0\"\n\n[publish]\n\"demo/events\" = \"opaque\"\n"
    );
    archive_with_manifest(
        path,
        &manifest,
        &[
            ("demo.wasm", component),
            ("wit/demo.wit", b"package demo:demo;".as_slice()),
        ],
    );
}

fn options(artifact: &Path, output: &Path) -> PublishOptions {
    let station_id = StationId::new("public").unwrap();
    let coordinate = Coordinate::new(
        Namespace::new("demo").unwrap(),
        CapsuleName::new("demo").unwrap(),
    );
    PublishOptions::new(
        artifact,
        station_id,
        MirrorUrl::new("https://station.example/v1").unwrap(),
        coordinate,
        CanonicalSemVer::parse("1.2.3").unwrap(),
        vec![MirrorUrl::new("https://station.example/artifacts/demo.capsule").unwrap()],
        PublisherIdentity::new(ActorId::new("did:example:publisher").unwrap(), digest(1)),
        SourceProvenance::new(
            MirrorUrl::new("https://example.com/repo").unwrap(),
            1,
            2,
            GitObjectId::new("a".repeat(40)).unwrap(),
            GitObjectId::new("b".repeat(40)).unwrap(),
            "v1.2.3",
            None,
            digest(2),
        )
        .unwrap(),
        BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            digest(3),
            MirrorUrl::new("https://builder.example/id").unwrap(),
            "attestation-1",
        )
        .unwrap(),
        "^0.10",
        "component-model-v1",
        output,
    )
}

#[test]
fn prepares_and_classifies_idempotence_and_tamper() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("demo.capsule");
    archive(&artifact, true, b"\0asm\x01\0\0\0");
    let output = temp.path().join("out");
    let options = options(&artifact, &output);
    let first = prepare(&options, &EmptyPreflight).unwrap();
    assert_eq!(first.classification(), PublicationClassification::New);
    write_submission(&first).unwrap();
    let artifact_hex = first
        .record()
        .artifact()
        .digests()
        .iter()
        .find(|digest| digest.algorithm() == DigestAlgorithm::Blake3)
        .unwrap()
        .hex();
    assert_eq!(
        first.artifact_output_path(),
        output.join(format!(
            "artifacts/blake3/{}/{}.capsule",
            &artifact_hex[..2],
            artifact_hex
        ))
    );
    assert_eq!(
        fs::read(first.artifact_output_path()).unwrap(),
        fs::read(&artifact).unwrap()
    );
    assert!(
        first
            .record()
            .artifact()
            .locations()
            .iter()
            .any(|location| {
                location.as_str()
                    == format!(
                        "https://station.example/v1/artifacts/blake3/{}/{}.capsule",
                        &artifact_hex[..2],
                        artifact_hex
                    )
            })
    );
    let second = prepare(&options, &FilePreflight::new(&output)).unwrap();
    assert_eq!(
        second.classification(),
        PublicationClassification::Idempotent
    );
    fs::remove_file(second.artifact_output_path()).unwrap();
    write_submission(&second).unwrap();
    assert!(second.artifact_output_path().is_file());

    archive(&artifact, true, b"\0asm\x01\0\0\x01");
    let err = prepare(&options, &FilePreflight::new(&output)).unwrap_err();
    assert!(matches!(err, PublishError::Equivocation(_)));
}

#[test]
fn station_v2_derives_domain_bound_record_and_strict_transport_pair() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("demo.capsule");
    archive(&artifact, true, b"\0asm\x01\0\0\0");
    let prepared = prepare_v2(
        &options(&artifact, &temp.path().join("out")),
        &EmptyPreflightV2,
    )
    .unwrap();
    assert_eq!(prepared.record().schema(), "station-v2");
    assert_eq!(
        prepared.record().artifact().transport.sha256.algorithm,
        astrid_station_protocol::TransportAlgorithm::Sha256
    );
    assert_eq!(
        prepared.record().artifact().transport.blake3.algorithm,
        astrid_station_protocol::TransportAlgorithm::Blake3
    );
    assert_eq!(
        prepared.record().package().manifest_digest.algorithm(),
        DigestAlgorithm::Blake3
    );
    let bytes = prepared.json_bytes().unwrap();
    let round_trip: astrid_station_protocol::PublicationRecordV2 =
        serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        round_trip.publication_digest(),
        prepared.record().publication_digest()
    );
    assert_eq!(
        round_trip.package().wit.aggregate,
        prepared.record().package().wit.aggregate
    );
}

#[test]
fn station_v2_download_verifier_rejects_content_mutation_with_recomputed_transport() {
    let temp = tempfile::tempdir().unwrap();
    let original = temp.path().join("original.capsule");
    let mutated = temp.path().join("mutated.capsule");
    archive(&original, true, b"\0asm\x01\0\0\0");
    archive(&mutated, true, b"\0asm\x01\0\0\x01");
    let prepared = prepare_v2(
        &options(&original, &temp.path().join("out")),
        &EmptyPreflightV2,
    )
    .unwrap();
    let original_bytes = fs::read(&original).unwrap();
    verify_capsule_against_record_v2(&original_bytes, prepared.record()).unwrap();

    let mutated_bytes = fs::read(&mutated).unwrap();
    let transport = CapsuleTransportDigests::new(
        Digest::from_bytes(DigestAlgorithm::Sha256, Sha256::digest(&mutated_bytes)).unwrap(),
        Digest::blake3(&mutated_bytes),
    )
    .unwrap();
    let artifact = CapsuleArtifactV2::new(
        mutated_bytes.len() as u64,
        prepared.record().artifact().media_type.clone(),
        prepared.record().artifact().locations.clone(),
        transport,
    )
    .unwrap();
    let record = PublicationRecordV2::seal(PublicationRecordV2Input {
        schema: prepared.record().schema().to_owned(),
        station_id: prepared.record().station_id().clone(),
        coordinate: prepared.record().coordinate().clone(),
        version: prepared.record().version().clone(),
        artifact,
        metadata: prepared.record().metadata().clone(),
        publisher: prepared.record().publisher().clone(),
        source: prepared.record().source().clone(),
        package: prepared.record().package().clone(),
        provenance: prepared.record().provenance().clone(),
        embedded_provenance: prepared.record().embedded_provenance().cloned(),
    })
    .unwrap();
    let error = verify_capsule_against_record_v2(&mutated_bytes, &record).unwrap_err();
    assert!(error.to_string().contains("content-tree") || error.to_string().contains("component"));
}

#[test]
fn station_v2_rejects_second_component_at_publication_boundary() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("multi.capsule");
    let manifest = "[package]\nname=\"demo\"\nversion=\"1.2.3\"\nastrid-version=\"^0.10\"\nrepository=\"https://example.com/repo\"\npublish=true\n\n[[component]]\nfile=\"a.wasm\"\n\n[[component]]\nfile=\"b.wasm\"\n";
    archive_with_manifest(
        &artifact,
        manifest,
        &[
            ("a.wasm", b"\0asm\x01\0\0\0"),
            ("b.wasm", b"\0asm\x01\0\0\0"),
        ],
    );
    let error = prepare_v2(
        &options(&artifact, &temp.path().join("out")),
        &EmptyPreflightV2,
    )
    .unwrap_err();
    assert!(error.to_string().contains("zero or one component"));
}

#[test]
fn station_v2_accepts_zero_component_mcp_capsule() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("mcp-v2.capsule");
    let manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[[mcp_server]]\nid = \"filesystem\"\ntype = \"stdio\"\ncommand = \"npx\"\n";
    archive_with_manifest(&artifact, manifest, &[]);
    let prepared = prepare_v2(
        &options(&artifact, &temp.path().join("out")),
        &EmptyPreflightV2,
    )
    .unwrap();
    assert_eq!(prepared.record().package().components.count, 0);
}

#[test]
fn station_v2_rejects_uppercase_or_oversized_wit_files() {
    let temp = tempfile::tempdir().unwrap();
    let uppercase = temp.path().join("uppercase-wit.capsule");
    let manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n";
    archive_with_manifest(
        &uppercase,
        manifest,
        &[("wit/demo.WIT", b"package demo:demo;")],
    );
    let error = prepare_v2(
        &options(&uppercase, &temp.path().join("uppercase-out")),
        &EmptyPreflightV2,
    )
    .unwrap_err();
    assert!(error.to_string().contains("lowercase .wit"));

    let uppercase_directory = temp.path().join("uppercase-wit-directory.capsule");
    archive_with_manifest(
        &uppercase_directory,
        manifest,
        &[("WIT/demo.wit", b"package demo:demo;")],
    );
    let error = prepare_v2(
        &options(
            &uppercase_directory,
            &temp.path().join("uppercase-directory-out"),
        ),
        &EmptyPreflightV2,
    )
    .unwrap_err();
    assert!(error.to_string().contains("canonical lowercase path"));

    let oversized = temp.path().join("oversized-wit.capsule");
    let wit = vec![b'x'; (1 << 20) + 1];
    archive_with_manifest(&oversized, manifest, &[("wit/demo.wit", wit.as_slice())]);
    let error = prepare_v2(
        &options(&oversized, &temp.path().join("oversized-out")),
        &EmptyPreflightV2,
    )
    .unwrap_err();
    assert!(error.to_string().contains("limit is 1048576"));
}

#[test]
fn station_v2_rejects_unknown_nested_wire_fields() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("nested-unknown.capsule");
    archive(&artifact, true, b"\0asm\x01\0\0\0");
    let prepared = prepare_v2(
        &options(&artifact, &temp.path().join("out")),
        &EmptyPreflightV2,
    )
    .unwrap();
    let mut value: serde_json::Value =
        serde_json::from_slice(&prepared.json_bytes().unwrap()).unwrap();
    value["package"]["runtime"]["unknown"] = serde_json::json!(true);
    let error =
        serde_json::from_value::<astrid_station_protocol::PublicationRecordV2>(value).unwrap_err();
    assert!(error.to_string().contains("unknown field"));
}

#[test]
fn content_addressed_artifact_never_overwrites_different_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("demo.capsule");
    archive(&artifact, true, b"\0asm\x01\0\0\0");
    let output = temp.path().join("out");
    let prepared = prepare(&options(&artifact, &output), &EmptyPreflight).unwrap();
    fs::create_dir_all(prepared.artifact_output_path().parent().unwrap()).unwrap();
    fs::write(prepared.artifact_output_path(), b"different").unwrap();
    let error = write_submission(&prepared).unwrap_err();
    assert!(error.to_string().contains("differs from prepared bytes"));
    assert!(!prepared.output_path().exists());
}

#[test]
fn missing_manifest_runtime_requires_explicit_unconstrained_runtime() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("mcp.capsule");
    let manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nrepository = \"https://example.com/repo\"\npublish = true\n";
    archive_with_manifest(&artifact, manifest, &[]);

    let mut constrained = options(&artifact, &temp.path().join("constrained"));
    let error = prepare(&constrained, &EmptyPreflight).unwrap_err();
    assert!(error.to_string().contains("requires explicit runtime `*`"));

    constrained.runtime = "*".to_owned();
    let prepared = prepare(&constrained, &EmptyPreflight).unwrap();
    assert_eq!(prepared.record().runtime().runtime(), "*");
}

#[test]
fn component_set_is_order_independent_and_binds_every_component() {
    let temp = tempfile::tempdir().unwrap();
    let first_artifact = temp.path().join("first.capsule");
    let reordered_artifact = temp.path().join("reordered.capsule");
    let tampered_artifact = temp.path().join("tampered.capsule");
    let invalid_artifact = temp.path().join("invalid.capsule");
    let manifest_ab = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[[component]]\nfile = \"a.wasm\"\n\n[[component]]\nfile = \"b.wasm\"\n";
    let manifest_ba = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[[component]]\nfile = \"b.wasm\"\n\n[[component]]\nfile = \"a.wasm\"\n";
    let wasm_a = b"\0asm\x01\0\0\0".as_slice();
    let wasm_b = b"\0asm\x01\0\0\x01".as_slice();
    let wasm_b_changed = b"\0asm\x01\0\0\x02".as_slice();
    let wit = b"package demo:demo;".as_slice();
    archive_with_manifest(
        &first_artifact,
        manifest_ab,
        &[
            ("a.wasm", wasm_a),
            ("b.wasm", wasm_b),
            ("wit/demo.wit", wit),
        ],
    );
    archive_with_manifest(
        &reordered_artifact,
        manifest_ba,
        &[
            ("b.wasm", wasm_b),
            ("wit/demo.wit", wit),
            ("a.wasm", wasm_a),
        ],
    );
    archive_with_manifest(
        &tampered_artifact,
        manifest_ab,
        &[
            ("a.wasm", wasm_a),
            ("b.wasm", wasm_b_changed),
            ("wit/demo.wit", wit),
        ],
    );
    archive_with_manifest(
        &invalid_artifact,
        manifest_ab,
        &[
            ("a.wasm", wasm_a),
            ("b.wasm", b"not-wasm"),
            ("wit/demo.wit", wit),
        ],
    );

    let first = prepare(
        &options(&first_artifact, &temp.path().join("out-first")),
        &EmptyPreflight,
    )
    .unwrap();
    let reordered = prepare(
        &options(&reordered_artifact, &temp.path().join("out-reordered")),
        &EmptyPreflight,
    )
    .unwrap();
    let tampered = prepare(
        &options(&tampered_artifact, &temp.path().join("out-tampered")),
        &EmptyPreflight,
    )
    .unwrap();
    assert_eq!(
        first.record().component_digest(),
        reordered.record().component_digest()
    );
    assert_eq!(
        first.record().component_digest().to_string(),
        "blake3:22a3b528e67e7dfd1678e1b5d72d30ee5b80a73853757880c9b49322d1f54e80"
    );
    assert_ne!(
        first.record().component_digest(),
        tampered.record().component_digest()
    );
    let error = prepare(
        &options(&invalid_artifact, &temp.path().join("out-invalid")),
        &EmptyPreflight,
    )
    .unwrap_err();
    assert!(error.to_string().contains("not a WebAssembly binary"));
}

#[test]
fn duplicate_canonical_component_paths_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("duplicate.capsule");
    let manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[[component]]\nfile = \"demo.wasm\"\n\n[[component]]\nfile = \"./demo.wasm\"\n";
    archive_with_manifest(&artifact, manifest, &[("demo.wasm", b"\0asm\x01\0\0\0")]);
    let error = prepare(
        &options(&artifact, &temp.path().join("out")),
        &EmptyPreflight,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("duplicate canonical component path")
    );
}

#[test]
fn zero_component_mcp_capsule_and_empty_wit_set_are_publishable() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("mcp.capsule");
    let manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[capabilities]\nhost_process = [\"npx\"]\n\n[[mcp_server]]\nid = \"filesystem\"\ntype = \"stdio\"\ncommand = \"npx\"\nargs = [\"-y\", \"@modelcontextprotocol/server-filesystem\"]\n";
    archive_with_manifest(&artifact, manifest, &[]);
    let prepared = prepare(
        &options(&artifact, &temp.path().join("out")),
        &EmptyPreflight,
    )
    .unwrap();

    let mut empty_components = COMPONENT_SET_DOMAIN.to_vec();
    put_u64(&mut empty_components, 0);
    let mut empty_wit = WIT_DOMAIN.to_vec();
    put_u64(&mut empty_wit, 0);
    assert_eq!(
        prepared.record().component_digest(),
        &Digest::blake3(&empty_components)
    );
    assert_eq!(prepared.record().wit_digest(), &Digest::blake3(&empty_wit));
    assert_eq!(
        prepared.record().component_digest().to_string(),
        "blake3:bb15f6c79122a4792a94df86e11ace2828c37e842156a7d5eab2f009fa76df66"
    );
    assert_eq!(
        prepared.record().wit_digest().to_string(),
        "blake3:891bb73f0dc290a09d790d6597d2a3dff4766a7e8ad6ef638b17bb362d264715"
    );
    assert_eq!(
        prepared.record().capabilities().capabilities(),
        &["host_process".to_owned()]
    );
}

#[test]
fn component_capabilities_match_effective_core_merge_and_are_canonical() {
    let temp = tempfile::tempdir().unwrap();
    let first_artifact = temp.path().join("caps-first.capsule");
    let reordered_artifact = temp.path().join("caps-reordered.capsule");
    let changed_artifact = temp.path().join("caps-changed.capsule");
    let first_manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[capabilities]\nnet = [\"b.example\", \"a.example\", \"a.example\"]\n\n[[component]]\nfile = \"a.wasm\"\n[component.capabilities]\nfs_read = [\"/z\", \"/a\"]\n\n[[component]]\nfile = \"b.wasm\"\n[component.capabilities]\nfs_read = [\"/a\"]\n";
    let reordered_manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[capabilities]\nnet = [\"a.example\", \"b.example\"]\n\n[[component]]\nfile = \"b.wasm\"\n[component.capabilities]\nfs_read = [\"/a\"]\n\n[[component]]\nfile = \"a.wasm\"\n[component.capabilities]\nfs_read = [\"/a\", \"/z\"]\n";
    let changed_manifest = reordered_manifest.replace("/z", "/y");
    let wasm_a = b"\0asm\x01\0\0\0".as_slice();
    let wasm_b = b"\0asm\x01\0\0\x01".as_slice();
    let files = [("a.wasm", wasm_a), ("b.wasm", wasm_b)];
    archive_with_manifest(&first_artifact, first_manifest, &files);
    archive_with_manifest(&reordered_artifact, reordered_manifest, &files);
    archive_with_manifest(&changed_artifact, &changed_manifest, &files);

    let first = prepare(
        &options(&first_artifact, &temp.path().join("out-first")),
        &EmptyPreflight,
    )
    .unwrap();
    let reordered = prepare(
        &options(&reordered_artifact, &temp.path().join("out-reordered")),
        &EmptyPreflight,
    )
    .unwrap();
    let changed = prepare(
        &options(&changed_artifact, &temp.path().join("out-changed")),
        &EmptyPreflight,
    )
    .unwrap();
    assert_eq!(
        first.record().capabilities().capabilities(),
        &["fs_read".to_owned(), "net".to_owned()]
    );
    assert_eq!(
        first.record().capability_digest(),
        reordered.record().capability_digest()
    );
    assert_ne!(
        first.record().capability_digest(),
        changed.record().capability_digest()
    );
    assert_eq!(
        reordered.record().capabilities().capabilities(),
        changed.record().capabilities().capabilities()
    );
}

#[test]
fn effective_capability_projection_matches_cross_language_vector() {
    let mut root = CapabilitiesManifest {
        net: vec!["z.example".into(), "a.example".into()],
        ..CapabilitiesManifest::default()
    };
    let component = CapabilitiesManifest {
        uplink: true,
        net: vec!["b.example".into(), "a.example".into()],
        kv: vec!["cache".into()],
        fs_read: vec!["/tmp".into()],
        fs_write: vec!["/var/tmp".into()],
        host_process: vec!["npx".into()],
        allow_persistent: true,
        net_bind: vec!["127.0.0.1:9000".into()],
        net_connect: vec!["api.example".into()],
        identity: vec!["sign".into()],
        allow_prompt_injection: true,
        bind_workers: None,
    };
    root.merge_component(&component);
    root.normalize();
    assert_eq!(
        root.held_names(),
        [
            "allow_persistent",
            "allow_prompt_injection",
            "fs_read",
            "fs_write",
            "host_process",
            "identity",
            "kv",
            "net",
            "net_bind",
            "net_connect",
            "uplink",
        ]
    );
    assert_eq!(
        root.canonical_digest().to_string(),
        "blake3:70778083da243647f1c2338eec7c2cf0c24528be1d26ba7867967058a042b626"
    );
}

#[test]
fn publish_false_is_rejected_before_claim_derivation() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("demo.capsule");
    archive(&artifact, false, b"\0asm\x01\0\0\0");
    let err = prepare(
        &options(&artifact, &temp.path().join("out")),
        &EmptyPreflight,
    )
    .unwrap_err();
    assert!(err.to_string().contains("publish = false"));
}

#[test]
fn archive_limits_fail_before_materializing_entries() {
    let temp = tempfile::tempdir().unwrap();
    let oversized = temp.path().join("oversized.capsule");
    let file = File::create(&oversized).unwrap();
    file.set_len(MAX_ARCHIVE_BYTES + 1).unwrap();
    let err = read_capsule_entries(&oversized).unwrap_err();
    assert!(err.to_string().contains("compressed archive"));

    let entry_archive = temp.path().join("entry-limit.capsule");
    let file = File::create(&entry_archive).unwrap();
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_size(MAX_ARCHIVE_ENTRY_BYTES + 1);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, "too-large", Cursor::new(Vec::<u8>::new()))
        .unwrap();
    builder.into_inner().unwrap().finish().unwrap();
    let err = read_capsule_entries(&entry_archive).unwrap_err();
    assert!(err.to_string().contains("archive entry"));
}

#[cfg(unix)]
#[test]
fn symlinked_output_parent_is_rejected() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("demo.capsule");
    archive(&artifact, true, b"\0asm\x01\0\0\0");
    let output = temp.path().join("out");
    let target = temp.path().join("target");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&output).unwrap();
    symlink(&target, output.join("records")).unwrap();
    let prepared = prepare(&options(&artifact, &output), &EmptyPreflight).unwrap();
    let err = write_submission(&prepared).unwrap_err();
    assert!(err.to_string().contains("symlink"));
}

#[test]
fn manifest_name_and_version_mismatches_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    for (manifest, expected) in [
        (
            "[package]\nname = \"other\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n",
            "package.name",
        ),
        (
            "[package]\nname = \"demo\"\nversion = \"1.2.4\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n",
            "package.version",
        ),
    ] {
        let artifact = temp.path().join(format!("{expected}.capsule"));
        archive_with_manifest(&artifact, manifest, &[]);
        let error = prepare(
            &options(&artifact, &temp.path().join(expected)),
            &EmptyPreflight,
        )
        .unwrap_err();
        assert!(error.to_string().contains(expected));
    }
}

#[test]
fn canonical_dual_form_imports_and_exports_normalize_without_drift() {
    let temp = tempfile::tempdir().unwrap();
    let flat = temp.path().join("flat.capsule");
    let nested = temp.path().join("nested.capsule");
    let flat_manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[imports]\n\"astrid:foo\" = { version = \"^1.0\", optional = true }\n\n[exports]\n\"astrid:bar\" = { version = \"1.0.0\" }\n";
    let nested_manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[imports.astrid]\nfoo = { version = \"^1.0\", optional = true }\n\n[exports.astrid]\nbar = { version = \"1.0.0\" }\n";
    archive_with_manifest(&flat, flat_manifest, &[]);
    archive_with_manifest(&nested, nested_manifest, &[]);
    let flat_prepared = prepare(
        &options(&flat, &temp.path().join("flat-out")),
        &EmptyPreflight,
    )
    .unwrap();
    let nested_prepared = prepare(
        &options(&nested, &temp.path().join("nested-out")),
        &EmptyPreflight,
    )
    .unwrap();
    assert_eq!(
        flat_prepared.record().dependency_digest(),
        nested_prepared.record().dependency_digest()
    );
    assert_ne!(
        flat_prepared.record().manifest_digest(),
        nested_prepared.record().manifest_digest()
    );
}

#[test]
fn duplicate_dual_form_interface_declarations_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("duplicate-form.capsule");
    let manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[imports]\n\"astrid:foo\" = \"^1.0\"\n\n[imports.astrid]\nfoo = \"^1.0\"\n";
    archive_with_manifest(&artifact, manifest, &[]);
    let error = prepare(
        &options(&artifact, &temp.path().join("out")),
        &EmptyPreflight,
    )
    .unwrap_err();
    assert!(error.to_string().contains("duplicate declaration"));
}

#[test]
fn unknown_authority_registry_and_capability_tables_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    for (section, expected) in [
        ("authority", "unknown field"),
        ("registry", "unknown field"),
    ] {
        let artifact = temp.path().join(format!("{section}.capsule"));
        let manifest = format!(
            "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[{section}]\nname = \"foreign\"\n"
        );
        archive_with_manifest(&artifact, &manifest, &[]);
        let error = prepare(
            &options(&artifact, &temp.path().join(section)),
            &EmptyPreflight,
        )
        .unwrap_err();
        assert!(error.to_string().contains(expected));
    }
    let artifact = temp.path().join("capability-unknown.capsule");
    let manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[capabilities]\nfuture_capability = true\n";
    archive_with_manifest(&artifact, manifest, &[]);
    let error = prepare(
        &options(&artifact, &temp.path().join("capability-unknown-out")),
        &EmptyPreflight,
    )
    .unwrap_err();
    assert!(error.to_string().contains("unknown field"));
}

#[test]
fn publish_subscribe_and_dependency_changes_change_derived_commitments() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first.capsule");
    let changed = temp.path().join("changed.capsule");
    let first_manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[imports.astrid]\nfoo = \"^1.0\"\n\n[publish]\n\"demo/events\" = { wit = \"opaque\", fanout = true }\n\n[subscribe]\n\"demo/requests\" = { wit = \"opaque\", handler = \"on_request\", priority = 10 }\n";
    let changed_manifest = first_manifest
        .replace("foo = \"^1.0\"", "foo = \"^2.0\"")
        .replace("demo/events", "demo/other-events")
        .replace("demo/requests", "demo/other-requests");
    archive_with_manifest(&first, first_manifest, &[]);
    archive_with_manifest(&changed, &changed_manifest, &[]);
    let first = prepare(
        &options(&first, &temp.path().join("first-out")),
        &EmptyPreflight,
    )
    .unwrap();
    let changed = prepare(
        &options(&changed, &temp.path().join("changed-out")),
        &EmptyPreflight,
    )
    .unwrap();
    assert_ne!(
        first.record().capabilities().effective_ipc_digest(),
        changed.record().capabilities().effective_ipc_digest()
    );
    assert_ne!(
        first.record().dependency_digest(),
        changed.record().dependency_digest()
    );
}

#[test]
fn component_hash_and_env_scope_drift_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let hash_artifact = temp.path().join("hash.capsule");
    let hash_manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[[component]]\nfile = \"demo.wasm\"\nhash = \"blake3:0000000000000000000000000000000000000000000000000000000000000000\"\n";
    archive_with_manifest(
        &hash_artifact,
        hash_manifest,
        &[("demo.wasm", b"\0asm\x01\0\0\0")],
    );
    let error = prepare(
        &options(&hash_artifact, &temp.path().join("hash-out")),
        &EmptyPreflight,
    )
    .unwrap_err();
    assert!(error.to_string().contains("hash does not match"));

    let scope_artifact = temp.path().join("scope.capsule");
    let scope_manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[env.API_KEY]\ntype = \"secret\"\nscope = \"shared\"\n";
    archive_with_manifest(&scope_artifact, scope_manifest, &[]);
    let error = prepare(
        &options(&scope_artifact, &temp.path().join("scope-out")),
        &EmptyPreflight,
    )
    .unwrap_err();
    assert!(error.to_string().contains("operator-only"));
}

#[test]
fn archive_manifest_tag_and_manifest_bytes_are_bound_exactly() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("case-variant.capsule");
    let manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n";
    archive_with_manifest(&artifact, manifest, &[("capsule.toml", b"different")]);
    let error = prepare(
        &options(&artifact, &temp.path().join("out")),
        &EmptyPreflight,
    )
    .unwrap_err();
    assert!(error.to_string().contains("tagged Capsule.toml"));
}

#[test]
fn manifest_digest_matches_astrid_installer_domain() {
    let manifest = b"[package]\nname = \"demo\"\n";
    assert_eq!(
        manifest_digest(manifest).to_string(),
        "blake3:dcfba1a57423396aca5d08ee0c25ca8c3688c43e0b46b82c1ece63e165d4b557"
    );
}

#[test]
fn manifest_contract_pin_and_runtime_corpus_are_explicit() {
    assert_eq!(
        CAPSULE_MANIFEST_CONTRACT,
        "astrid-capsule-types::manifest::CapsuleManifest@0.10.4"
    );
    assert_eq!(CAPSULE_MANIFEST_WORKSPACE_VERSION, "0.10.4");
    assert_eq!(
        CAPSULE_MANIFEST_SOURCE_COMMIT,
        "4b46b973c3452358e01f7d1f26eb92e61c5eb37b"
    );

    // These vectors are copied from the current astrid-capsule-types manifest
    // surface at the pinned source commit. Every vector accepted here is also
    // accepted by the runtime parser; Station adds publisher-only rejection
    // for authority fields, unknown capability names, and duplicate forms.
    let vectors = [
        (
            "package-only",
            "[package]\nname = \"demo\"\nversion = \"1.2.3\"\n",
        ),
        ("root-bind-workers", "[capabilities]\nbind_workers = 4\n"),
        (
            "component-bind-workers",
            "[[component]]\nfile = \"demo.wasm\"\n[component.capabilities]\nbind_workers = 4\n",
        ),
        ("flat-import", "[imports]\n\"astrid:session\" = \"^1.0\"\n"),
        ("nested-import", "[imports.astrid]\nsession = \"^1.0\"\n"),
        ("publish-short", "[publish]\n\"demo/events\" = \"opaque\"\n"),
        (
            "publish-long",
            "[publish]\n\"demo/events\" = { wit = \"opaque\" }\n",
        ),
        (
            "subscribe-short",
            "[subscribe]\n\"demo/events\" = \"opaque\"\n",
        ),
        (
            "subscribe-long",
            "[subscribe]\n\"demo/events\" = { wit = \"opaque\", handler = \"on_event\", priority = 10 }\n",
        ),
    ];
    for (name, body) in vectors {
        let manifest = parse_capsule_manifest(body)
            .unwrap_or_else(|error| panic!("runtime conformance vector {name} rejected: {error}"));
        manifest
            .validate_publishing_boundary()
            .unwrap_or_else(|error| panic!("publisher boundary rejected vector {name}: {error}"));
    }
}

#[test]
fn bind_workers_merges_like_runtime_but_is_not_capability_authority() {
    let manifest = "[[component]]\nfile = \"demo.wasm\"\n[component.capabilities]\nbind_workers = 7\n\n[[component]]\nfile = \"other.wasm\"\n[component.capabilities]\nbind_workers = 9\n";
    let parsed = parse_capsule_manifest(manifest).unwrap();
    let effective = parsed.effective_capabilities();
    assert_eq!(effective.bind_workers, Some(9));
    assert!(
        effective
            .held_names()
            .iter()
            .all(|name| name != "bind_workers")
    );
    assert_eq!(
        effective.canonical_digest(),
        CapabilitiesManifest::default().canonical_digest()
    );

    let temp = tempfile::tempdir().unwrap();
    let base_artifact = temp.path().join("base.capsule");
    let tuned_artifact = temp.path().join("tuned.capsule");
    let base_manifest = "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n";
    let tuned_manifest = format!("{base_manifest}\n[capabilities]\nbind_workers = 8\n");
    archive_with_manifest(&base_artifact, base_manifest, &[]);
    archive_with_manifest(&tuned_artifact, &tuned_manifest, &[]);
    let base = prepare(
        &options(&base_artifact, &temp.path().join("base-out")),
        &EmptyPreflight,
    )
    .unwrap();
    let tuned = prepare(
        &options(&tuned_artifact, &temp.path().join("tuned-out")),
        &EmptyPreflight,
    )
    .unwrap();
    assert_ne!(
        base.record().manifest_digest(),
        tuned.record().manifest_digest()
    );
    assert_eq!(
        base.record().capabilities().capabilities(),
        tuned.record().capabilities().capabilities()
    );
    assert_eq!(
        base.record().capabilities().declaration_digest(),
        tuned.record().capabilities().declaration_digest()
    );
    assert_ne!(
        base.record().embedded_package().package_digest(),
        tuned.record().embedded_package().package_digest()
    );
}

#[test]
fn effective_ipc_digest_binds_every_normalized_field_and_short_forms() {
    let temp = tempfile::tempdir().unwrap();
    let prepare_ipc = |name: &str, publish: &str, subscribe: &str| {
        let artifact = temp.path().join(format!("{name}.capsule"));
        let manifest = format!(
            "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nastrid-version = \"^0.10\"\nrepository = \"https://example.com/repo\"\npublish = true\n\n[publish]\n\"demo/events\" = {publish}\n\n[subscribe]\n\"demo/requests\" = {subscribe}\n"
        );
        archive_with_manifest(&artifact, &manifest, &[]);
        prepare(
            &options(&artifact, &temp.path().join(format!("{name}-out"))),
            &EmptyPreflight,
        )
        .unwrap()
    };

    let baseline = prepare_ipc("ipc-baseline", "\"opaque\"", "\"opaque\"");
    let equivalent = prepare_ipc(
        "ipc-equivalent",
        "{ wit = \"opaque\" }",
        "{ wit = \"opaque\" }",
    );
    assert_eq!(
        baseline.record().capabilities().effective_ipc_digest(),
        equivalent.record().capabilities().effective_ipc_digest()
    );

    let variants = [
        ("wit", "{ wit = \"other\" }", "\"opaque\""),
        (
            "version",
            "{ wit = \"opaque\", version = \"^1.0\" }",
            "\"opaque\"",
        ),
        ("tag", "{ wit = \"opaque\", tag = \"v1\" }", "\"opaque\""),
        ("rev", "{ wit = \"opaque\", rev = \"abc\" }", "\"opaque\""),
        (
            "branch",
            "{ wit = \"opaque\", branch = \"main\" }",
            "\"opaque\"",
        ),
        (
            "path",
            "{ wit = \"opaque\", path = \"../wit\" }",
            "\"opaque\"",
        ),
        (
            "fanout",
            "{ wit = \"opaque\", fanout = true }",
            "\"opaque\"",
        ),
        (
            "handler",
            "\"opaque\"",
            "{ wit = \"opaque\", handler = \"on_request\" }",
        ),
        (
            "priority",
            "\"opaque\"",
            "{ wit = \"opaque\", handler = \"on_request\", priority = 9 }",
        ),
    ];
    for (name, publish, subscribe) in variants {
        let changed = prepare_ipc(name, publish, subscribe);
        assert_ne!(
            baseline.record().capabilities().effective_ipc_digest(),
            changed.record().capabilities().effective_ipc_digest(),
            "IPC field drift {name} was not committed"
        );
    }
}
