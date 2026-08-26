use super::*;

#[test]
fn transport_pair_rejects_algorithm_swaps_and_missing_pair_members() {
    let digest = Digest::blake3(b"bytes");
    assert!(SelectedTransportDigest::new(TransportAlgorithm::Sha256, digest.clone()).is_err());
    assert!(CapsuleTransportDigests::new(digest.clone(), digest).is_err());
}

#[test]
fn content_tree_and_wit_map_detect_mutations() {
    let first = CapsuleContentRecord::new("Capsule.toml", 3, Digest::blake3(b"one")).unwrap();
    let second = CapsuleContentRecord::new("demo.wasm", 3, Digest::blake3(b"two")).unwrap();
    let tree = CapsuleContentTree::from_records(vec![second, first]).unwrap();
    tree.verify().unwrap();
    let mut changed = tree.clone();
    changed.records[0].size += 1;
    assert!(changed.verify().is_err());

    let mut files = BTreeMap::new();
    files.insert("demo.wit".to_owned(), Digest::blake3(b"wit"));
    let claims = WitFileClaims::new(files).unwrap();
    claims.verify().unwrap();
    let mut changed = claims.clone();
    changed
        .files
        .insert("other.wit".to_owned(), Digest::blake3(b"other"));
    assert!(changed.verify().is_err());
}

#[test]
fn v2_package_rejects_stale_runtime_and_dependency_digests() {
    let coordinate: Coordinate = "@demo/demo".parse().unwrap();
    let version: CanonicalSemVer = "1.0.0".parse().unwrap();
    let digest = Digest::blake3(b"claim");
    let package = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            digest.clone(),
        ),
        manifest_digest: digest.clone(),
        capsule_content_digest: digest.clone(),
        components: ComponentClaimsV2::new(0, digest.clone()).unwrap(),
        wit: WitFileClaims::new(BTreeMap::new()).unwrap(),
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
        runtime: RuntimeRequirements::new_with_digest("*", "component-model-v1", digest.clone())
            .unwrap(),
        dependencies: crate::DependencyClaims::new_with_digest(vec![], digest).unwrap(),
    };
    assert!(package.validate(&coordinate, &version).is_err());
}

#[test]
fn v2_seal_rejects_stale_runtime_and_dependency_digests_with_recomputed_package_digest() {
    let digest = Digest::blake3(b"artifact");
    let transport = CapsuleTransportDigests::new(
        Digest::from_bytes(DigestAlgorithm::Sha256, [1_u8; 32]).unwrap(),
        digest.clone(),
    )
    .unwrap();
    let artifact = CapsuleArtifactV2::new(
        8,
        "application/vnd.astrid.capsule",
        vec![MirrorUrl::new("https://example.test/a.capsule").unwrap()],
        transport,
    )
    .unwrap();
    let coordinate = Coordinate::new(
        crate::Namespace::new("demo").unwrap(),
        crate::CapsuleName::new("demo").unwrap(),
    );
    let version = CanonicalSemVer::parse("1.0.0").unwrap();
    let wit = WitFileClaims::new(BTreeMap::new()).unwrap();
    let components = ComponentClaimsV2::new(0, digest.clone()).unwrap();
    let capabilities = CapabilityProjectionV2::new(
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
    .unwrap();
    let ipc = IpcProjectionV2::new(Vec::new()).unwrap();
    let stale = Digest::blake3(b"stale-nested-digest");
    let mut package = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            digest.clone(),
        ),
        manifest_digest: digest.clone(),
        capsule_content_digest: digest.clone(),
        components,
        wit,
        capabilities,
        ipc,
        runtime: RuntimeRequirements::new_with_digest("*", "component-model-v1", stale.clone())
            .unwrap(),
        dependencies: crate::DependencyClaims::new_with_digest(vec![], stale).unwrap(),
    };
    let package_digest = package.derived_package_digest(&coordinate, &version);
    package.embedded_identity =
        EmbeddedPackageIdentity::new(coordinate.clone(), version.clone(), package_digest);
    let input = PublicationRecordV2Input {
        schema: PUBLICATION_SCHEMA_V2.to_owned(),
        station_id: crate::StationId::new("station").unwrap(),
        coordinate,
        version,
        artifact,
        metadata: BTreeMap::new(),
        publisher: PublisherIdentity::new(
            crate::ActorId::new("publisher").unwrap(),
            digest.clone(),
        ),
        source: crate::SourceProvenance::new(
            MirrorUrl::new("https://example.test/source").unwrap(),
            1,
            2,
            crate::GitObjectId::new("a".repeat(40)).unwrap(),
            crate::GitObjectId::new("b".repeat(40)).unwrap(),
            "v1",
            None,
            digest.clone(),
        )
        .unwrap(),
        package,
        provenance: BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            digest.clone(),
            MirrorUrl::new("https://example.test/builder").unwrap(),
            "builder",
        )
        .unwrap(),
        embedded_provenance: None,
    };
    assert!(PublicationRecordV2::seal(input).is_err());
}

#[test]
fn nested_v2_wire_unknown_runtime_field_is_rejected() {
    let runtime = RuntimeRequirements::new("*", "component-model-v1").unwrap();
    let mut value = serde_json::to_value(runtime).unwrap();
    value["unknown"] = serde_json::json!(true);
    assert!(serde_json::from_value::<RuntimeRequirements>(value).is_err());
}

#[test]
fn v2_wit_and_content_paths_reject_case_traversal_and_control_bytes() {
    for path in ["wit/demo.wit", "demo.WIT", "../demo.wit", "demo\n.wit"] {
        let mut files = BTreeMap::new();
        files.insert(path.to_owned(), Digest::blake3(b"wit"));
        assert!(WitFileClaims::new(files).is_err(), "accepted {path:?}");
    }
    for path in ["../demo.wasm", "demo\\wasm", "demo\nwasm"] {
        assert!(
            CapsuleContentRecord::new(path, 3, Digest::blake3(b"wasm")).is_err(),
            "accepted {path:?}"
        );
    }
}

#[test]
fn v1_schema_cannot_seal_a_v2_record() {
    let digest = Digest::blake3(b"artifact");
    let transport = CapsuleTransportDigests::new(
        Digest::from_bytes(DigestAlgorithm::Sha256, [1_u8; 32]).unwrap(),
        digest.clone(),
    )
    .unwrap();
    let artifact = CapsuleArtifactV2::new(
        8,
        "application/vnd.astrid.capsule",
        vec![MirrorUrl::new("https://example.test/a.capsule").unwrap()],
        transport,
    )
    .unwrap();
    let coordinate = Coordinate::new(
        crate::Namespace::new("demo").unwrap(),
        crate::CapsuleName::new("demo").unwrap(),
    );
    let version = CanonicalSemVer::parse("1.0.0").unwrap();
    let wit = WitFileClaims::new(BTreeMap::new()).unwrap();
    let components = ComponentClaimsV2::new(1, digest.clone()).unwrap();
    let capabilities = CapabilityProjectionV2::new(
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
    .unwrap();
    let ipc = IpcProjectionV2::new(Vec::new()).unwrap();
    let runtime = RuntimeRequirements::new("*", "component-model-v1").unwrap();
    let dependencies = crate::DependencyClaims::new(vec![]).unwrap();
    let package = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            coordinate.clone(),
            version.clone(),
            digest.clone(),
        ),
        manifest_digest: digest.clone(),
        capsule_content_digest: digest.clone(),
        components,
        wit,
        capabilities,
        ipc,
        runtime,
        dependencies,
    };
    let input = PublicationRecordV2Input {
        schema: "station-v1".to_owned(),
        station_id: crate::StationId::new("station").unwrap(),
        coordinate,
        version,
        artifact,
        metadata: BTreeMap::new(),
        publisher: PublisherIdentity::new(
            crate::ActorId::new("publisher").unwrap(),
            digest.clone(),
        ),
        source: crate::SourceProvenance::new(
            MirrorUrl::new("https://example.test/source").unwrap(),
            1,
            2,
            crate::GitObjectId::new("a".repeat(40)).unwrap(),
            crate::GitObjectId::new("b".repeat(40)).unwrap(),
            "v1",
            None,
            digest.clone(),
        )
        .unwrap(),
        package,
        provenance: BuildProvenance::new(
            "https://slsa.dev/provenance/v1",
            digest.clone(),
            MirrorUrl::new("https://example.test/builder").unwrap(),
            "builder",
        )
        .unwrap(),
        embedded_provenance: None,
    };
    assert!(PublicationRecordV2::seal(input).is_err());
}
