use astrid_station_protocol::{Digest, StationId, StationIdentity, TrustRootFingerprint};
use astrid_station_tool::v2::{V2ValidationConfig, generate_v2_pages};

#[test]
fn generated_tree_contains_every_identity_shard() {
    let input = tempfile::tempdir().unwrap();
    let parent = tempfile::tempdir().unwrap();
    let output = parent.path().join("generated");
    let identity = StationIdentity::new(
        StationId::new("astrid").unwrap(),
        TrustRootFingerprint::new(
            Digest::parse(
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap(),
        ),
    );
    let report =
        generate_v2_pages(input.path(), &output, &V2ValidationConfig::new(identity)).unwrap();
    assert_eq!(report.target_count, 256);
    for shard in 0..256 {
        let path = format!("shards/{shard:02x}.json");
        assert!(output.join("v1").join(&path).is_file(), "missing {path}");
    }
    let targets: serde_json::Value =
        serde_json::from_slice(&std::fs::read(output.join("_tuf-input/targets.json")).unwrap())
            .unwrap();
    assert_eq!(targets["targets"].as_object().unwrap().len(), 256);
}
