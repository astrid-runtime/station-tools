use ed25519_dalek::{Signer, SigningKey};
use olpc_cjson::CanonicalFormatter;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::process::Command;

fn canonical(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut bytes, CanonicalFormatter::new());
    value.serialize(&mut serializer).unwrap();
    bytes
}

fn write_signing_root(directory: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let seed = [7_u8; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let key_value = json!({
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyval": {"public": hex::encode(signing_key.verifying_key().to_bytes())},
    });
    let key_id = hex::encode(Sha256::digest(canonical(&key_value)));
    let role = json!({"keyids": [key_id.clone()], "threshold": 1});
    let signed = json!({
        "_type": "root",
        "spec_version": "1.0",
        "consistent_snapshot": true,
        "version": 1,
        "expires": "2035-01-01T00:00:00Z",
        "keys": {key_id.clone(): key_value},
        "roles": {
            "root": role,
            "targets": {"keyids": [key_id.clone()], "threshold": 1},
            "snapshot": {"keyids": [key_id.clone()], "threshold": 1},
            "timestamp": {"keyids": [key_id.clone()], "threshold": 1},
        },
    });
    let signature = signing_key.sign(&canonical(&signed));
    let root = json!({
        "signed": signed,
        "signatures": [{"keyid": key_id, "sig": hex::encode(signature.to_bytes())}],
    });
    let root_path = directory.join("root.json");
    fs::write(&root_path, serde_json::to_vec(&root).unwrap()).unwrap();
    let key_der = [
        vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ],
        seed.to_vec(),
    ]
    .concat();
    let key_path = directory.join("role-key.der");
    fs::write(&key_path, key_der).unwrap();
    (root_path, key_path)
}

#[test]
fn repository_sign_pages_runs_inside_production_async_cli() {
    let scratch = tempfile::tempdir().unwrap();
    let input = scratch.path().join("input");
    let generated = scratch.path().join("generated");
    let signed = scratch.path().join("signed");
    fs::create_dir(&input).unwrap();
    let binary = env!("CARGO_BIN_EXE_astrid-station");
    let prepare = Command::new(binary)
        .args([
            "repository",
            "prepare-v2",
            "--input",
            input.to_str().unwrap(),
            "--output",
            generated.to_str().unwrap(),
            "--trust-root",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .output()
        .unwrap();
    assert!(
        prepare.status.success(),
        "{}",
        String::from_utf8_lossy(&prepare.stderr)
    );

    let (root, key) = write_signing_root(scratch.path());
    let sign = Command::new(binary)
        .args([
            "repository",
            "sign-pages",
            "--input",
            generated.to_str().unwrap(),
            "--output",
            signed.to_str().unwrap(),
            "--root",
            root.to_str().unwrap(),
            "--targets-key",
            key.to_str().unwrap(),
            "--snapshot-key",
            key.to_str().unwrap(),
            "--timestamp-key",
            key.to_str().unwrap(),
            "--targets-version",
            "1",
            "--snapshot-version",
            "1",
            "--timestamp-version",
            "1",
            "--targets-expires",
            "2035-01-01T00:00:00Z",
            "--snapshot-expires",
            "2035-01-01T00:00:00Z",
            "--timestamp-expires",
            "2035-01-01T00:00:00Z",
            "--bootstrap-not-deployed",
        ])
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "{}",
        String::from_utf8_lossy(&sign.stderr)
    );
    assert!(signed.join("v1/timestamp.json").is_file());
}
