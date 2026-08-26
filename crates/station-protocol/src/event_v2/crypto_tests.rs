use ed25519_dalek::{Signer, SigningKey};

use super::super::{ActorSignature, Digest};
use super::{Ed25519EventV2Verifier, EventV2Verifier, KeyDescriptor};

fn test_vector() -> (Digest, KeyDescriptor, [u8; 64]) {
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let statement_digest = Digest::blake3(b"event-v2 independent Ed25519 vector");
    let signature = signing_key.sign(statement_digest.as_bytes()).to_bytes();
    let descriptor = KeyDescriptor::ed25519(signing_key.verifying_key().to_bytes());
    (statement_digest, descriptor, signature)
}

#[test]
fn ed25519_verifier_accepts_independent_test_vector() {
    let (statement_digest, descriptor, signature) = test_vector();
    let verifier = Ed25519EventV2Verifier::new();

    assert!(verifier.verify(&statement_digest, &signature, &descriptor));
    assert!(verifier.verify_bytes(&statement_digest, &signature, &descriptor));
}

#[test]
fn ed25519_verifier_rejects_wrong_public_key() {
    let (statement_digest, _descriptor, signature) = test_vector();
    let wrong_key = SigningKey::from_bytes(&[0x43; 32]);
    let wrong_descriptor = KeyDescriptor::ed25519(wrong_key.verifying_key().to_bytes());

    assert!(!Ed25519EventV2Verifier::new().verify(
        &statement_digest,
        &signature,
        &wrong_descriptor,
    ));
}

#[test]
fn ed25519_verifier_rejects_swapped_statement_digest() {
    let (_statement_digest, descriptor, signature) = test_vector();
    let swapped_digest = Digest::blake3(b"event-v2 swapped statement digest");

    assert!(!Ed25519EventV2Verifier::new().verify_bytes(&swapped_digest, &signature, &descriptor,));
}

#[test]
fn ed25519_verifier_rejects_mutated_signature_byte() {
    let (statement_digest, descriptor, mut signature) = test_vector();
    signature[17] ^= 1;

    assert!(!Ed25519EventV2Verifier::new().verify(&statement_digest, &signature, &descriptor,));
}

#[test]
fn ed25519_verifier_rejects_short_and_long_signature_bytes() {
    let (statement_digest, descriptor, signature) = test_vector();
    let verifier = Ed25519EventV2Verifier::new();
    let short = &signature[..63];
    let mut long = signature.to_vec();
    long.push(0);

    assert!(!verifier.verify_bytes(&statement_digest, short, &descriptor));
    assert!(!verifier.verify_bytes(&statement_digest, &long, &descriptor));
}

#[test]
fn non_ed25519_descriptor_is_rejected_at_wire_boundary() {
    let (_statement_digest, descriptor, _signature) = test_vector();
    let mut wire = serde_json::to_value(&descriptor).expect("descriptor serializes");
    wire["algorithm"] = serde_json::json!("rsa");

    // SignatureAlgorithm is intentionally Ed25519-only today, so another
    // algorithm cannot reach the verifier through validated wire decoding.
    assert!(serde_json::from_value::<KeyDescriptor>(wire).is_err());
}

#[test]
fn invalid_ed25519_public_key_is_rejected_without_panic() {
    let (statement_digest, _descriptor, signature) = test_vector();
    let invalid_descriptor = KeyDescriptor::ed25519([0; 32]);

    assert!(!Ed25519EventV2Verifier::new().verify(
        &statement_digest,
        &signature,
        &invalid_descriptor,
    ));
}

#[test]
fn authorization_wire_rejects_short_and_long_signature_bytes() {
    let key_id = Digest::blake3(b"test key id");
    let short = serde_json::json!({
        "actor": "alice",
        "role": "owner",
        "key_id": key_id,
        "signature": "00".repeat(63),
    });
    let mut long = short.clone();
    long["signature"] = serde_json::json!("00".repeat(65));

    assert!(serde_json::from_value::<ActorSignature>(short).is_err());
    assert!(serde_json::from_value::<ActorSignature>(long).is_err());
}

#[test]
fn verifier_trait_variable_length_wrapper_rejects_short_and_long() {
    let (statement_digest, descriptor, signature) = test_vector();
    let verifier: &dyn EventV2Verifier = &Ed25519EventV2Verifier::new();
    let short = &signature[..63];
    let mut long = signature.to_vec();
    long.push(0);

    assert!(!verifier.verify_bytes(&statement_digest, short, &descriptor));
    assert!(!verifier.verify_bytes(&statement_digest, &long, &descriptor));
}
