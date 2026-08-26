//! Ed25519 verification for event-v2 detached authorizations.

use ed25519_dalek::{Signature, VerifyingKey};

use super::super::Digest;
use super::key::{KeyDescriptor, SignatureAlgorithm};
use super::trust::EventV2Verifier;

/// Stateless production verifier for event-v2 Ed25519 authorizations.
///
/// The verifier owns no signing material. It parses the public key from each
/// descriptor and checks the exact domain-separated statement digest bytes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ed25519EventV2Verifier;

impl Ed25519EventV2Verifier {
    /// Creates a stateless Ed25519 verifier.
    pub const fn new() -> Self {
        Self
    }

    /// Verifies a signature received as an untrusted variable-length slice.
    ///
    /// This wrapper rejects truncated and oversized signatures before they are
    /// converted to the fixed event-v2 representation.
    pub fn verify_bytes(
        &self,
        statement_digest: &Digest,
        signature: &[u8],
        descriptor: &KeyDescriptor,
    ) -> bool {
        <Self as EventV2Verifier>::verify_bytes(self, statement_digest, signature, descriptor)
    }
}

impl EventV2Verifier for Ed25519EventV2Verifier {
    fn verify(
        &self,
        statement_digest: &Digest,
        signature: &[u8; 64],
        descriptor: &KeyDescriptor,
    ) -> bool {
        if descriptor.algorithm() != SignatureAlgorithm::Ed25519 {
            return false;
        }

        let Ok(verifying_key) = VerifyingKey::from_bytes(descriptor.public_key()) else {
            return false;
        };
        let signature = Signature::from_bytes(signature);
        verifying_key
            .verify_strict(statement_digest.as_bytes(), &signature)
            .is_ok()
    }
}
