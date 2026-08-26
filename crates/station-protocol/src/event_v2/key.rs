//! Key descriptors and domain-separated identifiers for event-v2.

use std::fmt;

use serde::de;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::super::{Digest, StationError, StationResult, put_text, put_u64};

/// The v2 event schema identifier.
pub const EVENT_SCHEMA_V2: &str = "station-event-v2";
/// Domain separator for v2 event envelope digests.
pub const EVENT_DOMAIN_V2: &[u8] = b"astrid:station:event:v2\0";
/// Domain separator for v2 event-body digests.
pub const EVENT_BODY_DOMAIN: &[u8] = b"astrid:station:event-body:v2\0";
/// Domain separator for detached authorization statements.
pub const AUTH_DOMAIN: &[u8] = b"astrid:station:event-auth:v1\0";
/// Domain separator for key identifiers.
pub const KEY_ID_DOMAIN: &[u8] = b"astrid:station:key-id:v1\0";
/// Domain separator for curator policy digests.
pub const CURATOR_POLICY_DOMAIN: &[u8] = b"astrid:station:curator-policy:v1\0";
/// Domain separator for station recovery policy digests.
pub const RECOVERY_POLICY_DOMAIN: &[u8] = b"astrid:station:recovery-policy:v1\0";
/// Domain separator for station recovery-policy activation digests.
pub const RECOVERY_POLICY_ACTIVATION_DOMAIN: &[u8] =
    b"astrid:station:recovery-policy-activation:v1\0";
/// Domain separator for incident-evidence digests.
pub const INCIDENT_EVIDENCE_DOMAIN: &[u8] = b"astrid:station:incident-evidence:v1\0";
/// Domain separator for review-receipt digests.
pub const REVIEW_DOMAIN: &[u8] = b"astrid:station:review-receipt:v1\0";

/// Signature algorithms accepted by event-v2.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SignatureAlgorithm {
    /// Ed25519 signatures over the domain-separated statement digest.
    Ed25519,
}

impl SignatureAlgorithm {
    /// Returns the canonical wire spelling.
    pub const fn as_str(self) -> &'static str {
        "ed25519"
    }
}

impl Serialize for SignatureAlgorithm {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SignatureAlgorithm {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match String::deserialize(deserializer)?.as_str() {
            "ed25519" => Ok(Self::Ed25519),
            other => Err(de::Error::custom(format!(
                "unsupported event-v2 signature algorithm `{other}`"
            ))),
        }
    }
}

/// A canonical Ed25519 verification key descriptor.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct KeyDescriptor {
    algorithm: SignatureAlgorithm,
    public_key: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyDescriptorWire {
    algorithm: SignatureAlgorithm,
    public_key: String,
}

impl Serialize for KeyDescriptor {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        KeyDescriptorWire {
            algorithm: self.algorithm,
            public_key: self.public_key_hex(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for KeyDescriptor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = KeyDescriptorWire::deserialize(deserializer)?;
        Self::from_hex(wire.algorithm, &wire.public_key).map_err(de::Error::custom)
    }
}

impl KeyDescriptor {
    /// Constructs an Ed25519 descriptor.
    pub fn ed25519(public_key: [u8; 32]) -> Self {
        Self {
            algorithm: SignatureAlgorithm::Ed25519,
            public_key,
        }
    }

    /// Constructs a descriptor after checking its algorithm and key length.
    pub fn new(algorithm: SignatureAlgorithm, public_key: [u8; 32]) -> Self {
        Self {
            algorithm,
            public_key,
        }
    }

    fn from_hex(algorithm: SignatureAlgorithm, value: &str) -> StationResult<Self> {
        if value.len() != 64
            || !value
                .as_bytes()
                .iter()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(StationError::InvalidValue {
                kind: "Ed25519 public key",
                value: value.to_owned(),
            });
        }
        let mut bytes = [0_u8; 32];
        for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
            let high = hex_value(pair[0]).ok_or_else(|| StationError::InvalidValue {
                kind: "Ed25519 public key",
                value: value.to_owned(),
            })?;
            let low = hex_value(pair[1]).ok_or_else(|| StationError::InvalidValue {
                kind: "Ed25519 public key",
                value: value.to_owned(),
            })?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self::new(algorithm, bytes))
    }

    /// Returns the signature algorithm.
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Returns the raw public key bytes.
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Returns the canonical lowercase hexadecimal public key.
    pub fn public_key_hex(&self) -> String {
        self.public_key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Returns canonical bytes used for key identity derivation.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, self.algorithm.as_str());
        put_u64(
            &mut bytes,
            u64::try_from(self.public_key.len())
                .expect("verification key length exceeds u64 wire capacity"),
        );
        bytes.extend_from_slice(&self.public_key);
        bytes
    }

    /// Derives the content-addressed key identifier.
    pub fn key_id(&self) -> Digest {
        let mut bytes = KEY_ID_DOMAIN.to_vec();
        bytes.extend_from_slice(&self.canonical_bytes());
        Digest::blake3(&bytes)
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub(super) mod signature_bytes {
    use serde::de;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S>(value: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(
            &value
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        )
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        if value.len() != 128
            || !value
                .as_bytes()
                .iter()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(de::Error::custom(
                "signature must be 128 lowercase hex characters",
            ));
        }
        let mut output = [0_u8; 64];
        for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
            let high = match pair[0] {
                b'0'..=b'9' => pair[0] - b'0',
                b'a'..=b'f' => pair[0] - b'a' + 10,
                _ => unreachable!(),
            };
            let low = match pair[1] {
                b'0'..=b'9' => pair[1] - b'0',
                b'a'..=b'f' => pair[1] - b'a' + 10,
                _ => unreachable!(),
            };
            output[index] = (high << 4) | low;
        }
        Ok(output)
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
