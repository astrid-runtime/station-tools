//! Distinct v2 Station lock. v1 [`crate::LockRecord`] remains display-only
//! and cannot bind or verify a [`crate::PublicationRecordV2`].

use crate::{
    CanonicalSemVer, Coordinate, Digest, PublicationRecordV2, StationError, StationId,
    StationIdentity, StationResult, TrustRootFingerprint,
};
use serde::{Deserialize, Serialize};

/// Stable discriminator for the v2 source-lock wire.
pub const LOCK_SCHEMA_V2: &str = "station-lock-v2";

/// Lock bound to every v2 publication commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockRecordV2 {
    station_id: StationId,
    trust_root: TrustRootFingerprint,
    coordinate: Coordinate,
    version: CanonicalSemVer,
    publication_digest: Digest,
    artifact_size: u64,
    artifact_media_type: String,
    artifact_sha256: Digest,
    artifact_blake3: Digest,
    manifest_digest: Digest,
    capsule_content_digest: Digest,
    package_digest: Digest,
    component_count: u32,
    component_digest: Digest,
    wit_digest: Digest,
    capability_digest: Digest,
    ipc_digest: Digest,
    runtime_abi_digest: Digest,
    dependency_digest: Digest,
    provenance_digest: Digest,
    source_digest: Digest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LockRecordV2Wire {
    schema: String,
    station_id: StationId,
    trust_root: TrustRootFingerprint,
    coordinate: Coordinate,
    version: CanonicalSemVer,
    publication_digest: Digest,
    artifact_size: u64,
    artifact_media_type: String,
    artifact_sha256: Digest,
    artifact_blake3: Digest,
    manifest_digest: Digest,
    capsule_content_digest: Digest,
    package_digest: Digest,
    component_count: u32,
    component_digest: Digest,
    wit_digest: Digest,
    capability_digest: Digest,
    ipc_digest: Digest,
    runtime_abi_digest: Digest,
    dependency_digest: Digest,
    provenance_digest: Digest,
    source_digest: Digest,
}

impl Serialize for LockRecordV2 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        LockRecordV2Wire {
            schema: LOCK_SCHEMA_V2.to_owned(),
            station_id: self.station_id.clone(),
            trust_root: self.trust_root.clone(),
            coordinate: self.coordinate.clone(),
            version: self.version.clone(),
            publication_digest: self.publication_digest.clone(),
            artifact_size: self.artifact_size,
            artifact_media_type: self.artifact_media_type.clone(),
            artifact_sha256: self.artifact_sha256.clone(),
            artifact_blake3: self.artifact_blake3.clone(),
            manifest_digest: self.manifest_digest.clone(),
            capsule_content_digest: self.capsule_content_digest.clone(),
            package_digest: self.package_digest.clone(),
            component_count: self.component_count,
            component_digest: self.component_digest.clone(),
            wit_digest: self.wit_digest.clone(),
            capability_digest: self.capability_digest.clone(),
            ipc_digest: self.ipc_digest.clone(),
            runtime_abi_digest: self.runtime_abi_digest.clone(),
            dependency_digest: self.dependency_digest.clone(),
            provenance_digest: self.provenance_digest.clone(),
            source_digest: self.source_digest.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LockRecordV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = LockRecordV2Wire::deserialize(deserializer)?;
        if wire.schema != LOCK_SCHEMA_V2 {
            return Err(serde::de::Error::custom(StationError::InvalidValue {
                kind: "lock schema",
                value: wire.schema,
            }));
        }
        Ok(Self {
            station_id: wire.station_id,
            trust_root: wire.trust_root,
            coordinate: wire.coordinate,
            version: wire.version,
            publication_digest: wire.publication_digest,
            artifact_size: wire.artifact_size,
            artifact_media_type: wire.artifact_media_type,
            artifact_sha256: wire.artifact_sha256,
            artifact_blake3: wire.artifact_blake3,
            manifest_digest: wire.manifest_digest,
            capsule_content_digest: wire.capsule_content_digest,
            package_digest: wire.package_digest,
            component_count: wire.component_count,
            component_digest: wire.component_digest,
            wit_digest: wire.wit_digest,
            capability_digest: wire.capability_digest,
            ipc_digest: wire.ipc_digest,
            runtime_abi_digest: wire.runtime_abi_digest,
            dependency_digest: wire.dependency_digest,
            provenance_digest: wire.provenance_digest,
            source_digest: wire.source_digest,
        })
    }
}

impl LockRecordV2 {
    /// Creates a v2 lock from a sealed publication. This does not convert a
    /// v1 [`LockRecord`]; that type remains display-only.
    pub fn from_publication(
        identity: &StationIdentity,
        record: &PublicationRecordV2,
    ) -> StationResult<Self> {
        if identity.station_id != *record.station_id() {
            return Err(StationError::LockStationMismatch);
        }
        let artifact = record.artifact();
        let package = record.package();
        Ok(Self {
            station_id: identity.station_id.clone(),
            trust_root: identity.trust_root.clone(),
            coordinate: record.coordinate().clone(),
            version: record.version().clone(),
            publication_digest: record.publication_digest().clone(),
            artifact_size: artifact.size,
            artifact_media_type: artifact.media_type.clone(),
            artifact_sha256: artifact.transport.sha256().clone(),
            artifact_blake3: artifact.transport.blake3().clone(),
            manifest_digest: package.manifest_digest.clone(),
            capsule_content_digest: package.capsule_content_digest.clone(),
            package_digest: package.embedded_identity.package_digest().clone(),
            component_count: package.components.count,
            component_digest: package.components.digest.clone(),
            wit_digest: package.wit.aggregate.clone(),
            capability_digest: package.capabilities.declaration_digest(),
            ipc_digest: package.ipc.digest.clone(),
            runtime_abi_digest: package.runtime.digest().clone(),
            dependency_digest: package.dependencies.digest().clone(),
            provenance_digest: record.provenance().statement_digest().clone(),
            source_digest: record.source().source_digest().clone(),
        })
    }

    /// Returns the stable v2 source-lock wire discriminator.
    pub const fn schema(&self) -> &'static str {
        LOCK_SCHEMA_V2
    }

    /// Station identity in the lock.
    pub fn station_id(&self) -> &StationId {
        &self.station_id
    }
    /// Trust-root fingerprint in the lock.
    pub fn trust_root(&self) -> &TrustRootFingerprint {
        &self.trust_root
    }
    /// Publication coordinate in the lock.
    pub fn coordinate(&self) -> &Coordinate {
        &self.coordinate
    }
    /// Publication version in the lock.
    pub fn version(&self) -> &CanonicalSemVer {
        &self.version
    }
    /// Sealed publication digest in the lock.
    pub fn publication_digest(&self) -> &Digest {
        &self.publication_digest
    }
    /// Manifest digest in the lock.
    pub fn manifest_digest(&self) -> &Digest {
        &self.manifest_digest
    }
    /// Derived package digest in the lock.
    pub fn package_digest(&self) -> &Digest {
        &self.package_digest
    }

    /// Checks station identity and every v2 content binding.
    pub fn verify(
        &self,
        identity: &StationIdentity,
        record: &PublicationRecordV2,
    ) -> StationResult<()> {
        let expected = Self::from_publication(identity, record)?;
        if self != &expected {
            return Err(StationError::LockMismatch(Box::new(record.key())));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActorId, BuildProvenance, CapabilityProjectionV2, CapsuleArtifactV2,
        CapsuleTransportDigests, ComponentClaimsV2, DigestAlgorithm, EmbeddedPackageIdentity,
        GitObjectId, IpcProjectionV2, LockRecord, MirrorUrl, PUBLICATION_SCHEMA_V2,
        PackageClaimsV2, PublicationRecord, PublicationRecordV2Input, PublisherIdentity,
        RuntimeRequirements, SourceProvenance, WitFileClaims,
    };
    use serde_json::json;
    use std::collections::BTreeMap;

    fn sealed_record() -> (StationIdentity, PublicationRecordV2) {
        let digest = Digest::blake3(b"lock-v2");
        let transport = CapsuleTransportDigests::new(
            Digest::from_bytes(DigestAlgorithm::Sha256, [9_u8; 32]).unwrap(),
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
            crate::CapsuleName::new("lock").unwrap(),
        );
        let version = CanonicalSemVer::parse("1.0.0").unwrap();
        let runtime = RuntimeRequirements::new("*", "component-model-v1").unwrap();
        let dependencies = crate::DependencyClaims::new(vec![]).unwrap();
        let mut package = PackageClaimsV2 {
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
            runtime,
            dependencies,
        };
        let package_digest = package.derived_package_digest(&coordinate, &version);
        package.embedded_identity =
            EmbeddedPackageIdentity::new(coordinate.clone(), version.clone(), package_digest);
        let record = PublicationRecordV2::seal(PublicationRecordV2Input {
            schema: PUBLICATION_SCHEMA_V2.to_owned(),
            station_id: StationId::new("station").unwrap(),
            coordinate,
            version,
            artifact,
            metadata: BTreeMap::new(),
            publisher: PublisherIdentity::new(ActorId::new("publisher").unwrap(), digest.clone()),
            source: SourceProvenance::new(
                MirrorUrl::new("https://example.test/source").unwrap(),
                1,
                2,
                GitObjectId::new("a".repeat(40)).unwrap(),
                GitObjectId::new("b".repeat(40)).unwrap(),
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
        })
        .unwrap();
        let identity = StationIdentity::new(
            record.station_id().clone(),
            TrustRootFingerprint::new(Digest::blake3(b"root")),
        );
        (identity, record)
    }

    #[test]
    fn v2_lock_binds_every_commitment_and_rejects_mismatch() {
        let (identity, record) = sealed_record();
        let lock = LockRecordV2::from_publication(&identity, &record).unwrap();
        lock.verify(&identity, &record).unwrap();
        let mut other = lock.clone();
        other.manifest_digest = Digest::blake3(b"mutated");
        assert!(other.verify(&identity, &record).is_err());
    }

    #[test]
    fn v2_lock_wire_roundtrips_with_stable_schema() {
        let (identity, record) = sealed_record();
        let lock = LockRecordV2::from_publication(&identity, &record).unwrap();
        let value = serde_json::to_value(&lock).unwrap();
        assert_eq!(value["schema"], json!(LOCK_SCHEMA_V2));
        let decoded: LockRecordV2 = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, lock);
        assert_eq!(decoded.schema(), LOCK_SCHEMA_V2);
    }

    #[test]
    fn v2_lock_wire_rejects_unknown_field() {
        let (identity, record) = sealed_record();
        let lock = LockRecordV2::from_publication(&identity, &record).unwrap();
        let mut value = serde_json::to_value(&lock).unwrap();
        value["unexpected"] = json!(true);
        let error = serde_json::from_value::<LockRecordV2>(value)
            .expect_err("unknown lock field was accepted");
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn v2_lock_wire_rejects_missing_or_wrong_schema() {
        let (identity, record) = sealed_record();
        let lock = LockRecordV2::from_publication(&identity, &record).unwrap();
        let mut missing = serde_json::to_value(&lock).unwrap();
        missing.as_object_mut().unwrap().remove("schema");
        assert!(serde_json::from_value::<LockRecordV2>(missing).is_err());

        let mut wrong = serde_json::to_value(&lock).unwrap();
        wrong["schema"] = json!("station-v1");
        let error = serde_json::from_value::<LockRecordV2>(wrong)
            .expect_err("wrong lock schema was accepted");
        assert!(error.to_string().contains("lock schema"));
    }

    #[test]
    fn v2_lock_wire_rejects_real_serialized_v1_lock() {
        let publication: PublicationRecord =
            serde_json::from_str(include_str!("../tests/fixtures/valid-publication.json")).unwrap();
        let identity = StationIdentity::new(
            publication.station_id().clone(),
            TrustRootFingerprint::new(Digest::blake3(b"legacy-root")),
        );
        let legacy = LockRecord::from_publication(&identity, &publication);
        let bytes = serde_json::to_vec(&legacy).unwrap();
        let error = serde_json::from_slice::<LockRecordV2>(&bytes)
            .expect_err("serialized v1 lock was accepted as v2");
        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn lock_v2_rejects_identity_from_different_station() {
        let (identity, record) = sealed_record();
        let other_identity = StationIdentity::new(
            StationId::new("other-station").unwrap(),
            TrustRootFingerprint::new(Digest::blake3(b"root")),
        );

        let lock = LockRecordV2::from_publication(&identity, &record).unwrap();
        assert_eq!(
            LockRecordV2::from_publication(&other_identity, &record),
            Err(StationError::LockStationMismatch)
        );
        assert_eq!(
            lock.verify(&other_identity, &record),
            Err(StationError::LockStationMismatch)
        );
    }
}
