//! Versioned Station publication records.
//!
//! `PublicationRecord` is the original `station-v1` document.  It remains
//! readable for history and migration, but v2 publications use the types in
//! this module so transport bytes, installed content, manifest bytes, WIT
//! files, components, capabilities, and IPC declarations cannot be confused
//! with one another.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    BuildProvenance, CanonicalSemVer, Coordinate, Digest, DigestAlgorithm, EmbeddedPackageIdentity,
    MirrorUrl, PublisherIdentity, RuntimeRequirements, SourceProvenance, StationError, StationId,
    StationResult,
};

#[path = "publication_v2_helpers.rs"]
mod helpers;
use helpers::*;

/// The v2 publication wire schema.
pub const PUBLICATION_SCHEMA_V2: &str = "station-v2";
/// Domain prefix for the v2 publication digest.
pub const PUBLICATION_V2_DOMAIN: &[u8] = b"astrid:station:publication:v2\0";
/// Domain prefix for v2 package commitments.
pub const PACKAGE_V2_DOMAIN: &[u8] = b"astrid:station:package-claims:v2\0";
/// Domain prefix for the canonical installed capsule content tree.
pub const CAPSULE_CONTENT_DOMAIN: &[u8] = b"astrid:capsule-content:v1\0";
/// Domain prefix for the canonical WIT file map commitment.
pub const WIT_FILES_DOMAIN: &[u8] = b"astrid:station:wit-files:v2\0";
/// Domain prefix for the lossless capability projection.
pub const CAPABILITY_V2_DOMAIN: &[u8] = b"astrid:station:capability-claims:v2\0";
/// Domain prefix for the canonical IPC projection bytes.
pub const IPC_V2_DOMAIN: &[u8] = b"astrid:station:ipc-claims:v2\0";

/// The two transport digests required for every v2 capsule artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleTransportDigests {
    /// Explicit SHA-256 algorithm selector and digest.
    pub sha256: SelectedTransportDigest,
    /// Explicit BLAKE3 algorithm selector and digest.
    pub blake3: SelectedTransportDigest,
}

impl CapsuleTransportDigests {
    /// Creates the strict SHA-256/BLAKE3 pair.
    pub fn new(sha256: Digest, blake3: Digest) -> StationResult<Self> {
        let sha256 = SelectedTransportDigest::new(TransportAlgorithm::Sha256, sha256)?;
        let blake3 = SelectedTransportDigest::new(TransportAlgorithm::Blake3, blake3)?;
        Ok(Self { sha256, blake3 })
    }

    /// Returns the SHA-256 digest.
    pub fn sha256(&self) -> &Digest {
        self.sha256.digest()
    }

    /// Returns the BLAKE3 digest.
    pub fn blake3(&self) -> &Digest {
        self.blake3.digest()
    }
}

/// Algorithm selector carried alongside a transport digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportAlgorithm {
    /// SHA-256 over the raw `.capsule` bytes.
    Sha256,
    /// BLAKE3 over the raw `.capsule` bytes.
    Blake3,
}

/// One algorithm-selected transport digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedTransportDigest {
    /// Algorithm selector.
    pub algorithm: TransportAlgorithm,
    /// Algorithm-tagged digest value.
    pub digest: Digest,
}

impl SelectedTransportDigest {
    /// Creates a selector only when the selector and digest algorithm agree.
    pub fn new(algorithm: TransportAlgorithm, digest: Digest) -> StationResult<Self> {
        let expected = match algorithm {
            TransportAlgorithm::Sha256 => DigestAlgorithm::Sha256,
            TransportAlgorithm::Blake3 => DigestAlgorithm::Blake3,
        };
        if digest.algorithm() != expected {
            return Err(StationError::InvalidEvent(
                "transport algorithm selector does not match digest",
            ));
        }
        Ok(Self { algorithm, digest })
    }

    /// Selected digest value.
    pub fn digest(&self) -> &Digest {
        &self.digest
    }
}

/// Raw capsule archive transport descriptor for v2.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleArtifactV2 {
    /// Exact raw `.capsule` byte length.
    pub size: u64,
    /// Artifact media type.
    pub media_type: String,
    /// HTTPS mirrors; these are transport only.
    pub locations: Vec<MirrorUrl>,
    /// Exactly one SHA-256 and one BLAKE3 digest over the raw bytes.
    pub transport: CapsuleTransportDigests,
}

impl CapsuleArtifactV2 {
    /// Creates a validated v2 artifact descriptor.
    pub fn new(
        size: u64,
        media_type: impl Into<String>,
        mut locations: Vec<MirrorUrl>,
        transport: CapsuleTransportDigests,
    ) -> StationResult<Self> {
        let media_type = media_type.into();
        if media_type.is_empty()
            || !media_type.is_ascii()
            || media_type
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
        {
            return Err(StationError::InvalidValue {
                kind: "artifact media type",
                value: media_type,
            });
        }
        if locations.is_empty() {
            return Err(StationError::Empty {
                kind: "artifact locations",
            });
        }
        locations.sort();
        if locations.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(StationError::InvalidEvent("duplicate artifact location"));
        }
        Ok(Self {
            size,
            media_type,
            locations,
            transport,
        })
    }

    /// Re-validates a deserialized artifact descriptor.
    pub fn validate(&self) -> StationResult<()> {
        let rebuilt = Self::new(
            self.size,
            self.media_type.clone(),
            self.locations.clone(),
            self.transport.clone(),
        )?;
        if rebuilt != *self {
            return Err(StationError::InvalidEvent(
                "non-canonical artifact descriptor",
            ));
        }
        Ok(())
    }
}

/// One canonical regular-file entry in the installed capsule content tree.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleContentRecord {
    /// Normalized UTF-8 archive path.
    pub path: String,
    /// Exact file byte length.
    pub size: u64,
    /// BLAKE3 of the exact file bytes.
    pub digest: Digest,
}

impl CapsuleContentRecord {
    /// Creates one content record, rejecting unsafe paths and non-BLAKE3 pins.
    pub fn new(path: impl Into<String>, size: u64, digest: Digest) -> StationResult<Self> {
        let path = path.into();
        validate_relative_path(&path, false)?;
        if digest.algorithm() != DigestAlgorithm::Blake3 {
            return Err(StationError::InvalidEvent(
                "capsule content records require BLAKE3",
            ));
        }
        Ok(Self { path, size, digest })
    }
}

/// Canonical content-tree commitment matching `astrid-build`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleContentTree {
    /// Sorted regular-file records; `Capsule.provenance.json` is excluded.
    pub records: Vec<CapsuleContentRecord>,
    /// BLAKE3(`astrid:capsule-content:v1\\0` + sorted records).
    pub digest: Digest,
}

impl CapsuleContentTree {
    /// Builds the exact Astrid content-tree digest from regular archive files.
    pub fn from_records(mut records: Vec<CapsuleContentRecord>) -> StationResult<Self> {
        records.retain(|record| record.path != "Capsule.provenance.json");
        records.sort_by(|left, right| left.path.cmp(&right.path));
        if records.windows(2).any(|pair| pair[0].path == pair[1].path) {
            return Err(StationError::InvalidEvent("duplicate capsule content path"));
        }
        let digest = digest_content_records(&records);
        Ok(Self { records, digest })
    }

    /// Recomputes and validates the stored content digest.
    pub fn verify(&self) -> StationResult<()> {
        if self
            .records
            .windows(2)
            .any(|pair| pair[0].path >= pair[1].path)
        {
            return Err(StationError::InvalidEvent(
                "content records are not in canonical path order",
            ));
        }
        let rebuilt = Self::from_records(self.records.clone())?;
        if rebuilt.digest != self.digest {
            return Err(StationError::InvalidEvent(
                "capsule content digest mismatch",
            ));
        }
        Ok(())
    }
}

/// Safe, typed WIT file map and its aggregate commitment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitFileClaims {
    /// Sorted path relative to the archive's `wit/` directory to BLAKE3 pin map.
    pub files: BTreeMap<String, Digest>,
    /// Aggregate digest derived only from the exact sorted map above.
    pub aggregate: Digest,
}

impl WitFileClaims {
    /// Creates WIT claims from a path-to-pin map.
    pub fn new(files: BTreeMap<String, Digest>) -> StationResult<Self> {
        for (path, digest) in &files {
            validate_relative_path(path, true)?;
            if digest.algorithm() != DigestAlgorithm::Blake3 {
                return Err(StationError::InvalidEvent("WIT pins require BLAKE3"));
            }
        }
        let aggregate = digest_wit_files(&files);
        Ok(Self { files, aggregate })
    }

    /// Recomputes and validates the aggregate WIT digest.
    pub fn verify(&self) -> StationResult<()> {
        let rebuilt = Self::new(self.files.clone())?;
        if rebuilt.aggregate != self.aggregate {
            return Err(StationError::InvalidEvent("WIT aggregate digest mismatch"));
        }
        Ok(())
    }
}

/// Evidence extracted from the embedded `Capsule.provenance.json` envelope.
///
/// This is intentionally separate from external [`BuildProvenance`].  A
/// builder attestation cannot substitute for the archive's own provenance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbeddedProvenanceEvidence {
    /// Embedded envelope schema version.
    pub schema_version: u32,
    /// Embedded signing algorithm identifier.
    pub algorithm: String,
    /// Content digest claimed by the embedded envelope.
    pub content_digest: Digest,
    /// Opaque signer key representation from the embedded envelope.
    pub signer: String,
    /// BLAKE3 of the exact embedded JSON bytes.
    pub envelope_digest: Digest,
}

impl EmbeddedProvenanceEvidence {
    /// Creates validated embedded-provenance evidence.
    pub fn new(
        schema_version: u32,
        algorithm: impl Into<String>,
        content_digest: Digest,
        signer: impl Into<String>,
        envelope_digest: Digest,
    ) -> StationResult<Self> {
        let algorithm = algorithm.into();
        let signer = signer.into();
        if algorithm.is_empty() || signer.is_empty() {
            return Err(StationError::InvalidEvent(
                "embedded provenance identity empty",
            ));
        }
        if content_digest.algorithm() != DigestAlgorithm::Blake3
            || envelope_digest.algorithm() != DigestAlgorithm::Blake3
        {
            return Err(StationError::InvalidEvent(
                "embedded provenance digests require BLAKE3",
            ));
        }
        Ok(Self {
            schema_version,
            algorithm,
            content_digest,
            signer,
            envelope_digest,
        })
    }
}

/// Component-model commitment with an explicit component count.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentClaimsV2 {
    /// Number of components represented by the digest.
    pub count: u32,
    /// Domain-separated canonical component-set digest.
    pub digest: Digest,
}

impl ComponentClaimsV2 {
    /// Creates a component commitment.
    pub fn new(count: u32, digest: Digest) -> StationResult<Self> {
        if count > 1 {
            return Err(StationError::InvalidEvent(
                "publication supports zero or one component",
            ));
        }
        if digest.algorithm() != DigestAlgorithm::Blake3 {
            return Err(StationError::InvalidEvent(
                "component digest requires BLAKE3",
            ));
        }
        Ok(Self { count, digest })
    }
}

/// Lossless effective capability projection accepted by the pinned runtime
/// manifest contract. Runtime-only `bind_workers` is deliberately absent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityProjectionV2 {
    /// Uplink authority.
    pub uplink: bool,
    /// Network host patterns.
    pub net: Vec<String>,
    /// Key-value namespaces.
    pub kv: Vec<String>,
    /// Read filesystem patterns.
    pub fs_read: Vec<String>,
    /// Write filesystem patterns.
    pub fs_write: Vec<String>,
    /// Host process patterns.
    pub host_process: Vec<String>,
    /// Persistent storage permission.
    pub allow_persistent: bool,
    /// Network bind patterns.
    pub net_bind: Vec<String>,
    /// Network connect patterns.
    pub net_connect: Vec<String>,
    /// Identity scopes.
    pub identity: Vec<String>,
    /// Prompt-injection permission.
    pub allow_prompt_injection: bool,
}

impl CapabilityProjectionV2 {
    /// Normalizes values and creates the lossless projection.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        uplink: bool,
        mut net: Vec<String>,
        mut kv: Vec<String>,
        mut fs_read: Vec<String>,
        mut fs_write: Vec<String>,
        mut host_process: Vec<String>,
        allow_persistent: bool,
        mut net_bind: Vec<String>,
        mut net_connect: Vec<String>,
        mut identity: Vec<String>,
        allow_prompt_injection: bool,
    ) -> StationResult<Self> {
        for values in [
            &mut net,
            &mut kv,
            &mut fs_read,
            &mut fs_write,
            &mut host_process,
            &mut net_bind,
            &mut net_connect,
            &mut identity,
        ] {
            if values
                .iter()
                .any(|value| value.is_empty() || value.contains('\0'))
            {
                return Err(StationError::InvalidEvent(
                    "invalid capability projection value",
                ));
            }
            values.sort();
            values.dedup();
        }
        Ok(Self {
            uplink,
            net,
            kv,
            fs_read,
            fs_write,
            host_process,
            allow_persistent,
            net_bind,
            net_connect,
            identity,
            allow_prompt_injection,
        })
    }

    /// Computes the lossless capability declaration digest.
    pub fn declaration_digest(&self) -> Digest {
        let mut bytes = CAPABILITY_V2_DOMAIN.to_vec();
        put_u64(&mut bytes, 11);
        put_capability_flag(&mut bytes, "uplink", self.uplink);
        put_capability_values(&mut bytes, "net", &self.net);
        put_capability_values(&mut bytes, "kv", &self.kv);
        put_capability_values(&mut bytes, "fs_read", &self.fs_read);
        put_capability_values(&mut bytes, "fs_write", &self.fs_write);
        put_capability_values(&mut bytes, "host_process", &self.host_process);
        put_capability_flag(&mut bytes, "allow_persistent", self.allow_persistent);
        put_capability_values(&mut bytes, "net_bind", &self.net_bind);
        put_capability_values(&mut bytes, "net_connect", &self.net_connect);
        put_capability_values(&mut bytes, "identity", &self.identity);
        put_capability_flag(
            &mut bytes,
            "allow_prompt_injection",
            self.allow_prompt_injection,
        );
        Digest::blake3(&bytes)
    }

    /// Rejects non-canonical deserialized projections before sealing.
    pub fn validate(&self) -> StationResult<()> {
        let rebuilt = Self::new(
            self.uplink,
            self.net.clone(),
            self.kv.clone(),
            self.fs_read.clone(),
            self.fs_write.clone(),
            self.host_process.clone(),
            self.allow_persistent,
            self.net_bind.clone(),
            self.net_connect.clone(),
            self.identity.clone(),
            self.allow_prompt_injection,
        )?;
        if rebuilt != *self {
            return Err(StationError::InvalidEvent(
                "non-canonical capability projection",
            ));
        }
        Ok(())
    }
}

/// Lossless canonical IPC declaration commitment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcProjectionV2 {
    /// Canonical projection bytes produced from every IPC declaration field.
    pub canonical: Vec<u8>,
    /// BLAKE3 of the versioned IPC domain and canonical bytes.
    pub digest: Digest,
}

impl IpcProjectionV2 {
    /// Creates a projection and derives its digest.
    pub fn new(canonical: Vec<u8>) -> StationResult<Self> {
        let mut bytes = IPC_V2_DOMAIN.to_vec();
        bytes.extend_from_slice(&canonical);
        Ok(Self {
            canonical,
            digest: Digest::blake3(&bytes),
        })
    }

    /// Recomputes the digest and rejects stale supplied values.
    pub fn verify(&self) -> StationResult<()> {
        let rebuilt = Self::new(self.canonical.clone())?;
        if rebuilt.digest != self.digest {
            return Err(StationError::InvalidEvent("IPC projection digest mismatch"));
        }
        Ok(())
    }
}

/// Complete v2 package projection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageClaimsV2 {
    /// Embedded package identity and package digest.
    pub embedded_identity: EmbeddedPackageIdentity,
    /// Domain-separated exact `Capsule.toml` digest.
    pub manifest_digest: Digest,
    /// Canonical Astrid installed-content tree digest.
    pub capsule_content_digest: Digest,
    /// Component-model commitment.
    pub components: ComponentClaimsV2,
    /// Exact WIT file map and aggregate.
    pub wit: WitFileClaims,
    /// Full effective capability projection.
    pub capabilities: CapabilityProjectionV2,
    /// Lossless canonical IPC definitions.
    pub ipc: IpcProjectionV2,
    /// Runtime/ABI requirements.
    pub runtime: RuntimeRequirements,
    /// Dependency graph and digest.
    pub dependencies: crate::DependencyClaims,
}

impl PackageClaimsV2 {
    /// Validates package identity and all derived commitment fields.
    pub fn validate(
        &self,
        coordinate: &Coordinate,
        version: &CanonicalSemVer,
    ) -> StationResult<()> {
        if self.embedded_identity.coordinate() != coordinate
            || self.embedded_identity.version() != version
        {
            return Err(StationError::InvalidEvent(
                "embedded package identity does not match publication",
            ));
        }
        if self.manifest_digest.algorithm() != DigestAlgorithm::Blake3
            || self.capsule_content_digest.algorithm() != DigestAlgorithm::Blake3
        {
            return Err(StationError::InvalidEvent(
                "manifest/content digest requires BLAKE3",
            ));
        }
        self.wit.verify()?;
        self.ipc.verify()?;
        self.capabilities.validate()?;
        self.runtime.verify()?;
        self.dependencies.verify()?;
        if self.components.digest.algorithm() != DigestAlgorithm::Blake3 {
            return Err(StationError::InvalidEvent(
                "component digest requires BLAKE3",
            ));
        }
        if self.capabilities.declaration_digest().algorithm() != DigestAlgorithm::Blake3 {
            return Err(StationError::InvalidEvent(
                "capability digest requires BLAKE3",
            ));
        }
        if self.components.count > 1 {
            return Err(StationError::InvalidEvent(
                "v2 publication supports zero or one component",
            ));
        }
        Ok(())
    }

    /// Computes the package digest over every v2 package field.
    pub fn derived_package_digest(
        &self,
        coordinate: &Coordinate,
        version: &CanonicalSemVer,
    ) -> Digest {
        let mut bytes = PACKAGE_V2_DOMAIN.to_vec();
        put_text(&mut bytes, &coordinate.to_string());
        put_text(&mut bytes, &version.to_string());
        put_digest(&mut bytes, &self.manifest_digest);
        put_digest(&mut bytes, &self.capsule_content_digest);
        bytes.extend_from_slice(&self.components.count.to_le_bytes());
        put_digest(&mut bytes, &self.components.digest);
        put_u64(&mut bytes, self.wit.files.len() as u64);
        for (path, digest) in &self.wit.files {
            put_text(&mut bytes, path);
            put_digest(&mut bytes, digest);
        }
        put_digest(&mut bytes, &self.wit.aggregate);
        put_capability_projection(&mut bytes, &self.capabilities);
        put_ipc_projection(&mut bytes, &self.ipc);
        put_text(&mut bytes, self.runtime.runtime());
        put_text(&mut bytes, self.runtime.abi());
        put_digest(&mut bytes, self.runtime.digest());
        put_u64(&mut bytes, self.dependencies.dependencies().len() as u64);
        for dependency in self.dependencies.dependencies() {
            put_text(&mut bytes, &dependency.coordinate().to_string());
            put_text(&mut bytes, dependency.requirement());
            bytes.push(u8::from(dependency.optional()));
        }
        put_digest(&mut bytes, self.dependencies.digest());
        Digest::blake3(&bytes)
    }
}

/// Immutable v2 publication record.  v1 remains represented by
/// [`crate::PublicationRecord`] for read-only migration and history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicationRecordV2 {
    schema: String,
    station_id: StationId,
    coordinate: Coordinate,
    version: CanonicalSemVer,
    artifact: CapsuleArtifactV2,
    metadata: BTreeMap<String, String>,
    publisher: PublisherIdentity,
    source: SourceProvenance,
    package: PackageClaimsV2,
    provenance: BuildProvenance,
    embedded_provenance: Option<EmbeddedProvenanceEvidence>,
    publication_digest: Digest,
}

/// Input used to seal a v2 publication record.
#[derive(Clone, Debug)]
pub struct PublicationRecordV2Input {
    /// Schema must be `station-v2`.
    pub schema: String,
    /// Station identity.
    pub station_id: StationId,
    /// Capsule coordinate.
    pub coordinate: Coordinate,
    /// Canonical version.
    pub version: CanonicalSemVer,
    /// Raw artifact transport descriptor.
    pub artifact: CapsuleArtifactV2,
    /// Deterministic metadata.
    pub metadata: BTreeMap<String, String>,
    /// Publisher attribution.
    pub publisher: PublisherIdentity,
    /// Source repository provenance.
    pub source: SourceProvenance,
    /// Complete package projection.
    pub package: PackageClaimsV2,
    /// External build provenance.
    pub provenance: BuildProvenance,
    /// Embedded archive provenance evidence, if present.
    pub embedded_provenance: Option<EmbeddedProvenanceEvidence>,
}

impl PublicationRecordV2 {
    /// Seals v2 fields and derives the versioned publication digest.
    pub fn seal(input: PublicationRecordV2Input) -> StationResult<Self> {
        if input.schema != PUBLICATION_SCHEMA_V2 {
            return Err(StationError::InvalidEvent("unsupported publication schema"));
        }
        if input
            .metadata
            .keys()
            .any(|key| key.is_empty() || key.contains('\0'))
            || input.metadata.values().any(|value| value.contains('\0'))
        {
            return Err(StationError::InvalidEvent(
                "metadata contains an empty key or NUL",
            ));
        }
        input.package.validate(&input.coordinate, &input.version)?;
        input.artifact.validate()?;
        if input
            .package
            .derived_package_digest(&input.coordinate, &input.version)
            != *input.package.embedded_identity.package_digest()
        {
            return Err(StationError::InvalidEvent(
                "package digest does not match v2 fields",
            ));
        }
        if let Some(evidence) = &input.embedded_provenance
            && evidence.content_digest != input.package.capsule_content_digest
        {
            return Err(StationError::InvalidEvent(
                "embedded provenance content digest does not match package",
            ));
        }
        let mut record = Self {
            schema: input.schema,
            station_id: input.station_id,
            coordinate: input.coordinate,
            version: input.version,
            artifact: input.artifact,
            metadata: input.metadata,
            publisher: input.publisher,
            source: input.source,
            package: input.package,
            provenance: input.provenance,
            embedded_provenance: input.embedded_provenance,
            publication_digest: Digest::blake3(&[0; 32]),
        };
        record.publication_digest =
            Digest::blake3(&[PUBLICATION_V2_DOMAIN, &record.canonical_bytes()].concat());
        Ok(record)
    }

    /// Returns the fixed v2 schema.
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// Returns the publication key.
    pub fn key(&self) -> crate::PublicationKey {
        crate::PublicationKey::new(
            self.station_id.clone(),
            self.coordinate.clone(),
            self.version.clone(),
        )
    }

    /// Returns the Station identity bound by this publication.
    pub fn station_id(&self) -> &StationId {
        &self.station_id
    }

    /// Returns the capsule coordinate.
    pub fn coordinate(&self) -> &Coordinate {
        &self.coordinate
    }

    /// Returns the canonical publication version.
    pub fn version(&self) -> &CanonicalSemVer {
        &self.version
    }

    /// Returns the publisher attribution.
    pub fn publisher(&self) -> &PublisherIdentity {
        &self.publisher
    }

    /// Returns source repository provenance.
    pub fn source(&self) -> &SourceProvenance {
        &self.source
    }

    /// Returns deterministic publication metadata.
    pub fn metadata(&self) -> &BTreeMap<String, String> {
        &self.metadata
    }

    /// Returns the publication digest.
    pub fn publication_digest(&self) -> &Digest {
        &self.publication_digest
    }

    /// Returns the package projection.
    pub fn package(&self) -> &PackageClaimsV2 {
        &self.package
    }

    /// Returns the raw transport descriptor.
    pub fn artifact(&self) -> &CapsuleArtifactV2 {
        &self.artifact
    }

    /// Returns external build provenance.
    pub fn provenance(&self) -> &BuildProvenance {
        &self.provenance
    }

    /// Returns embedded archive provenance evidence.
    pub fn embedded_provenance(&self) -> Option<&EmbeddedProvenanceEvidence> {
        self.embedded_provenance.as_ref()
    }

    /// Canonical bytes excluding the publication domain prefix and digest.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, &self.schema);
        put_text(&mut bytes, self.station_id.as_str());
        put_text(&mut bytes, &self.coordinate.to_string());
        put_text(&mut bytes, &self.version.to_string());
        put_u64(&mut bytes, self.artifact.size);
        put_text(&mut bytes, &self.artifact.media_type);
        put_u64(&mut bytes, self.artifact.locations.len() as u64);
        for location in &self.artifact.locations {
            put_text(&mut bytes, location.as_str());
        }
        put_selected_digest(&mut bytes, &self.artifact.transport.sha256);
        put_selected_digest(&mut bytes, &self.artifact.transport.blake3);
        put_text(&mut bytes, self.publisher.actor().as_str());
        put_digest(&mut bytes, self.publisher.signing_key());
        put_text(&mut bytes, self.source.repository().as_str());
        bytes.extend_from_slice(&self.source.github_owner_id().to_le_bytes());
        bytes.extend_from_slice(&self.source.github_repository_id().to_le_bytes());
        put_text(&mut bytes, self.source.commit().as_str());
        put_text(&mut bytes, self.source.tree().as_str());
        put_text(&mut bytes, self.source.release_ref());
        put_optional_text(&mut bytes, self.source.subdirectory());
        put_digest(&mut bytes, self.source.source_digest());
        put_text(
            &mut bytes,
            self.package
                .embedded_identity
                .coordinate()
                .to_string()
                .as_str(),
        );
        put_text(
            &mut bytes,
            &self.package.embedded_identity.version().to_string(),
        );
        put_digest(&mut bytes, self.package.embedded_identity.package_digest());
        put_digest(&mut bytes, &self.package.manifest_digest);
        put_digest(&mut bytes, &self.package.capsule_content_digest);
        bytes.extend_from_slice(&self.package.components.count.to_le_bytes());
        put_digest(&mut bytes, &self.package.components.digest);
        put_u64(&mut bytes, self.package.wit.files.len() as u64);
        for (path, digest) in &self.package.wit.files {
            put_text(&mut bytes, path);
            put_digest(&mut bytes, digest);
        }
        put_digest(&mut bytes, &self.package.wit.aggregate);
        put_capability_projection(&mut bytes, &self.package.capabilities);
        put_ipc_projection(&mut bytes, &self.package.ipc);
        put_text(&mut bytes, self.package.runtime.runtime());
        put_text(&mut bytes, self.package.runtime.abi());
        put_digest(&mut bytes, self.package.runtime.digest());
        put_u64(
            &mut bytes,
            self.package.dependencies.dependencies().len() as u64,
        );
        for dependency in self.package.dependencies.dependencies() {
            put_text(&mut bytes, &dependency.coordinate().to_string());
            put_text(&mut bytes, dependency.requirement());
            bytes.push(u8::from(dependency.optional()));
        }
        put_digest(&mut bytes, self.package.dependencies.digest());
        put_text(&mut bytes, self.provenance.predicate_type());
        put_digest(&mut bytes, self.provenance.statement_digest());
        put_text(&mut bytes, self.provenance.builder().as_str());
        put_text(&mut bytes, self.provenance.attestation_identity());
        match &self.embedded_provenance {
            Some(evidence) => {
                bytes.push(1);
                bytes.extend_from_slice(&evidence.schema_version.to_le_bytes());
                put_text(&mut bytes, &evidence.algorithm);
                put_digest(&mut bytes, &evidence.content_digest);
                put_text(&mut bytes, &evidence.signer);
                put_digest(&mut bytes, &evidence.envelope_digest);
            }
            None => bytes.push(0),
        }
        put_u64(&mut bytes, self.metadata.len() as u64);
        for (key, value) in &self.metadata {
            put_text(&mut bytes, key);
            put_text(&mut bytes, value);
        }
        bytes
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicationRecordV2Wire {
    schema: String,
    station_id: StationId,
    coordinate: Coordinate,
    version: CanonicalSemVer,
    artifact: CapsuleArtifactV2,
    metadata: BTreeMap<String, String>,
    publisher: PublisherIdentity,
    source: SourceProvenance,
    package: PackageClaimsV2,
    provenance: BuildProvenance,
    embedded_provenance: Option<EmbeddedProvenanceEvidence>,
    publication_digest: Digest,
}

impl Serialize for PublicationRecordV2 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        PublicationRecordV2Wire {
            schema: self.schema.clone(),
            station_id: self.station_id.clone(),
            coordinate: self.coordinate.clone(),
            version: self.version.clone(),
            artifact: self.artifact.clone(),
            metadata: self.metadata.clone(),
            publisher: self.publisher.clone(),
            source: self.source.clone(),
            package: self.package.clone(),
            provenance: self.provenance.clone(),
            embedded_provenance: self.embedded_provenance.clone(),
            publication_digest: self.publication_digest.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PublicationRecordV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = PublicationRecordV2Wire::deserialize(deserializer)?;
        let expected = wire.publication_digest.clone();
        let record = Self::seal(PublicationRecordV2Input {
            schema: wire.schema,
            station_id: wire.station_id,
            coordinate: wire.coordinate,
            version: wire.version,
            artifact: wire.artifact,
            metadata: wire.metadata,
            publisher: wire.publisher,
            source: wire.source,
            package: wire.package,
            provenance: wire.provenance,
            embedded_provenance: wire.embedded_provenance,
        })
        .map_err(serde::de::Error::custom)?;
        if record.publication_digest != expected {
            return Err(serde::de::Error::custom(
                StationError::PublicationDigestMismatch,
            ));
        }
        Ok(record)
    }
}

#[cfg(test)]
#[path = "publication_v2_tests.rs"]
mod tests;
