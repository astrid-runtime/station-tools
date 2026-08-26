#![deny(missing_docs)]
#![forbid(unsafe_code)]

//! Offline preparation of Station publication records.
//!
//! This crate intentionally has no HTTP, GitHub, signing, or git dependency.
//! It reads an already-built installable archive, derives claims from the
//! exact bytes, and emits a typed [`PublicationRecord`].  A caller supplies
//! all publisher, source, provenance, and Station identity;
//! omitted identity is an error rather than a guessed value.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Cursor, Read};
use std::path::{Component as PathComponent, Path, PathBuf};

use astrid_station_protocol::{
    ArtifactDescriptor, BuildProvenance, CanonicalSemVer, CapabilityClaims, CapabilityProjectionV2,
    CapsuleArtifactV2, CapsuleContentRecord, CapsuleContentTree, CapsuleName, ComponentClaimsV2,
    Coordinate, DependencyClaims, DependencySpec, Digest, DigestAlgorithm, EmbeddedPackageIdentity,
    EmbeddedProvenanceEvidence, IpcProjectionV2, MirrorUrl, Namespace, PackageClaimsV2,
    PublicationClassification, PublicationKey, PublicationRecord, PublicationRecordV2,
    PublicationRecordV2Input, PublisherIdentity, RuntimeRequirements, SourceProvenance,
    StationError, StationId, WitFileClaims,
};
use flate2::read::GzDecoder;
use sha2::{Digest as Sha2Digest, Sha256};
use tar::Archive;
use thiserror::Error;

mod manifest;
mod output;
mod v2;

use manifest::{CapsuleManifestAdapter, manifest_digest, parse_capsule_manifest};
pub use output::{WriteOutcome, write_submission};
pub use v2::verify_capsule_against_record_v2;
pub use v2::{EmptyPreflightV2, PreparedPublicationV2, PublicationPreflightV2, prepare_v2};

const MEDIA_TYPE: &str = "application/vnd.astrid.capsule";
const PACKAGE_DOMAIN: &[u8] = b"astrid:station:package-claims:v1\0";
const COMPONENT_SET_DOMAIN: &[u8] = b"astrid:station:component-set:v1\0";
const CAPABILITY_DOMAIN: &[u8] = b"astrid:station:capability-claims:v1\0";
const IPC_DOMAIN: &[u8] = b"astrid:station:ipc-claims:v1\0";
const WIT_DOMAIN: &[u8] = b"astrid:station:wit-claims:v1\0";
const CAPSULE_PROVENANCE_FILE: &str = "Capsule.provenance.json";

/// Maximum compressed archive bytes accepted by offline preparation.
pub const MAX_ARCHIVE_BYTES: u64 = 50 * 1024 * 1024;
/// Maximum decompressed bytes retained across archive entries.
pub const MAX_ARCHIVE_CONTENT_BYTES: u64 = 50 * 1024 * 1024;
/// Maximum bytes retained for one regular archive entry.
pub const MAX_ARCHIVE_ENTRY_BYTES: u64 = 50 * 1024 * 1024;
/// Maximum number of regular archive entries accepted.
pub const MAX_ARCHIVE_ENTRIES: usize = 100_000;

/// Errors returned while preparing or writing a publication.
#[derive(Debug, Error)]
pub enum PublishError {
    /// An archive or output filesystem operation failed.
    #[error("publication I/O failed: {0}")]
    Io(#[from] io::Error),
    /// The capsule archive is malformed or does not contain a required claim.
    #[error("invalid capsule archive: {0}")]
    Archive(String),
    /// The embedded Capsule.toml could not be parsed or disagrees with CLI identity.
    #[error("invalid capsule manifest: {0}")]
    Manifest(String),
    /// A supplied protocol value failed its structural validation.
    #[error("invalid publication input: {0}")]
    Input(String),
    /// The domain protocol rejected a typed value or sealed record.
    #[error("publication protocol error: {0}")]
    Protocol(#[from] StationError),
    /// A publication JSON document could not be read or written.
    #[error("publication JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    /// The same coordinate/version already has a different immutable digest.
    #[error("same-coordinate publication equivocation at {0}")]
    Equivocation(PublicationKey),
    /// The preflight source was asked to provide an unsupported remote lookup.
    #[error("remote publication lookup is unavailable in offline preparation")]
    RemoteLookup,
}

/// All caller-supplied identity needed to prepare one publication.
#[derive(Clone, Debug)]
pub struct PublishOptions {
    /// Existing installable `.capsule` path.
    pub artifact_path: PathBuf,
    /// Target Station identifier.
    pub station_id: StationId,
    /// Canonical HTTPS Pages `/v1` base URL for the target Station.
    pub station_base: MirrorUrl,
    /// Capsule coordinate requested by the caller.
    pub coordinate: Coordinate,
    /// Canonical publication version requested by the caller.
    pub version: CanonicalSemVer,
    /// Original artifact URL(s) to put in the immutable record.
    pub artifact_locations: Vec<MirrorUrl>,
    /// Explicit publisher actor and signing-key fingerprint.
    pub publisher: PublisherIdentity,
    /// Explicit source repository and immutable git provenance.
    pub source: SourceProvenance,
    /// Explicit build statement and attestation identity.
    pub provenance: BuildProvenance,
    /// Runtime requirement string.  It must agree with `package.astrid-version`.
    pub runtime: String,
    /// Component Model ABI requirement.  This is explicit because an archive
    /// does not safely encode a human-compatible runtime ABI claim.
    pub abi: String,
    /// Explicit output directory.  No default or home-directory fallback exists.
    pub output_dir: PathBuf,
}

impl PublishOptions {
    /// Creates publication options.  Empty URLs, runtime/ABI, or output paths
    /// are rejected during [`prepare`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        artifact_path: impl Into<PathBuf>,
        station_id: StationId,
        station_base: MirrorUrl,
        coordinate: Coordinate,
        version: CanonicalSemVer,
        artifact_locations: Vec<MirrorUrl>,
        publisher: PublisherIdentity,
        source: SourceProvenance,
        provenance: BuildProvenance,
        runtime: impl Into<String>,
        abi: impl Into<String>,
        output_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            artifact_path: artifact_path.into(),
            station_id,
            station_base,
            coordinate,
            version,
            artifact_locations,
            publisher,
            source,
            provenance,
            runtime: runtime.into(),
            abi: abi.into(),
            output_dir: output_dir.into(),
        }
    }
}

/// Read-only seam used to classify an occupied coordinate before output.
/// Implementations may read a local checkout, a fixture, or a previously
/// verified Station snapshot; this crate never performs a remote request.
pub trait PublicationPreflight {
    /// Return the record occupying `key`, if any.
    ///
    /// # Errors
    ///
    /// Implementations report malformed local records or unavailable lookup
    /// state as [`PublishError`].
    fn existing(&self, key: &PublicationKey) -> Result<Option<PublicationRecord>, PublishError>;
}

/// A preflight source containing no records.
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyPreflight;

impl PublicationPreflight for EmptyPreflight {
    fn existing(&self, _key: &PublicationKey) -> Result<Option<PublicationRecord>, PublishError> {
        Ok(None)
    }
}

/// Local preflight source reading canonical records beneath a directory.
#[derive(Debug, Clone)]
pub struct FilePreflight {
    root: PathBuf,
}

impl FilePreflight {
    /// Reads records from `root/records/<namespace>/<name>/<version>.json`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Returns the path used for a record in a PR-ready output tree.
    #[must_use]
    pub fn record_path(&self, key: &PublicationKey) -> PathBuf {
        self.root
            .join("records")
            .join(key.coordinate.namespace.as_str())
            .join(key.coordinate.name.as_str())
            .join(format!("{}.json", key.version))
    }
}

impl PublicationPreflight for FilePreflight {
    fn existing(&self, key: &PublicationKey) -> Result<Option<PublicationRecord>, PublishError> {
        let mut path = self.record_path(key);
        if !path.exists() {
            // Read legacy preparation trees without ever writing them.  New
            // submissions are always emitted beneath `records/`.
            let legacy = self
                .root
                .join("releases")
                .join(key.coordinate.namespace.as_str())
                .join(key.coordinate.name.as_str())
                .join(format!("{}.json", key.version));
            if legacy.exists() {
                path = legacy;
            }
        }
        reject_output_symlinks(&self.root, &path)?;
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(PublishError::Input(format!(
                    "record path is a symlink: {}",
                    path.display()
                )));
            }
            Err(error) => return Err(PublishError::Io(error)),
            Ok(_) => {}
        }
        let bytes = fs::read(&path)?;
        let record = serde_json::from_slice::<PublicationRecord>(&bytes)?;
        if record.key() != *key {
            return Err(PublishError::Input(format!(
                "record at {} is bound to {}, expected {}",
                path.display(),
                record.key(),
                key
            )));
        }
        Ok(Some(record))
    }
}

/// Classification result and not-yet-written publication document.
#[derive(Clone, Debug)]
pub struct PreparedPublication {
    pub(crate) record: PublicationRecord,
    pub(crate) classification: PublicationClassification,
    pub(crate) output_path: PathBuf,
    pub(crate) artifact_path: PathBuf,
    pub(crate) artifact_output_path: PathBuf,
    pub(crate) artifact_bytes: Vec<u8>,
    pub(crate) station_base: MirrorUrl,
    pub(crate) output_dir: PathBuf,
}

impl PreparedPublication {
    /// Sealed typed publication record.
    #[must_use]
    pub fn record(&self) -> &PublicationRecord {
        &self.record
    }

    /// New/idempotent/equivocation classification from preflight.
    #[must_use]
    pub const fn classification(&self) -> PublicationClassification {
        self.classification
    }

    /// Canonical output path under the explicit output directory.
    #[must_use]
    pub fn output_path(&self) -> &Path {
        &self.output_path
    }

    /// Exact source artifact path used for hashing.
    #[must_use]
    pub fn artifact_path(&self) -> &Path {
        &self.artifact_path
    }

    /// Canonical content-addressed artifact path in the source repository.
    #[must_use]
    pub fn artifact_output_path(&self) -> &Path {
        &self.artifact_output_path
    }

    /// Canonical Station Pages `/v1` base supplied by the caller.
    #[must_use]
    pub fn station_base(&self) -> &MirrorUrl {
        &self.station_base
    }

    /// Canonical JSON bytes for the typed publication record.
    pub fn json_bytes(&self) -> Result<Vec<u8>, PublishError> {
        Ok(serde_json::to_vec_pretty(&self.record)?)
    }
}

/// Prepare a publication using a caller-supplied read-only preflight seam.
///
/// # Errors
///
/// Returns an error for malformed archives, missing claims, invalid typed
/// inputs, preflight failures, or same-coordinate equivocation.
pub fn prepare<P: PublicationPreflight>(
    options: &PublishOptions,
    preflight: &P,
) -> Result<PreparedPublication, PublishError> {
    validate_options(options)?;
    let entries = read_capsule_entries(&options.artifact_path)?;
    validate_archive_manifest_tag(&entries)?;
    let manifest_bytes = entries
        .get("Capsule.toml")
        .ok_or_else(|| PublishError::Archive("archive is missing Capsule.toml".into()))?;
    let manifest_text = std::str::from_utf8(manifest_bytes)
        .map_err(|error| PublishError::Manifest(format!("Capsule.toml is not UTF-8: {error}")))?;
    let manifest = parse_capsule_manifest(manifest_text).map_err(PublishError::Manifest)?;
    manifest
        .validate_publishing_boundary()
        .map_err(PublishError::Manifest)?;
    validate_manifest_identity(&manifest, options)?;

    let component_set_bytes = canonical_component_set_bytes(&entries, &manifest)?;
    let wit_bytes = canonical_wit_bytes(&entries)?;
    let manifest_digest = manifest_digest(manifest_bytes);
    let component_digest = Digest::blake3(&component_set_bytes);
    let wit_digest = Digest::blake3(&wit_bytes);
    let capabilities = derive_capabilities(&manifest)?;
    let dependencies = derive_dependencies(&manifest)?;
    let runtime = RuntimeRequirements::new(options.runtime.clone(), options.abi.clone())
        .map_err(PublishError::Protocol)?;
    let package_digest = package_digest(
        &options.coordinate,
        &options.version,
        &manifest_digest,
        &component_digest,
        &wit_digest,
        &capabilities,
        &runtime,
        &dependencies,
    );
    let embedded = EmbeddedPackageIdentity::new(
        options.coordinate.clone(),
        options.version.clone(),
        package_digest,
    );
    let package = astrid_station_protocol::PackageClaims::new(
        embedded,
        manifest_digest,
        component_digest,
        wit_digest,
        capabilities.clone(),
        runtime.clone(),
        dependencies.clone(),
    );
    let artifact_bytes = fs::read(&options.artifact_path)?;
    let sha256 = Sha256::digest(&artifact_bytes);
    let sha256 = Digest::from_bytes(DigestAlgorithm::Sha256, sha256.as_slice())?;
    let artifact_digest = Digest::blake3(&artifact_bytes);
    let artifact_hex = artifact_digest.hex();
    let artifact_relative_path = format!(
        "artifacts/blake3/{}/{}.capsule",
        &artifact_hex[..2],
        artifact_hex
    );
    let station_artifact_url = MirrorUrl::new(format!(
        "{}/{}",
        options.station_base.as_str().trim_end_matches('/'),
        artifact_relative_path
    ))?;
    let mut artifact_locations = options.artifact_locations.clone();
    artifact_locations.push(station_artifact_url);
    artifact_locations.sort();
    artifact_locations.dedup();
    let artifact = ArtifactDescriptor::new_with_digest_set(
        artifact_bytes.len() as u64,
        MEDIA_TYPE,
        artifact_locations,
        vec![artifact_digest, sha256],
    )?;
    let record = PublicationRecord::seal(astrid_station_protocol::PublicationRecordInput {
        schema: astrid_station_protocol::SchemaVersion::v1(),
        station_id: options.station_id.clone(),
        coordinate: options.coordinate.clone(),
        version: options.version.clone(),
        artifact,
        metadata: BTreeMap::new(),
        publisher: options.publisher.clone(),
        source: options.source.clone(),
        package,
        provenance: options.provenance.clone(),
    })?;
    verify_derived_commitments(
        &record,
        manifest_bytes,
        &component_set_bytes,
        &wit_bytes,
        &capabilities,
        &runtime,
        &dependencies,
        &artifact_bytes,
    )?;
    let key = record.key();
    let existing = preflight.existing(&key)?;
    let classification = record.classify_against(existing.as_ref());
    if classification == PublicationClassification::Equivocation {
        return Err(PublishError::Equivocation(key));
    }
    let output_path = FilePreflight::new(&options.output_dir).record_path(&key);
    let artifact_output_path = options.output_dir.join(artifact_relative_path);
    Ok(PreparedPublication {
        record,
        classification,
        output_path,
        artifact_path: options.artifact_path.clone(),
        artifact_output_path,
        artifact_bytes,
        station_base: options.station_base.clone(),
        output_dir: options.output_dir.clone(),
    })
}

fn validate_options(options: &PublishOptions) -> Result<(), PublishError> {
    if options.artifact_path.as_os_str().is_empty() {
        return Err(PublishError::Input("artifact path is required".into()));
    }
    if options.output_dir.as_os_str().is_empty() {
        return Err(PublishError::Input("output directory is required".into()));
    }
    if options.runtime.trim().is_empty() || options.abi.trim().is_empty() {
        return Err(PublishError::Input(
            "runtime and ABI requirements are required".into(),
        ));
    }
    if options.station_base.as_str().is_empty() {
        return Err(PublishError::Input("station base URL is required".into()));
    }
    if !options
        .station_base
        .as_str()
        .trim_end_matches('/')
        .ends_with("/v1")
    {
        return Err(PublishError::Input(
            "station base URL must be the canonical Pages /v1 base".into(),
        ));
    }
    Ok(())
}

fn validate_manifest_identity(
    manifest: &CapsuleManifestAdapter,
    options: &PublishOptions,
) -> Result<(), PublishError> {
    if manifest.package.publish == Some(false) {
        return Err(PublishError::Manifest(
            "package.publish = false forbids publication".into(),
        ));
    }
    if manifest.package.name != options.coordinate.name.as_str() {
        return Err(PublishError::Manifest(format!(
            "manifest package.name {:?} does not match {}",
            manifest.package.name, options.coordinate.name
        )));
    }
    let manifest_version = CanonicalSemVer::parse(&manifest.package.version)
        .map_err(|error| PublishError::Manifest(error.to_string()))?;
    if manifest_version != options.version {
        return Err(PublishError::Manifest(format!(
            "manifest package.version {} does not match {}",
            manifest_version, options.version
        )));
    }
    match manifest.package.astrid_version.as_deref() {
        Some(required_runtime) if required_runtime != options.runtime => {
            return Err(PublishError::Manifest(format!(
                "runtime requirement {:?} does not match package.astrid-version {:?}",
                options.runtime, required_runtime
            )));
        }
        None if options.runtime != "*" => {
            return Err(PublishError::Manifest(
                "a manifest without package.astrid-version requires explicit runtime `*`".into(),
            ));
        }
        Some(_) | None => {}
    }
    if let Some(repository) = &manifest.package.repository {
        let repository = MirrorUrl::new(repository.clone())
            .map_err(|error| PublishError::Manifest(error.to_string()))?;
        if repository != *options.source.repository() {
            return Err(PublishError::Manifest(
                "manifest repository does not match source.repository".into(),
            ));
        }
    }
    Ok(())
}

fn derive_capabilities(
    manifest: &CapsuleManifestAdapter,
) -> Result<CapabilityClaims, PublishError> {
    let effective = manifest.effective_capabilities();
    let names = effective.held_names();
    let declaration_digest = effective.canonical_digest();
    let projection = manifest.canonical_ipc_projection();
    CapabilityClaims::new_with_digests(names, Digest::blake3(&projection), declaration_digest)
        .map_err(PublishError::Protocol)
}

fn derive_capability_projection(
    manifest: &CapsuleManifestAdapter,
) -> Result<CapabilityProjectionV2, PublishError> {
    let effective = manifest.effective_capabilities();
    CapabilityProjectionV2::new(
        effective.uplink,
        effective.net,
        effective.kv,
        effective.fs_read,
        effective.fs_write,
        effective.host_process,
        effective.allow_persistent,
        effective.net_bind,
        effective.net_connect,
        effective.identity,
        effective.allow_prompt_injection,
    )
    .map_err(PublishError::Protocol)
}

fn derive_dependencies(
    manifest: &CapsuleManifestAdapter,
) -> Result<DependencyClaims, PublishError> {
    let mut dependencies = Vec::new();
    for (namespace, interfaces) in &manifest.imports {
        let namespace = Namespace::new(namespace.clone())
            .map_err(|error| PublishError::Manifest(error.to_string()))?;
        for (name, import) in interfaces {
            let name = CapsuleName::new(name.clone())
                .map_err(|error| PublishError::Manifest(error.to_string()))?;
            let coordinate = Coordinate::new(namespace.clone(), name);
            dependencies.push(
                DependencySpec::new(coordinate, import.version.to_string(), import.optional)
                    .map_err(PublishError::Protocol)?,
            );
        }
    }
    DependencyClaims::new(dependencies).map_err(PublishError::Protocol)
}

#[allow(clippy::too_many_arguments)]
fn package_digest(
    coordinate: &Coordinate,
    version: &CanonicalSemVer,
    manifest_digest: &Digest,
    component_digest: &Digest,
    wit_digest: &Digest,
    capabilities: &CapabilityClaims,
    runtime: &RuntimeRequirements,
    dependencies: &DependencyClaims,
) -> Digest {
    let mut bytes = PACKAGE_DOMAIN.to_vec();
    put_text(&mut bytes, &coordinate.to_string());
    put_text(&mut bytes, &version.to_string());
    put_digest(&mut bytes, manifest_digest);
    put_digest(&mut bytes, component_digest);
    put_digest(&mut bytes, wit_digest);
    put_u64(&mut bytes, capabilities.capabilities().len() as u64);
    for capability in capabilities.capabilities() {
        put_text(&mut bytes, capability);
    }
    put_digest(&mut bytes, capabilities.declaration_digest());
    put_digest(&mut bytes, capabilities.effective_ipc_digest());
    put_text(&mut bytes, runtime.runtime());
    put_text(&mut bytes, runtime.abi());
    put_digest(&mut bytes, runtime.digest());
    put_u64(&mut bytes, dependencies.dependencies().len() as u64);
    for dependency in dependencies.dependencies() {
        put_text(&mut bytes, &dependency.coordinate().to_string());
        put_text(&mut bytes, dependency.requirement());
        bytes.push(u8::from(dependency.optional()));
    }
    put_digest(&mut bytes, dependencies.digest());
    Digest::blake3(&bytes)
}

/// Recompute every publication-bound value immediately before handing the
/// record to a caller. This keeps future refactors from accidentally copying a
/// redundant digest or a caller-supplied alias into the immutable record.
#[allow(clippy::too_many_arguments)]
fn verify_derived_commitments(
    record: &PublicationRecord,
    manifest_bytes: &[u8],
    component_set_bytes: &[u8],
    wit_bytes: &[u8],
    capabilities: &CapabilityClaims,
    runtime: &RuntimeRequirements,
    dependencies: &DependencyClaims,
    artifact_bytes: &[u8],
) -> Result<(), PublishError> {
    let expected_manifest = manifest_digest(manifest_bytes);
    if record.manifest_digest() != &expected_manifest {
        return Err(PublishError::Manifest(
            "record manifest digest does not match tagged Capsule.toml bytes".into(),
        ));
    }
    let expected_component = Digest::blake3(component_set_bytes);
    if record.component_digest() != &expected_component {
        return Err(PublishError::Manifest(
            "record component digest does not match archive component set".into(),
        ));
    }
    let expected_wit = Digest::blake3(wit_bytes);
    if record.wit_digest() != &expected_wit {
        return Err(PublishError::Manifest(
            "record WIT digest does not match archive WIT set".into(),
        ));
    }
    if record.capabilities() != capabilities {
        return Err(PublishError::Manifest(
            "record capability commitments differ from Capsule.toml".into(),
        ));
    }
    if record.runtime() != runtime {
        return Err(PublishError::Manifest(
            "record runtime/ABI commitment differs from caller claim".into(),
        ));
    }
    if record.dependencies() != dependencies {
        return Err(PublishError::Manifest(
            "record dependency commitments differ from Capsule.toml".into(),
        ));
    }
    let expected_package = package_digest(
        record.coordinate(),
        record.version(),
        &expected_manifest,
        &expected_component,
        &expected_wit,
        capabilities,
        runtime,
        dependencies,
    );
    if record.embedded_package().package_digest() != &expected_package {
        return Err(PublishError::Manifest(
            "record package digest does not match derived commitments".into(),
        ));
    }
    let expected_blake3 = Digest::blake3(artifact_bytes);
    let expected_sha256 =
        Digest::from_bytes(DigestAlgorithm::Sha256, Sha256::digest(artifact_bytes))
            .map_err(PublishError::Protocol)?;
    let mut expected_artifact_digests = vec![expected_blake3, expected_sha256];
    expected_artifact_digests.sort();
    if record.artifact().digests() != expected_artifact_digests.as_slice() {
        return Err(PublishError::Archive(
            "record artifact digests do not match archive bytes".into(),
        ));
    }
    Ok(())
}

fn read_capsule_entries(path: &Path) -> Result<BTreeMap<String, Vec<u8>>, PublishError> {
    let compressed_size = fs::metadata(path)?.len();
    if compressed_size > MAX_ARCHIVE_BYTES {
        return Err(PublishError::Archive(format!(
            "compressed archive is {compressed_size} bytes; limit is {MAX_ARCHIVE_BYTES}"
        )));
    }
    let file = File::open(path)?;
    read_capsule_entries_from_reader(GzDecoder::new(file))
}

pub(crate) fn read_capsule_entries_from_bytes(
    bytes: &[u8],
) -> Result<BTreeMap<String, Vec<u8>>, PublishError> {
    if bytes.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(PublishError::Archive(format!(
            "compressed archive is {} bytes; limit is {MAX_ARCHIVE_BYTES}",
            bytes.len()
        )));
    }
    read_capsule_entries_from_reader(GzDecoder::new(Cursor::new(bytes)))
}

fn read_capsule_entries_from_reader<R: Read>(
    reader: R,
) -> Result<BTreeMap<String, Vec<u8>>, PublishError> {
    let mut archive = Archive::new(reader);
    let mut entries = BTreeMap::new();
    let mut total_size = 0_u64;
    let mut entry_count = 0_usize;
    for entry in archive
        .entries()
        .map_err(|error| PublishError::Archive(error.to_string()))?
    {
        let mut entry = entry.map_err(|error| PublishError::Archive(error.to_string()))?;
        let path = normalized_entry_path(&entry)?;
        if !entry.header().entry_type().is_file() {
            if entry.header().entry_type().is_dir() {
                continue;
            }
            return Err(PublishError::Archive(format!(
                "unsupported non-regular archive entry {path:?}"
            )));
        }
        let entry_size = entry.size();
        if entry_size > MAX_ARCHIVE_ENTRY_BYTES {
            return Err(PublishError::Archive(format!(
                "archive entry {path:?} is {entry_size} bytes; limit is {MAX_ARCHIVE_ENTRY_BYTES}"
            )));
        }
        total_size = total_size
            .checked_add(entry_size)
            .ok_or_else(|| PublishError::Archive("archive content size overflow".into()))?;
        if total_size > MAX_ARCHIVE_CONTENT_BYTES {
            return Err(PublishError::Archive(format!(
                "decompressed archive content exceeds {MAX_ARCHIVE_CONTENT_BYTES} bytes"
            )));
        }
        if entries.contains_key(&path) {
            return Err(PublishError::Archive(format!(
                "duplicate archive entry {path:?}"
            )));
        }
        entry_count = entry_count
            .checked_add(1)
            .ok_or_else(|| PublishError::Archive("archive entry count overflow".into()))?;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(PublishError::Archive(format!(
                "archive contains more than {MAX_ARCHIVE_ENTRIES} regular entries"
            )));
        }
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        if entries.insert(path.clone(), bytes).is_some() {
            return Err(PublishError::Archive(format!(
                "archive contains duplicate entry {path:?}"
            )));
        }
    }
    Ok(entries)
}

/// Require exactly one case-sensitive, tagged `Capsule.toml` archive entry.
/// A second casing would otherwise let a producer and a consumer bind
/// different manifest bytes while both believe they are reading the canonical
/// file.
fn validate_archive_manifest_tag(entries: &BTreeMap<String, Vec<u8>>) -> Result<(), PublishError> {
    let candidates = entries
        .keys()
        .filter(|path| path.eq_ignore_ascii_case("Capsule.toml"))
        .collect::<Vec<_>>();
    match candidates.as_slice() {
        [] => Err(PublishError::Archive(
            "archive is missing tagged Capsule.toml".into(),
        )),
        [path] if path.as_str() == "Capsule.toml" => Ok(()),
        [path] => Err(PublishError::Archive(format!(
            "archive manifest entry {path:?} is not the tagged Capsule.toml path"
        ))),
        _ => Err(PublishError::Archive(
            "archive contains multiple case variants of tagged Capsule.toml".into(),
        )),
    }
}

fn reject_output_symlinks(root: &Path, path: &Path) -> Result<(), PublishError> {
    let root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    if !path.starts_with(&root) {
        return Err(PublishError::Input(
            "output path escaped the explicit output directory".into(),
        ));
    }
    let relative = path
        .strip_prefix(&root)
        .map_err(|_| PublishError::Input("output path escaped output directory".into()))?;
    // Inspect every existing component up to (and including) the explicit
    // root.  `/var` is a platform-owned alias on macOS; rejecting that stable
    // system prefix would make every `tempdir()`-based output unusable, so it
    // is the one intentionally permitted ancestor.
    let mut ancestor = PathBuf::new();
    for component in root.components() {
        ancestor.push(component.as_os_str());
        if ancestor == Path::new("/var") {
            continue;
        }
        match fs::symlink_metadata(&ancestor) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(PublishError::Input(format!(
                    "output path contains symlink ancestor {}",
                    ancestor.display()
                )));
            }
            Ok(_) | Err(_) => {}
        }
    }
    let mut current = root.clone();
    for component in relative.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(PublishError::Input(format!(
                        "output path contains symlink component {}",
                        current.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(PublishError::Io(error)),
        }
    }
    Ok(())
}

fn normalized_entry_path<R: Read>(entry: &tar::Entry<'_, R>) -> Result<String, PublishError> {
    let path = entry
        .path()
        .map_err(|error| PublishError::Archive(error.to_string()))?;
    let mut pieces = Vec::new();
    for component in path.components() {
        match component {
            PathComponent::Normal(piece) => {
                let piece = piece
                    .to_str()
                    .ok_or_else(|| PublishError::Archive("archive path is not UTF-8".into()))?;
                if piece.is_empty()
                    || piece.contains('\\')
                    || piece.contains('\0')
                    || piece.chars().any(char::is_control)
                {
                    return Err(PublishError::Archive("unsafe archive path".into()));
                }
                pieces.push(piece);
            }
            PathComponent::CurDir
            | PathComponent::ParentDir
            | PathComponent::RootDir
            | PathComponent::Prefix(_) => {
                return Err(PublishError::Archive(format!(
                    "unsafe archive path {}",
                    path.display()
                )));
            }
        }
    }
    if pieces.is_empty() {
        return Err(PublishError::Archive("empty archive path".into()));
    }
    Ok(pieces.join("/"))
}

fn canonical_component_set_bytes(
    entries: &BTreeMap<String, Vec<u8>>,
    manifest: &CapsuleManifestAdapter,
) -> Result<Vec<u8>, PublishError> {
    let mut components = BTreeMap::new();
    for component in &manifest.components {
        let path = canonical_manifest_path(&component.path)?;
        let bytes = entries.get(&path).ok_or_else(|| {
            PublishError::Archive(format!("component {path:?} is not in archive"))
        })?;
        if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
            return Err(PublishError::Archive(format!(
                "component {path:?} is not a WebAssembly binary"
            )));
        }
        if let Some(expected) = &component.hash {
            let expected = Digest::parse(expected).map_err(|error| {
                PublishError::Manifest(format!(
                    "component {path:?} hash is not an algorithm-tagged digest: {error}"
                ))
            })?;
            let actual = Digest::blake3(bytes);
            if expected.algorithm() != DigestAlgorithm::Blake3 || expected != actual {
                return Err(PublishError::Manifest(format!(
                    "component {path:?} hash does not match archive bytes"
                )));
            }
        }
        if components.insert(path.clone(), bytes).is_some() {
            return Err(PublishError::Manifest(format!(
                "duplicate canonical component path {path:?}"
            )));
        }
    }

    let mut projection = COMPONENT_SET_DOMAIN.to_vec();
    put_u64(&mut projection, components.len() as u64);
    for (path, content) in components {
        put_text(&mut projection, &path);
        put_u64(&mut projection, content.len() as u64);
        projection.extend_from_slice(content);
    }
    Ok(projection)
}

fn canonical_manifest_path(path: &Path) -> Result<String, PublishError> {
    let mut pieces = Vec::new();
    for component in path.components() {
        match component {
            PathComponent::Normal(piece) => {
                let piece = piece
                    .to_str()
                    .ok_or_else(|| PublishError::Manifest("component path is not UTF-8".into()))?;
                if piece.is_empty()
                    || piece.contains(['\\', '\0'])
                    || piece.chars().any(char::is_control)
                {
                    return Err(PublishError::Manifest(
                        "component path contains an unsafe segment".into(),
                    ));
                }
                pieces.push(piece);
            }
            PathComponent::CurDir => {}
            PathComponent::ParentDir | PathComponent::RootDir | PathComponent::Prefix(_) => {
                return Err(PublishError::Manifest(format!(
                    "component path is not a safe relative path: {}",
                    path.display()
                )));
            }
        }
    }
    if pieces.is_empty() {
        return Err(PublishError::Manifest("component path is empty".into()));
    }
    Ok(pieces.join("/"))
}

fn canonical_wit_bytes(entries: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, PublishError> {
    let wit: Vec<(&String, &Vec<u8>)> = entries
        .iter()
        .filter(|(path, _)| path.as_str() == "wit" || path.starts_with("wit/"))
        .collect();
    let mut bytes = WIT_DOMAIN.to_vec();
    put_u64(&mut bytes, wit.len() as u64);
    for (path, content) in wit {
        put_text(&mut bytes, path);
        put_u64(&mut bytes, content.len() as u64);
        bytes.extend_from_slice(content);
    }
    Ok(bytes)
}

fn put_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn put_text(bytes: &mut Vec<u8>, value: &str) {
    put_u64(bytes, value.len() as u64);
    bytes.extend_from_slice(value.as_bytes());
}

fn put_digest(bytes: &mut Vec<u8>, digest: &Digest) {
    put_text(bytes, &digest.to_string());
}

fn put_capability_flag(bytes: &mut Vec<u8>, name: &str, enabled: bool) {
    put_text(bytes, name);
    bytes.push(u8::from(enabled));
}

fn put_capability_values(bytes: &mut Vec<u8>, name: &str, values: &[String]) {
    put_text(bytes, name);
    put_u64(bytes, values.len() as u64);
    for value in values {
        put_text(bytes, value);
    }
}

/// Serialize a prepared publication in the same shape as its output file.
///
/// # Errors
///
/// Returns an error if the typed record cannot be serialized.
pub fn canonical_json(prepared: &PreparedPublication) -> Result<String, PublishError> {
    Ok(serde_json::to_string_pretty(&prepared.record)? + "\n")
}

#[cfg(test)]
mod tests;
