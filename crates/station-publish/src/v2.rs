use super::*;

const MAX_WIT_FILE_BYTES: usize = 1 << 20;
/// Read-only seam for v2 records before output.
pub trait PublicationPreflightV2 {
    /// Return the v2 record occupying `key`, if any.
    fn existing(&self, key: &PublicationKey) -> Result<Option<PublicationRecordV2>, PublishError>;
}

/// A preflight source containing no v2 records.
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyPreflightV2;

impl PublicationPreflightV2 for EmptyPreflightV2 {
    fn existing(&self, _key: &PublicationKey) -> Result<Option<PublicationRecordV2>, PublishError> {
        Ok(None)
    }
}

/// Classification result and not-yet-written v2 publication document.
#[derive(Clone, Debug)]
pub struct PreparedPublicationV2 {
    pub(crate) record: PublicationRecordV2,
    pub(crate) classification: PublicationClassification,
    pub(crate) output_path: PathBuf,
    pub(crate) artifact_path: PathBuf,
    pub(crate) artifact_output_path: PathBuf,
    pub(crate) artifact_bytes: Vec<u8>,
    pub(crate) station_base: MirrorUrl,
    pub(crate) output_dir: PathBuf,
}

impl PreparedPublicationV2 {
    /// Sealed typed v2 publication record.
    #[must_use]
    pub fn record(&self) -> &PublicationRecordV2 {
        &self.record
    }

    /// New/idempotent/equivocation classification.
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

    /// Canonical content-addressed artifact path.
    #[must_use]
    pub fn artifact_output_path(&self) -> &Path {
        &self.artifact_output_path
    }

    /// Exact artifact bytes used to derive both transport digests.
    #[must_use]
    pub fn artifact_bytes(&self) -> &[u8] {
        &self.artifact_bytes
    }

    /// Canonical Station Pages base used for artifact output.
    #[must_use]
    pub fn station_base(&self) -> &MirrorUrl {
        &self.station_base
    }

    /// Explicit output directory.
    #[must_use]
    pub fn output_dir(&self) -> &Path {
        &self.output_dir
    }

    /// Canonical JSON bytes for the v2 record.
    pub fn json_bytes(&self) -> Result<Vec<u8>, PublishError> {
        Ok(serde_json::to_vec_pretty(&self.record)?)
    }
}

/// Prepare a strict v2 publication from an installable `.capsule` archive.
///
/// The original [`prepare`] function remains available for v1 migration and
/// read-only fixtures. New admission/publication paths must call this v2
/// entrypoint so v1 records cannot be emitted accidentally.
pub fn prepare_v2<P: PublicationPreflightV2>(
    options: &PublishOptions,
    preflight: &P,
) -> Result<PreparedPublicationV2, PublishError> {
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
    if manifest.components.len() > 1 {
        return Err(PublishError::Manifest(
            "station-v2 publication supports zero or one component".into(),
        ));
    }

    let component_set_bytes = canonical_component_set_bytes(&entries, &manifest)?;
    let component_digest = Digest::blake3(&component_set_bytes);
    let components = ComponentClaimsV2::new(manifest.components.len() as u32, component_digest)
        .map_err(PublishError::Protocol)?;
    let content_tree = canonical_content_tree(&entries)?;
    let wit = canonical_wit_claims(&entries)?;
    let manifest_digest = manifest_digest(manifest_bytes);
    let capabilities = derive_capability_projection(&manifest)?;
    let ipc = IpcProjectionV2::new(manifest.canonical_ipc_projection())
        .map_err(PublishError::Protocol)?;
    let dependencies = derive_dependencies(&manifest)?;
    let runtime = RuntimeRequirements::new(options.runtime.clone(), options.abi.clone())
        .map_err(PublishError::Protocol)?;
    let artifact_bytes = fs::read(&options.artifact_path)?;
    let sha256 = Sha256::digest(&artifact_bytes);
    let sha256 = Digest::from_bytes(DigestAlgorithm::Sha256, sha256.as_slice())?;
    let blake3 = Digest::blake3(&artifact_bytes);
    let transport = astrid_station_protocol::CapsuleTransportDigests::new(sha256, blake3.clone())
        .map_err(PublishError::Protocol)?;
    let artifact_hex = blake3.hex();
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
    let artifact = CapsuleArtifactV2::new(
        artifact_bytes.len() as u64,
        MEDIA_TYPE,
        artifact_locations,
        transport,
    )
    .map_err(PublishError::Protocol)?;
    let embedded_provenance = parse_embedded_provenance(&entries, &content_tree)?;
    let package_seed = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            options.coordinate.clone(),
            options.version.clone(),
            Digest::blake3(&[0; 32]),
        ),
        manifest_digest,
        capsule_content_digest: content_tree.digest.clone(),
        components,
        wit,
        capabilities,
        ipc,
        runtime,
        dependencies,
    };
    let package_digest = package_seed.derived_package_digest(&options.coordinate, &options.version);
    let package = PackageClaimsV2 {
        embedded_identity: EmbeddedPackageIdentity::new(
            options.coordinate.clone(),
            options.version.clone(),
            package_digest.clone(),
        ),
        ..package_seed
    };
    if package.derived_package_digest(&options.coordinate, &options.version) != package_digest {
        return Err(PublishError::Manifest(
            "v2 package digest is not self-consistent".into(),
        ));
    }
    let record = PublicationRecordV2::seal(PublicationRecordV2Input {
        schema: astrid_station_protocol::PUBLICATION_SCHEMA_V2.to_owned(),
        station_id: options.station_id.clone(),
        coordinate: options.coordinate.clone(),
        version: options.version.clone(),
        artifact,
        metadata: BTreeMap::new(),
        publisher: options.publisher.clone(),
        source: options.source.clone(),
        package,
        provenance: options.provenance.clone(),
        embedded_provenance,
    })
    .map_err(PublishError::Protocol)?;
    let key = record.key();
    let existing = preflight.existing(&key)?;
    let classification = match existing {
        None => PublicationClassification::New,
        Some(existing) if existing.publication_digest() == record.publication_digest() => {
            PublicationClassification::Idempotent
        }
        Some(_) => PublicationClassification::Equivocation,
    };
    if classification == PublicationClassification::Equivocation {
        return Err(PublishError::Equivocation(key));
    }
    let output_path = FilePreflight::new(&options.output_dir).record_path(&key);
    let artifact_output_path = options.output_dir.join(artifact_relative_path);
    Ok(PreparedPublicationV2 {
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

/// Verify an already-downloaded `.capsule` against every commitment in a
/// sealed v2 publication record.
///
/// This is the consumer-side counterpart to [`prepare_v2`]. It deliberately
/// accepts bytes instead of a path so callers can verify the exact transport
/// payload before any private handoff or cache write. Raw transport digests,
/// the canonical Capsule.toml identity, installed-content tree, component and
/// WIT claims, effective capabilities, full IPC projection, dependencies,
/// runtime, package identity, and embedded provenance are all recomputed.
pub fn verify_capsule_against_record_v2(
    archive_bytes: &[u8],
    record: &PublicationRecordV2,
) -> Result<(), PublishError> {
    if archive_bytes.len() as u64 > super::MAX_ARCHIVE_BYTES {
        return Err(PublishError::Archive(format!(
            "compressed archive is {} bytes; limit is {}",
            archive_bytes.len(),
            super::MAX_ARCHIVE_BYTES
        )));
    }
    if archive_bytes.len() as u64 != record.artifact().size {
        return Err(PublishError::Archive(format!(
            "artifact size {} does not match record size {}",
            archive_bytes.len(),
            record.artifact().size
        )));
    }
    let actual_sha256 = Digest::from_bytes(
        DigestAlgorithm::Sha256,
        Sha256::digest(archive_bytes).as_slice(),
    )
    .map_err(PublishError::Protocol)?;
    let actual_blake3 = Digest::blake3(archive_bytes);
    if actual_sha256 != record.artifact().transport.sha256.digest
        || actual_blake3 != record.artifact().transport.blake3.digest
    {
        return Err(PublishError::Archive(
            "artifact transport digest does not match sealed v2 record".into(),
        ));
    }

    let entries = super::read_capsule_entries_from_bytes(archive_bytes)?;
    super::validate_archive_manifest_tag(&entries)?;
    let manifest_bytes = entries
        .get("Capsule.toml")
        .ok_or_else(|| PublishError::Archive("archive is missing Capsule.toml".into()))?;
    let manifest_text = std::str::from_utf8(manifest_bytes)
        .map_err(|error| PublishError::Manifest(format!("Capsule.toml is not UTF-8: {error}")))?;
    let manifest = super::parse_capsule_manifest(manifest_text).map_err(PublishError::Manifest)?;
    manifest
        .validate_publishing_boundary()
        .map_err(PublishError::Manifest)?;
    if manifest.package.publish == Some(false) {
        return Err(PublishError::Manifest(
            "package.publish=false cannot be admitted".into(),
        ));
    }
    if manifest.package.name != record.coordinate().name.as_str() {
        return Err(PublishError::Manifest(
            "manifest package.name does not match sealed coordinate".into(),
        ));
    }
    let manifest_version = CanonicalSemVer::parse(&manifest.package.version)
        .map_err(|error| PublishError::Manifest(format!("invalid package.version: {error}")))?;
    if manifest_version != *record.version() {
        return Err(PublishError::Manifest(
            "manifest package.version does not match sealed version".into(),
        ));
    }
    match manifest.package.astrid_version.as_deref() {
        Some(runtime) if runtime != record.package().runtime.runtime() => {
            return Err(PublishError::Manifest(
                "manifest package.astrid-version does not match sealed runtime".into(),
            ));
        }
        None if record.package().runtime.runtime() != "*" => {
            return Err(PublishError::Manifest(
                "manifest without package.astrid-version requires runtime `*`".into(),
            ));
        }
        _ => {}
    }
    if let Some(repository) = &manifest.package.repository
        && repository != record.source().repository().as_str()
    {
        return Err(PublishError::Manifest(
            "manifest repository does not match sealed source".into(),
        ));
    }
    if manifest.components.len() > 1 {
        return Err(PublishError::Manifest(
            "station-v2 publication supports zero or one component".into(),
        ));
    }

    let component_set = super::canonical_component_set_bytes(&entries, &manifest)?;
    let component_digest = Digest::blake3(&component_set);
    let components = ComponentClaimsV2::new(manifest.components.len() as u32, component_digest)
        .map_err(PublishError::Protocol)?;
    let content_tree = canonical_content_tree(&entries)?;
    let wit = canonical_wit_claims(&entries)?;
    let expected_manifest = super::manifest_digest(manifest_bytes);
    let capabilities = derive_capability_projection(&manifest)?;
    let ipc = IpcProjectionV2::new(manifest.canonical_ipc_projection())
        .map_err(PublishError::Protocol)?;
    let dependencies = derive_dependencies(&manifest)?;
    let package = record.package();
    package.validate(record.coordinate(), record.version())?;
    if package.manifest_digest != expected_manifest {
        return Err(PublishError::Manifest(
            "sealed manifest digest does not match Capsule.toml".into(),
        ));
    }
    if package.capsule_content_digest != content_tree.digest {
        return Err(PublishError::Manifest(
            "sealed content-tree digest does not match archive".into(),
        ));
    }
    if package.components != components {
        return Err(PublishError::Manifest(
            "sealed component commitment does not match archive".into(),
        ));
    }
    if package.wit != wit {
        return Err(PublishError::Manifest(
            "sealed WIT map/aggregate does not match archive".into(),
        ));
    }
    if package.capabilities != capabilities {
        return Err(PublishError::Manifest(
            "sealed capability projection does not match Capsule.toml".into(),
        ));
    }
    if package.ipc != ipc {
        return Err(PublishError::Manifest(
            "sealed IPC projection does not match Capsule.toml".into(),
        ));
    }
    if package.dependencies != dependencies {
        return Err(PublishError::Manifest(
            "sealed dependency claims do not match Capsule.toml".into(),
        ));
    }
    if package.derived_package_digest(record.coordinate(), record.version())
        != *package.embedded_identity.package_digest()
    {
        return Err(PublishError::Manifest(
            "sealed package identity digest is not self-consistent".into(),
        ));
    }
    let embedded = parse_embedded_provenance(&entries, &content_tree)?;
    if embedded != record.embedded_provenance().cloned() {
        return Err(PublishError::Archive(
            "sealed embedded provenance does not match archive".into(),
        ));
    }
    Ok(())
}

fn canonical_content_tree(
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<CapsuleContentTree, PublishError> {
    let records = entries
        .iter()
        .filter(|(path, _)| path.as_str() != CAPSULE_PROVENANCE_FILE)
        .map(|(path, bytes)| {
            CapsuleContentRecord::new(path.clone(), bytes.len() as u64, Digest::blake3(bytes))
                .map_err(PublishError::Protocol)
        })
        .collect::<Result<Vec<_>, _>>()?;
    CapsuleContentTree::from_records(records).map_err(PublishError::Protocol)
}

fn canonical_wit_claims(
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<WitFileClaims, PublishError> {
    let mut files = BTreeMap::new();
    for (path, bytes) in entries {
        let first_segment = path.split('/').next().unwrap_or_default();
        if first_segment.eq_ignore_ascii_case("wit") && first_segment != "wit" {
            return Err(PublishError::Archive(format!(
                "WIT directory must use the canonical lowercase path: {path:?}"
            )));
        }
        if path == "wit" {
            return Err(PublishError::Archive(
                "WIT directory entry must not be a regular file".into(),
            ));
        }
        if !path.starts_with("wit/") {
            continue;
        }
        let relative = path
            .strip_prefix("wit/")
            .ok_or_else(|| PublishError::Archive("invalid WIT path prefix".into()))?;
        if !relative.ends_with(".wit") || relative == ".wit" {
            return Err(PublishError::Archive(format!(
                "WIT file path {path:?} must end in lowercase .wit"
            )));
        }
        if bytes.len() > MAX_WIT_FILE_BYTES {
            return Err(PublishError::Archive(format!(
                "WIT file {path:?} is {} bytes; limit is {MAX_WIT_FILE_BYTES}",
                bytes.len()
            )));
        }
        if files
            .insert(relative.to_owned(), Digest::blake3(bytes))
            .is_some()
        {
            return Err(PublishError::Archive(format!(
                "duplicate canonical WIT path {relative:?}"
            )));
        }
    }
    WitFileClaims::new(files).map_err(PublishError::Protocol)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EmbeddedProvenanceWire {
    schema_version: u32,
    algorithm: String,
    content_digest: String,
    signer: serde_json::Value,
    signature: serde_json::Value,
}

fn parse_embedded_provenance(
    entries: &BTreeMap<String, Vec<u8>>,
    content_tree: &CapsuleContentTree,
) -> Result<Option<EmbeddedProvenanceEvidence>, PublishError> {
    let Some(bytes) = entries.get(CAPSULE_PROVENANCE_FILE) else {
        return Ok(None);
    };
    let wire: EmbeddedProvenanceWire = serde_json::from_slice(bytes).map_err(|error| {
        PublishError::Archive(format!("invalid {CAPSULE_PROVENANCE_FILE}: {error}"))
    })?;
    let content_hex = wire
        .content_digest
        .strip_prefix("blake3:")
        .unwrap_or(&wire.content_digest);
    if content_hex.len() != 64
        || !content_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(PublishError::Archive(
            "embedded provenance content_digest must be 64 lowercase hexadecimal bytes".into(),
        ));
    }
    let content_bytes = (0..32)
        .map(|index| {
            let high = hex_value(content_hex.as_bytes()[index * 2])?;
            let low = hex_value(content_hex.as_bytes()[index * 2 + 1])?;
            Some((high << 4) | low)
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            PublishError::Archive("invalid embedded provenance content digest".into())
        })?;
    let content_digest = Digest::from_bytes(DigestAlgorithm::Blake3, content_bytes)
        .map_err(PublishError::Protocol)?;
    if content_digest != content_tree.digest {
        return Err(PublishError::Archive(
            "embedded provenance content digest does not match archive content tree".into(),
        ));
    }
    let signer = match wire.signer {
        serde_json::Value::String(value) => value,
        value => value.to_string(),
    };
    let _ = wire.signature;
    EmbeddedProvenanceEvidence::new(
        wire.schema_version,
        wire.algorithm,
        content_digest,
        signer,
        Digest::blake3(bytes),
    )
    .map(Some)
    .map_err(PublishError::Protocol)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
