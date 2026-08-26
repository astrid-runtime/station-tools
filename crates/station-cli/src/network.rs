//! Anonymous Station TUF resolution and bounded artifact verification.

use astrid_station_client::{ClientConfig, ResolvedPublication, StationClient};
use astrid_station_protocol::{
    CanonicalSemVer, Coordinate, Digest, DigestAlgorithm, LockRecordV2, PublicationRecordV2,
    StationId, StationIdentity, TrustRootFingerprint,
};
#[cfg(test)]
use astrid_station_tuf::MemoryTransport;
use astrid_station_tuf::{OfflinePolicy, TrustConfig, VerificationMode};
use futures::StreamExt;
use sha2::{Digest as Sha2Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tough::{HttpTransportBuilder, Transport};
use url::Url;

use crate::model::{StationSource, reject_existing_symlink_ancestors};
use crate::storage::{SourceStore, StationPaths};
use crate::{CliError, MAX_ARTIFACT_BYTES, MAX_LOCK_BYTES};

/// One resolved record and its source-bound lock.
#[derive(Clone, Debug)]
pub struct Resolution {
    /// Configured source used, never a fallback candidate.
    pub source: StationSource,
    /// Station identity from the source's pinned root.
    pub identity: StationIdentity,
    /// Verified publication and lifecycle state.
    pub publication: ResolvedPublication,
    /// Immutable lock derived from the verified record.
    pub lock: LockRecordV2,
    /// True only for an explicit exact-lock cache read that allowed expired metadata.
    pub offline_expiry_allowed: bool,
}

#[cfg(test)]
static HTTP_TRANSPORT_BUILDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Build an anonymous HTTP transport with bounded retry behavior.
fn transport() -> tough::HttpTransport {
    #[cfg(test)]
    HTTP_TRANSPORT_BUILDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    HttpTransportBuilder::new()
        .tries(2)
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .build()
}

#[cfg(test)]
thread_local! {
    static TEST_TRANSPORT: std::cell::RefCell<Option<astrid_station_tuf::MemoryTransport>> =
        const { std::cell::RefCell::new(None) };
    static TEST_ARTIFACT_TRANSPORT: std::cell::RefCell<Option<MemoryTransport>> =
        const { std::cell::RefCell::new(None) };
}

/// Resolve a coordinate from one explicitly named source.
pub async fn resolve(
    store: &SourceStore,
    paths: &StationPaths,
    source_id: &str,
    coordinate: &Coordinate,
    requirement: &semver::VersionReq,
    prerelease: bool,
    lock: Option<&LockRecordV2>,
) -> Result<Resolution, CliError> {
    #[cfg(test)]
    if let Some(test_transport) = TEST_TRANSPORT.with(|slot| slot.borrow().clone()) {
        return resolve_with(
            store,
            paths,
            source_id,
            coordinate,
            requirement,
            prerelease,
            lock,
            || test_transport,
        )
        .await;
    }
    resolve_with(
        store,
        paths,
        source_id,
        coordinate,
        requirement,
        prerelease,
        lock,
        transport,
    )
    .await
}

#[cfg(test)]
pub(crate) fn install_test_transport(transport: astrid_station_tuf::MemoryTransport) {
    TEST_TRANSPORT.with(|slot| *slot.borrow_mut() = Some(transport));
}

#[cfg(test)]
pub(crate) fn clear_test_transport() {
    TEST_TRANSPORT.with(|slot| *slot.borrow_mut() = None);
    TEST_ARTIFACT_TRANSPORT.with(|slot| *slot.borrow_mut() = None);
}

#[cfg(test)]
pub(crate) fn install_test_artifact_transport(transport: MemoryTransport) {
    TEST_ARTIFACT_TRANSPORT.with(|slot| *slot.borrow_mut() = Some(transport));
}

/// Resolve using an injected transport. Production callers use HTTP.
#[allow(
    clippy::too_many_arguments,
    reason = "CLI resolve keeps source, coordinate, lock, and transport explicit"
)]
async fn resolve_with<T, F>(
    store: &SourceStore,
    paths: &StationPaths,
    source_id: &str,
    coordinate: &Coordinate,
    requirement: &semver::VersionReq,
    prerelease: bool,
    lock: Option<&LockRecordV2>,
    transport: F,
) -> Result<Resolution, CliError>
where
    T: Transport + Clone + Send + Sync + 'static,
    F: FnOnce() -> T,
{
    let source = store.get(source_id)?;
    if !source.enabled {
        return Err(CliError::DisabledSource {
            id: source.id.clone(),
        });
    }
    let (identity, trust, cache) = client_parts(&source, paths, VerificationMode::Online)?;
    if let Some(lock) = lock
        && (lock.station_id() != &identity.station_id || lock.trust_root() != &identity.trust_root)
    {
        return Err(CliError::Network {
            operation: "resolve Station lock".to_owned(),
            message: "lock belongs to another configured source".to_owned(),
        });
    }
    let client = StationClient::new(ClientConfig::new(trust, cache));
    let http = transport();
    let publication = match lock {
        Some(lock) => {
            client
                .resolve_with_lock(http, coordinate, requirement, lock)
                .await?
        }
        None if prerelease => {
            client
                .resolve_prerelease(http, coordinate, requirement)
                .await?
        }
        None => client.resolve(http, coordinate, requirement).await?,
    };
    let lock = LockRecordV2::from_publication(&identity, &publication.record)?;
    Ok(Resolution {
        source,
        identity,
        publication,
        lock,
        offline_expiry_allowed: false,
    })
}

/// Resolve one exact source-bound lock entirely from authenticated local cache state.
///
/// The caller has explicitly accepted that cached TUF metadata may be expired.
/// This function does not construct or accept a network transport.
pub async fn resolve_offline(
    store: &SourceStore,
    paths: &StationPaths,
    source_id: &str,
    coordinate: &Coordinate,
    requirement: &semver::VersionReq,
    lock: &LockRecordV2,
) -> Result<Resolution, CliError> {
    let source = store.get(source_id)?;
    if !source.enabled {
        return Err(CliError::DisabledSource {
            id: source.id.clone(),
        });
    }
    let (identity, trust, cache) = client_parts(
        &source,
        paths,
        VerificationMode::Offline(OfflinePolicy::AllowExpired),
    )?;
    if lock.station_id() != &identity.station_id || lock.trust_root() != &identity.trust_root {
        return Err(CliError::InvalidInput {
            field: "lock",
            message: "lock belongs to another configured source".to_owned(),
        });
    }
    if lock.coordinate() != coordinate {
        return Err(CliError::InvalidInput {
            field: "lock",
            message: format!(
                "lock coordinate {} does not match requested {coordinate}",
                lock.coordinate()
            ),
        });
    }
    if !requirement.matches(lock.version().as_version()) {
        return Err(CliError::InvalidInput {
            field: "lock",
            message: format!(
                "locked version {} does not satisfy requirement {requirement}",
                lock.version()
            ),
        });
    }
    let client = StationClient::new(ClientConfig::new(trust, cache));
    let publication = client
        .resolve_locked_offline(lock, OfflinePolicy::AllowExpired)
        .await?;
    Ok(Resolution {
        source,
        identity,
        publication,
        lock: lock.clone(),
        offline_expiry_allowed: true,
    })
}

/// Refresh and persist one source's verified TUF high-water sidecar.
pub async fn update_source(
    store: &SourceStore,
    paths: &StationPaths,
    source_id: &str,
) -> Result<StationSource, CliError> {
    let source = store.get(source_id)?;
    let (_, trust, _) = client_parts(&source, paths, VerificationMode::Online)?;
    let verified = astrid_station_tuf::load(trust, transport()).await?;
    let bytes = serde_json::to_vec(verified.state()).map_err(|source| CliError::Serialize {
        message: source.to_string(),
    })?;
    let snapshot = crate::model::VerifiedSnapshot::new(verified.state().snapshot_version, &bytes)?;
    store.update_snapshot(source.id.clone().as_str(), snapshot)
}

/// Resolve one exact version from one source.
pub async fn resolve_exact(
    store: &SourceStore,
    paths: &StationPaths,
    source_id: &str,
    coordinate: &Coordinate,
    version: &CanonicalSemVer,
    lock: Option<&LockRecordV2>,
) -> Result<Resolution, CliError> {
    let requirement = semver::VersionReq::parse(&format!("={version}")).map_err(|source| {
        CliError::InvalidInput {
            field: "version",
            message: source.to_string(),
        }
    })?;
    resolve(
        store,
        paths,
        source_id,
        coordinate,
        &requirement,
        true,
        lock,
    )
    .await
}

/// Download one artifact locator anonymously and verify every sealed digest/size binding.
pub async fn fetch_artifact(
    publication: &PublicationRecordV2,
    output: &Path,
) -> Result<PathBuf, CliError> {
    #[cfg(test)]
    if let Some(test_transport) = TEST_ARTIFACT_TRANSPORT.with(|slot| slot.borrow().clone()) {
        return fetch_artifact_with_transport(publication, output, &test_transport).await;
    }
    fetch_artifact_with_transport(publication, output, &transport()).await
}

async fn fetch_artifact_with_transport<T: Transport + ?Sized>(
    publication: &PublicationRecordV2,
    output: &Path,
    http: &T,
) -> Result<PathBuf, CliError> {
    validate_output_path(output)?;
    if output.exists() {
        return Err(CliError::InvalidInput {
            field: "output",
            message: format!("refusing to overwrite existing path {}", output.display()),
        });
    }
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| CliError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    restrict_directory(parent)?;
    let mut last_error = None;
    for location in &publication.artifact().locations {
        let url = Url::parse(location.as_str()).map_err(|source| CliError::UrlParse {
            value: location.to_string(),
            message: source.to_string(),
        })?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            last_error = Some(CliError::InsecureUrl(location.to_string()));
            continue;
        }
        match read_transport(http, url.clone(), publication.artifact().size).await {
            Ok(bytes) => match verify_artifact(publication, &bytes) {
                Ok(()) => {
                    if let Err(error) = astrid_station_publish::verify_capsule_against_record_v2(
                        &bytes,
                        publication,
                    ) {
                        last_error = Some(CliError::Publish(error));
                    } else {
                        atomic_write_private(output, &bytes)?;
                        return Ok(output.to_path_buf());
                    }
                }
                Err(error) => last_error = Some(error),
            },
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| CliError::Network {
        operation: "download Station artifact".to_owned(),
        message: "no signed artifact locator was available".to_owned(),
    }))
}

/// Read from any tough transport with a hard byte bound. Used by unit tests as well as HTTP.
pub async fn read_transport<T: Transport + ?Sized>(
    transport: &T,
    url: Url,
    expected_size: u64,
) -> Result<Vec<u8>, CliError> {
    if expected_size > MAX_ARTIFACT_BYTES {
        return Err(CliError::Bound {
            path: PathBuf::from(url.to_string()),
            size: expected_size,
            limit: MAX_ARTIFACT_BYTES,
        });
    }
    let mut stream = transport
        .fetch(url.clone())
        .await
        .map_err(|source| CliError::Network {
            operation: "fetch Station artifact".to_owned(),
            message: source.to_string(),
        })?;
    let mut bytes = Vec::with_capacity(expected_size as usize);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|source| CliError::Network {
            operation: "read Station artifact".to_owned(),
            message: source.to_string(),
        })?;
        let next = bytes.len().saturating_add(chunk.len());
        if next as u64 > MAX_ARTIFACT_BYTES || next as u64 > expected_size {
            return Err(CliError::Bound {
                path: PathBuf::from(url.to_string()),
                size: next as u64,
                limit: expected_size.min(MAX_ARTIFACT_BYTES),
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() as u64 != expected_size {
        return Err(CliError::Network {
            operation: "read Station artifact".to_owned(),
            message: format!(
                "length mismatch: expected {expected_size}, got {}",
                bytes.len()
            ),
        });
    }
    Ok(bytes)
}

fn verify_artifact(publication: &PublicationRecordV2, bytes: &[u8]) -> Result<(), CliError> {
    if bytes.len() as u64 != publication.artifact().size {
        return Err(CliError::Network {
            operation: "verify Station artifact".to_owned(),
            message: format!(
                "length mismatch: expected {}, got {}",
                publication.artifact().size,
                bytes.len()
            ),
        });
    }
    let expected_sha256 = publication.artifact().transport.sha256();
    let actual_sha256 = Digest::from_bytes(DigestAlgorithm::Sha256, Sha256::digest(bytes))?;
    if actual_sha256 != *expected_sha256 {
        return Err(CliError::DigestMismatch {
            expected: expected_sha256.to_string(),
            supplied: actual_sha256.to_string(),
        });
    }
    let expected_blake3 = publication.artifact().transport.blake3();
    let actual_blake3 = Digest::blake3(bytes);
    if actual_blake3 != *expected_blake3 {
        return Err(CliError::DigestMismatch {
            expected: expected_blake3.to_string(),
            supplied: actual_blake3.to_string(),
        });
    }
    Ok(())
}

fn source_identity(source: &StationSource) -> Result<StationIdentity, CliError> {
    Ok(StationIdentity::new(
        StationId::new(source.id.clone())?,
        TrustRootFingerprint::parse(&source.root.fingerprint)?,
    ))
}

fn client_parts(
    source: &StationSource,
    paths: &StationPaths,
    mode: VerificationMode,
) -> Result<(StationIdentity, TrustConfig, PathBuf), CliError> {
    let identity = source_identity(source)?;
    let root_bytes = source.root.bytes()?;
    let base = Url::parse(&source.base_url).map_err(|parse_error| CliError::UrlParse {
        value: source.base_url.clone(),
        message: parse_error.to_string(),
    })?;
    let state = paths.source_state(&source.id);
    prepare_private_directory(&state, "Station state")?;
    let datastore = state.join("trusted-state.json");
    reject_existing_symlink_ancestors(&datastore, "Station trusted state")?;
    let metadata = state.join("metadata");
    prepare_private_directory(&metadata, "Station metadata cache")?;
    let cache = state.join("cache");
    prepare_private_directory(&cache, "Station object cache")?;
    let trust = TrustConfig::new(
        identity.clone(),
        root_bytes,
        base.clone(),
        base,
        datastore,
        metadata,
    )?
    .mode(mode)
    .timeout(Duration::from_secs(30));
    Ok((identity, trust, cache))
}

fn prepare_private_directory(path: &Path, kind: &'static str) -> Result<(), CliError> {
    reject_existing_symlink_ancestors(path, kind)?;
    fs::create_dir_all(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    reject_existing_symlink_ancestors(path, kind)?;
    restrict_directory(path)
}

fn validate_output_path(path: &Path) -> Result<(), CliError> {
    crate::model::validate_path(path, "output")?;
    reject_existing_symlink_ancestors(path, "output")?;
    if let Ok(metadata) = fs::symlink_metadata(path)
        && metadata.file_type().is_symlink()
    {
        return Err(CliError::InvalidInput {
            field: "output",
            message: "output path may not be a symlink".to_owned(),
        });
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if let Ok(metadata) = fs::symlink_metadata(&current)
            && metadata.file_type().is_symlink()
        {
            return Err(CliError::InvalidInput {
                field: "output",
                message: format!("output ancestor is a symlink: {}", current.display()),
            });
        }
    }
    Ok(())
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::Builder::new()
        .prefix(".astrid-station-artifact-")
        .suffix(".capsule")
        .tempfile_in(parent)
        .map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| CliError::Io {
                path: temporary.path().to_path_buf(),
                source,
            })?;
    }
    use std::io::Write;
    temporary.write_all(bytes).map_err(|source| CliError::Io {
        path: temporary.path().to_path_buf(),
        source,
    })?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|source| CliError::Io {
            path: temporary.path().to_path_buf(),
            source,
        })?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| CliError::Io {
            path: path.to_path_buf(),
            source: error.error,
        })?;
    Ok(())
}

fn restrict_directory(path: &Path) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
            CliError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

/// Read a lock file with its strict size bound.
pub fn read_lock(path: &Path) -> Result<LockRecordV2, CliError> {
    crate::model::validate_path(path, "lock")?;
    let metadata = fs::symlink_metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CliError::InvalidInput {
            field: "lock",
            message: "lock must be a regular file".to_owned(),
        });
    }
    if metadata.len() > MAX_LOCK_BYTES as u64 {
        return Err(CliError::Bound {
            path: path.to_path_buf(),
            size: metadata.len(),
            limit: MAX_LOCK_BYTES as u64,
        });
    }
    let bytes = fs::read(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|source| CliError::Json {
        path: path.to_path_buf(),
        message: source.to_string(),
    })
}

/// Persist a source-bound lock atomically and privately.
pub fn write_lock(path: &Path, lock: &LockRecordV2) -> Result<(), CliError> {
    let bytes = serde_json::to_vec_pretty(lock).map_err(|source| CliError::Serialize {
        message: source.to_string(),
    })?;
    validate_output_path(path)?;
    atomic_write_private(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PinnedRoot, root_fingerprint};
    use crate::storage::{SourceStore, StationPaths, build_source};
    use astrid_station_protocol::{LockRecord, LockRecordV2, PublicationRecord};
    use std::sync::atomic::Ordering;
    use tempfile::{tempdir, tempdir_in};

    #[test]
    fn read_lock_roundtrips_v2_and_rejects_non_v2_wire() {
        let dir = tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let publication = crate::failclosed::sample_record();
        let identity = StationIdentity::new(
            publication.station_id().clone(),
            TrustRootFingerprint::new(Digest::blake3(b"network-lock-root")),
        );
        let lock = LockRecordV2::from_publication(&identity, &publication).unwrap();
        let valid = dir.path().join("valid.lock.json");
        write_lock(&valid, &lock).unwrap();
        assert_eq!(read_lock(&valid).unwrap(), lock);

        let mut unknown = serde_json::to_value(&lock).unwrap();
        unknown["unexpected"] = serde_json::json!(true);
        let unknown_path = dir.path().join("unknown.lock.json");
        fs::write(&unknown_path, serde_json::to_vec(&unknown).unwrap()).unwrap();
        let error = read_lock(&unknown_path).expect_err("unknown lock field was accepted");
        assert!(matches!(error, CliError::Json { .. }));

        let mut wrong = serde_json::to_value(&lock).unwrap();
        wrong["schema"] = serde_json::json!("station-v1");
        let wrong_path = dir.path().join("wrong.lock.json");
        fs::write(&wrong_path, serde_json::to_vec(&wrong).unwrap()).unwrap();
        let error = read_lock(&wrong_path).expect_err("wrong lock schema was accepted");
        assert!(matches!(error, CliError::Json { .. }));

        let mut missing = serde_json::to_value(&lock).unwrap();
        missing.as_object_mut().unwrap().remove("schema");
        let missing_path = dir.path().join("missing.lock.json");
        fs::write(&missing_path, serde_json::to_vec(&missing).unwrap()).unwrap();
        let error = read_lock(&missing_path).expect_err("missing lock schema was accepted");
        assert!(matches!(error, CliError::Json { .. }));

        let legacy: PublicationRecord = serde_json::from_str(include_str!(
            "../../station-protocol/tests/fixtures/valid-publication.json"
        ))
        .unwrap();
        let legacy_identity = StationIdentity::new(
            legacy.station_id().clone(),
            TrustRootFingerprint::new(Digest::blake3(b"legacy-lock-root")),
        );
        let legacy_lock = LockRecord::from_publication(&legacy_identity, &legacy);
        let legacy_path = dir.path().join("legacy.lock.json");
        fs::write(&legacy_path, serde_json::to_vec(&legacy_lock).unwrap()).unwrap();
        let error = read_lock(&legacy_path).expect_err("v1 lock was accepted as v2 authority");
        assert!(matches!(error, CliError::Json { .. }));
    }

    #[test]
    fn artifact_digest_verification_rejects_same_size_tampering() {
        let publication = crate::failclosed::sample_record();
        let bytes = vec![0_u8; publication.artifact().size as usize];
        let error = verify_artifact(&publication, &bytes).expect_err("tampered artifact accepted");
        assert!(matches!(error, CliError::DigestMismatch { .. }));
    }

    #[tokio::test]
    async fn disabled_source_is_rejected_before_any_network_request() {
        let home = tempdir().unwrap();
        let paths = StationPaths::from_home(home.path()).unwrap();
        let store = SourceStore::new(paths.clone());
        let bytes = vec![7_u8; 32];
        let root = PinnedRoot::from_bytes(&bytes, &root_fingerprint(&bytes)).unwrap();
        store
            .add(
                build_source(
                    "offline".to_owned(),
                    "https://offline.example/".to_owned(),
                    root,
                    false,
                    100,
                )
                .unwrap(),
            )
            .unwrap();
        let coordinate: Coordinate = "@official/demo".parse().unwrap();
        let requirement = semver::VersionReq::STAR;
        let error = resolve(
            &store,
            &paths,
            "offline",
            &coordinate,
            &requirement,
            false,
            None,
        )
        .await
        .expect_err("disabled Station source reached the network");
        assert!(matches!(error, CliError::DisabledSource { id } if id == "offline"));
    }

    #[tokio::test]
    async fn offline_exact_lock_uses_only_authenticated_cache_state() {
        let home = tempdir().unwrap();
        let paths = StationPaths::from_home(home.path()).unwrap();
        let store = SourceStore::new(paths.clone());
        let root_bytes = vec![9_u8; 32];
        let root = PinnedRoot::from_bytes(&root_bytes, &root_fingerprint(&root_bytes)).unwrap();
        let configured = build_source(
            "astrid".to_owned(),
            "https://offline.example/".to_owned(),
            root,
            true,
            100,
        )
        .unwrap();
        let identity = source_identity(&configured).unwrap();
        store.add(configured).unwrap();
        let publication = crate::failclosed::sample_record();
        let lock = LockRecordV2::from_publication(&identity, &publication).unwrap();
        HTTP_TRANSPORT_BUILDS.store(0, Ordering::SeqCst);
        let error = resolve_offline(
            &store,
            &paths,
            "astrid",
            &publication.key().coordinate,
            &semver::VersionReq::STAR,
            &lock,
        )
        .await
        .expect_err("empty authenticated cache unexpectedly resolved");
        assert!(matches!(error, CliError::Client(_)));
        assert_eq!(HTTP_TRANSPORT_BUILDS.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_state_parent_is_rejected_before_cache_or_network_use() {
        use std::os::unix::fs::symlink;

        let home = tempdir().unwrap();
        let paths = StationPaths::from_home(home.path()).unwrap();
        let store = SourceStore::new(paths.clone());
        let root_bytes = vec![4_u8; 32];
        let root = PinnedRoot::from_bytes(&root_bytes, &root_fingerprint(&root_bytes)).unwrap();
        store
            .add(
                build_source(
                    "astrid".to_owned(),
                    "https://station.example/".to_owned(),
                    root,
                    true,
                    100,
                )
                .unwrap(),
            )
            .unwrap();
        let redirected = home.path().join("redirected-state");
        fs::create_dir(&redirected).unwrap();
        fs::create_dir_all(paths.state_root.parent().unwrap()).unwrap();
        symlink(&redirected, &paths.state_root).unwrap();
        HTTP_TRANSPORT_BUILDS.store(0, Ordering::SeqCst);
        let coordinate: Coordinate = "@official/demo".parse().unwrap();
        let error = resolve(
            &store,
            &paths,
            "astrid",
            &coordinate,
            &semver::VersionReq::STAR,
            false,
            None,
        )
        .await
        .expect_err("symlinked state parent was followed");
        assert!(matches!(error, CliError::PathTraversal { .. }));
        assert_eq!(HTTP_TRANSPORT_BUILDS.load(Ordering::SeqCst), 0);
        assert!(!redirected.join("astrid").exists());
    }
}
