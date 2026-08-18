//! Anonymous Station TUF resolution and bounded artifact verification.

use astrid_station_client::{ClientConfig, ResolvedPublication, StationClient};
use astrid_station_protocol::{
    CanonicalSemVer, Coordinate, Digest, DigestAlgorithm, LockRecord, StationId, StationIdentity,
    TrustRootFingerprint,
};
use astrid_station_tuf::{OfflinePolicy, TrustConfig, VerificationMode};
use futures::StreamExt;
use sha2::{Digest as Sha2Digest, Sha256, Sha384, Sha512};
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
    pub lock: LockRecord,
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

/// Resolve a coordinate from one explicitly named source.
pub async fn resolve(
    store: &SourceStore,
    paths: &StationPaths,
    source_id: &str,
    coordinate: &Coordinate,
    requirement: &semver::VersionReq,
    prerelease: bool,
    lock: Option<&LockRecord>,
) -> Result<Resolution, CliError> {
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
    let lock = LockRecord::from_publication(&identity, &publication.record);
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
    lock: &LockRecord,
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
    lock: Option<&LockRecord>,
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
    publication: &astrid_station_protocol::PublicationRecord,
    locations: &[astrid_station_protocol::MirrorUrl],
    output: &Path,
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
    let http = transport();
    let mut last_error = None;
    for location in locations {
        let url = Url::parse(location.as_str()).map_err(|source| CliError::UrlParse {
            value: location.to_string(),
            message: source.to_string(),
        })?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            last_error = Some(CliError::InsecureUrl(location.to_string()));
            continue;
        }
        match read_transport(&http, url.clone(), publication.artifact().size()).await {
            Ok(bytes) => match verify_artifact(publication, &bytes) {
                Ok(()) => {
                    atomic_write_private(output, &bytes)?;
                    return Ok(output.to_path_buf());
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

fn verify_artifact(
    publication: &astrid_station_protocol::PublicationRecord,
    bytes: &[u8],
) -> Result<(), CliError> {
    if bytes.len() as u64 != publication.artifact().size() {
        return Err(CliError::Network {
            operation: "verify Station artifact".to_owned(),
            message: format!(
                "length mismatch: expected {}, got {}",
                publication.artifact().size(),
                bytes.len()
            ),
        });
    }
    for expected in publication.artifact().digests() {
        let actual = match expected.algorithm() {
            DigestAlgorithm::Sha256 => {
                Digest::from_bytes(DigestAlgorithm::Sha256, Sha256::digest(bytes))?
            }
            DigestAlgorithm::Sha384 => {
                Digest::from_bytes(DigestAlgorithm::Sha384, Sha384::digest(bytes))?
            }
            DigestAlgorithm::Sha512 => {
                Digest::from_bytes(DigestAlgorithm::Sha512, Sha512::digest(bytes))?
            }
            DigestAlgorithm::Blake3 => Digest::blake3(bytes),
        };
        if actual != *expected {
            return Err(CliError::DigestMismatch {
                expected: expected.to_string(),
                supplied: actual.to_string(),
            });
        }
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
pub fn read_lock(path: &Path) -> Result<LockRecord, CliError> {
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
pub fn write_lock(path: &Path, lock: &LockRecord) -> Result<(), CliError> {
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
    use astrid_station_protocol::LockRecord;
    use std::sync::atomic::Ordering;
    use tempfile::tempdir;

    #[test]
    fn artifact_digest_verification_rejects_same_size_tampering() {
        let publication: astrid_station_protocol::PublicationRecord = serde_json::from_str(
            include_str!("../../station-protocol/tests/fixtures/valid-publication.json"),
        )
        .unwrap();
        let bytes = vec![0_u8; publication.artifact().size() as usize];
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
        let publication: astrid_station_protocol::PublicationRecord = serde_json::from_str(
            include_str!("../../station-protocol/tests/fixtures/valid-publication.json"),
        )
        .unwrap();
        let lock = LockRecord::from_publication(&identity, &publication);
        HTTP_TRANSPORT_BUILDS.store(0, Ordering::SeqCst);
        let error = resolve_offline(
            &store,
            &paths,
            "astrid",
            publication.coordinate(),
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
