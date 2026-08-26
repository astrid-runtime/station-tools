//! Public Station client operations over authenticated TUF generations.

use crate::cache::Cache;
use crate::helpers::{map_object_error, parse_cached_root};
use crate::v2;
use crate::{ClientConfig, Error, ResolvedPublication};
use astrid_station_protocol::{
    CanonicalSemVer, Coordinate, LockRecordV2, PublicationRecordV2, StationError, StationIdentity,
};
use astrid_station_tuf::{MemoryTransport, OfflinePolicy, VerificationMode, VerifiedStation};
use semver::VersionReq;
use sha2::{Digest as Sha2Digest, Sha256};
use url::Url;

/// Anonymous static read client for one explicit trusted Station.
#[derive(Debug, Clone)]
pub struct StationClient {
    pub(crate) config: ClientConfig,
}

impl StationClient {
    /// Construct a client. The TUF configuration already verifies that its shipped root bytes
    /// match the explicit [`StationIdentity`] fingerprint.
    #[must_use]
    pub fn new(config: ClientConfig) -> Self {
        Self { config }
    }

    /// Return the one Station identity this client may read.
    #[must_use]
    pub fn identity(&self) -> &StationIdentity {
        &self.config.trust.station_identity
    }

    async fn cache_resolved_v2(
        &self,
        verified: &VerifiedStation,
        record: &PublicationRecordV2,
    ) -> Result<(), Error> {
        let digest = record.publication_digest();
        let target = v2::publication_target_path(&record.key());
        let bytes = verified
            .read_target(&target)
            .await
            .map_err(|source| map_object_error(source, digest))?;
        Cache::new(
            &self.config.cache_root,
            self.config.limits,
            self.config.trust.limits,
        )
        .write_v2(digest, &bytes, verified)
        .await
    }

    /// Replay the complete authenticated event-v2 chain using the production
    /// Ed25519 verifier.
    ///
    /// The replay loads event envelopes, historical curator policies, review
    /// receipts, publication records, and every identity shard from the same
    /// verified TUF generation.  Shards are checked as index hints only; they
    /// never become synthetic lifecycle events.
    ///
    /// # Errors
    ///
    /// Returns a TUF, protocol, authorization, chain, or shard/index error.
    pub async fn replay_events<T>(&self, transport: T) -> Result<v2::EventReplay, Error>
    where
        T: tough::Transport + Clone + Send + Sync + 'static,
    {
        let verifier = v2::Ed25519EventVerifier;
        self.replay_events_with_verifier(transport, &verifier).await
    }

    /// Replay the complete authenticated event-v2 chain with an injected
    /// protocol verifier.
    ///
    /// Policy and receipt resolution remains bound to exact TUF targets.  The
    /// verifier is injectable so conformance tests can use a deterministic
    /// implementation while production callers can use the default Ed25519
    /// verifier from [`StationClient::replay_events`].
    ///
    /// # Errors
    ///
    /// Returns a TUF, protocol, authorization, chain, or shard/index error.
    pub async fn replay_events_with_verifier<T>(
        &self,
        transport: T,
        verifier: &dyn astrid_station_protocol::EventV2Verifier,
    ) -> Result<v2::EventReplay, Error>
    where
        T: tough::Transport + Clone + Send + Sync + 'static,
    {
        let verified = astrid_station_tuf::load(self.config.trust.clone(), transport)
            .await
            .map_err(Error::Tuf)?;
        v2::replay_verified(self, &verified, verifier)
            .await
            .map_err(Error::EventReplay)
    }

    /// Resolve one publication through authenticated event-v2 replay using the
    /// production Ed25519 verifier.
    ///
    /// # Errors
    ///
    /// Returns a TUF, protocol, authorization, chain, shard/index, or resolver
    /// error.
    pub async fn resolve_v2<T>(
        &self,
        transport: T,
        coordinate: &Coordinate,
        requirement: &VersionReq,
    ) -> Result<ResolvedPublication, Error>
    where
        T: tough::Transport + Clone + Send + Sync + 'static,
    {
        let verified = astrid_station_tuf::load(self.config.trust.clone(), transport)
            .await
            .map_err(Error::Tuf)?;
        let replay = v2::replay_verified(self, &verified, &v2::Ed25519EventVerifier)
            .await
            .map_err(Error::EventReplay)?;
        let resolved = replay
            .resolve(coordinate, requirement)
            .map_err(Error::EventReplay)?;
        self.cache_resolved_v2(&verified, &resolved.record).await?;
        Ok(resolved)
    }

    /// Resolve one publication through authenticated event-v2 replay with an
    /// injected protocol verifier.
    ///
    /// # Errors
    ///
    /// Returns a TUF, protocol, authorization, chain, shard/index, or resolver
    /// error.
    pub async fn resolve_v2_with_verifier<T>(
        &self,
        transport: T,
        coordinate: &Coordinate,
        requirement: &VersionReq,
        verifier: &dyn astrid_station_protocol::EventV2Verifier,
    ) -> Result<ResolvedPublication, Error>
    where
        T: tough::Transport + Clone + Send + Sync + 'static,
    {
        let verified = astrid_station_tuf::load(self.config.trust.clone(), transport)
            .await
            .map_err(Error::Tuf)?;
        let replay = v2::replay_verified(self, &verified, verifier)
            .await
            .map_err(Error::EventReplay)?;
        let resolved = replay
            .resolve(coordinate, requirement)
            .map_err(Error::EventReplay)?;
        self.cache_resolved_v2(&verified, &resolved.record).await?;
        Ok(resolved)
    }

    /// Resolve stable publications for a coordinate and `SemVer` requirement.
    ///
    /// # Errors
    ///
    /// Returns a TUF, shard, object, binding, cache, or protocol resolver error.
    pub async fn resolve<T>(
        &self,
        transport: T,
        coordinate: &Coordinate,
        requirement: &VersionReq,
    ) -> Result<ResolvedPublication, Error>
    where
        T: tough::Transport + Clone + Send + Sync + 'static,
    {
        self.resolve_v2(transport, coordinate, requirement).await
    }

    /// Resolve while explicitly opting into prerelease candidates.
    ///
    /// # Errors
    ///
    /// Returns a TUF, shard, object, binding, cache, or protocol resolver error.
    pub async fn resolve_prerelease<T>(
        &self,
        transport: T,
        coordinate: &Coordinate,
        requirement: &VersionReq,
    ) -> Result<ResolvedPublication, Error>
    where
        T: tough::Transport + Clone + Send + Sync + 'static,
    {
        let verified = astrid_station_tuf::load(self.config.trust.clone(), transport)
            .await
            .map_err(Error::Tuf)?;
        let replay = v2::replay_verified(self, &verified, &v2::Ed25519EventVerifier)
            .await
            .map_err(Error::EventReplay)?;
        let resolved = replay
            .resolve_prerelease(coordinate, requirement)
            .map_err(Error::EventReplay)?;
        self.cache_resolved_v2(&verified, &resolved.record).await?;
        Ok(resolved)
    }

    /// Resolve one exact version without any source fallback.
    ///
    /// # Errors
    ///
    /// Returns a TUF, shard, object, binding, cache, or protocol resolver error.
    pub async fn resolve_exact<T>(
        &self,
        transport: T,
        coordinate: &Coordinate,
        version: &CanonicalSemVer,
    ) -> Result<ResolvedPublication, Error>
    where
        T: tough::Transport + Clone + Send + Sync + 'static,
    {
        let requirement =
            VersionReq::parse(&format!("={version}")).map_err(|source| Error::Requirement {
                detail: source.to_string(),
            })?;
        self.resolve_prerelease(transport, coordinate, &requirement)
            .await
    }

    /// Resolve while preserving an existing lock. A yanked lock remains usable; a revoked lock
    /// fails through the protocol [`Resolver`].
    ///
    /// # Errors
    ///
    /// Returns a TUF, shard, object, binding, cache, or protocol resolver error.
    pub async fn resolve_with_lock<T>(
        &self,
        transport: T,
        coordinate: &Coordinate,
        requirement: &VersionReq,
        lock: &LockRecordV2,
    ) -> Result<ResolvedPublication, Error>
    where
        T: tough::Transport + Clone + Send + Sync + 'static,
    {
        let verified = astrid_station_tuf::load(self.config.trust.clone(), transport)
            .await
            .map_err(Error::Tuf)?;
        let replay = v2::replay_verified(self, &verified, &v2::Ed25519EventVerifier)
            .await
            .map_err(Error::EventReplay)?;
        let resolved = replay
            .resolve_with_lock(coordinate, requirement, lock)
            .map_err(Error::EventReplay)?;
        self.cache_resolved_v2(&verified, &resolved.record).await?;
        Ok(resolved)
    }

    /// Resolve an exact lock from the local digest cache without network access.
    ///
    /// `AllowExpired` is required because an offline cache cannot establish fresh TUF expiry.
    /// `RejectExpired` therefore fails closed instead of silently weakening the policy.
    ///
    /// # Errors
    ///
    /// Returns an error when the lock is not bound to this Station, the authenticated witness is
    /// incomplete or tampered with, TUF verification fails, or the protocol rejects the lock.
    #[allow(
        clippy::too_many_lines,
        reason = "Offline reconstruction keeps all witness steps together"
    )]
    pub async fn resolve_locked_offline(
        &self,
        lock: &LockRecordV2,
        policy: OfflinePolicy,
    ) -> Result<ResolvedPublication, Error> {
        if policy == OfflinePolicy::RejectExpired {
            return Err(Error::OfflineExpiryRequired);
        }
        if lock.station_id() != &self.identity().station_id
            || lock.trust_root() != &self.identity().trust_root
        {
            return Err(Error::Protocol(StationError::LockStationMismatch));
        }
        let cache = Cache::new(
            &self.config.cache_root,
            self.config.limits,
            self.config.trust.limits,
        );
        let cached = cache.read(lock.publication_digest()).await?;
        let offline_base = Url::parse("memory://astrid-station-offline/v1/").map_err(|source| {
            Error::CacheCorrupt {
                digest: lock.publication_digest().to_string(),
                detail: source.to_string(),
            }
        })?;
        let root = parse_cached_root(&cached.root_bytes, lock.publication_digest())?;
        let pinned_root = serde_json::from_slice::<tough::schema::Signed<tough::schema::Root>>(
            &self.config.trust.root_bytes,
        )
        .map_err(|source| Error::CacheCorrupt {
            digest: lock.publication_digest().to_string(),
            detail: format!("pinned root is not valid JSON: {source}"),
        })?;
        if root.signed.version < pinned_root.signed.version {
            return Err(Error::CacheCorrupt {
                digest: lock.publication_digest().to_string(),
                detail: format!(
                    "cached root version {} is older than pinned root {}",
                    root.signed.version, pinned_root.signed.version
                ),
            });
        }
        if root.signed.version == pinned_root.signed.version && root != pinned_root {
            return Err(Error::CacheCorrupt {
                digest: lock.publication_digest().to_string(),
                detail: "cached bootstrap root differs from the shipped root".to_owned(),
            });
        }
        let transport = MemoryTransport::new();
        transport
            .insert_path(
                &offline_base,
                "timestamp.json",
                cached.timestamp_bytes.clone(),
            )
            .map_err(Error::Tuf)?;
        transport
            .insert_path(
                &offline_base,
                &format!("{}.snapshot.json", cached.snapshot_version),
                cached.snapshot_bytes.clone(),
            )
            .map_err(Error::Tuf)?;
        transport
            .insert_path(
                &offline_base,
                &format!("{}.targets.json", cached.targets_version),
                cached.targets_bytes.clone(),
            )
            .map_err(Error::Tuf)?;
        let chain = &cached.root_chain;
        let Some((bootstrap_version, bootstrap_bytes)) = chain.first() else {
            return Err(Error::CacheWitnessMissing {
                digest: lock.publication_digest().to_string(),
                detail: "root rotation chain",
            });
        };
        if *bootstrap_version != pinned_root.signed.version.get()
            || bootstrap_bytes.as_slice() != self.config.trust.root_bytes.as_slice()
        {
            return Err(Error::CacheCorrupt {
                digest: lock.publication_digest().to_string(),
                detail: "cached root chain does not start at the shipped root".to_owned(),
            });
        }
        for pair in chain.windows(2) {
            if pair[1].0 != pair[0].0.saturating_add(1) {
                return Err(Error::CacheCorrupt {
                    digest: lock.publication_digest().to_string(),
                    detail: format!(
                        "cached root chain skips version {} before {}",
                        pair[0].0.saturating_add(1),
                        pair[1].0
                    ),
                });
            }
        }
        let Some((final_version, final_bytes)) = chain.last() else {
            unreachable!("chain.first above guarantees a final root");
        };
        if *final_version != root.signed.version.get()
            || final_bytes.as_slice() != cached.root_bytes.as_slice()
        {
            return Err(Error::CacheCorrupt {
                digest: lock.publication_digest().to_string(),
                detail: "cached final root does not match its rotation chain".to_owned(),
            });
        }
        for (version, bytes) in chain.iter().skip(1) {
            transport
                .insert_path(
                    &offline_base,
                    &format!("{version}.root.json"),
                    bytes.clone(),
                )
                .map_err(Error::Tuf)?;
        }
        for (target, bytes) in &cached.v2_targets {
            let target_sha = hex::encode(Sha256::digest(bytes));
            transport
                .insert_path(
                    &offline_base,
                    &format!("{target_sha}.{target}"),
                    bytes.clone(),
                )
                .map_err(Error::Tuf)?;
        }
        let mut trust = self.config.trust.clone();
        trust.metadata_base_url = offline_base.clone();
        trust.targets_base_url = offline_base;
        trust.mode = VerificationMode::Offline(policy);
        trust.datastore_path = cache
            .witness_dir(lock.publication_digest())
            .join("offline-datastore");
        let verified = astrid_station_tuf::load(trust, transport)
            .await
            .map_err(Error::Tuf)?;
        let replay = v2::replay_verified(self, &verified, &v2::Ed25519EventVerifier)
            .await
            .map_err(Error::EventReplay)?;
        replay.resolve_locked(lock).map_err(Error::EventReplay)
    }
}
