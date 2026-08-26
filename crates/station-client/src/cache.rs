//! Digest-keyed cache for authenticated Station target sets.

use crate::helpers::cache_target_path;
use crate::target_budget::TargetBudget;
use crate::{ClientLimits, Error};
use astrid_station_protocol::{Digest, PublicationRecordV2};
use astrid_station_tuf::{Limits as TufLimits, VerifiedStation};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

#[derive(Debug)]
pub(crate) struct CachedEntry {
    pub(crate) root_bytes: Vec<u8>,
    pub(crate) root_chain: Vec<(u64, Vec<u8>)>,
    pub(crate) timestamp_bytes: Vec<u8>,
    pub(crate) snapshot_bytes: Vec<u8>,
    pub(crate) targets_bytes: Vec<u8>,
    pub(crate) snapshot_version: u64,
    pub(crate) targets_version: u64,
    pub(crate) v2_targets: Vec<(String, Vec<u8>)>,
}

pub(crate) struct Cache<'a> {
    root: &'a Path,
    limits: ClientLimits,
    tuf_limits: TufLimits,
}

impl<'a> Cache<'a> {
    pub(crate) fn new(root: &'a Path, limits: ClientLimits, tuf_limits: TufLimits) -> Self {
        Self {
            root,
            limits,
            tuf_limits,
        }
    }

    fn path(&self, digest: &Digest) -> PathBuf {
        let hex = digest.hex();
        self.root
            .join(digest.algorithm().as_str())
            .join(&hex[..2])
            .join(format!("{hex}.json"))
    }

    pub(crate) fn witness_dir(&self, digest: &Digest) -> PathBuf {
        self.path(digest).with_extension("witness")
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Cache writes the record and complete authenticated witness as one flow"
    )]
    async fn write(
        &self,
        digest: &Digest,
        bytes: &[u8],
        verified: &VerifiedStation,
        shard_bytes: &[u8],
    ) -> Result<(), Error> {
        if bytes.len() as u64 > self.limits.max_cache_entry_bytes {
            return Err(Error::CacheTooLarge {
                digest: digest.to_string(),
                size: bytes.len() as u64,
                limit: self.limits.max_cache_entry_bytes,
            });
        }
        let path = self.path(digest);
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|source| Error::CacheIo {
                operation: "create cache directory",
                path: parent.to_owned(),
                source,
            })?;
        restrict_dir(parent)?;
        atomic_write(&path, bytes).await?;
        if shard_bytes.len() as u64 > self.limits.max_cache_entry_bytes {
            return Err(Error::CacheTooLarge {
                digest: digest.to_string(),
                size: shard_bytes.len() as u64,
                limit: self.limits.max_cache_entry_bytes,
            });
        }
        let witness = self.witness_dir(digest);
        tokio::fs::create_dir_all(&witness)
            .await
            .map_err(|source| Error::CacheIo {
                operation: "create cache witness directory",
                path: witness.clone(),
                source,
            })?;
        restrict_dir(&witness)?;
        atomic_write(&witness.join("shard.json"), shard_bytes).await?;
        let root_chain = verified.root_chain_bytes();
        let max_roots = self
            .tuf_limits
            .max_root_updates
            .checked_add(1)
            .and_then(|count| usize::try_from(count).ok())
            .unwrap_or(usize::MAX);
        if root_chain.is_empty() || root_chain.len() > max_roots {
            return Err(Error::CacheCorrupt {
                digest: digest.to_string(),
                detail: "verified root chain exceeds configured bounds".to_owned(),
            });
        }
        let max_root_bytes = self
            .tuf_limits
            .max_root_bytes
            .saturating_mul(root_chain.len() as u64);
        let mut root_bytes_total = 0u64;
        let root_chain_dir = witness.join("root-chain");
        tokio::fs::create_dir_all(&root_chain_dir)
            .await
            .map_err(|source| Error::CacheIo {
                operation: "create root-chain witness directory",
                path: root_chain_dir.clone(),
                source,
            })?;
        restrict_dir(&root_chain_dir)?;
        for (version, bytes) in &root_chain {
            root_bytes_total = root_bytes_total.saturating_add(bytes.len() as u64);
            if bytes.len() as u64 > self.tuf_limits.max_root_bytes
                || root_bytes_total > max_root_bytes
            {
                return Err(Error::CacheTooLarge {
                    digest: digest.to_string(),
                    size: root_bytes_total,
                    limit: max_root_bytes,
                });
            }
            write_witness_bounded(
                &root_chain_dir.join(format!("{version}.json")),
                bytes,
                digest,
                self.tuf_limits.max_root_bytes,
            )
            .await?;
        }
        write_witness_bounded(
            &witness.join("root.json"),
            verified.root_bytes(),
            digest,
            self.tuf_limits.max_root_bytes,
        )
        .await?;
        write_witness_optional(
            &witness.join("timestamp.json"),
            verified.timestamp_bytes(),
            digest,
            self.limits,
            "timestamp metadata",
        )
        .await?;
        write_witness_optional(
            &witness.join("snapshot.json"),
            verified.snapshot_bytes(),
            digest,
            self.limits,
            "snapshot metadata",
        )
        .await?;
        write_witness_optional(
            &witness.join("targets.json"),
            verified.targets_bytes(),
            digest,
            self.limits,
            "targets metadata",
        )
        .await
    }

    /// Persist the complete authenticated v2 target set for an exact-lock offline replay.
    ///
    /// The ordinary record/shard cache predates event-v2 and cannot establish lifecycle
    /// authority by itself.  Keep the v2 target bytes beside the authenticated TUF witness so
    /// offline resolution can reconstruct the same replay, rather than synthesizing events from
    /// a shard status.
    pub(crate) async fn write_v2(
        &self,
        digest: &Digest,
        record_bytes: &[u8],
        verified: &VerifiedStation,
    ) -> Result<(), Error> {
        let mut budget = TargetBudget::new(verified, self.limits.max_target_set_bytes)?;
        let mut target_bytes = Vec::with_capacity(verified.targets().signed.targets.len());
        for target in verified.targets().signed.targets.keys() {
            let raw = target.raw();
            let bytes = verified.read_target(raw).await.map_err(Error::Tuf)?;
            budget.charge(raw, bytes.len() as u64)?;
            if bytes.len() as u64 > self.limits.max_cache_entry_bytes {
                return Err(Error::CacheTooLarge {
                    digest: digest.to_string(),
                    size: bytes.len() as u64,
                    limit: self.limits.max_cache_entry_bytes,
                });
            }
            target_bytes.push((raw.to_owned(), bytes));
        }
        budget.finish()?;

        // All target bodies are authenticated and bounded before the first cache write. This
        // prevents a later target failure from leaving a partially materialized v2 witness.
        self.write(digest, record_bytes, verified, &[]).await?;
        let witness = self.witness_dir(digest).join("v2-targets");
        tokio::fs::create_dir_all(&witness)
            .await
            .map_err(|source| Error::CacheIo {
                operation: "create v2 target witness directory",
                path: witness.clone(),
                source,
            })?;
        restrict_dir(&witness)?;
        for (raw, bytes) in target_bytes {
            let path = cache_target_path(&witness, &raw).map_err(|detail| Error::CacheCorrupt {
                digest: digest.to_string(),
                detail,
            })?;
            let parent = path.parent().unwrap_or(&witness);
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|source| Error::CacheIo {
                    operation: "create v2 target directory",
                    path: parent.to_owned(),
                    source,
                })?;
            restrict_dir(parent)?;
            atomic_write(&path, &bytes).await?;
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Cache read validates every witness component"
    )]
    pub(crate) async fn read(&self, digest: &Digest) -> Result<CachedEntry, Error> {
        let path = self.path(digest);
        let record_bytes = match tokio::fs::metadata(&path).await {
            Ok(metadata) => {
                if metadata.len() > self.limits.max_cache_entry_bytes {
                    return Err(Error::CacheTooLarge {
                        digest: digest.to_string(),
                        size: metadata.len(),
                        limit: self.limits.max_cache_entry_bytes,
                    });
                }
                tokio::fs::read(&path)
                    .await
                    .map_err(|source| Error::CacheIo {
                        operation: "read cache entry",
                        path: path.clone(),
                        source,
                    })?
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::CacheMiss {
                    digest: digest.to_string(),
                });
            }
            Err(source) => {
                return Err(Error::CacheIo {
                    operation: "stat cache entry",
                    path,
                    source,
                });
            }
        };
        if record_bytes.len() as u64 > self.limits.max_record_bytes {
            return Err(Error::RecordTooLarge {
                digest: digest.to_string(),
                size: record_bytes.len() as u64,
                limit: self.limits.max_record_bytes,
            });
        }
        let record: PublicationRecordV2 =
            serde_json::from_slice(&record_bytes).map_err(|source| Error::CacheCorrupt {
                digest: digest.to_string(),
                detail: source.to_string(),
            })?;
        if record.publication_digest() != digest {
            return Err(Error::CacheCorrupt {
                digest: digest.to_string(),
                detail: "record digest does not match cache key".to_owned(),
            });
        }
        let witness = self.witness_dir(digest);
        let _shard_bytes = read_witness(
            &witness.join("shard.json"),
            digest,
            "identity shard",
            self.limits,
        )
        .await?;
        let root_bytes = read_witness(
            &witness.join("root.json"),
            digest,
            "root metadata",
            self.limits,
        )
        .await?;
        let root_chain = self.read_root_chain(&witness, digest).await?;
        let timestamp_bytes = read_witness(
            &witness.join("timestamp.json"),
            digest,
            "timestamp metadata",
            self.limits,
        )
        .await?;
        let snapshot_bytes = read_witness(
            &witness.join("snapshot.json"),
            digest,
            "snapshot metadata",
            self.limits,
        )
        .await?;
        let targets_bytes = read_witness(
            &witness.join("targets.json"),
            digest,
            "targets metadata",
            self.limits,
        )
        .await?;
        let snapshot = serde_json::from_slice::<tough::schema::Signed<tough::schema::Snapshot>>(
            &snapshot_bytes,
        )
        .map_err(|source| Error::CacheCorrupt {
            digest: digest.to_string(),
            detail: format!("snapshot witness is invalid: {source}"),
        })?;
        let targets =
            serde_json::from_slice::<tough::schema::Signed<tough::schema::Targets>>(&targets_bytes)
                .map_err(|source| Error::CacheCorrupt {
                    digest: digest.to_string(),
                    detail: format!("targets witness is invalid: {source}"),
                })?;
        let mut budget = TargetBudget::from_lengths(
            targets.signed.targets.values().map(|target| target.length),
            self.limits.max_target_set_bytes,
        )?;
        let v2_root = witness.join("v2-targets");
        let mut v2_targets = Vec::with_capacity(targets.signed.targets.len());
        for target in targets.signed.targets.keys() {
            let raw = target.raw();
            let path = cache_target_path(&v2_root, raw).map_err(|detail| Error::CacheCorrupt {
                digest: digest.to_string(),
                detail,
            })?;
            let bytes = read_witness(&path, digest, "event-v2 target", self.limits).await?;
            budget.charge(raw, bytes.len() as u64)?;
            v2_targets.push((raw.to_owned(), bytes));
        }
        budget.finish()?;
        Ok(CachedEntry {
            root_bytes,
            root_chain,
            timestamp_bytes,
            snapshot_bytes,
            targets_bytes,
            snapshot_version: snapshot.signed.version.get(),
            targets_version: targets.signed.version.get(),
            v2_targets,
        })
    }

    async fn read_root_chain(
        &self,
        witness: &Path,
        digest: &Digest,
    ) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        let directory = witness.join("root-chain");
        let mut entries = tokio::fs::read_dir(&directory).await.map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                Error::CacheWitnessMissing {
                    digest: digest.to_string(),
                    detail: "root rotation chain",
                }
            } else {
                Error::CacheIo {
                    operation: "read root-chain witness directory",
                    path: directory.clone(),
                    source,
                }
            }
        })?;
        let max_count = self
            .tuf_limits
            .max_root_updates
            .checked_add(1)
            .and_then(|count| usize::try_from(count).ok())
            .unwrap_or(usize::MAX);
        let max_bytes = self
            .tuf_limits
            .max_root_bytes
            .saturating_mul(max_count as u64);
        let mut roots = Vec::new();
        let mut total = 0u64;
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|source| Error::CacheIo {
                operation: "iterate root-chain witness directory",
                path: directory.clone(),
                source,
            })?
        {
            if roots.len() >= max_count {
                return Err(Error::CacheTooLarge {
                    digest: digest.to_string(),
                    size: (roots.len() as u64).saturating_add(1),
                    limit: max_count as u64,
                });
            }
            let file_type = entry.file_type().await.map_err(|source| Error::CacheIo {
                operation: "inspect root-chain witness entry",
                path: entry.path(),
                source,
            })?;
            if !file_type.is_file() {
                return Err(Error::CacheCorrupt {
                    digest: digest.to_string(),
                    detail: "root-chain witness contains a non-file entry".to_owned(),
                });
            }
            let name = entry.file_name();
            let name = name.to_str().ok_or_else(|| Error::CacheCorrupt {
                digest: digest.to_string(),
                detail: "root-chain witness filename is not UTF-8".to_owned(),
            })?;
            let version = name
                .strip_suffix(".json")
                .filter(|value| !value.is_empty())
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| Error::CacheCorrupt {
                    digest: digest.to_string(),
                    detail: format!("invalid root-chain witness filename {name:?}"),
                })?;
            let bytes = read_witness_bounded(
                &entry.path(),
                digest,
                "root rotation chain",
                self.tuf_limits.max_root_bytes,
            )
            .await?;
            total = total.saturating_add(bytes.len() as u64);
            if total > max_bytes {
                return Err(Error::CacheTooLarge {
                    digest: digest.to_string(),
                    size: total,
                    limit: max_bytes,
                });
            }
            roots.push((version, bytes));
        }
        roots.sort_by_key(|(version, _)| *version);
        if roots.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(Error::CacheCorrupt {
                digest: digest.to_string(),
                detail: "root-chain witness contains duplicate versions".to_owned(),
            });
        }
        Ok(roots)
    }
}

async fn write_witness_bytes(
    path: &Path,
    bytes: &[u8],
    digest: &Digest,
    limits: ClientLimits,
) -> Result<(), Error> {
    if bytes.len() as u64 > limits.max_cache_entry_bytes {
        return Err(Error::CacheTooLarge {
            digest: digest.to_string(),
            size: bytes.len() as u64,
            limit: limits.max_cache_entry_bytes,
        });
    }
    atomic_write(path, bytes).await
}

async fn write_witness_bounded(
    path: &Path,
    bytes: &[u8],
    digest: &Digest,
    limit: u64,
) -> Result<(), Error> {
    if bytes.len() as u64 > limit {
        return Err(Error::CacheTooLarge {
            digest: digest.to_string(),
            size: bytes.len() as u64,
            limit,
        });
    }
    atomic_write(path, bytes).await
}

async fn write_witness_optional(
    path: &Path,
    bytes: Option<&[u8]>,
    digest: &Digest,
    limits: ClientLimits,
    detail: &'static str,
) -> Result<(), Error> {
    let bytes = bytes.ok_or_else(|| Error::CacheWitnessMissing {
        digest: digest.to_string(),
        detail,
    })?;
    write_witness_bytes(path, bytes, digest, limits).await
}

async fn read_witness(
    path: &Path,
    digest: &Digest,
    detail: &'static str,
    limits: ClientLimits,
) -> Result<Vec<u8>, Error> {
    read_witness_bounded(path, digest, detail, limits.max_cache_entry_bytes).await
}

async fn read_witness_bounded(
    path: &Path,
    digest: &Digest,
    detail: &'static str,
    limit: u64,
) -> Result<Vec<u8>, Error> {
    let metadata = tokio::fs::metadata(path).await.map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            Error::CacheWitnessMissing {
                digest: digest.to_string(),
                detail,
            }
        } else {
            Error::CacheIo {
                operation: "stat cache witness",
                path: path.to_owned(),
                source,
            }
        }
    })?;
    if metadata.len() > limit {
        return Err(Error::CacheTooLarge {
            digest: digest.to_string(),
            size: metadata.len(),
            limit,
        });
    }
    tokio::fs::read(path)
        .await
        .map_err(|source| Error::CacheIo {
            operation: "read cache witness",
            path: path.to_owned(),
            source,
        })
}

async fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    let mut options = tokio::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let write_result = async {
        let mut file = options.open(&temp).await?;
        file.write_all(bytes).await?;
        file.sync_all().await
    }
    .await;
    if let Err(source) = write_result {
        let _ = tokio::fs::remove_file(&temp).await;
        return Err(Error::CacheIo {
            operation: "write cache temporary entry",
            path: temp,
            source,
        });
    }
    if let Err(source) = tokio::fs::rename(&temp, path).await {
        let _ = tokio::fs::remove_file(&temp).await;
        return Err(Error::CacheIo {
            operation: "commit cache entry",
            path: path.to_owned(),
            source,
        });
    }
    #[cfg(unix)]
    {
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|source| Error::CacheIo {
                operation: "sync cache directory",
                path: parent.to_owned(),
                source,
            })?;
    }
    Ok(())
}

fn restrict_dir(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(
            |source| Error::CacheIo {
                operation: "restrict cache directory",
                path: path.to_owned(),
                source,
            },
        )?;
    }
    Ok(())
}
