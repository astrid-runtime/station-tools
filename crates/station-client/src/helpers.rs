//! Shared validation helpers for Station client and replay.

use crate::{Error, IdentityShardEntry};
use astrid_station_protocol::{Digest, PublicationRecordV2, StationIdentity};
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub(crate) fn parse_shard_number(value: &str) -> Result<u8, Error> {
    if value.len() != 2 || !value.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return Err(Error::ShardInvalid {
            detail: format!("shard must be two lowercase hex digits, got {value:?}"),
        });
    }
    if value
        .chars()
        .any(|character| character.is_ascii_uppercase())
    {
        return Err(Error::ShardInvalid {
            detail: format!("shard must be lowercase, got {value:?}"),
        });
    }
    u8::from_str_radix(value, 16).map_err(|source| Error::ShardInvalid {
        detail: source.to_string(),
    })
}

pub(crate) fn shard_for_identity(identity: &str) -> u8 {
    blake3::hash(identity.as_bytes()).as_bytes()[0]
}

pub(crate) fn cache_target_path(root: &Path, target: &str) -> Result<PathBuf, String> {
    let relative = Path::new(target);
    if relative.is_absolute()
        || relative
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(format!(
            "target path {target:?} is not a safe relative path"
        ));
    }
    Ok(root.join(relative))
}

pub(crate) fn prove_record(
    identity: &StationIdentity,
    entry: &IdentityShardEntry,
    record: &PublicationRecordV2,
) -> Result<(), Error> {
    let key = record.key();
    if key.station_id != identity.station_id {
        return Err(Error::RecordIdentityMismatch {
            expected: identity.station_id.to_string(),
            actual: key.station_id.to_string(),
        });
    }
    if key.coordinate != entry.coordinate {
        return Err(Error::RecordMismatch {
            field: "coordinate",
        });
    }
    if key.version != entry.version {
        return Err(Error::RecordMismatch { field: "version" });
    }
    if record.publication_digest() != &entry.release_digest {
        return Err(Error::RecordDigestMismatch {
            expected: entry.release_digest.to_string(),
            actual: record.publication_digest().to_string(),
        });
    }
    if !record
        .artifact()
        .locations
        .iter()
        .all(|location| entry.artifact_locations.contains(location))
    {
        return Err(Error::ArtifactLocationsMismatch {
            detail: "shard artifact_locations omit a sealed publication location".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn map_object_error(error: astrid_station_tuf::Error, digest: &Digest) -> Error {
    match error {
        astrid_station_tuf::Error::MissingTarget { .. }
        | astrid_station_tuf::Error::Transport {
            kind: tough::TransportErrorKind::FileNotFound,
            ..
        } => Error::MissingObject {
            digest: digest.to_string(),
        },
        other => Error::Tuf(other),
    }
}

pub(crate) fn parse_cached_root(
    bytes: &[u8],
    digest: &Digest,
) -> Result<tough::schema::Signed<tough::schema::Root>, Error> {
    serde_json::from_slice(bytes).map_err(|source| Error::CacheCorrupt {
        digest: digest.to_string(),
        detail: format!("root witness is invalid: {source}"),
    })
}

#[derive(Deserialize)]
pub(crate) struct ShardWire {
    pub(crate) schema: String,
    pub(crate) shard: String,
    pub(crate) entries: Vec<ShardEntryWire>,
}

#[derive(Deserialize)]
pub(crate) struct ShardEntryWire {
    pub(crate) identity: String,
    pub(crate) namespace: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) release_digest: String,
    pub(crate) object: String,
    pub(crate) status: String,
    pub(crate) authoritative: bool,
    pub(crate) artifact_locations: Vec<String>,
}
