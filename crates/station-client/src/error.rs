//! Structured errors returned by the Station client.

use crate::v2;
use astrid_station_protocol::StationError;
use std::path::PathBuf;
use thiserror::Error;

/// Errors returned by the anonymous Station read client.
#[derive(Debug, Error)]
pub enum Error {
    /// A TUF trust, target, expiry, rollback, or transport failure.
    #[error("TUF verification failed: {0}")]
    Tuf(#[source] astrid_station_tuf::Error),
    /// A protocol-domain validation or resolver failure.
    #[error("Station protocol error: {0}")]
    Protocol(#[source] StationError),
    /// Authenticated event-v2 replay or shard cross-check failed.
    #[error("Station event-v2 replay failed: {0}")]
    EventReplay(#[source] v2::Error),
    /// The shard JSON was syntactically invalid.
    #[error("identity shard JSON is invalid: {source}")]
    ShardJson {
        /// JSON parser error.
        #[source]
        source: serde_json::Error,
    },
    /// A shard failed semantic validation.
    #[error("identity shard is invalid: {detail}")]
    ShardInvalid {
        /// Validation detail.
        detail: String,
    },
    /// A shard exceeded its configured bound.
    #[error("identity shard is {size} bytes, exceeding limit {limit}")]
    ShardTooLarge {
        /// Observed size.
        size: u64,
        /// Configured bound.
        limit: u64,
    },
    /// Aggregate shard fanout exceeded its configured bound.
    #[error("identity shard set is {size} bytes, exceeding limit {limit}")]
    ShardSetTooLarge {
        /// Observed aggregate size.
        size: u64,
        /// Configured aggregate bound.
        limit: u64,
    },
    /// An entry was found under a different numeric shard.
    #[error("identity shard mismatch: expected {expected:02x}, got {actual:02x}")]
    ShardMismatch {
        /// Requested shard number.
        expected: u8,
        /// Wire shard number.
        actual: u8,
    },
    /// A digest's object path did not match the static generator convention.
    #[error("object path mismatch for {digest}: expected {expected}, got {actual}")]
    ObjectPathMismatch {
        /// Publication digest.
        digest: String,
        /// Expected v1 path.
        expected: String,
        /// Path in the shard wire.
        actual: String,
    },
    /// A publication record embedded another Station identity.
    #[error("publication record Station mismatch: expected {expected}, got {actual}")]
    RecordIdentityMismatch {
        /// Configured Station ID.
        expected: String,
        /// Record Station ID.
        actual: String,
    },
    /// A publication record did not match its shard entry.
    #[error("publication record {field} does not match its shard entry")]
    RecordMismatch {
        /// Mismatched field.
        field: &'static str,
    },
    /// A publication digest did not match its shard entry.
    #[error("publication digest mismatch: expected {expected}, got {actual}")]
    RecordDigestMismatch {
        /// Digest in the shard.
        expected: String,
        /// Digest recomputed by protocol deserialization.
        actual: String,
    },
    /// The signed shard did not preserve all immutable record artifact locations.
    #[error("artifact locations are inconsistent: {detail}")]
    ArtifactLocationsMismatch {
        /// Validation detail.
        detail: String,
    },
    /// A publication-record target exceeded the client bound.
    #[error("publication record {digest} is {size} bytes, exceeding limit {limit}")]
    RecordTooLarge {
        /// Publication digest.
        digest: String,
        /// Observed size.
        size: u64,
        /// Configured bound.
        limit: u64,
    },
    /// The complete authenticated TUF target set exceeded its charged aggregate bound.
    #[error("authenticated target set is {size} bytes, exceeding limit {limit}")]
    TargetSetTooLarge {
        /// Observed aggregate bytes. `u64::MAX` denotes checked-arithmetic overflow.
        size: u64,
        /// Configured aggregate bound.
        limit: u64,
    },
    /// A publication-record target was syntactically invalid.
    #[error("publication record JSON is invalid: {source}")]
    RecordJson {
        /// JSON parser or protocol-deserialization error.
        #[source]
        source: serde_json::Error,
    },
    /// The target for a validated publication digest was absent.
    #[error("publication object {digest} is missing")]
    MissingObject {
        /// Publication digest.
        digest: String,
    },
    /// Cache bytes were absent.
    #[error("cache entry {digest} is missing")]
    CacheMiss {
        /// Publication digest.
        digest: String,
    },
    /// Cache bytes exceeded the configured bound.
    #[error("cache entry {digest} is {size} bytes, exceeding limit {limit}")]
    CacheTooLarge {
        /// Publication digest.
        digest: String,
        /// Observed size.
        size: u64,
        /// Configured bound.
        limit: u64,
    },
    /// Cache bytes or authenticated TUF witness were malformed or inconsistent.
    #[error("cache entry {digest} is corrupt: {detail}")]
    CacheCorrupt {
        /// Publication digest.
        digest: String,
        /// Corruption detail.
        detail: String,
    },
    /// Signed TUF metadata or shard witness bytes were missing, so offline verification cannot proceed.
    #[error("cache entry {digest} has no authenticated witness: {detail}")]
    CacheWitnessMissing {
        /// Publication digest.
        digest: String,
        /// Missing witness component.
        detail: &'static str,
    },
    /// Offline exact-lock access was requested without an explicit availability trade-off.
    #[error("offline exact-lock access requires OfflinePolicy::AllowExpired")]
    OfflineExpiryRequired,
    /// The requested `SemVer` expression was invalid.
    #[error("invalid version requirement: {detail}")]
    Requirement {
        /// Parser detail.
        detail: String,
    },
    /// Cache filesystem operation failed.
    #[error("cache {operation} at {path}: {source}")]
    CacheIo {
        /// Operation being attempted.
        operation: &'static str,
        /// Path involved.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}
