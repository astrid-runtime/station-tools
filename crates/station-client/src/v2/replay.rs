use super::recovery;
use super::trust::ReplayDependencies;
use crate::{
    IdentityShardEntry, ResolvedPublication, ShardStatus, StationClient, prove_record,
    target_budget::TargetBudget,
};
use astrid_station_protocol::{
    CuratorPolicy, Digest, EventBodyV2, EventEnvelopeV2, LifecycleState, LockRecordV2,
    PublicationKey, PublicationRecordV2, ReviewReceipt, StationError, StationEvent,
    StationIdentity, StationV2Ledger, V2TrustStore,
};
use astrid_station_tuf::VerifiedStation;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Prefix for authenticated event-v2 envelope targets.
pub const EVENT_TARGET_PREFIX: &str = "events/";
/// Prefix for immutable historical curator-policy targets.
pub const CURATOR_POLICY_TARGET_PREFIX: &str = "keys/curator-policies/";
/// Prefix for immutable publication-record targets.
pub const RECORD_TARGET_PREFIX: &str = "records/";
/// Canonical prefix for immutable review-receipt targets.
pub const REVIEW_RECEIPT_TARGET_PREFIX: &str = "review-receipts/";

pub(crate) fn publication_target_path(key: &PublicationKey) -> String {
    format!(
        "{RECORD_TARGET_PREFIX}{}/{}/{}.json",
        key.coordinate.namespace, key.coordinate.name, key.version
    )
}

/// A fully authenticated event-v2 snapshot with lifecycle state cross-checked
/// against every identity-shard entry.
#[derive(Clone, Debug)]
pub struct EventReplay {
    identity: StationIdentity,
    ledger: StationV2Ledger,
    records: BTreeMap<PublicationKey, PublicationRecordV2>,
    entries: BTreeMap<PublicationKey, IdentityShardEntry>,
    lifecycle: BTreeMap<PublicationKey, LifecycleState>,
}

impl EventReplay {
    /// Returns the Station trust identity bound to this replay.
    #[must_use]
    pub fn identity(&self) -> &StationIdentity {
        &self.identity
    }

    /// Returns the authenticated v2 ledger.
    #[must_use]
    pub fn ledger(&self) -> &StationV2Ledger {
        &self.ledger
    }

    /// Returns all authenticated envelopes in contiguous sequence order.
    #[must_use]
    pub fn envelopes(&self) -> &[EventEnvelopeV2] {
        self.ledger.envelopes()
    }

    /// Returns the immutable publication record for a key, if admitted.
    #[must_use]
    pub fn publication(&self, key: &PublicationKey) -> Option<&PublicationRecordV2> {
        self.records.get(key)
    }

    /// Returns lifecycle derived only from replayed publication events.
    #[must_use]
    pub fn lifecycle(&self, key: &PublicationKey) -> Option<&LifecycleState> {
        self.lifecycle.get(key)
    }

    /// Returns the shard status cross-check for an admitted publication.
    #[must_use]
    pub fn shard_status(&self, key: &PublicationKey) -> Option<ShardStatus> {
        self.entries.get(key).map(|entry| entry.status)
    }

    /// Resolve a publication using replay-derived lifecycle state.
    pub fn resolve(
        &self,
        coordinate: &astrid_station_protocol::Coordinate,
        requirement: &semver::VersionReq,
    ) -> Result<ResolvedPublication, Error> {
        self.resolve_inner(coordinate, requirement, None, false)
    }

    /// Resolve while explicitly opting into prerelease candidates.
    pub fn resolve_prerelease(
        &self,
        coordinate: &astrid_station_protocol::Coordinate,
        requirement: &semver::VersionReq,
    ) -> Result<ResolvedPublication, Error> {
        self.resolve_inner(coordinate, requirement, None, true)
    }

    /// Resolve while preserving an existing lock.
    pub fn resolve_with_lock(
        &self,
        coordinate: &astrid_station_protocol::Coordinate,
        requirement: &semver::VersionReq,
        lock: &LockRecordV2,
    ) -> Result<ResolvedPublication, Error> {
        self.resolve_inner(coordinate, requirement, Some(lock), false)
    }

    /// Resolve an exact lock from replayed records and lifecycle events.
    pub fn resolve_locked(&self, lock: &LockRecordV2) -> Result<ResolvedPublication, Error> {
        self.resolve_inner(
            lock.coordinate(),
            &semver::VersionReq::STAR,
            Some(lock),
            true,
        )
    }

    fn resolve_inner(
        &self,
        coordinate: &astrid_station_protocol::Coordinate,
        requirement: &semver::VersionReq,
        lock: Option<&LockRecordV2>,
        explicit_prerelease: bool,
    ) -> Result<ResolvedPublication, Error> {
        let selected = if let Some(lock) = lock {
            if lock.station_id() != &self.identity.station_id
                || lock.trust_root() != &self.identity.trust_root
            {
                return Err(Error::Protocol(StationError::LockStationMismatch));
            }
            let key = PublicationKey::new(
                self.identity.station_id.clone(),
                lock.coordinate().clone(),
                lock.version().clone(),
            );
            let record = self.records.get(&key).ok_or_else(|| {
                Error::Protocol(StationError::LockMismatch(Box::new(key.clone())))
            })?;
            if lock.coordinate() != coordinate
                || !requirement.matches(lock.version().as_version())
                || lock.publication_digest() != record.publication_digest()
            {
                return Err(Error::Protocol(StationError::LockMismatch(Box::new(key))));
            }
            lock.verify(&self.identity, record)
                .map_err(Error::Protocol)?;
            let state =
                self.lifecycle
                    .get(&record.key())
                    .cloned()
                    .ok_or_else(|| Error::Invariant {
                        detail: "locked publication has no replay-derived lifecycle state"
                            .to_owned(),
                    })?;
            if state.is_revoked() {
                return Err(Error::Protocol(StationError::LockedPublicationRevoked(
                    Box::new(record.key()),
                )));
            }
            (record.clone(), state)
        } else {
            let allow_prerelease = explicit_prerelease || requirement.to_string().contains('-');
            let mut candidates = Vec::new();
            for record in self.records.values() {
                let key = record.key();
                if key.station_id != self.identity.station_id
                    || key.coordinate != *coordinate
                    || (!allow_prerelease && key.version.is_prerelease())
                    || !requirement.matches(key.version.as_version())
                {
                    continue;
                }
                let state = self
                    .lifecycle
                    .get(&key)
                    .cloned()
                    .ok_or_else(|| Error::Invariant {
                        detail: format!("publication {key} has no replay-derived lifecycle state"),
                    })?;
                if !state.active_for_new_resolution() {
                    continue;
                }
                candidates.push((record.clone(), state));
            }
            candidates.sort_by(|left, right| {
                left.0
                    .key()
                    .version
                    .cmp(&right.0.key().version)
                    .then_with(|| {
                        left.0
                            .publication_digest()
                            .cmp(right.0.publication_digest())
                    })
            });
            candidates.pop().ok_or_else(|| {
                Error::Protocol(StationError::NoMatchingPublication {
                    coordinate: coordinate.clone(),
                })
            })?
        };
        let entry = self
            .entries
            .get(&selected.0.key())
            .ok_or_else(|| Error::Invariant {
                detail: "resolved publication has no shard index entry".to_owned(),
            })?;
        Ok(ResolvedPublication {
            record: selected.0,
            state: selected.1,
            artifact_locations: entry.artifact_locations.clone(),
        })
    }
}

/// Replay a decoded event stream through the production v2 ledger.
///
/// This helper deliberately requires all three trust dependencies.  A
/// missing verifier, policy resolver, or receipt resolver is therefore a
/// protocol error rather than an implicit success path.
pub fn replay_envelopes(
    identity: StationIdentity,
    envelopes: impl IntoIterator<Item = EventEnvelopeV2>,
    dependencies: ReplayDependencies<'_>,
    publications: &V2TrustStore,
) -> Result<StationV2Ledger, Error> {
    let mut ledger = StationV2Ledger::new(identity);
    for envelope in envelopes {
        ledger
            .append(
                envelope,
                Some(dependencies.verifier),
                dependencies.policies,
                dependencies.receipts,
                publications,
            )
            .map_err(Error::Protocol)?;
    }
    Ok(ledger)
}

/// Alias for [`replay_envelopes`] using the public event-v2 terminology.
pub fn replay_events(
    identity: StationIdentity,
    envelopes: impl IntoIterator<Item = EventEnvelopeV2>,
    dependencies: ReplayDependencies<'_>,
    publications: &V2TrustStore,
) -> Result<StationV2Ledger, Error> {
    replay_envelopes(identity, envelopes, dependencies, publications)
}

/// Errors returned by event-v2 replay and its TUF-backed trust loaders.
#[derive(Debug, Error)]
pub enum Error {
    /// A TUF-authenticated target could not be loaded.
    #[error("TUF target verification failed: {0}")]
    Tuf(#[source] astrid_station_tuf::Error),
    /// A protocol object failed validation or replay authorization.
    #[error("Station protocol replay error: {0}")]
    Protocol(#[source] StationError),
    /// No event target was published.
    #[error("event-v2 target chain is missing")]
    EventsMissing,
    /// An event target filename is not canonical.
    #[error("event target {target:?} is malformed: {detail}")]
    EventTargetMalformed {
        /// Target path.
        target: String,
        /// Validation detail.
        detail: String,
    },
    /// Event bytes were not a valid authenticated envelope.
    #[error("event target {target:?} is invalid JSON: {source}")]
    EventJson {
        /// Target path.
        target: String,
        /// Parser error.
        #[source]
        source: serde_json::Error,
    },
    /// The filename digest did not match the decoded envelope.
    #[error("event target {target:?} digest does not match its envelope")]
    EventDigestMismatch {
        /// Target path.
        target: String,
    },
    /// A shard/index or replay invariant failed.
    #[error("event-v2 replay invariant failed: {detail}")]
    Invariant {
        /// Validation detail.
        detail: String,
    },
    /// The complete authenticated TUF target set exceeded its charged aggregate bound.
    #[error("authenticated target set is {size} bytes, exceeding limit {limit}")]
    TargetSetTooLarge {
        /// Observed aggregate bytes. `u64::MAX` denotes checked-arithmetic overflow.
        size: u64,
        /// Configured aggregate bound.
        limit: u64,
    },
    /// A historical curator-policy target was missing.
    #[error("curator policy target {digest} is missing")]
    CuratorPolicyMissing {
        /// Required policy digest.
        digest: String,
    },
    /// More than one target path represented one policy digest.
    #[error("curator policy digest {digest} has multiple target paths")]
    CuratorPolicyAmbiguous {
        /// Policy digest.
        digest: String,
    },
    /// A policy target was not valid policy JSON.
    #[error("curator policy target {target:?} is invalid JSON: {source}")]
    CuratorPolicyJson {
        /// Target path.
        target: String,
        /// Parser error.
        #[source]
        source: serde_json::Error,
    },
    /// A policy target's content digest did not match its authorization.
    #[error("curator policy target {target:?} does not match digest {digest}")]
    CuratorPolicyDigestMismatch {
        /// Target path.
        target: String,
        /// Required digest.
        digest: String,
    },
    /// A review receipt target was missing.
    #[error("review receipt target {digest} is missing")]
    ReviewReceiptMissing {
        /// Required receipt digest.
        digest: String,
    },
    /// More than one target path represented one review receipt digest.
    #[error("review receipt digest {digest} has multiple target paths")]
    ReviewReceiptAmbiguous {
        /// Receipt digest.
        digest: String,
    },
    /// A receipt target was not valid receipt JSON.
    #[error("review receipt target {target:?} is invalid JSON: {source}")]
    ReviewReceiptJson {
        /// Target path.
        target: String,
        /// Parser error.
        #[source]
        source: serde_json::Error,
    },
    /// A receipt target's content digest did not match its event body.
    #[error("review receipt target {target:?} does not match digest {digest}")]
    ReviewReceiptDigestMismatch {
        /// Target path.
        target: String,
        /// Required digest.
        digest: String,
    },
    /// A publication record target was not valid protocol JSON.
    #[error("publication target {digest} is invalid JSON: {source}")]
    PublicationJson {
        /// Publication digest.
        digest: String,
        /// Parser error.
        #[source]
        source: serde_json::Error,
    },
    /// A publication record required by a shard was absent or inconsistent.
    #[error("publication target {digest} failed shard binding: {detail}")]
    PublicationBinding {
        /// Publication digest.
        digest: String,
        /// Validation detail.
        detail: String,
    },
    /// A derived lifecycle status disagreed with the shard index hint.
    #[error(
        "shard status disagrees with replay-derived state for {identity}: shard={shard}, derived={derived}"
    )]
    ShardDerivedStateMismatch {
        /// Publication identity.
        identity: String,
        /// Status in the shard.
        shard: String,
        /// Status derived from authenticated events.
        derived: String,
    },
    /// Recovery trust objects or canonical target paths failed validation.
    #[error("Station recovery replay failed: {0}")]
    Recovery(#[source] recovery::Error),
}

#[derive(Clone, Debug)]
struct EventTarget {
    sequence: u64,
    digest_hex: String,
    path: String,
}

/// Replay a freshly verified TUF generation, including all index and trust
/// targets needed by the event ledger.
pub(crate) async fn replay_verified(
    client: &StationClient,
    verified: &VerifiedStation,
    verifier: &dyn astrid_station_protocol::EventV2Verifier,
) -> Result<EventReplay, Error> {
    let mut budget = TargetBudget::new(verified, client.config.limits.max_target_set_bytes)
        .map_err(map_budget_error)?;
    let target_paths = recovery::validate_target_paths(verified).map_err(Error::Recovery)?;
    let envelopes = read_event_chain(verified, &mut budget).await?;
    let (entries, records, publications) =
        load_shards_and_records(client, verified, &mut budget).await?;
    let mut trust = publications;
    let current_curator_policy =
        load_curator_trust(verified, &envelopes, &mut trust, &mut budget, &target_paths).await?;
    recovery::load_recovery_trust(
        verified,
        &envelopes,
        &mut trust,
        &mut budget,
        &target_paths,
        current_curator_policy.as_ref(),
    )
    .await
    .map_err(Error::Recovery)?;
    budget.finish().map_err(map_budget_error)?;

    let dependencies = ReplayDependencies::new(verifier, &trust, &trust);
    let identity = client.identity().clone();
    let ledger = replay_envelopes(identity.clone(), envelopes, dependencies, &trust)?;
    validate_admissions_and_index(&identity, &ledger, &entries, &records)?;
    let (_publication_events, lifecycle) = derive_publication_state(&ledger, &records)?;
    Ok(EventReplay {
        identity,
        ledger,
        records,
        entries,
        lifecycle,
    })
}

async fn read_event_chain(
    verified: &VerifiedStation,
    budget: &mut TargetBudget,
) -> Result<Vec<EventEnvelopeV2>, Error> {
    let mut targets = Vec::new();
    for target in verified.targets().signed.targets.keys() {
        let raw = target.raw();
        if raw == EVENT_TARGET_PREFIX.trim_end_matches('/') || raw.starts_with(EVENT_TARGET_PREFIX)
        {
            targets.push(parse_event_target(raw)?);
        }
    }
    if targets.is_empty() {
        return Err(Error::EventsMissing);
    }
    targets.sort_by(|left, right| {
        left.sequence
            .cmp(&right.sequence)
            .then_with(|| left.path.cmp(&right.path))
    });
    if targets
        .windows(2)
        .any(|pair| pair[0].sequence == pair[1].sequence)
    {
        return Err(Error::Invariant {
            detail: "event chain contains duplicate sequence targets".to_owned(),
        });
    }

    let mut envelopes = Vec::with_capacity(targets.len());
    for (index, target) in targets.iter().enumerate() {
        let expected = u64::try_from(index)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| Error::Invariant {
                detail: "event chain exceeds sequence capacity".to_owned(),
            })?;
        if target.sequence != expected {
            return Err(Error::Invariant {
                detail: format!(
                    "event chain has a gap or reorder at sequence {}, expected {expected}",
                    target.sequence
                ),
            });
        }
        let bytes = read_target(verified, budget, &target.path).await?;
        let envelope = serde_json::from_slice::<EventEnvelopeV2>(&bytes).map_err(|source| {
            Error::EventJson {
                target: target.path.clone(),
                source,
            }
        })?;
        if envelope.sequence() != target.sequence
            || envelope.event_digest().hex() != target.digest_hex
        {
            return Err(Error::EventDigestMismatch {
                target: target.path.clone(),
            });
        }
        envelopes.push(envelope);
    }
    Ok(envelopes)
}

fn parse_event_target(path: &str) -> Result<EventTarget, Error> {
    let Some(name) = path.strip_prefix(EVENT_TARGET_PREFIX) else {
        return Err(Error::EventTargetMalformed {
            target: path.to_owned(),
            detail: "event path is outside the events namespace".to_owned(),
        });
    };
    let Some(name) = name.strip_suffix(".json") else {
        return Err(Error::EventTargetMalformed {
            target: path.to_owned(),
            detail: "event target must end in .json".to_owned(),
        });
    };
    let Some((sequence, digest_hex)) = name.split_once('-') else {
        return Err(Error::EventTargetMalformed {
            target: path.to_owned(),
            detail: "event target must contain sequence and digest".to_owned(),
        });
    };
    if sequence.len() != 20 || !sequence.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::EventTargetMalformed {
            target: path.to_owned(),
            detail: "event sequence must be exactly 20 decimal digits".to_owned(),
        });
    }
    if digest_hex.len() != 64
        || !digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(Error::EventTargetMalformed {
            target: path.to_owned(),
            detail: "event digest must be 64 lowercase hexadecimal characters".to_owned(),
        });
    }
    let sequence = sequence
        .parse::<u64>()
        .map_err(|source| Error::EventTargetMalformed {
            target: path.to_owned(),
            detail: source.to_string(),
        })?;
    if sequence == 0 {
        return Err(Error::EventTargetMalformed {
            target: path.to_owned(),
            detail: "event sequence must be non-zero".to_owned(),
        });
    }
    Ok(EventTarget {
        sequence,
        digest_hex: digest_hex.to_owned(),
        path: path.to_owned(),
    })
}

async fn load_shards_and_records(
    client: &StationClient,
    verified: &VerifiedStation,
    budget: &mut TargetBudget,
) -> Result<
    (
        BTreeMap<PublicationKey, IdentityShardEntry>,
        BTreeMap<PublicationKey, PublicationRecordV2>,
        V2TrustStore,
    ),
    Error,
> {
    let mut entries = BTreeMap::new();
    let mut records = BTreeMap::new();
    let mut trust = V2TrustStore::new();
    let mut total_bytes = 0_u64;
    for shard_number in 0..crate::IDENTITY_SHARD_COUNT {
        let path = format!("shards/{shard_number:02x}.json");
        let bytes = read_target(verified, budget, &path).await?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > client.config.limits.max_shard_set_bytes {
            return Err(Error::Invariant {
                detail: format!(
                    "identity shard set exceeds {} bytes",
                    client.config.limits.max_shard_set_bytes
                ),
            });
        }
        let parsed = crate::IdentityShard::parse(&bytes, client.config.limits.max_shard_bytes)
            .map_err(|source| Error::PublicationBinding {
                digest: "shard".to_owned(),
                detail: source.to_string(),
            })?;
        if usize::from(parsed.shard) != shard_number {
            return Err(Error::Invariant {
                detail: format!("identity shard target {path} declares {:02x}", parsed.shard),
            });
        }
        for entry in parsed.entries() {
            let key = PublicationKey::new(
                client.identity().station_id.clone(),
                entry.coordinate.clone(),
                entry.version.clone(),
            );
            if entries.insert(key.clone(), entry.clone()).is_some() {
                return Err(Error::Invariant {
                    detail: format!("identity shard duplicates publication {key}"),
                });
            }
            let digest = entry.release_digest.clone();
            let target = publication_target_path(&key);
            let object_bytes = read_target(verified, budget, &target).await?;
            if object_bytes.len() as u64 > client.config.limits.max_record_bytes {
                return Err(Error::PublicationBinding {
                    digest: digest.to_string(),
                    detail: "publication record exceeds configured limit".to_owned(),
                });
            }
            let record =
                serde_json::from_slice::<PublicationRecordV2>(&object_bytes).map_err(|source| {
                    Error::PublicationJson {
                        digest: digest.to_string(),
                        source,
                    }
                })?;
            prove_record(client.identity(), entry, &record).map_err(|source| {
                Error::PublicationBinding {
                    digest: digest.to_string(),
                    detail: source.to_string(),
                }
            })?;
            if records.insert(record.key(), record.clone()).is_some() {
                return Err(Error::Invariant {
                    detail: format!("publication target duplicates key {}", record.key()),
                });
            }
            trust.insert_publication(record).map_err(Error::Protocol)?;
        }
    }
    Ok((entries, records, trust))
}

async fn load_curator_trust(
    verified: &VerifiedStation,
    envelopes: &[EventEnvelopeV2],
    trust: &mut V2TrustStore,
    budget: &mut TargetBudget,
    target_paths: &recovery::TargetPaths,
) -> Result<Option<Digest>, Error> {
    let current_curator_policy =
        recovery::load_current_curator_pointer(verified, budget, target_paths)
            .await
            .map_err(Error::Recovery)?;
    let mut policy_digests = BTreeSet::new();
    let mut receipts = BTreeMap::<Digest, Vec<EventBodyV2>>::new();
    for envelope in envelopes {
        for authorization in envelope.authorizations() {
            if let astrid_station_protocol::DetachedAuthorization::CuratorReview(entry) =
                authorization
            {
                policy_digests.insert(entry.curator_policy_digest().clone());
                receipts
                    .entry(entry.review_receipt_digest().clone())
                    .or_default()
                    .push(envelope.body().clone());
            }
        }
    }
    if let Some(digest) = &current_curator_policy {
        policy_digests.insert(digest.clone());
    }
    let mut policies = BTreeMap::<Digest, CuratorPolicy>::new();
    for digest in policy_digests {
        let (target, bytes) =
            read_digest_target(verified, budget, CURATOR_POLICY_TARGET_PREFIX, &digest)
                .await?
                .ok_or_else(|| Error::CuratorPolicyMissing {
                    digest: digest.to_string(),
                })?;
        let policy: CuratorPolicy =
            serde_json::from_slice(&bytes).map_err(|source| Error::CuratorPolicyJson {
                target: target.clone(),
                source,
            })?;
        if policy.digest() != digest {
            return Err(Error::CuratorPolicyDigestMismatch {
                target,
                digest: digest.to_string(),
            });
        }
        policies.insert(digest, policy);
    }
    for policy in policies.values() {
        trust
            .insert_curator_policy(policy.clone())
            .map_err(Error::Protocol)?;
    }
    if let Some(digest) = &current_curator_policy {
        let policy = policies
            .get(digest)
            .ok_or_else(|| Error::CuratorPolicyMissing {
                digest: digest.to_string(),
            })?;
        // V2TrustStore exposes the current pointer through insertion order. Reinsert the
        // authenticated pointer target last so historical policies remain available while
        // recovery events can prove they use the current curator policy.
        trust
            .insert_curator_policy(policy.clone())
            .map_err(Error::Protocol)?;
    }
    for (digest, bodies) in receipts {
        let (target, bytes) = read_receipt_target(verified, budget, &digest)
            .await?
            .ok_or_else(|| Error::ReviewReceiptMissing {
                digest: digest.to_string(),
            })?;
        let receipt: ReviewReceipt =
            serde_json::from_slice(&bytes).map_err(|source| Error::ReviewReceiptJson {
                target: target.clone(),
                source,
            })?;
        for body in &bodies {
            let actual =
                receipt
                    .digest_for(body)
                    .map_err(|_| Error::ReviewReceiptDigestMismatch {
                        target: target.clone(),
                        digest: digest.to_string(),
                    })?;
            if actual != digest {
                return Err(Error::ReviewReceiptDigestMismatch {
                    target: target.clone(),
                    digest: digest.to_string(),
                });
            }
        }
        trust
            .insert_review_receipt(
                receipt,
                bodies.first().ok_or_else(|| Error::Invariant {
                    detail: "review receipt has no event body".to_owned(),
                })?,
            )
            .map_err(Error::Protocol)?;
    }
    Ok(current_curator_policy)
}

async fn read_digest_target(
    verified: &VerifiedStation,
    budget: &mut TargetBudget,
    prefix: &str,
    digest: &Digest,
) -> Result<Option<(String, Vec<u8>)>, Error> {
    // Canonical identity is keys/curator-policies/<64-lowercase-hex>.json.
    // Digest Display (`blake3:<hex>`) is a second repository identity and is
    // rejected even when it is the only published spelling.
    let canonical = format!("{prefix}{}.json", digest.hex());
    let prefixed = format!("{prefix}{digest}.json");
    let uppercase = format!("{prefix}{}.json", digest.hex().to_ascii_uppercase());
    let mut noncanonical = Vec::new();
    for candidate in [prefixed, uppercase] {
        if candidate != canonical && target_exists(verified, &candidate) {
            noncanonical.push(candidate);
        }
    }
    if !noncanonical.is_empty() {
        return Err(Error::CuratorPolicyAmbiguous {
            digest: digest.to_string(),
        });
    }
    if !target_exists(verified, &canonical) {
        return Ok(None);
    }
    let bytes = read_target(verified, budget, &canonical).await?;
    Ok(Some((canonical, bytes)))
}

async fn read_receipt_target(
    verified: &VerifiedStation,
    budget: &mut TargetBudget,
    digest: &Digest,
) -> Result<Option<(String, Vec<u8>)>, Error> {
    let canonical = format!("{REVIEW_RECEIPT_TARGET_PREFIX}{}.json", digest.hex());
    let aliases = [
        format!(
            "{REVIEW_RECEIPT_TARGET_PREFIX}{}.json",
            digest.hex().to_ascii_uppercase()
        ),
        format!("{REVIEW_RECEIPT_TARGET_PREFIX}{digest}.json"),
        format!("receipts/{}.json", digest.hex()),
        format!("reviews/{}.json", digest.hex()),
        format!("keys/review-receipts/{}.json", digest.hex()),
    ];
    if aliases
        .iter()
        .any(|candidate| candidate != &canonical && target_exists(verified, candidate))
    {
        return Err(Error::ReviewReceiptAmbiguous {
            digest: digest.to_string(),
        });
    }
    if !target_exists(verified, &canonical) {
        return Ok(None);
    }
    let target = canonical;
    let bytes = read_target(verified, budget, &target).await?;
    Ok(Some((target, bytes)))
}

fn target_exists(verified: &VerifiedStation, path: &str) -> bool {
    tough::TargetName::new(path)
        .ok()
        .is_some_and(|target| verified.targets().signed.targets.contains_key(&target))
}

async fn read_target(
    verified: &VerifiedStation,
    budget: &mut TargetBudget,
    path: &str,
) -> Result<Vec<u8>, Error> {
    let bytes = verified.read_target(path).await.map_err(Error::Tuf)?;
    budget
        .charge(path, bytes.len() as u64)
        .map_err(map_budget_error)?;
    Ok(bytes)
}

fn map_budget_error(error: crate::Error) -> Error {
    match error {
        crate::Error::TargetSetTooLarge { size, limit } => Error::TargetSetTooLarge { size, limit },
        other => Error::Invariant {
            detail: format!("target budget failed: {other}"),
        },
    }
}

fn validate_admissions_and_index(
    identity: &StationIdentity,
    ledger: &StationV2Ledger,
    entries: &BTreeMap<PublicationKey, IdentityShardEntry>,
    records: &BTreeMap<PublicationKey, PublicationRecordV2>,
) -> Result<(), Error> {
    let mut admitted = BTreeSet::new();
    for envelope in ledger.envelopes() {
        match envelope.body() {
            EventBodyV2::AdmitPublication {
                publication,
                publication_digest,
            } => {
                if !admitted.insert(publication.clone()) {
                    return Err(Error::Invariant {
                        detail: format!("publication {publication} is admitted more than once"),
                    });
                }
                let Some(record) = records.get(publication) else {
                    return Err(Error::Invariant {
                        detail: format!("publication {publication} has no shard record"),
                    });
                };
                if record.publication_digest() != publication_digest {
                    return Err(Error::Invariant {
                        detail: format!("publication {publication} admission digest mismatch"),
                    });
                }
                if !entries.contains_key(publication) {
                    return Err(Error::Invariant {
                        detail: format!("publication {publication} is absent from identity shards"),
                    });
                }
            }
            EventBodyV2::Publication(event) => {
                if !records.contains_key(event.publication()) {
                    return Err(Error::Invariant {
                        detail: format!(
                            "publication event targets an absent record {}",
                            event.publication()
                        ),
                    });
                }
                if !admitted.contains(event.publication()) {
                    return Err(Error::Invariant {
                        detail: format!(
                            "publication event precedes or lacks admission for {}",
                            event.publication()
                        ),
                    });
                }
            }
            EventBodyV2::NamespaceClaim(_)
            | EventBodyV2::NamespaceTransfer(_)
            | EventBodyV2::RotateNamespaceKey(_)
            | EventBodyV2::RevokeNamespaceKey(_)
            | EventBodyV2::RecoverNamespace { .. } => {}
        }
    }
    for (key, entry) in entries {
        if !admitted.contains(key) {
            return Err(Error::Invariant {
                detail: format!("shard publication {key} has no authenticated admission event"),
            });
        }
        if key.station_id != identity.station_id {
            return Err(Error::Invariant {
                detail: format!("shard publication {key} belongs to another Station"),
            });
        }
        let state = lifecycle_for_key(ledger, key)?;
        let expected = status_for_state(&state);
        if entry.status != expected {
            return Err(Error::ShardDerivedStateMismatch {
                identity: format!("{}@{}", key.coordinate, key.version),
                shard: format_status(entry.status),
                derived: format_status(expected),
            });
        }
    }
    Ok(())
}

fn derive_publication_state(
    ledger: &StationV2Ledger,
    records: &BTreeMap<PublicationKey, PublicationRecordV2>,
) -> Result<(Vec<StationEvent>, BTreeMap<PublicationKey, LifecycleState>), Error> {
    let mut events = Vec::new();
    let mut by_key = BTreeMap::<PublicationKey, Vec<StationEvent>>::new();
    for envelope in ledger.envelopes() {
        if let EventBodyV2::Publication(event) = envelope.body() {
            let key = event.publication().clone();
            events.push(event.clone());
            by_key.entry(key).or_default().push(event.clone());
        }
    }
    let mut lifecycle = BTreeMap::new();
    for key in records.keys() {
        let state = astrid_station_protocol::derive_lifecycle(
            by_key.get(key).map_or(&[][..], Vec::as_slice),
        )
        .map_err(Error::Protocol)?;
        lifecycle.insert(key.clone(), state);
    }
    Ok((events, lifecycle))
}

fn lifecycle_for_key(
    ledger: &StationV2Ledger,
    key: &PublicationKey,
) -> Result<LifecycleState, Error> {
    let events = ledger
        .envelopes()
        .iter()
        .filter_map(|envelope| match envelope.body() {
            EventBodyV2::Publication(event) if event.publication() == key => Some(event.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    astrid_station_protocol::derive_lifecycle(&events).map_err(Error::Protocol)
}

fn status_for_state(state: &LifecycleState) -> ShardStatus {
    if state.is_revoked() {
        ShardStatus::Revoked
    } else if state.is_tombstoned() {
        ShardStatus::Tombstoned
    } else if state.is_yanked() {
        ShardStatus::Yanked
    } else if state.is_deprecated() {
        ShardStatus::Deprecated
    } else {
        ShardStatus::Active
    }
}

fn format_status(status: ShardStatus) -> String {
    match status {
        ShardStatus::Active => "active",
        ShardStatus::Yanked => "yanked",
        ShardStatus::Deprecated => "deprecated",
        ShardStatus::Revoked => "revoked",
        ShardStatus::Tombstoned => "tombstoned",
    }
    .to_owned()
}
