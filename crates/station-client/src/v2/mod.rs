//! Authenticated Station event-v2 replay.
//!
//! The v2 read path treats TUF targets as authenticated transport only.  A
//! [`StationV2Ledger`] is still the authority for event ordering,
//! authorization, and namespace state; shard status is checked afterwards as
//! an index hint and never promoted into a synthetic event.

mod replay;
mod trust;

pub use replay::{
    CURATOR_POLICY_TARGET_PREFIX, EVENT_TARGET_PREFIX, Error, EventReplay, RECORD_TARGET_PREFIX,
    REVIEW_RECEIPT_TARGET_PREFIX, replay_envelopes, replay_events,
};
pub use trust::{Ed25519EventVerifier, ReplayDependencies};

pub(crate) use replay::{publication_target_path, replay_verified};

#[cfg(test)]
mod tests;
