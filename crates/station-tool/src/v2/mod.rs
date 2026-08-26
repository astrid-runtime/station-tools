//! Station event-v2 admission, replay, and immutable read-plane targets.
//!
//! This facade keeps trust-sensitive implementation lanes in focused modules.

use crate::{DEFAULT_MAX_FILE_BYTES, ToolError};
use astrid_station_protocol::{EventV2Verifier, StationError, StationIdentity};
use std::sync::Arc;

/// Admission and replay operations.
pub mod admit;
/// Immutable target generation operations.
pub mod generate;
/// Repository scanning and append-only validation.
pub mod scan;

pub use admit::{
    PreparedEventV2, admit_event, admit_v2_event, prepare_event, prepare_v2_event, replay_events,
    replay_v2_events,
};
pub use generate::{
    V2GenerationReport, curator_policy_target_path, event_target_path, generate_v2,
    generate_v2_pages, publication_target_path, recovery_activation_target_path,
    recovery_incident_target_path, recovery_policy_target_path, review_receipt_target_path,
};
pub use scan::{V2ValidationReport, validate_v2_repository, validate_v2_trees};

/// Maximum bytes accepted for an event-v2 policy or receipt target.
pub const MAX_V2_TARGET_BYTES: u64 = DEFAULT_MAX_FILE_BYTES;

/// Configuration for v2 repository validation and generation.
#[derive(Clone)]
pub struct V2ValidationConfig {
    /// Station identity that every envelope must bind.
    pub station_identity: StationIdentity,
    /// Detached signature/proof verifier supplied by the trust boundary.
    pub verifier: Option<Arc<dyn EventV2Verifier + Send + Sync>>,
    /// Maximum event, policy, receipt, and publication input size.
    pub max_file_bytes: u64,
}

impl std::fmt::Debug for V2ValidationConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("V2ValidationConfig")
            .field("station_identity", &self.station_identity)
            .field("verifier", &self.verifier.as_ref().map(|_| "configured"))
            .field("max_file_bytes", &self.max_file_bytes)
            .finish()
    }
}

impl V2ValidationConfig {
    /// Creates configuration bound to a Station identity.
    #[must_use]
    pub fn new(station_identity: StationIdentity) -> Self {
        Self {
            station_identity,
            verifier: None,
            max_file_bytes: MAX_V2_TARGET_BYTES,
        }
    }

    /// Supplies the cryptographic verifier used for authoritative admission.
    #[must_use]
    pub fn with_verifier<V>(mut self, verifier: V) -> Self
    where
        V: EventV2Verifier + Send + Sync + 'static,
    {
        self.verifier = Some(Arc::new(verifier));
        self
    }

    /// Alias used by callers that name the hook an event verifier.
    #[must_use]
    pub fn with_event_verifier<V>(self, verifier: V) -> Self
    where
        V: EventV2Verifier + Send + Sync + 'static,
    {
        self.with_verifier(verifier)
    }

    /// Changes the input byte limit.
    #[must_use]
    pub fn with_max_file_bytes(mut self, max_file_bytes: u64) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }
}

fn invalid(path: impl Into<String>, message: impl std::fmt::Display) -> ToolError {
    ToolError::Invalid {
        path: path.into(),
        message: message.to_string(),
    }
}

fn protocol_error(path: impl Into<String>, error: StationError) -> ToolError {
    invalid(path, error)
}

#[cfg(test)]
mod tests;
