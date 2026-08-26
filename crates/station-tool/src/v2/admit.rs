//! Focused admission and replay operations.

use super::scan::V2Scan;
use super::{V2ValidationConfig, invalid, protocol_error};
use crate::ToolError;
use astrid_station_protocol::{
    EventEnvelopeV2, EventV2Verifier, StationIdentity, StationV2Ledger, V2TrustStore,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedEventV2 {
    envelope: EventEnvelopeV2,
    trusted: bool,
}

impl PreparedEventV2 {
    /// Returns the proposal envelope.
    pub fn envelope(&self) -> &EventEnvelopeV2 {
        &self.envelope
    }

    /// Prepared events are never trusted until separately admitted.
    pub const fn trusted(&self) -> bool {
        self.trusted
    }
}

/// Prepare one offline event proposal without granting authority.
pub fn prepare_v2_event(envelope: EventEnvelopeV2) -> Result<PreparedEventV2, ToolError> {
    envelope
        .verify_digest()
        .map_err(|error| protocol_error("event", error))?;
    Ok(PreparedEventV2 {
        envelope,
        trusted: false,
    })
}

/// Alias for [`prepare_v2_event`].
pub fn prepare_event(envelope: EventEnvelopeV2) -> Result<PreparedEventV2, ToolError> {
    prepare_v2_event(envelope)
}

/// Admit one envelope into an authenticated v2 ledger.
///
/// `verifier` is intentionally an `Option`: passing `None` is a useful
/// fail-closed path for callers wiring optional trust services and can never
/// accidentally turn into success-all admission.
pub fn admit_v2_event(
    ledger: &mut StationV2Ledger,
    envelope: EventEnvelopeV2,
    verifier: Option<&dyn EventV2Verifier>,
    trust: &V2TrustStore,
) -> Result<(), ToolError> {
    let Some(verifier) = verifier else {
        return Err(invalid(
            "event-v2",
            "cryptographic EventV2Verifier is required for authoritative admission",
        ));
    };
    ledger
        .append(envelope, Some(verifier), trust, trust, trust)
        .map_err(|error| protocol_error("event-v2", error))
}

/// Compatibility spelling for callers that use `admit_event`.
pub fn admit_event(
    ledger: &mut StationV2Ledger,
    envelope: EventEnvelopeV2,
    verifier: Option<&dyn EventV2Verifier>,
    trust: &V2TrustStore,
) -> Result<(), ToolError> {
    admit_v2_event(ledger, envelope, verifier, trust)
}

/// Replay an ordered v2 envelope sequence against an authenticated trust
/// store.  Input order is preserved so reordering is rejected by the ledger.
pub fn replay_v2_events<I>(
    identity: StationIdentity,
    envelopes: I,
    verifier: Option<&dyn EventV2Verifier>,
    trust: &V2TrustStore,
) -> Result<StationV2Ledger, ToolError>
where
    I: IntoIterator<Item = EventEnvelopeV2>,
{
    let Some(verifier) = verifier else {
        return Err(invalid(
            "event-v2",
            "cryptographic EventV2Verifier is required for authoritative replay",
        ));
    };
    let mut ledger = StationV2Ledger::new(identity);
    for envelope in envelopes {
        ledger
            .append(envelope, Some(verifier), trust, trust, trust)
            .map_err(|error| protocol_error("event-v2", error))?;
    }
    Ok(ledger)
}

/// Alias for [`replay_v2_events`].
pub fn replay_events<I>(
    identity: StationIdentity,
    envelopes: I,
    verifier: Option<&dyn EventV2Verifier>,
    trust: &V2TrustStore,
) -> Result<StationV2Ledger, ToolError>
where
    I: IntoIterator<Item = EventEnvelopeV2>,
{
    replay_v2_events(identity, envelopes, verifier, trust)
}

pub(super) fn replay_scan(
    scan: &V2Scan,
    config: &V2ValidationConfig,
    verifier: Option<&(dyn EventV2Verifier + Send + Sync)>,
    trust: &V2TrustStore,
) -> Result<StationV2Ledger, ToolError> {
    if scan.events.is_empty() {
        return Ok(StationV2Ledger::new(config.station_identity.clone()));
    }
    let Some(verifier) = verifier else {
        return Err(invalid(
            "event-v2",
            "cryptographic EventV2Verifier is required for authoritative replay",
        ));
    };
    let mut events = scan.events.iter().collect::<Vec<_>>();
    events.sort_by(|left, right| {
        left.2
            .sequence()
            .cmp(&right.2.sequence())
            .then_with(|| left.0.cmp(&right.0))
    });
    let mut ledger = StationV2Ledger::new(config.station_identity.clone());
    let verifier: &dyn EventV2Verifier = verifier;
    for (_, _, envelope) in events {
        ledger
            .append(envelope.clone(), Some(verifier), trust, trust, trust)
            .map_err(|error| protocol_error("event-v2", error))?;
    }
    Ok(ledger)
}
