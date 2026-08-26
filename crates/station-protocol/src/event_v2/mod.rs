//! Authenticated Station event-v2 domain types.
//!
//! The v2 model is split by trust responsibility so that wire DTOs, policy
//! invariants, authorization projections, and replay logic remain reviewable
//! independently. The legacy [`super::EventAuthorization`] remains useful as
//! a wire-compatible evidence field, but it is never accepted as v2 authority.

mod authorization;
mod crypto;
mod event;
mod key;
mod ledger;
mod namespace;
mod policy;
mod trust;

#[cfg(test)]
mod crypto_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod recovery_fixture;

#[cfg(test)]
mod recovery_matrix_tests;

#[cfg(test)]
mod recovery_state_tests;

#[cfg(test)]
mod recovery_tests;

pub use authorization::{
    ActorSignature, AuthorizationRole, AuthorizationStatement, CuratorReview,
    DetachedAuthorization, DetachedAuthorizationV2,
};
pub use crypto::Ed25519EventV2Verifier;
pub use event::{EventBodyV2, EventEnvelopeV2, ReviewSubject};
pub use key::{
    AUTH_DOMAIN, CURATOR_POLICY_DOMAIN, EVENT_BODY_DOMAIN, EVENT_DOMAIN_V2, EVENT_SCHEMA_V2,
    INCIDENT_EVIDENCE_DOMAIN, KEY_ID_DOMAIN, KeyDescriptor, RECOVERY_POLICY_ACTIVATION_DOMAIN,
    RECOVERY_POLICY_DOMAIN, REVIEW_DOMAIN, SignatureAlgorithm,
};
pub use ledger::StationV2Ledger;
pub use namespace::{
    NamespaceClaimV2, NamespaceTransferV2, RevokeMode, RevokeNamespaceKey, RotateNamespaceKey,
};
pub use policy::{
    AuthorizedKey, KeyPolicy, OwnerAuthorityState, RECOVERY_POLICY_ACTIVATION_SCHEMA,
    RECOVERY_POLICY_SCHEMA, RecoveryPolicy, RecoveryPolicyActivation,
};
pub use trust::{
    CuratorPolicy, CuratorPolicyResolver, EventV2SignatureVerifier, EventV2Verifier,
    INCIDENT_EVIDENCE_SCHEMA, IncidentEvidence, ReviewDecision, ReviewReceipt,
    ReviewReceiptResolver, V2TrustStore, verify_review_receipt,
};
