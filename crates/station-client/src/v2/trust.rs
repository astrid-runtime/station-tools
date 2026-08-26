use astrid_station_protocol::{CuratorPolicyResolver, EventV2Verifier, ReviewReceiptResolver};

/// Production default verifier for Station client replay/resolve.
///
/// This is the protocol's strict Ed25519 verifier. The client does not keep a
/// second non-strict implementation on the default path.
pub use astrid_station_protocol::Ed25519EventV2Verifier as Ed25519EventVerifier;

/// Verification dependencies used when replaying an already decoded event
/// stream.
///
/// The client normally supplies TUF-backed implementations built from the
/// exact policy and receipt target bytes.  Keeping these as protocol traits
/// also lets conformance tests inject a deterministic verifier without
/// weakening the production path.
pub struct ReplayDependencies<'a> {
    /// Cryptographic event authorization verifier.
    pub verifier: &'a dyn EventV2Verifier,
    /// Historical curator-policy resolver.
    pub policies: &'a dyn CuratorPolicyResolver,
    /// Content-addressed review-receipt resolver.
    pub receipts: &'a dyn ReviewReceiptResolver,
}

impl<'a> ReplayDependencies<'a> {
    /// Construct replay dependencies from the three protocol trust traits.
    #[must_use]
    pub const fn new(
        verifier: &'a dyn EventV2Verifier,
        policies: &'a dyn CuratorPolicyResolver,
        receipts: &'a dyn ReviewReceiptResolver,
    ) -> Self {
        Self {
            verifier,
            policies,
            receipts,
        }
    }
}
