use std::collections::{BTreeMap, BTreeSet};

use super::super::{ActorId, Namespace, StationError, StationIdentity, StationResult};
use super::authorization::{AuthorizationRole, DetachedAuthorization};
use super::event::{EventBodyV2, EventEnvelopeV2};
use super::namespace::{RevokeMode, RevokeNamespaceKey};
use super::policy::{KeyPolicy, OwnerAuthorityState, sort_authorized_keys, threshold_satisfied};
use super::trust::{
    CuratorPolicyResolver, EventV2Verifier, ReviewReceiptResolver, V2TrustStore,
    verify_review_receipt,
};

/// Namespace state replayed from authenticated v2 envelopes.
///
/// Construction is only through [`StationV2Ledger::new`]; there is no
/// `Default` identity-less ledger.
#[derive(Clone, Debug)]
pub struct StationV2Ledger {
    identity: StationIdentity,
    envelopes: Vec<EventEnvelopeV2>,
    namespaces: BTreeMap<Namespace, OwnerAuthorityState>,
}

impl StationV2Ledger {
    /// Creates an empty replay ledger bound to a Station identity.
    pub fn new(identity: StationIdentity) -> Self {
        Self {
            identity,
            envelopes: Vec::new(),
            namespaces: BTreeMap::new(),
        }
    }

    /// Returns the Station identity.
    pub fn identity(&self) -> &StationIdentity {
        &self.identity
    }

    /// Returns replayed envelopes in sequence order.
    pub fn envelopes(&self) -> &[EventEnvelopeV2] {
        &self.envelopes
    }

    /// Returns replayed namespace state.
    pub fn namespace_state(&self, namespace: &Namespace) -> Option<&OwnerAuthorityState> {
        self.namespaces.get(namespace)
    }

    /// Appends one authenticated envelope, failing closed when verification
    /// context is missing or any role/threshold/replay invariant fails.
    pub fn append(
        &mut self,
        envelope: EventEnvelopeV2,
        verifier: Option<&dyn EventV2Verifier>,
        policies: &dyn CuratorPolicyResolver,
        receipts: &dyn ReviewReceiptResolver,
        publications: &V2TrustStore,
    ) -> StationResult<()> {
        envelope.verify_digest()?;
        if envelope.station() != self.identity() {
            return Err(StationError::WrongStation {
                event: envelope.station().station_id.clone(),
                expected: self.identity().station_id.clone(),
            });
        }
        let expected_sequence = u64::try_from(self.envelopes.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or(StationError::InvalidEvent(
                "event ledger sequence exceeds u64 capacity",
            ))?;
        if envelope.sequence() != expected_sequence {
            return Err(StationError::InvalidEvent(
                "event sequence is not contiguous",
            ));
        }
        if envelope.prior_event_digest() != self.envelopes.last().map(|prior| prior.event_digest())
        {
            return Err(StationError::InvalidEvent(
                "event prior digest chain mismatch",
            ));
        }
        let Some(verifier) = verifier else {
            return Err(StationError::InvalidEvent(
                "cryptographic verifier is required for event-v2",
            ));
        };
        let mut next_namespaces = self.namespaces.clone();
        self.verify_authorizations(
            &envelope,
            verifier,
            policies,
            receipts,
            publications,
            &next_namespaces,
        )?;
        self.apply_body(&mut next_namespaces, &envelope)?;
        self.namespaces = next_namespaces;
        self.envelopes.push(envelope);
        Ok(())
    }

    fn verify_authorizations(
        &self,
        envelope: &EventEnvelopeV2,
        verifier: &dyn EventV2Verifier,
        policies: &dyn CuratorPolicyResolver,
        receipts: &dyn ReviewReceiptResolver,
        publications: &V2TrustStore,
        namespaces: &BTreeMap<Namespace, OwnerAuthorityState>,
    ) -> StationResult<()> {
        let mut owner_policy: Option<&KeyPolicy> = None;
        let mut owner_actor: Option<&ActorId> = None;
        let mut incoming_policy: Option<&KeyPolicy> = None;
        let namespace = body_namespace(envelope.body());
        if let Some(namespace) = namespace
            && let Some(state) = namespaces.get(namespace)
        {
            if !state.is_active()
                && !matches!(
                    envelope.body(),
                    EventBodyV2::RevokeNamespaceKey(RevokeNamespaceKey {
                        mode: RevokeMode::Emergency,
                        ..
                    })
                )
            {
                return Err(StationError::InvalidEvent(
                    "frozen namespace rejects publication/lifecycle/authority events",
                ));
            }
            if let OwnerAuthorityState::Active { owner, policy } = state {
                owner_actor = Some(owner);
                owner_policy = Some(policy);
            }
        }
        match envelope.body() {
            EventBodyV2::NamespaceClaim(claim) => {
                owner_actor = Some(&claim.owner);
                owner_policy = Some(&claim.owner_policy);
            }
            EventBodyV2::NamespaceTransfer(transfer) => {
                incoming_policy = Some(&transfer.incoming_policy)
            }
            _ => {}
        }
        let mut owner_ids = BTreeSet::new();
        let mut incoming_ids = BTreeSet::new();
        // Owner/incoming thresholds count distinct key ids; curator
        // thresholds count distinct reviewer actors even when keys rotate.
        let mut curator_ids = BTreeSet::<ActorId>::new();
        let mut curator_policy_digest = None;
        let mut curator_threshold = None;
        for authorization in envelope.authorizations() {
            let statement = envelope.authorization_statement(authorization);
            let statement_digest = statement.digest();
            match authorization {
                DetachedAuthorization::ActorSignature(entry) => {
                    let policy = match entry.role {
                        AuthorizationRole::Owner => owner_policy,
                        AuthorizationRole::IncomingOwner => incoming_policy,
                        AuthorizationRole::StationCurator => None,
                    }
                    .ok_or(StationError::InvalidEvent("actor policy is missing"))?;
                    let key = policy
                        .find(&entry.key_id)
                        .ok_or(StationError::InvalidEvent(
                            "authorization key id is not in the active policy",
                        ))?;
                    if key.actor != entry.actor {
                        return Err(StationError::InvalidEvent(
                            "authorization actor does not match key policy actor",
                        ));
                    }
                    if !verifier.verify(&statement_digest, &entry.signature, &key.descriptor) {
                        return Err(StationError::InvalidEvent(
                            "actor signature verification failed",
                        ));
                    }
                    match entry.role {
                        AuthorizationRole::Owner => {
                            owner_ids.insert(entry.key_id.clone());
                        }
                        AuthorizationRole::IncomingOwner => {
                            incoming_ids.insert(entry.key_id.clone());
                        }
                        AuthorizationRole::StationCurator => unreachable!(),
                    }
                }
                DetachedAuthorization::CuratorReview(entry) => {
                    let policy = policies.resolve_curator_policy(&entry.curator_policy_digest)?;
                    policy.validate()?;
                    if policy.digest() != entry.curator_policy_digest {
                        return Err(StationError::InvalidEvent(
                            "historical curator policy digest mismatch",
                        ));
                    }
                    match &curator_policy_digest {
                        Some(expected) if expected != &entry.curator_policy_digest => {
                            return Err(StationError::InvalidEvent(
                                "curator reviews use different historical policies",
                            ));
                        }
                        None => {
                            curator_policy_digest = Some(entry.curator_policy_digest.clone());
                            curator_threshold = Some(policy.threshold);
                        }
                        _ => {}
                    }
                    let key = policy
                        .find(&entry.key_id)
                        .ok_or(StationError::InvalidEvent(
                            "curator key id is not in the historical policy",
                        ))?;
                    if key.actor != entry.reviewer {
                        return Err(StationError::InvalidEvent(
                            "curator reviewer does not match key policy actor",
                        ));
                    }
                    let receipt = receipts.resolve_review_receipt(&entry.review_receipt_digest)?;
                    verify_review_receipt(&receipt, envelope, &entry.reviewer)?;
                    if receipt.digest_for(envelope.body())? != entry.review_receipt_digest {
                        return Err(StationError::InvalidEvent("review receipt digest mismatch"));
                    }
                    if !verifier.verify(&statement_digest, &entry.signature, &key.descriptor) {
                        return Err(StationError::InvalidEvent(
                            "curator signature verification failed",
                        ));
                    }
                    curator_ids.insert(entry.reviewer.clone());
                }
            }
        }
        let require_owner = matches!(
            envelope.body(),
            EventBodyV2::NamespaceClaim(_)
                | EventBodyV2::AdmitPublication { .. }
                | EventBodyV2::Publication(_)
                | EventBodyV2::NamespaceTransfer(_)
                | EventBodyV2::RotateNamespaceKey(_)
                | EventBodyV2::RevokeNamespaceKey(RevokeNamespaceKey {
                    mode: RevokeMode::Owner,
                    ..
                })
        );
        if require_owner {
            let policy =
                owner_policy.ok_or(StationError::InvalidEvent("owner policy is missing"))?;
            if !threshold_satisfied(policy.threshold(), owner_ids.len()) {
                return Err(StationError::InvalidEvent(
                    "owner threshold is not satisfied",
                ));
            }
        }
        if let EventBodyV2::Publication(event) = envelope.body() {
            let expected_owner =
                owner_actor.ok_or(StationError::InvalidEvent("owner actor is missing"))?;
            if event.actor() != expected_owner {
                return Err(StationError::InvalidEvent(
                    "publication event actor is not the namespace owner",
                ));
            }
        }
        if matches!(envelope.body(), EventBodyV2::NamespaceTransfer(_)) {
            let policy =
                incoming_policy.ok_or(StationError::InvalidEvent("incoming policy is missing"))?;
            if !threshold_satisfied(policy.threshold(), incoming_ids.len()) {
                return Err(StationError::InvalidEvent(
                    "incoming threshold is not satisfied",
                ));
            }
        }
        let require_curator = matches!(
            envelope.body(),
            EventBodyV2::NamespaceClaim(_)
                | EventBodyV2::NamespaceTransfer(_)
                | EventBodyV2::RotateNamespaceKey(_)
                | EventBodyV2::RevokeNamespaceKey(RevokeNamespaceKey {
                    mode: RevokeMode::Emergency,
                    ..
                })
                | EventBodyV2::AdmitPublication { .. }
        );
        if require_curator {
            let threshold =
                curator_threshold.ok_or(StationError::InvalidEvent("curator policy is missing"))?;
            if !threshold_satisfied(threshold, curator_ids.len()) {
                return Err(StationError::InvalidEvent(
                    "curator threshold is not satisfied",
                ));
            }
        }
        if let EventBodyV2::AdmitPublication {
            publication,
            publication_digest,
        } = envelope.body()
        {
            let record =
                publications
                    .publication(publication_digest)
                    .ok_or(StationError::InvalidEvent(
                        "publication record target is missing",
                    ))?;
            if record.key() != *publication {
                return Err(StationError::InvalidEvent(
                    "publication key/digest mismatch",
                ));
            }
            let _owner_policy =
                owner_policy.ok_or(StationError::InvalidEvent("owner policy is missing"))?;
            let expected_owner =
                owner_actor.ok_or(StationError::InvalidEvent("owner actor is missing"))?;
            if expected_owner != record.publisher().actor() {
                return Err(StationError::InvalidEvent(
                    "publication publisher identity is not the namespace owner",
                ));
            }
            if !owner_ids.contains(record.publisher().signing_key()) {
                return Err(StationError::InvalidEvent(
                    "publication signing key is not an admitting owner key",
                ));
            }
        }
        Ok(())
    }

    fn apply_body(
        &self,
        namespaces: &mut BTreeMap<Namespace, OwnerAuthorityState>,
        envelope: &EventEnvelopeV2,
    ) -> StationResult<()> {
        match envelope.body() {
            EventBodyV2::NamespaceClaim(claim) => {
                if namespaces.contains_key(&claim.namespace) {
                    return Err(StationError::InvalidEvent("namespace is already claimed"));
                }
                namespaces.insert(
                    claim.namespace.clone(),
                    OwnerAuthorityState::Active {
                        owner: claim.owner.clone(),
                        policy: claim.owner_policy.clone(),
                    },
                );
            }
            EventBodyV2::NamespaceTransfer(transfer) => {
                let state = namespaces
                    .get(&transfer.namespace)
                    .ok_or(StationError::InvalidEvent("namespace is not claimed"))?;
                let OwnerAuthorityState::Active { owner, .. } = state else {
                    return Err(StationError::InvalidEvent(
                        "frozen namespace cannot transfer",
                    ));
                };
                if owner != &transfer.from_owner {
                    return Err(StationError::InvalidEvent("stale namespace transfer owner"));
                }
                namespaces.insert(
                    transfer.namespace.clone(),
                    OwnerAuthorityState::Active {
                        owner: transfer.to_owner.clone(),
                        policy: transfer.incoming_policy.clone(),
                    },
                );
            }
            EventBodyV2::RotateNamespaceKey(rotation) => {
                let state = namespaces
                    .get(&rotation.namespace)
                    .ok_or(StationError::InvalidEvent("namespace is not claimed"))?;
                let OwnerAuthorityState::Active { owner, policy } = state else {
                    return Err(StationError::InvalidEvent("frozen namespace cannot rotate"));
                };
                let mut keys = policy.keys.clone();
                keys.retain(|key| !rotation.retire.contains(&key.key_id()));
                keys.extend(rotation.add.clone());
                let next = KeyPolicy::new(keys, rotation.threshold)?;
                if next.keys.iter().any(|key| key.actor != *owner) {
                    return Err(StationError::InvalidEvent("rotation changes owner actor"));
                }
                namespaces.insert(
                    rotation.namespace.clone(),
                    OwnerAuthorityState::Active {
                        owner: owner.clone(),
                        policy: next,
                    },
                );
            }
            EventBodyV2::RevokeNamespaceKey(revocation) => {
                let state = namespaces
                    .get(&revocation.namespace)
                    .ok_or(StationError::InvalidEvent("namespace is not claimed"))?;
                let OwnerAuthorityState::Active { owner, policy } = state else {
                    let OwnerAuthorityState::Frozen {
                        owner,
                        remaining_keys,
                        prior_threshold,
                        frozen_by_event,
                    } = state
                    else {
                        unreachable!()
                    };
                    if revocation.mode != RevokeMode::Emergency {
                        return Err(StationError::InvalidEvent(
                            "frozen namespace only permits emergency revoke",
                        ));
                    }
                    let mut remaining = remaining_keys.clone();
                    remaining.retain(|key| !revocation.key_ids.contains(&key.key_id()));
                    sort_authorized_keys(&mut remaining);
                    namespaces.insert(
                        revocation.namespace.clone(),
                        OwnerAuthorityState::Frozen {
                            owner: owner.clone(),
                            remaining_keys: remaining,
                            prior_threshold: *prior_threshold,
                            frozen_by_event: frozen_by_event.clone(),
                        },
                    );
                    return Ok(());
                };
                let mut remaining = policy
                    .keys
                    .iter()
                    .filter(|key| !revocation.key_ids.contains(&key.key_id()))
                    .cloned()
                    .collect::<Vec<_>>();
                sort_authorized_keys(&mut remaining);
                match revocation.mode {
                    RevokeMode::Owner => {
                        let next = KeyPolicy::new(remaining, policy.threshold)?;
                        namespaces.insert(
                            revocation.namespace.clone(),
                            OwnerAuthorityState::Active {
                                owner: owner.clone(),
                                policy: next,
                            },
                        );
                    }
                    RevokeMode::Emergency => {
                        namespaces.insert(
                            revocation.namespace.clone(),
                            OwnerAuthorityState::Frozen {
                                owner: owner.clone(),
                                remaining_keys: remaining,
                                prior_threshold: policy.threshold,
                                frozen_by_event: envelope.event_digest().clone(),
                            },
                        );
                    }
                }
            }
            EventBodyV2::AdmitPublication { .. } | EventBodyV2::Publication(_) => {}
        }
        Ok(())
    }
}

fn body_namespace(body: &EventBodyV2) -> Option<&Namespace> {
    match body {
        EventBodyV2::AdmitPublication { publication, .. } => {
            Some(&publication.coordinate.namespace)
        }
        EventBodyV2::Publication(event) => Some(&event.publication().coordinate.namespace),
        EventBodyV2::NamespaceClaim(claim) => Some(&claim.namespace),
        EventBodyV2::NamespaceTransfer(transfer) => Some(&transfer.namespace),
        EventBodyV2::RotateNamespaceKey(rotation) => Some(&rotation.namespace),
        EventBodyV2::RevokeNamespaceKey(revocation) => Some(&revocation.namespace),
    }
}
