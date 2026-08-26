use std::collections::{BTreeMap, BTreeSet};

use super::super::{ActorId, Digest, Namespace, StationError, StationIdentity, StationResult};
use super::authorization::{AuthorizationRole, DetachedAuthorization};
use super::event::{EventBodyV2, EventEnvelopeV2};
use super::namespace::{RevokeMode, RevokeNamespaceKey};
use super::policy::{
    KeyPolicy, OwnerAuthorityState, RecoveryPolicy, RecoveryPolicyActivation, sort_authorized_keys,
    threshold_satisfied,
};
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
    owner_key_history: BTreeMap<Namespace, BTreeSet<super::super::Digest>>,
    recovered_frozen_events: BTreeSet<super::super::Digest>,
    max_recovery_activation_epoch: Option<u64>,
    max_recovery_activation_digest: Option<Digest>,
}

impl StationV2Ledger {
    /// Creates an empty replay ledger bound to a Station identity.
    pub fn new(identity: StationIdentity) -> Self {
        Self {
            identity,
            envelopes: Vec::new(),
            namespaces: BTreeMap::new(),
            owner_key_history: BTreeMap::new(),
            recovered_frozen_events: BTreeSet::new(),
            max_recovery_activation_epoch: None,
            max_recovery_activation_digest: None,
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
        if let EventBodyV2::RecoverNamespace {
            recovery_policy_activation_digest,
            ..
        } = envelope.body()
        {
            let activation =
                policies.resolve_recovery_policy_activation(recovery_policy_activation_digest)?;
            self.max_recovery_activation_epoch = Some(activation.epoch());
            self.max_recovery_activation_digest = Some(recovery_policy_activation_digest.clone());
        }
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
                    }) | EventBodyV2::RecoverNamespace { .. }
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
            EventBodyV2::RecoverNamespace { new_policy, .. } => incoming_policy = Some(new_policy),
            _ => {}
        }
        let mut owner_ids = BTreeSet::new();
        let mut incoming_ids = BTreeSet::new();
        let mut recovery_actor_ids = BTreeSet::<ActorId>::new();
        let mut recovery_key_ids = BTreeSet::<Digest>::new();
        let mut incoming_actor_ids = BTreeSet::<ActorId>::new();
        let mut curator_key_ids = BTreeSet::<Digest>::new();
        // Owner/incoming thresholds count distinct key ids; curator
        // thresholds count distinct reviewer actors even when keys rotate.
        let mut curator_ids = BTreeSet::<ActorId>::new();
        let mut curator_policy_digest = None;
        let mut curator_threshold = None;
        let recovery_context = match envelope.body() {
            EventBodyV2::RecoverNamespace {
                recovery_policy_activation_digest,
                ..
            } => Some(resolve_recovery_context(
                policies,
                recovery_policy_activation_digest,
            )?),
            _ => None,
        };
        if let Some((activation, _)) = recovery_context.as_ref()
            && let Some(max_epoch) = self.max_recovery_activation_epoch
            && (activation.epoch() < max_epoch
                || (activation.epoch() == max_epoch
                    && self.max_recovery_activation_digest.as_ref()
                        != Some(envelope_recovery_activation_digest(envelope)?)))
        {
            return Err(StationError::InvalidEvent(
                "recovery activation rolled back or equivocated",
            ));
        }
        for authorization in envelope.authorizations() {
            let statement = envelope.authorization_statement(authorization);
            statement.validate()?;
            let statement_digest = statement.digest();
            match authorization {
                DetachedAuthorization::ActorSignature(entry) => match entry.role {
                    AuthorizationRole::Owner | AuthorizationRole::IncomingOwner => {
                        let policy = match entry.role {
                            AuthorizationRole::Owner => owner_policy,
                            AuthorizationRole::IncomingOwner => incoming_policy,
                            AuthorizationRole::StationRecovery
                            | AuthorizationRole::StationCurator => None,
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
                                incoming_actor_ids.insert(entry.actor.clone());
                            }
                            AuthorizationRole::StationRecovery
                            | AuthorizationRole::StationCurator => unreachable!(),
                        }
                    }
                    AuthorizationRole::StationRecovery => {
                        let (_, policy) = recovery_context.as_ref().ok_or(
                            StationError::InvalidEvent("recovery policy activation is missing"),
                        )?;
                        if statement.recovery_policy_activation_digest.as_ref()
                            != match envelope.body() {
                                EventBodyV2::RecoverNamespace {
                                    recovery_policy_activation_digest,
                                    ..
                                } => Some(recovery_policy_activation_digest),
                                _ => None,
                            }
                        {
                            return Err(StationError::InvalidEvent(
                                "recovery authorization activation binding mismatch",
                            ));
                        }
                        let key = policy
                            .find(&entry.key_id)
                            .ok_or(StationError::InvalidEvent(
                                "recovery authorization key is not in the activated policy",
                            ))?;
                        if key.actor != entry.actor
                            || !verifier.verify(
                                &statement_digest,
                                &entry.signature,
                                &key.descriptor,
                            )
                        {
                            return Err(StationError::InvalidEvent(
                                "recovery actor signature verification failed",
                            ));
                        }
                        recovery_actor_ids.insert(entry.actor.clone());
                        recovery_key_ids.insert(entry.key_id.clone());
                    }
                    AuthorizationRole::StationCurator => {
                        return Err(StationError::InvalidEvent(
                            "curator signatures use curator review receipts",
                        ));
                    }
                },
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
                    curator_key_ids.insert(entry.key_id.clone());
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
        if let EventBodyV2::RecoverNamespace {
            namespace,
            frozen_by_event,
            new_owner: _,
            new_policy,
            recovery_policy_activation_digest: _,
            curator_policy_digest: expected_curator_policy,
            incident_digest,
        } = envelope.body()
        {
            let Some((activation, recovery_policy)) = recovery_context.as_ref() else {
                return Err(StationError::InvalidEvent(
                    "recovery policy activation is missing",
                ));
            };
            let Some(OwnerAuthorityState::Frozen {
                frozen_by_event: state_frozen_by_event,
                ..
            }) = namespaces.get(namespace)
            else {
                return Err(StationError::InvalidEvent(
                    "recovery requires an exactly frozen namespace",
                ));
            };
            if state_frozen_by_event != frozen_by_event {
                return Err(StationError::InvalidEvent(
                    "recovery frozen event does not match namespace state",
                ));
            }
            if self.recovered_frozen_events.contains(frozen_by_event) {
                return Err(StationError::InvalidEvent(
                    "frozen event has already been recovered",
                ));
            }
            if !threshold_satisfied(recovery_policy.threshold(), recovery_actor_ids.len()) {
                return Err(StationError::InvalidEvent(
                    "recovery actor threshold is not satisfied",
                ));
            }
            if !threshold_satisfied(new_policy.threshold(), incoming_ids.len()) {
                return Err(StationError::InvalidEvent(
                    "incoming owner threshold is not satisfied",
                ));
            }
            let curator_threshold = curator_threshold.ok_or(StationError::InvalidEvent(
                "curator policy is missing for recovery",
            ))?;
            if !threshold_satisfied(curator_threshold, curator_ids.len()) {
                return Err(StationError::InvalidEvent(
                    "curator threshold is not satisfied for recovery",
                ));
            }
            if curator_policy_digest.as_ref() != Some(expected_curator_policy)
                || policies.current_curator_policy()?.as_ref() != Some(expected_curator_policy)
            {
                return Err(StationError::InvalidEvent(
                    "recovery does not use one current curator policy",
                ));
            }
            if actor_sets_overlap(&recovery_actor_ids, &incoming_actor_ids)
                || actor_sets_overlap(&recovery_actor_ids, &curator_ids)
                || actor_sets_overlap(&incoming_actor_ids, &curator_ids)
                || recovery_key_ids
                    .iter()
                    .any(|key| incoming_ids.contains(key))
                || recovery_key_ids
                    .iter()
                    .any(|key| curator_key_ids.contains(key))
                || incoming_ids.iter().any(|key| curator_key_ids.contains(key))
            {
                return Err(StationError::InvalidEvent(
                    "recovery authority role sets are not disjoint",
                ));
            }
            if new_policy.keys().iter().any(|key| {
                self.owner_key_history
                    .get(namespace)
                    .is_some_and(|history| history.contains(&key.key_id()))
            }) {
                return Err(StationError::InvalidEvent(
                    "recovery new-owner key was used in prior owner history",
                ));
            }
            let evidence = policies.resolve_incident_evidence(incident_digest)?;
            evidence.validate()?;
            if evidence.digest() != *incident_digest
                || evidence.station_id() != &self.identity.station_id
                || evidence.namespace() != namespace
                || evidence.frozen_by_event() != frozen_by_event
            {
                return Err(StationError::InvalidEvent(
                    "incident evidence does not bind the recovery",
                ));
            }
            let resolved_policy_digest = recovery_policy.digest();
            if activation.policy_digest() != &resolved_policy_digest {
                return Err(StationError::InvalidEvent(
                    "recovery policy activation policy digest mismatch",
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
        &mut self,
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
                self.owner_key_history.insert(
                    claim.namespace.clone(),
                    claim
                        .owner_policy
                        .keys()
                        .iter()
                        .map(|key| key.key_id())
                        .collect(),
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
                self.owner_key_history
                    .entry(transfer.namespace.clone())
                    .or_default()
                    .extend(
                        transfer
                            .incoming_policy
                            .keys()
                            .iter()
                            .map(|key| key.key_id()),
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
                self.owner_key_history
                    .entry(rotation.namespace.clone())
                    .or_default()
                    .extend(rotation.add.iter().map(|key| key.key_id()));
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
            EventBodyV2::RecoverNamespace {
                namespace,
                frozen_by_event,
                new_owner,
                new_policy,
                ..
            } => {
                let state = namespaces
                    .get(namespace)
                    .ok_or(StationError::InvalidEvent("namespace is not claimed"))?;
                let OwnerAuthorityState::Frozen {
                    frozen_by_event: state_frozen_by_event,
                    ..
                } = state
                else {
                    return Err(StationError::InvalidEvent(
                        "recovery requires a frozen namespace",
                    ));
                };
                if state_frozen_by_event != frozen_by_event {
                    return Err(StationError::InvalidEvent(
                        "recovery frozen event does not match state",
                    ));
                }
                namespaces.insert(
                    namespace.clone(),
                    OwnerAuthorityState::Active {
                        owner: new_owner.clone(),
                        policy: new_policy.clone(),
                    },
                );
                self.owner_key_history
                    .entry(namespace.clone())
                    .or_default()
                    .extend(new_policy.keys().iter().map(|key| key.key_id()));
                self.recovered_frozen_events.insert(frozen_by_event.clone());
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
        EventBodyV2::RecoverNamespace { namespace, .. } => Some(namespace),
    }
}

fn actor_sets_overlap(left: &BTreeSet<ActorId>, right: &BTreeSet<ActorId>) -> bool {
    left.iter().any(|actor| right.contains(actor))
}

fn envelope_recovery_activation_digest(envelope: &EventEnvelopeV2) -> StationResult<&Digest> {
    let EventBodyV2::RecoverNamespace {
        recovery_policy_activation_digest,
        ..
    } = envelope.body()
    else {
        return Err(StationError::InvalidEvent(
            "recovery activation digest is missing",
        ));
    };
    Ok(recovery_policy_activation_digest)
}

fn resolve_recovery_context(
    policies: &dyn CuratorPolicyResolver,
    activation_digest: &Digest,
) -> StationResult<(RecoveryPolicyActivation, RecoveryPolicy)> {
    let current_digest =
        policies
            .current_recovery_policy_activation()?
            .ok_or(StationError::InvalidEvent(
                "current recovery policy activation pointer is missing",
            ))?;
    if current_digest != *activation_digest {
        return Err(StationError::InvalidEvent(
            "recovery policy activation is not current",
        ));
    }
    let activation = policies.resolve_recovery_policy_activation(activation_digest)?;
    activation.validate_shape()?;
    if activation.digest() != *activation_digest {
        return Err(StationError::InvalidEvent(
            "recovery policy activation digest does not match target",
        ));
    }
    let mut seen_activations = BTreeSet::new();
    let mut seen_policies = BTreeSet::new();
    let mut cursor = activation.clone();
    loop {
        let cursor_digest = cursor.digest();
        if !seen_activations.insert(cursor_digest) {
            return Err(StationError::InvalidEvent(
                "recovery policy activation chain contains a cycle",
            ));
        }
        cursor.validate_shape()?;
        if !seen_policies.insert(cursor.policy_digest().clone()) {
            return Err(StationError::InvalidEvent(
                "retired recovery policy was reactivated",
            ));
        }
        let policy = policies.resolve_recovery_policy(cursor.policy_digest())?;
        policy.validate()?;
        if policy.digest() != *cursor.policy_digest() {
            return Err(StationError::InvalidEvent(
                "recovery policy digest does not match activation",
            ));
        }
        let Some(prior_digest) = cursor.prior_activation_digest() else {
            if cursor.epoch() != 0 {
                return Err(StationError::InvalidEvent(
                    "recovery activation chain does not start at epoch zero",
                ));
            }
            let policy = policies.resolve_recovery_policy(activation.policy_digest())?;
            return Ok((activation, policy));
        };
        let prior = policies.resolve_recovery_policy_activation(prior_digest)?;
        let expected_epoch = prior
            .epoch()
            .checked_add(1)
            .ok_or(StationError::InvalidEvent(
                "recovery activation epoch overflow",
            ))?;
        if cursor.epoch() != expected_epoch || prior.digest() != *prior_digest {
            return Err(StationError::InvalidEvent(
                "recovery policy activation epoch/prior chain mismatch",
            ));
        }
        cursor = prior;
    }
}
