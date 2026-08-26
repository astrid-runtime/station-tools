use std::num::NonZeroU64;

use serde::de;
use serde::{Deserialize, Deserializer, Serialize};

use super::super::{
    ActorId, Digest, MirrorUrl, Namespace, StationError, StationId, StationResult, put_digest,
    put_text, put_u64,
};
use super::policy::{AuthorizedKey, KeyPolicy, sort_authorized_keys};

/// A v2 namespace claim that establishes the first owner policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceClaimV2 {
    /// Claimed namespace.
    pub(super) namespace: Namespace,
    /// First owner actor.
    pub(super) owner: ActorId,
    /// Initial owner threshold policy.
    pub(super) owner_policy: KeyPolicy,
    /// Security contact reference.
    pub(super) security_contact: String,
    /// Source repository.
    #[serde(rename = "repository_url")]
    pub(super) repository: MirrorUrl,
    /// GitHub owner id.
    pub(super) github_owner_id: u64,
    /// GitHub repository id.
    pub(super) github_repository_id: u64,
    /// SPDX/license identity.
    pub(super) license: String,
    /// Reserved authority marker, when applicable.
    pub(super) reserved_authority: Option<StationId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespaceClaimV2Wire {
    namespace: Namespace,
    owner: ActorId,
    owner_policy: KeyPolicy,
    security_contact: String,
    #[serde(rename = "repository_url")]
    repository: MirrorUrl,
    github_owner_id: u64,
    github_repository_id: u64,
    license: String,
    reserved_authority: Option<StationId>,
}

impl<'de> Deserialize<'de> for NamespaceClaimV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = NamespaceClaimV2Wire::deserialize(deserializer)?;
        let claim = Self {
            namespace: wire.namespace,
            owner: wire.owner,
            owner_policy: wire.owner_policy,
            security_contact: wire.security_contact,
            repository: wire.repository,
            github_owner_id: wire.github_owner_id,
            github_repository_id: wire.github_repository_id,
            license: wire.license,
            reserved_authority: wire.reserved_authority,
        };
        claim.validate().map_err(de::Error::custom)?;
        Ok(claim)
    }
}

impl NamespaceClaimV2 {
    /// Creates and validates a v2 namespace claim.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        namespace: Namespace,
        owner: ActorId,
        owner_policy: KeyPolicy,
        security_contact: impl Into<String>,
        repository: MirrorUrl,
        github_owner_id: u64,
        github_repository_id: u64,
        license: impl Into<String>,
        reserved_authority: Option<StationId>,
    ) -> StationResult<Self> {
        let security_contact = security_contact.into();
        let license = license.into();
        let claim = Self {
            namespace,
            owner,
            owner_policy,
            security_contact,
            repository,
            github_owner_id,
            github_repository_id,
            license,
            reserved_authority,
        };
        claim.validate()?;
        Ok(claim)
    }

    /// Validates all fields that participate in the signed claim bytes.
    pub fn validate(&self) -> StationResult<()> {
        self.owner_policy.validate()?;
        if self
            .owner_policy
            .keys
            .iter()
            .any(|key| key.actor != self.owner)
        {
            return Err(StationError::InvalidEvent(
                "namespace owner policy contains a different actor",
            ));
        }
        if self.github_owner_id == 0 || self.github_repository_id == 0 {
            return Err(StationError::InvalidEvent(
                "GitHub owner/repository IDs must be non-zero",
            ));
        }
        if self.security_contact.trim().is_empty() || self.license.trim().is_empty() {
            return Err(StationError::InvalidEvent(
                "namespace claim contact and license are required",
            ));
        }
        Ok(())
    }

    /// Returns the claimed namespace.
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Returns the initial owner actor.
    pub fn owner(&self) -> &ActorId {
        &self.owner
    }

    /// Returns the initial owner policy.
    pub fn owner_policy(&self) -> &KeyPolicy {
        &self.owner_policy
    }

    /// Returns the security contact reference.
    pub fn security_contact(&self) -> &str {
        &self.security_contact
    }

    /// Returns the source repository.
    pub fn repository(&self) -> &MirrorUrl {
        &self.repository
    }

    /// Returns the GitHub owner id.
    pub const fn github_owner_id(&self) -> u64 {
        self.github_owner_id
    }

    /// Returns the GitHub repository id.
    pub const fn github_repository_id(&self) -> u64 {
        self.github_repository_id
    }

    /// Returns the SPDX/license identity.
    pub fn license(&self) -> &str {
        &self.license
    }

    /// Returns the optional reserved authority marker.
    pub fn reserved_authority(&self) -> Option<&StationId> {
        self.reserved_authority.as_ref()
    }

    /// Canonical claim bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, self.namespace.as_str());
        put_text(&mut bytes, self.owner.as_str());
        bytes.extend_from_slice(&self.owner_policy.canonical_bytes());
        put_text(&mut bytes, &self.security_contact);
        put_text(&mut bytes, self.repository.as_str());
        put_u64(&mut bytes, self.github_owner_id);
        put_u64(&mut bytes, self.github_repository_id);
        put_text(&mut bytes, &self.license);
        match &self.reserved_authority {
            Some(station) => {
                bytes.push(1);
                put_text(&mut bytes, station.as_str());
            }
            None => bytes.push(0),
        }
        bytes
    }
}

/// A v2 namespace ownership transfer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceTransferV2 {
    /// Namespace being transferred.
    pub(super) namespace: Namespace,
    /// Expected current owner.
    pub(super) from_owner: ActorId,
    /// Incoming owner.
    pub(super) to_owner: ActorId,
    /// Incoming self-possession policy.
    pub(super) incoming_policy: KeyPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespaceTransferV2Wire {
    namespace: Namespace,
    from_owner: ActorId,
    to_owner: ActorId,
    incoming_policy: KeyPolicy,
}

impl<'de> Deserialize<'de> for NamespaceTransferV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = NamespaceTransferV2Wire::deserialize(deserializer)?;
        let transfer = Self {
            namespace: wire.namespace,
            from_owner: wire.from_owner,
            to_owner: wire.to_owner,
            incoming_policy: wire.incoming_policy,
        };
        transfer.validate().map_err(de::Error::custom)?;
        Ok(transfer)
    }
}

impl NamespaceTransferV2 {
    /// Creates a transfer and binds every incoming key to the incoming actor.
    pub fn new(
        namespace: Namespace,
        from_owner: ActorId,
        to_owner: ActorId,
        incoming_policy: KeyPolicy,
    ) -> StationResult<Self> {
        let transfer = Self {
            namespace,
            from_owner,
            to_owner,
            incoming_policy,
        };
        transfer.validate()?;
        Ok(transfer)
    }

    /// Validates ownership transition and incoming self-possession policy.
    pub fn validate(&self) -> StationResult<()> {
        if self.from_owner == self.to_owner {
            return Err(StationError::InvalidEvent(
                "namespace owner does not change",
            ));
        }
        self.incoming_policy.validate()?;
        if self
            .incoming_policy
            .keys
            .iter()
            .any(|key| key.actor != self.to_owner)
        {
            return Err(StationError::InvalidEvent(
                "incoming policy contains a different actor",
            ));
        }
        Ok(())
    }

    /// Returns the namespace being transferred.
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Returns the expected current owner.
    pub fn from_owner(&self) -> &ActorId {
        &self.from_owner
    }

    /// Returns the incoming owner.
    pub fn to_owner(&self) -> &ActorId {
        &self.to_owner
    }

    /// Returns the incoming self-possession policy.
    pub fn incoming_policy(&self) -> &KeyPolicy {
        &self.incoming_policy
    }

    /// Canonical transfer bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, self.namespace.as_str());
        put_text(&mut bytes, self.from_owner.as_str());
        put_text(&mut bytes, self.to_owner.as_str());
        bytes.extend_from_slice(&self.incoming_policy.canonical_bytes());
        bytes
    }
}

/// A key-policy rotation event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateNamespaceKey {
    /// Namespace whose owner policy changes.
    pub(super) namespace: Namespace,
    /// New owner keys to add.
    pub(super) add: Vec<AuthorizedKey>,
    /// Existing key ids to retire.
    pub(super) retire: Vec<Digest>,
    /// Threshold for the resulting active policy.
    pub(super) threshold: NonZeroU64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateNamespaceKeyWire {
    namespace: Namespace,
    add: Vec<AuthorizedKey>,
    retire: Vec<Digest>,
    threshold: NonZeroU64,
}

impl<'de> Deserialize<'de> for RotateNamespaceKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = RotateNamespaceKeyWire::deserialize(deserializer)?;
        let rotation = Self {
            namespace: wire.namespace,
            add: wire.add,
            retire: wire.retire,
            threshold: wire.threshold,
        };
        rotation.validate().map_err(de::Error::custom)?;
        Ok(rotation)
    }
}

impl RotateNamespaceKey {
    /// Creates a rotation request with canonical add/retire vectors.
    pub fn new(
        namespace: Namespace,
        mut add: Vec<AuthorizedKey>,
        mut retire: Vec<Digest>,
        threshold: NonZeroU64,
    ) -> StationResult<Self> {
        sort_authorized_keys(&mut add);
        retire.sort();
        let rotation = Self {
            namespace,
            add,
            retire,
            threshold,
        };
        rotation.validate()?;
        Ok(rotation)
    }

    /// Validates canonical add/retire vectors and threshold encoding.
    pub fn validate(&self) -> StationResult<()> {
        let mut sorted_add = self.add.clone();
        sort_authorized_keys(&mut sorted_add);
        if sorted_add != self.add {
            return Err(StationError::InvalidEvent(
                "rotation add keys are not canonical",
            ));
        }
        if self
            .add
            .windows(2)
            .any(|pair| pair[0].key_id() == pair[1].key_id())
        {
            return Err(StationError::InvalidEvent("duplicate rotation key"));
        }
        if self.retire.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(StationError::InvalidEvent(
                "rotation retired keys are not canonical",
            ));
        }
        Ok(())
    }

    /// Returns the namespace whose policy changes.
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Returns canonical keys being added.
    pub fn add(&self) -> &[AuthorizedKey] {
        &self.add
    }

    /// Returns canonical key ids being retired.
    pub fn retire(&self) -> &[Digest] {
        &self.retire
    }

    /// Returns the resulting threshold.
    pub const fn threshold(&self) -> NonZeroU64 {
        self.threshold
    }

    /// Canonical rotation bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, self.namespace.as_str());
        put_u64(
            &mut bytes,
            u64::try_from(self.add.len()).expect("rotation add vector exceeds u64 wire capacity"),
        );
        for key in &self.add {
            bytes.extend_from_slice(&key.canonical_bytes());
        }
        put_u64(
            &mut bytes,
            u64::try_from(self.retire.len())
                .expect("rotation retire vector exceeds u64 wire capacity"),
        );
        for key_id in &self.retire {
            put_digest(&mut bytes, key_id);
        }
        put_u64(&mut bytes, self.threshold.get());
        bytes
    }
}

/// Revocation mode for a namespace key.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevokeMode {
    /// Owner-authorized revocation that keeps a valid active policy.
    Owner,
    /// Curator-authorized emergency revocation that freezes the namespace.
    Emergency,
}

/// A namespace key revocation event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeNamespaceKey {
    /// Namespace whose keys are affected.
    pub(super) namespace: Namespace,
    /// Key ids to remove.
    pub(super) key_ids: Vec<Digest>,
    /// Human-readable audit reason.
    pub(super) reason: String,
    /// Authorization mode.
    pub(super) mode: RevokeMode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeNamespaceKeyWire {
    namespace: Namespace,
    key_ids: Vec<Digest>,
    reason: String,
    mode: RevokeMode,
}

impl<'de> Deserialize<'de> for RevokeNamespaceKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = RevokeNamespaceKeyWire::deserialize(deserializer)?;
        let revocation = Self {
            namespace: wire.namespace,
            key_ids: wire.key_ids,
            reason: wire.reason,
            mode: wire.mode,
        };
        revocation.validate().map_err(de::Error::custom)?;
        Ok(revocation)
    }
}

impl RevokeNamespaceKey {
    /// Creates a canonical revocation request.
    pub fn new(
        namespace: Namespace,
        mut key_ids: Vec<Digest>,
        reason: impl Into<String>,
        mode: RevokeMode,
    ) -> StationResult<Self> {
        let reason = reason.into();
        key_ids.sort();
        let revocation = Self {
            namespace,
            key_ids,
            reason,
            mode,
        };
        revocation.validate()?;
        Ok(revocation)
    }

    /// Validates canonical key ids and the required audit reason.
    pub fn validate(&self) -> StationResult<()> {
        if self.key_ids.is_empty() || self.key_ids.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(StationError::InvalidEvent(
                "revocation key ids must be sorted, non-empty, and unique",
            ));
        }
        if self.reason.trim().is_empty() {
            return Err(StationError::InvalidEvent("revocation reason is empty"));
        }
        Ok(())
    }

    /// Returns the namespace whose keys are affected.
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Returns canonical key ids being removed.
    pub fn key_ids(&self) -> &[Digest] {
        &self.key_ids
    }

    /// Returns the audit reason.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Returns the revocation mode.
    pub const fn mode(&self) -> RevokeMode {
        self.mode
    }

    /// Canonical revocation bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_text(&mut bytes, self.namespace.as_str());
        put_u64(
            &mut bytes,
            u64::try_from(self.key_ids.len())
                .expect("revocation key vector exceeds u64 wire capacity"),
        );
        for key_id in &self.key_ids {
            put_digest(&mut bytes, key_id);
        }
        put_text(&mut bytes, &self.reason);
        put_text(
            &mut bytes,
            match self.mode {
                RevokeMode::Owner => "owner",
                RevokeMode::Emergency => "emergency",
            },
        );
        bytes
    }
}
