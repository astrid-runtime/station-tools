//! Strict compatibility boundary for the canonical Astrid `CapsuleManifest`.
//!
//! The Station toolchain cannot depend on the runtime crate without pulling in
//! the full Astrid core graph.  This module therefore mirrors the published
//! `CapsuleManifest` TOML contract at this boundary.  It is intentionally
//! stricter than runtime deserialization: unknown fields are rejected instead
//! of being silently ignored, and flat/nested interface declarations cannot
//! collide.

// Runtime-only manifest sections are retained so unknown fields cannot be
// mistaken for valid Capsule.toml input. They are deliberately not projected
// into Station publication claims.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use astrid_station_protocol::Digest;
use serde::{Deserialize, Serialize};

use crate::{put_capability_flag, put_capability_values, put_u64};

/// Exact runtime source this adapter mirrors.
pub(crate) const CAPSULE_MANIFEST_SOURCE_COMMIT: &str = "4b46b973c3452358e01f7d1f26eb92e61c5eb37b";
/// Workspace release containing the pinned runtime manifest contract.
pub(crate) const CAPSULE_MANIFEST_WORKSPACE_VERSION: &str = "0.10.4";
/// Canonical runtime contract this adapter mirrors.
pub(crate) const CAPSULE_MANIFEST_CONTRACT: &str =
    "astrid-capsule-types::manifest::CapsuleManifest@0.10.4";
const MANIFEST_DIGEST_DOMAIN: &[u8] = b"astrid:capsule-manifest:v1\0";

/// Parse one exact Capsule.toml payload under the pinned compatibility tag.
pub(crate) fn parse_capsule_manifest(
    manifest_text: &str,
) -> Result<CapsuleManifestAdapter, String> {
    toml::from_str(manifest_text)
        .map_err(|error| {
            format!(
                "{CAPSULE_MANIFEST_CONTRACT} (source {CAPSULE_MANIFEST_SOURCE_COMMIT}) rejected Capsule.toml: {error}"
            )
        })
}

/// Astrid's installer authority binds the exact manifest bytes under this
/// domain.  Station keeps the digest in its existing package field so the
/// record remains wire-compatible while agreeing with installer authority.
pub(crate) fn manifest_digest(manifest_bytes: &[u8]) -> Digest {
    let mut bytes = MANIFEST_DIGEST_DOMAIN.to_vec();
    bytes.extend_from_slice(manifest_bytes);
    Digest::blake3(&bytes)
}

impl CapsuleManifestAdapter {
    /// Apply publisher-only checks that runtime deserialization intentionally
    /// leaves to the operator. Runtime env scope is an operator decision and
    /// therefore cannot be authored by a capsule or copied into a record.
    pub(crate) fn validate_publishing_boundary(&self) -> Result<(), String> {
        if self.env.values().any(|env| env.scope.is_some()) {
            return Err("manifest env.scope is operator-only and cannot be published".to_owned());
        }
        Ok(())
    }

    /// Fold root and component capabilities with the runtime's exact merge
    /// semantics. `bind_workers` is retained for runtime tuning, but is not a
    /// capability claim and is therefore excluded by [`CapabilitiesManifest`]
    /// when names and declaration digests are derived.
    pub(crate) fn effective_capabilities(&self) -> CapabilitiesManifest {
        let mut effective = self.capabilities.clone();
        for component in &self.components {
            if let Some(capabilities) = &component.capabilities {
                effective.merge_component(capabilities);
            }
        }
        effective.normalize();
        effective
    }

    /// Serialize the normalized IPC declarations into the effective-IPC
    /// commitment. Both short (`"topic" = "opaque"`) and long
    /// (`"topic" = { wit = "opaque" }`) forms map to identical bytes.
    pub(crate) fn canonical_ipc_projection(&self) -> Vec<u8> {
        let mut bytes = super::IPC_DOMAIN.to_vec();
        put_u64(
            &mut bytes,
            (self.publishes.len() + self.subscribes.len()) as u64,
        );
        for (topic, declaration) in &self.publishes {
            append_publish_projection(&mut bytes, topic, declaration);
        }
        for (topic, declaration) in &self.subscribes {
            append_subscribe_projection(&mut bytes, topic, declaration);
        }
        bytes
    }
}

/// The canonical Capsule manifest as accepted by the runtime, with strict
/// publishing-time unknown-field checks.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CapsuleManifestAdapter {
    #[serde(default)]
    pub(crate) package: PackageManifest,
    #[serde(default, rename = "component")]
    pub(crate) components: Vec<ComponentManifest>,
    #[serde(default, deserialize_with = "deserialize_imports_map")]
    pub(crate) imports: BTreeMap<String, BTreeMap<String, ImportManifest>>,
    #[serde(default, deserialize_with = "deserialize_exports_map")]
    pub(crate) exports: BTreeMap<String, BTreeMap<String, ExportManifest>>,
    #[serde(default, rename = "publish")]
    pub(crate) publishes: BTreeMap<String, PublishManifest>,
    #[serde(default, rename = "subscribe")]
    pub(crate) subscribes: BTreeMap<String, SubscribeManifest>,
    #[serde(default, rename = "tool")]
    pub(crate) tools: Vec<ToolManifest>,
    #[serde(default)]
    pub(crate) capabilities: CapabilitiesManifest,
    #[serde(default)]
    pub(crate) env: BTreeMap<String, EnvManifest>,
    #[serde(default, rename = "context_file")]
    pub(crate) context_files: Vec<ContextFileManifest>,
    #[serde(default, rename = "command")]
    pub(crate) commands: Vec<CommandManifest>,
    #[serde(default, rename = "mcp_server")]
    pub(crate) mcp_servers: Vec<McpServerManifest>,
    #[serde(default, rename = "skill")]
    pub(crate) skills: Vec<SkillManifest>,
    #[serde(default, rename = "uplink")]
    pub(crate) uplinks: Vec<UplinkManifest>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackageManifest {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) authors: Vec<String>,
    pub(crate) repository: Option<String>,
    pub(crate) homepage: Option<String>,
    pub(crate) documentation: Option<String>,
    pub(crate) license: Option<String>,
    #[serde(rename = "license-file")]
    pub(crate) license_file: Option<PathBuf>,
    pub(crate) readme: Option<PathBuf>,
    #[serde(default)]
    pub(crate) keywords: Vec<String>,
    #[serde(default)]
    pub(crate) categories: Vec<String>,
    #[serde(rename = "astrid-version")]
    pub(crate) astrid_version: Option<String>,
    pub(crate) publish: Option<bool>,
    pub(crate) include: Option<Vec<String>>,
    pub(crate) exclude: Option<Vec<String>>,
    pub(crate) metadata: Option<toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComponentManifest {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(rename = "file", alias = "entrypoint")]
    pub(crate) path: PathBuf,
    pub(crate) hash: Option<String>,
    #[serde(default, rename = "type")]
    pub(crate) component_type: String,
    #[serde(default)]
    pub(crate) link: Vec<String>,
    #[serde(default)]
    pub(crate) capabilities: Option<CapabilitiesManifest>,
}

#[derive(Debug, Clone)]
pub(crate) struct ImportManifest {
    pub(crate) version: semver::VersionReq,
    pub(crate) optional: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ExportManifest {
    pub(crate) version: semver::Version,
}

impl<'de> Deserialize<'de> for ImportManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Full {
            version: String,
            #[serde(default)]
            optional: bool,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Short(String),
            Full(Full),
        }
        let (version, optional) = match Raw::deserialize(deserializer)? {
            Raw::Short(version) => (version, false),
            Raw::Full(Full { version, optional }) => (version, optional),
        };
        let version = semver::VersionReq::parse(&version).map_err(|error| {
            serde::de::Error::custom(format!("invalid semver requirement {version:?}: {error}"))
        })?;
        Ok(Self { version, optional })
    }
}

impl<'de> Deserialize<'de> for ExportManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Full {
            version: String,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Short(String),
            Full(Full),
        }
        let version = match Raw::deserialize(deserializer)? {
            Raw::Short(version) => version,
            Raw::Full(Full { version }) => version,
        };
        let version = semver::Version::parse(&version).map_err(|error| {
            serde::de::Error::custom(format!("invalid semver version {version:?}: {error}"))
        })?;
        Ok(Self { version })
    }
}

fn deserialize_imports_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, BTreeMap<String, ImportManifest>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_dual_form_map(deserializer, "imports")
}

fn deserialize_exports_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, BTreeMap<String, ExportManifest>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_dual_form_map(deserializer, "exports")
}

/// Normalize the two canonical runtime forms while rejecting ambiguous
/// duplicate declarations.  The runtime accepts mixed forms, but a publisher
/// must never let one surface silently overwrite another.
fn deserialize_dual_form_map<'de, D, T>(
    deserializer: D,
    section: &'static str,
) -> Result<BTreeMap<String, BTreeMap<String, T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let raw = BTreeMap::<String, toml::Value>::deserialize(deserializer)?;
    let mut output = BTreeMap::new();
    for (key, value) in raw {
        if let Some((namespace, interface)) = key.split_once(':') {
            if namespace.is_empty() || interface.is_empty() || interface.contains(':') {
                return Err(serde::de::Error::custom(format!(
                    "[{section}] key {key:?} has invalid namespace/interface segments"
                )));
            }
            let declaration = T::deserialize(value).map_err(|error| {
                serde::de::Error::custom(format!("[{section}] flat-form {key:?}: {error}"))
            })?;
            insert_declaration(&mut output, namespace, interface, declaration, section)
                .map_err(serde::de::Error::custom)?;
            continue;
        }
        let inner = value.as_table().ok_or_else(|| {
            serde::de::Error::custom(format!(
                "[{section}.{key}]: expected table of interface declarations"
            ))
        })?;
        for (interface, declaration) in inner {
            let declaration = T::deserialize(declaration.clone()).map_err(|error| {
                serde::de::Error::custom(format!("[{section}.{key}] {interface:?}: {error}"))
            })?;
            insert_declaration(&mut output, &key, interface, declaration, section)
                .map_err(serde::de::Error::custom)?;
        }
    }
    Ok(output)
}

fn insert_declaration<T>(
    output: &mut BTreeMap<String, BTreeMap<String, T>>,
    namespace: &str,
    interface: &str,
    declaration: T,
    section: &str,
) -> Result<(), String> {
    let interfaces = output.entry(namespace.to_owned()).or_default();
    if interfaces.contains_key(interface) {
        return Err(format!(
            "[{section}] duplicate declaration for {namespace}:{interface}"
        ));
    }
    interfaces.insert(interface.to_owned(), declaration);
    Ok(())
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CapabilitiesManifest {
    #[serde(default)]
    pub(crate) uplink: bool,
    #[serde(default)]
    pub(crate) net: Vec<String>,
    #[serde(default)]
    pub(crate) kv: Vec<String>,
    #[serde(default)]
    pub(crate) fs_read: Vec<String>,
    #[serde(default)]
    pub(crate) fs_write: Vec<String>,
    #[serde(default)]
    pub(crate) host_process: Vec<String>,
    #[serde(default)]
    pub(crate) allow_persistent: bool,
    #[serde(default)]
    pub(crate) net_bind: Vec<String>,
    #[serde(default)]
    pub(crate) net_connect: Vec<String>,
    #[serde(default)]
    pub(crate) identity: Vec<String>,
    #[serde(default)]
    pub(crate) allow_prompt_injection: bool,
    /// Runtime worker-count tuning. Astrid accepts and merges this scalar,
    /// but it grants no authority and must never enter capability claims.
    #[serde(default)]
    pub(crate) bind_workers: Option<usize>,
}

impl CapabilitiesManifest {
    pub(crate) fn held_names(&self) -> Vec<String> {
        let value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        let Some(fields) = value.as_object() else {
            return Vec::new();
        };
        let mut names = fields
            .iter()
            .filter_map(|(name, value)| {
                // `bind_workers` is a runtime tuning knob, not authority.
                if name == "bind_workers" {
                    return None;
                }
                match value {
                    serde_json::Value::Bool(true) => Some(name.clone()),
                    serde_json::Value::Array(values) if !values.is_empty() => Some(name.clone()),
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        names.sort_unstable();
        names
    }

    pub(crate) fn merge_component(&mut self, component: &Self) {
        // Match Astrid's CapabilitiesDef::merge_from semantics exhaustively.
        self.uplink |= component.uplink;
        self.fs_read.extend(component.fs_read.iter().cloned());
        self.fs_write.extend(component.fs_write.iter().cloned());
        self.host_process
            .extend(component.host_process.iter().cloned());
        self.net.extend(component.net.iter().cloned());
        self.kv.extend(component.kv.iter().cloned());
        self.net_bind.extend(component.net_bind.iter().cloned());
        self.net_connect
            .extend(component.net_connect.iter().cloned());
        self.identity.extend(component.identity.iter().cloned());
        self.allow_persistent |= component.allow_persistent;
        self.allow_prompt_injection |= component.allow_prompt_injection;
        if component.bind_workers.is_some() {
            self.bind_workers = component.bind_workers;
        }
    }

    pub(crate) fn normalize(&mut self) {
        for values in [
            &mut self.net,
            &mut self.kv,
            &mut self.fs_read,
            &mut self.fs_write,
            &mut self.host_process,
            &mut self.net_bind,
            &mut self.net_connect,
            &mut self.identity,
        ] {
            values.sort_unstable();
            values.dedup();
        }
    }

    pub(crate) fn canonical_digest(&self) -> Digest {
        let mut bytes = super::CAPABILITY_DOMAIN.to_vec();
        put_u64(&mut bytes, 11);
        put_capability_flag(&mut bytes, "uplink", self.uplink);
        put_capability_values(&mut bytes, "net", &self.net);
        put_capability_values(&mut bytes, "kv", &self.kv);
        put_capability_values(&mut bytes, "fs_read", &self.fs_read);
        put_capability_values(&mut bytes, "fs_write", &self.fs_write);
        put_capability_values(&mut bytes, "host_process", &self.host_process);
        put_capability_flag(&mut bytes, "allow_persistent", self.allow_persistent);
        put_capability_values(&mut bytes, "net_bind", &self.net_bind);
        put_capability_values(&mut bytes, "net_connect", &self.net_connect);
        put_capability_values(&mut bytes, "identity", &self.identity);
        put_capability_flag(
            &mut bytes,
            "allow_prompt_injection",
            self.allow_prompt_injection,
        );
        Digest::blake3(&bytes)
    }
}

#[derive(Debug)]
pub(crate) struct PublishManifest {
    pub(crate) wit: String,
    pub(crate) version: Option<String>,
    pub(crate) tag: Option<String>,
    pub(crate) rev: Option<String>,
    pub(crate) branch: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) fanout: bool,
}

impl<'de> Deserialize<'de> for PublishManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Long {
            wit: String,
            #[serde(default)]
            version: Option<String>,
            #[serde(default)]
            tag: Option<String>,
            #[serde(default)]
            rev: Option<String>,
            #[serde(default)]
            branch: Option<String>,
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            fanout: bool,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Short(String),
            Long(Long),
        }
        let value = match Raw::deserialize(deserializer)? {
            Raw::Short(wit) => Self {
                wit,
                version: None,
                tag: None,
                rev: None,
                branch: None,
                path: None,
                fanout: false,
            },
            Raw::Long(Long {
                wit,
                version,
                tag,
                rev,
                branch,
                path,
                fanout,
            }) => Self {
                wit,
                version,
                tag,
                rev,
                branch,
                path,
                fanout,
            },
        };
        if [
            &value.version,
            &value.tag,
            &value.rev,
            &value.branch,
            &value.path,
        ]
        .into_iter()
        .flatten()
        .count()
            > 1
        {
            return Err(serde::de::Error::custom(
                "[publish] entry: at most one of version / tag / rev / branch / path may be set",
            ));
        }
        Ok(value)
    }
}

#[derive(Debug)]
pub(crate) struct SubscribeManifest {
    pub(crate) wit: String,
    pub(crate) version: Option<String>,
    pub(crate) tag: Option<String>,
    pub(crate) rev: Option<String>,
    pub(crate) branch: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) handler: Option<String>,
    pub(crate) priority: Option<u32>,
}

impl<'de> Deserialize<'de> for SubscribeManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Long {
            wit: String,
            #[serde(default)]
            version: Option<String>,
            #[serde(default)]
            tag: Option<String>,
            #[serde(default)]
            rev: Option<String>,
            #[serde(default)]
            branch: Option<String>,
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            handler: Option<String>,
            #[serde(default)]
            priority: Option<u32>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Short(String),
            Long(Long),
        }
        let value = match Raw::deserialize(deserializer)? {
            Raw::Short(wit) => Self {
                wit,
                version: None,
                tag: None,
                rev: None,
                branch: None,
                path: None,
                handler: None,
                priority: None,
            },
            Raw::Long(Long {
                wit,
                version,
                tag,
                rev,
                branch,
                path,
                handler,
                priority,
            }) => Self {
                wit,
                version,
                tag,
                rev,
                branch,
                path,
                handler,
                priority,
            },
        };
        if [
            &value.version,
            &value.tag,
            &value.rev,
            &value.branch,
            &value.path,
        ]
        .into_iter()
        .flatten()
        .count()
            > 1
        {
            return Err(serde::de::Error::custom(
                "[subscribe] entry: at most one of version / tag / rev / branch / path may be set",
            ));
        }
        if value.priority.is_some() && value.handler.is_none() {
            return Err(serde::de::Error::custom(
                "[subscribe] entry: `priority` requires a `handler`",
            ));
        }
        Ok(value)
    }
}

fn append_publish_projection(bytes: &mut Vec<u8>, topic: &str, declaration: &PublishManifest) {
    super::put_text(bytes, "publish");
    super::put_text(bytes, topic);
    append_common_ipc_projection(
        bytes,
        &declaration.wit,
        declaration.version.as_deref(),
        declaration.tag.as_deref(),
        declaration.rev.as_deref(),
        declaration.branch.as_deref(),
        declaration.path.as_deref(),
    );
    super::put_text(bytes, "fanout");
    bytes.push(u8::from(declaration.fanout));
}

fn append_subscribe_projection(bytes: &mut Vec<u8>, topic: &str, declaration: &SubscribeManifest) {
    super::put_text(bytes, "subscribe");
    super::put_text(bytes, topic);
    append_common_ipc_projection(
        bytes,
        &declaration.wit,
        declaration.version.as_deref(),
        declaration.tag.as_deref(),
        declaration.rev.as_deref(),
        declaration.branch.as_deref(),
        declaration.path.as_deref(),
    );
    append_optional_text(bytes, "handler", declaration.handler.as_deref());
    append_optional_u32(bytes, "priority", declaration.priority);
}

fn append_common_ipc_projection(
    bytes: &mut Vec<u8>,
    wit: &str,
    version: Option<&str>,
    tag: Option<&str>,
    rev: Option<&str>,
    branch: Option<&str>,
    path: Option<&str>,
) {
    super::put_text(bytes, "wit");
    super::put_text(bytes, wit);
    append_optional_text(bytes, "version", version);
    append_optional_text(bytes, "tag", tag);
    append_optional_text(bytes, "rev", rev);
    append_optional_text(bytes, "branch", branch);
    append_optional_text(bytes, "path", path);
}

fn append_optional_text(bytes: &mut Vec<u8>, name: &str, value: Option<&str>) {
    super::put_text(bytes, name);
    bytes.push(u8::from(value.is_some()));
    if let Some(value) = value {
        super::put_text(bytes, value);
    }
}

fn append_optional_u32(bytes: &mut Vec<u8>, name: &str, value: Option<u32>) {
    super::put_text(bytes, name);
    bytes.push(u8::from(value.is_some()));
    if let Some(value) = value {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolManifest {
    pub(crate) name: String,
    pub(crate) description_for_llm: String,
    #[serde(default)]
    pub(crate) input_schema_wit: Option<String>,
    #[serde(default)]
    pub(crate) mutable: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnvManifest {
    #[serde(rename = "type")]
    pub(crate) env_type: String,
    pub(crate) request: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) default: Option<toml::Value>,
    #[serde(default)]
    pub(crate) enum_values: Vec<String>,
    #[serde(default)]
    pub(crate) placeholder: Option<String>,
    #[serde(default, alias = "options-from")]
    pub(crate) options_from: Option<OptionsFromManifest>,
    #[serde(default)]
    pub(crate) scope: Option<toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OptionsFromManifest {
    pub(crate) http: String,
    #[serde(default)]
    pub(crate) bearer: Option<String>,
    #[serde(default)]
    pub(crate) select: Option<String>,
    #[serde(default)]
    pub(crate) after: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContextFileManifest {
    pub(crate) name: String,
    pub(crate) file: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CommandManifest {
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) file: Option<PathBuf>,
    #[serde(default)]
    pub(crate) kind: CommandKindManifest,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum CommandKindManifest {
    #[default]
    Slash,
    Cli,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpServerManifest {
    pub(crate) id: String,
    pub(crate) description: Option<String>,
    #[serde(rename = "type")]
    pub(crate) server_type: Option<String>,
    pub(crate) command: Option<String>,
    #[serde(default)]
    pub(crate) args: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SkillManifest {
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) file: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UplinkManifest {
    pub(crate) name: String,
    pub(crate) platform: String,
    pub(crate) profile: UplinkProfileManifest,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UplinkProfileManifest {
    Chat,
    Interactive,
    Notify,
    Bridge,
}
