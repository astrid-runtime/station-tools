//! Standalone `astrid-station` operator CLI.
//!
//! The executable owns Station source configuration, TUF high-water state,
//! and source-bound locks. It never becomes part of Astrid's kernel: a
//! verified capsule is handed to the existing `astrid capsule install`
//! command as a private local path, with no Station coordinate or URL.
//! Station verification does not grant Astrid runtime capabilities or signer
//! trust. The Astrid installer retains that authority boundary; untrusted
//! artifact approval is forwarded only on an explicit operator flag.

mod model;
mod network;
mod recovery;
mod storage;
mod v2;

#[cfg(test)]
mod failclosed;

use astrid_station_protocol::{
    Ed25519EventV2Verifier, StationError, StationId, StationIdentity, TrustRootFingerprint,
};
use astrid_station_tool::v2::{V2ValidationConfig, generate_v2_pages};
use astrid_station_tool::{
    SignConfig, ValidationOutcome, generate_pages, sign_pages_async, validate_trees,
};
use clap::{Args, Parser, Subcommand};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;
use tempfile::NamedTempFile;
use thiserror::Error;

/// Maximum root metadata bytes accepted from an operator path.
pub const MAX_ROOT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum source config bytes.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Maximum artifact bytes fetched by the helper.
pub const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum lock/reference file bytes scanned before removal.
pub const MAX_LOCK_BYTES: usize = 1024 * 1024;
/// Maximum lock-reference directory depth.
pub const MAX_LOCK_DEPTH: usize = 8;
/// Maximum lock-reference candidate files.
pub const MAX_LOCK_FILES: usize = 4096;
/// Maximum serialized event envelope bytes read or written by the helper.
pub const MAX_EVENT_BYTES: u64 = 1024 * 1024;
/// Maximum event envelopes retained in one offline repository chain.
pub const MAX_EVENT_FILES: usize = 100_000;
/// Maximum publication record bytes read while preparing an event.
pub const MAX_RECORD_BYTES: u64 = 1024 * 1024;
/// Maximum publication records read while preparing an event.
pub const MAX_RECORD_FILES: usize = 100_000;

/// Errors emitted by the standalone helper.
#[derive(Debug, Error)]
pub enum CliError {
    /// Filesystem operation failed.
    #[error("I/O at {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Persisted config could not be parsed.
    #[error("corrupt source config {path}: {message}")]
    CorruptConfig { path: PathBuf, message: String },
    /// Serialization failed.
    #[error("serialization failed: {message}")]
    Serialize { message: String },
    /// JSON parsing failed.
    #[error("JSON at {path}: {message}")]
    Json { path: PathBuf, message: String },
    /// Input was rejected by the CLI boundary.
    #[error("invalid {field}: {message}")]
    InvalidInput {
        /// Input field.
        field: &'static str,
        /// Detail.
        message: String,
    },
    /// A path exceeded an explicit bound.
    #[error("{path} is {size} bytes, exceeding limit {limit}")]
    Bound {
        path: PathBuf,
        size: u64,
        limit: u64,
    },
    /// Path traversal or an unsafe path component.
    #[error("{kind} path contains traversal: {path}")]
    PathTraversal { kind: &'static str, path: PathBuf },
    /// URL parse failure.
    #[error("failed to parse URL {value:?}: {message}")]
    UrlParse { value: String, message: String },
    /// URL was not an allowed anonymous HTTPS locator.
    #[error("URL must use HTTPS without credentials: {0}")]
    InsecureUrl(String),
    /// URL contained credentials.
    #[error("URL credentials are not permitted: {0}")]
    UrlCredentials(String),
    /// URL contained query or fragment components.
    #[error("URL query or fragment is not permitted: {0}")]
    UrlQueryOrFragment(String),
    /// URL was not canonical.
    #[error("URL is not canonical; use {canonical:?} instead of {supplied:?}")]
    NonCanonicalUrl { supplied: String, canonical: String },
    /// Source ID malformed.
    #[error("invalid Station source ID {0:?}")]
    InvalidId(String),
    /// Fingerprint malformed.
    #[error("invalid root fingerprint {0:?}; expected sha256:<64 lowercase hex>")]
    InvalidFingerprint(String),
    /// Fingerprint did not bind exact root bytes.
    #[error("root fingerprint mismatch: expected {expected}, supplied {supplied}")]
    FingerprintMismatch { expected: String, supplied: String },
    /// Source duplicate ID.
    #[error("Station source ID already exists: {0}")]
    DuplicateId(String),
    /// Source duplicate trust root.
    #[error("trust root {fingerprint} is already owned by {first}; cannot assign it to {second}")]
    DuplicateTrustRoot {
        fingerprint: String,
        first: String,
        second: String,
    },
    /// Source duplicate URL.
    #[error("base URL {url} is already owned by {first}; cannot assign it to {second}")]
    DuplicateUrl {
        url: String,
        first: String,
        second: String,
    },
    /// Source was not found.
    #[error("Station source not found: {kind} {id}")]
    NotFound { kind: &'static str, id: String },
    /// Source is disabled.
    #[error("Station source {id} is disabled")]
    DisabledSource { id: String },
    /// Source lock failed.
    #[error("failed to lock {path}: {message}")]
    Lock { path: PathBuf, message: String },
    /// Usage scan failed.
    #[error("source usage scan failed: {0}")]
    Usage(String),
    /// Config schema is newer than this CLI.
    #[error("unsupported source config schema {found}; this CLI supports {supported}")]
    UnsupportedSchema { found: u32, supported: u32 },
    /// Base URL is not allowed.
    #[error("invalid Station base URL {0:?}")]
    InvalidUrl(String),
    /// Invalid pinned root encoding.
    #[error("invalid base64 encoding in pinned root: {message}")]
    InvalidRootEncoding { message: String },
    /// Invalid metadata encoding.
    #[error("invalid base64 encoding in verified metadata: {message}")]
    InvalidMetadataEncoding { message: String },
    /// Metadata digest mismatch.
    #[error("verified metadata digest mismatch: expected {expected}, supplied {supplied}")]
    MetadataDigestMismatch { expected: String, supplied: String },
    /// Artifact digest mismatch.
    #[error("artifact digest mismatch: expected {expected}, supplied {supplied}")]
    DigestMismatch { expected: String, supplied: String },
    /// Network/TUF operation failed.
    #[error("{operation} failed: {message}")]
    Network { operation: String, message: String },
    /// Generic Station protocol error.
    #[error("Station protocol error: {0}")]
    Protocol(#[from] StationError),
    /// Anonymous client verification error.
    #[error("Station client verification failed: {0}")]
    Client(#[from] astrid_station_client::Error),
    /// TUF verification error.
    #[error("TUF verification failed: {0}")]
    Tuf(#[from] astrid_station_tuf::Error),
    /// Repository tool error.
    #[error("Station repository tool failed: {0}")]
    Repository(#[from] astrid_station_tool::ToolError),
    /// Publication preparation error.
    #[error("publication preparation failed: {0}")]
    Publish(#[from] astrid_station_publish::PublishError),
    /// Child Astrid installer could not be launched.
    #[error("could not launch Astrid installer: {0}")]
    Process(String),
}

/// Root CLI parser.
#[derive(Clone, Debug, Parser)]
#[command(
    name = "astrid-station",
    version,
    about = "Standalone Station source, verification, publication, and repository CLI"
)]
struct Cli {
    /// Independent helper home; no Astrid kernel state is read.
    #[arg(
        long,
        env = "ASTRID_STATION_HOME",
        global = true,
        default_value = ".astrid-station"
    )]
    home: PathBuf,
    /// Override the source config path.
    #[arg(long, global = true, conflicts_with = "home")]
    config: Option<PathBuf>,
    /// Override the helper state root.
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    /// Render machine-readable JSON where supported.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Debug, Subcommand)]
enum Command {
    /// Manage explicitly configured Station trust sources.
    Source {
        #[command(subcommand)]
        command: SourceCommand,
    },
    /// Resolve a version from exactly one source.
    Resolve(ResolveArgs),
    /// Resolve and download a digest-verified capsule artifact.
    Fetch(FetchArgs),
    /// Resolve, verify, stage privately, and hand off to `astrid capsule install`.
    Install(InstallArgs),
    /// Prepare a publication record offline.
    Publish(PublishArgs),
    /// Prepare one authorization-bound lifecycle event offline.
    Event(EventArgs),
    /// Prepare or assemble an offline frozen-namespace recovery ceremony.
    Recovery {
        #[command(subcommand)]
        command: recovery::RecoveryCommand,
    },
    /// Validate or generate/sign a Station repository tree.
    Repository {
        #[command(subcommand)]
        command: RepositoryCommand,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum SourceCommand {
    /// Add a source with an exact pinned root snapshot.
    Add {
        /// Stable source identifier.
        id: String,
        /// Canonical HTTPS Pages base URL.
        base_url: String,
        /// Path to the signed TUF root JSON.
        #[arg(long)]
        root: PathBuf,
        /// Tagged SHA-256 fingerprint of the exact root bytes.
        #[arg(long)]
        fingerprint: String,
        /// Keep source out of explicit resolution until enabled.
        #[arg(long)]
        disabled: bool,
        /// Human-controlled list priority.
        #[arg(long, default_value_t = 100)]
        priority: i32,
    },
    /// List configured sources.
    List,
    /// Remove a source only when bounded lock/reference scan is clear.
    Remove {
        /// Stable source identifier.
        id: String,
        /// Additional lock/reference paths to inspect.
        #[arg(long = "scan", value_name = "PATH")]
        scan: Vec<PathBuf>,
    },
    /// Refresh one source's signed TUF generation.
    Update { id: String },
}

#[derive(Clone, Debug, Args)]
struct ResolveArgs {
    /// Stable configured source identifier; no source fallback exists.
    #[arg(long = "source", alias = "station")]
    source_id: String,
    /// Capsule coordinate (`@namespace/name`).
    coordinate: String,
    /// SemVer requirement.
    #[arg(long, default_value = "*")]
    requirement: String,
    /// Explicitly allow prerelease candidates.
    #[arg(long)]
    prerelease: bool,
    /// Existing source-bound lock to preserve.
    #[arg(long)]
    lock: Option<PathBuf>,
    /// Resolve the exact lock only from authenticated local cache state.
    /// This explicitly allows expired cached TUF metadata.
    #[arg(long, requires = "lock")]
    offline: bool,
    /// Write the resulting source-bound lock.
    #[arg(long)]
    write_lock: Option<PathBuf>,
}

#[derive(Clone, Debug, Args)]
struct FetchArgs {
    /// Stable configured source identifier.
    #[arg(long = "source", alias = "station")]
    source_id: String,
    /// Capsule coordinate (`@namespace/name`).
    coordinate: String,
    /// SemVer requirement.
    #[arg(long, default_value = "*")]
    requirement: String,
    /// Resolve exactly one canonical version instead of a range.
    #[arg(long)]
    version: Option<String>,
    /// Explicitly allow prerelease candidates.
    #[arg(long)]
    prerelease: bool,
    /// Existing source-bound lock to preserve.
    #[arg(long)]
    lock: Option<PathBuf>,
    /// Verified local artifact output path.
    #[arg(long)]
    output: PathBuf,
    /// Write the resulting source-bound lock.
    #[arg(long)]
    write_lock: Option<PathBuf>,
}

#[derive(Clone, Debug, Args)]
struct InstallArgs {
    /// Stable configured source identifier.
    #[arg(long = "source", alias = "station")]
    source_id: String,
    /// Capsule coordinate (`@namespace/name`).
    coordinate: String,
    /// SemVer requirement.
    #[arg(long, default_value = "*")]
    requirement: String,
    /// Resolve exactly one canonical version instead of a range.
    #[arg(long)]
    version: Option<String>,
    /// Explicitly allow prerelease candidates.
    #[arg(long)]
    prerelease: bool,
    /// Existing source-bound lock to preserve.
    #[arg(long)]
    lock: Option<PathBuf>,
    /// Astrid executable to invoke for the local install handoff.
    #[arg(long, default_value = "astrid")]
    astrid_bin: PathBuf,
    /// Explicitly approve this exact foreign-signed or unsigned artifact once.
    /// Station trust does not grant signer trust or runtime capabilities.
    #[arg(long)]
    approve_untrusted: bool,
}

#[derive(Clone, Debug, Args)]
struct PublishArgs {
    /// Existing installable `.capsule` artifact.
    artifact: PathBuf,
    /// Station identifier.
    #[arg(long)]
    station_id: String,
    /// Canonical HTTPS Station Pages `/v1/` base URL.
    #[arg(long)]
    station_base: String,
    /// Lowercase namespace.
    #[arg(long)]
    namespace: String,
    /// Lowercase capsule name.
    #[arg(long)]
    name: String,
    /// Canonical SemVer.
    #[arg(long)]
    version: String,
    /// Publisher actor identity.
    #[arg(long)]
    publisher: String,
    /// Tagged publisher signing-key digest.
    #[arg(long)]
    signing_key: String,
    /// Optional external artifact mirror locator; repeat for multiple mirrors.
    #[arg(long = "artifact-url")]
    artifact_urls: Vec<String>,
    /// Source repository URL.
    #[arg(long)]
    source_repository: String,
    /// GitHub owner ID.
    #[arg(long)]
    github_owner_id: u64,
    /// GitHub repository ID.
    #[arg(long)]
    github_repository_id: u64,
    /// Lowercase source commit ID.
    #[arg(long)]
    source_commit: String,
    /// Lowercase source tree ID.
    #[arg(long)]
    source_tree: String,
    /// Source tag/ref.
    #[arg(long)]
    source_tag: String,
    /// Optional source subdirectory.
    #[arg(long)]
    source_subdirectory: Option<String>,
    /// Source digest.
    #[arg(long)]
    source_digest: String,
    /// Provenance predicate type.
    #[arg(long)]
    predicate_type: String,
    /// Provenance statement digest.
    #[arg(long)]
    statement_digest: String,
    /// Builder identity URL.
    #[arg(long)]
    builder_identity: String,
    /// Attestation identity.
    #[arg(long)]
    attestation_identity: String,
    /// Runtime requirement.
    #[arg(long)]
    runtime: String,
    /// Component Model ABI requirement.
    #[arg(long)]
    abi: String,
    /// Output repository tree.
    #[arg(long)]
    output_dir: PathBuf,
    /// Validate without writing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Debug, Args)]
struct EventArgs {
    /// Station ID (used with --base-url and --trust-root).
    #[arg(long, conflicts_with = "source_id")]
    station_id: Option<String>,
    /// Station base URL, validated but never contacted.
    #[arg(long, conflicts_with = "source_id")]
    base_url: Option<String>,
    /// Tagged SHA-256 trust-root fingerprint (used with --station-id).
    #[arg(long, conflicts_with = "source_id")]
    trust_root: Option<String>,
    /// Existing configured source identity.
    #[arg(long = "source", alias = "station-source", conflicts_with_all = ["station_id", "base_url", "trust_root"])]
    source_id: Option<String>,
    /// Namespace of target publication.
    #[arg(long)]
    namespace: String,
    /// Capsule name of target publication.
    #[arg(long)]
    name: String,
    /// Canonical target version.
    #[arg(long)]
    version: String,
    /// Authorization actor.
    #[arg(long)]
    actor: String,
    /// Non-empty authorization evidence reference.
    #[arg(long)]
    authorization_evidence: String,
    /// Digest of authorization evidence/signature. Cryptographic verification
    /// is delegated to repository acceptance policy; this helper seals the
    /// supplied binding but does not grant runtime authority.
    #[arg(long)]
    authorization_signature_digest: String,
    /// Explicit RFC3339 UTC timestamp.
    #[arg(long)]
    recorded_at: String,
    /// Repository output directory.
    #[arg(long)]
    output_dir: PathBuf,
    /// Validate without writing.
    #[arg(long)]
    dry_run: bool,
    #[command(subcommand)]
    action: EventAction,
}

#[derive(Clone, Debug, Subcommand)]
enum EventAction {
    /// Yank from new resolution.
    Yank {
        #[arg(long)]
        reason: Option<String>,
    },
    /// Remove a prior yank.
    Unyank,
    /// Mark deprecated while retaining resolution.
    Deprecate {
        #[arg(long)]
        replacement_namespace: Option<String>,
        #[arg(long)]
        replacement_name: Option<String>,
        #[arg(long)]
        replacement_version: Option<String>,
        #[arg(long)]
        note: Option<String>,
    },
    /// Revoke fail-closed.
    Revoke {
        #[arg(long)]
        reason: String,
    },
    /// Tombstone permanently.
    Tombstone {
        #[arg(long)]
        reason: String,
    },
    /// Add a signed HTTPS mirror locator.
    AddMirror {
        #[arg(long)]
        mirror: String,
    },
}

#[derive(Clone, Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum RepositoryCommand {
    /// Validate an accepted base tree and candidate tree.
    Validate {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        #[arg(long, default_value = "astrid")]
        station_id: String,
        #[arg(long)]
        event_authorization: Option<String>,
    },
    /// Generate deterministic sparse Pages and unsigned TUF inputs.
    Generate {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "astrid")]
        station_id: String,
        #[arg(long)]
        event_authorization: Option<String>,
    },
    /// Validate event-v2/recovery objects and prepare unsigned canonical TUF inputs.
    PrepareV2 {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "astrid")]
        station_id: String,
        /// Exact tagged digest of the Station trust root.
        #[arg(long)]
        trust_root: String,
    },
    /// Sign and verify a generated Pages tree.
    #[command(name = "sign-pages", visible_alias = "sign")]
    SignPages {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "astrid")]
        station_id: String,
        #[arg(long)]
        root: PathBuf,
        #[arg(long = "targets-key", required = true)]
        targets_keys: Vec<PathBuf>,
        #[arg(long = "snapshot-key", required = true)]
        snapshot_keys: Vec<PathBuf>,
        #[arg(long = "timestamp-key", required = true)]
        timestamp_keys: Vec<PathBuf>,
        #[arg(long, required = true)]
        targets_version: u64,
        #[arg(long, required = true)]
        snapshot_version: u64,
        #[arg(long, required = true)]
        timestamp_version: u64,
        #[arg(long, required = true)]
        targets_expires: String,
        #[arg(long, required = true)]
        snapshot_expires: String,
        #[arg(long, required = true)]
        timestamp_expires: String,
        #[arg(long)]
        previous: Option<PathBuf>,
        /// Assert that protected bootstrap checks found no prior deployment.
        #[arg(long, conflicts_with = "previous")]
        bootstrap_not_deployed: bool,
        #[arg(long)]
        event_authorization: Option<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, CliError> {
    let paths = paths_for(&cli)?;
    let store = storage::SourceStore::new(paths.clone());
    let command = cli.command.clone();
    match command {
        Command::Source { command } => run_source(&cli, &store, &paths, command).await,
        Command::Resolve(args) => run_resolve(&cli, &store, &paths, args).await,
        Command::Fetch(args) => run_fetch(&cli, &store, &paths, args).await,
        Command::Install(args) => run_install(&cli, &store, &paths, args).await,
        Command::Publish(args) => run_publish(&cli, &store, args),
        Command::Event(args) => run_event(&cli, &store, args),
        Command::Recovery { command } => recovery::run(command, cli.json),
        Command::Repository { command } => run_repository(&cli, command).await,
    }
}

fn paths_for(cli: &Cli) -> Result<storage::StationPaths, CliError> {
    match (&cli.config, &cli.state) {
        (Some(config), Some(state)) => {
            storage::StationPaths::from_explicit(config.clone(), state.clone())
        }
        (Some(config), None) => storage::StationPaths::from_explicit(
            config.clone(),
            config
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("station-state"),
        ),
        (None, Some(state)) => storage::StationPaths::from_explicit(
            cli.home.join("etc").join("sources.toml"),
            state.clone(),
        ),
        (None, None) => storage::StationPaths::from_home(&cli.home),
    }
}

async fn run_source(
    cli: &Cli,
    store: &storage::SourceStore,
    paths: &storage::StationPaths,
    command: SourceCommand,
) -> Result<ExitCode, CliError> {
    match command {
        SourceCommand::Add {
            id,
            base_url,
            root,
            fingerprint,
            disabled,
            priority,
        } => {
            let root = model::PinnedRoot::from_path(root, &fingerprint)?;
            let source = storage::build_source(id, base_url, root, !disabled, priority)?;
            let source = store.add(source)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&source).map_err(|source| {
                        CliError::Serialize {
                            message: source.to_string(),
                        }
                    })?
                );
            } else {
                println!(
                    "Added Station source {} ({}) pinned to {}",
                    source.id, source.base_url, source.root.fingerprint
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        SourceCommand::List => {
            let sources = store.load()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&sources).map_err(|source| {
                        CliError::Serialize {
                            message: source.to_string(),
                        }
                    })?
                );
            } else {
                print!("{}", storage::render_sources(&sources));
            }
            Ok(ExitCode::SUCCESS)
        }
        SourceCommand::Remove { id, mut scan } => {
            for path in &scan {
                model::validate_path(path, "scan")?;
            }
            scan.push(paths.state_root.clone());
            let outcome = store.remove(&id, &scan)?;
            match (&outcome, cli.json) {
                (_, true) => println!(
                    "{}",
                    serde_json::to_string_pretty(&outcome).map_err(|source| {
                        CliError::Serialize {
                            message: source.to_string(),
                        }
                    })?
                ),
                (storage::RemoveOutcome::Removed { source }, false) => {
                    println!("Removed Station source {}", source.id)
                }
                (storage::RemoveOutcome::Blocked { id, references }, false) => {
                    return Err(CliError::Usage(format!(
                        "Station source {id} is still referenced by: {}",
                        references.join(", ")
                    )));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        SourceCommand::Update { id } => {
            let source = network::update_source(store, paths, &id).await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&source).map_err(|source| {
                        CliError::Serialize {
                            message: source.to_string(),
                        }
                    })?
                );
            } else {
                let version = source
                    .snapshot
                    .as_ref()
                    .map_or(0, |snapshot| snapshot.version);
                println!(
                    "Updated Station source {} to signed snapshot {}",
                    source.id, version
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_resolve(
    cli: &Cli,
    store: &storage::SourceStore,
    paths: &storage::StationPaths,
    args: ResolveArgs,
) -> Result<ExitCode, CliError> {
    let coordinate = args
        .coordinate
        .parse::<astrid_station_protocol::Coordinate>()?;
    let requirement =
        semver::VersionReq::parse(&args.requirement).map_err(|source| CliError::InvalidInput {
            field: "requirement",
            message: source.to_string(),
        })?;
    let lock = args.lock.as_deref().map(network::read_lock).transpose()?;
    let resolved = if args.offline {
        let lock = lock.as_ref().ok_or_else(|| CliError::InvalidInput {
            field: "offline",
            message: "--offline requires --lock".to_owned(),
        })?;
        network::resolve_offline(
            store,
            paths,
            &args.source_id,
            &coordinate,
            &requirement,
            lock,
        )
        .await?
    } else {
        network::resolve(
            store,
            paths,
            &args.source_id,
            &coordinate,
            &requirement,
            args.prerelease,
            lock.as_ref(),
        )
        .await?
    };
    if let Some(path) = args.write_lock.as_deref() {
        network::write_lock(path, &resolved.lock)?;
    }
    let publication_key = resolved.publication.record.key();
    let value = serde_json::json!({ "source": resolved.source.id, "station": resolved.identity, "coordinate": publication_key.coordinate, "version": publication_key.version, "publication": resolved.publication.record, "publication_digest": resolved.lock.publication_digest(), "lock": resolved.lock, "artifact_locations": resolved.publication.artifact_locations, "offline": resolved.offline_expiry_allowed, "cached_metadata_expiry_allowed": resolved.offline_expiry_allowed });
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|source| CliError::Serialize {
                message: source.to_string()
            })?
        );
    } else {
        if resolved.offline_expiry_allowed {
            eprintln!(
                "warning: offline exact-lock resolution explicitly allows expired cached TUF metadata"
            );
        }
        println!(
            "{} {} -> {}",
            resolved.source.id, coordinate, value["version"]
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_fetch(
    cli: &Cli,
    store: &storage::SourceStore,
    paths: &storage::StationPaths,
    args: FetchArgs,
) -> Result<ExitCode, CliError> {
    let coordinate = args
        .coordinate
        .parse::<astrid_station_protocol::Coordinate>()?;
    let lock = args.lock.as_deref().map(network::read_lock).transpose()?;
    let resolved = if let Some(version) = args.version {
        network::resolve_exact(
            store,
            paths,
            &args.source_id,
            &coordinate,
            &version.parse()?,
            lock.as_ref(),
        )
        .await?
    } else {
        let requirement = semver::VersionReq::parse(&args.requirement).map_err(|source| {
            CliError::InvalidInput {
                field: "requirement",
                message: source.to_string(),
            }
        })?;
        network::resolve(
            store,
            paths,
            &args.source_id,
            &coordinate,
            &requirement,
            args.prerelease,
            lock.as_ref(),
        )
        .await?
    };
    let output = network::fetch_artifact(&resolved.publication.record, &args.output).await?;
    if let Some(path) = args.write_lock.as_deref() {
        network::write_lock(path, &resolved.lock)?;
    }
    let value = serde_json::json!({ "source": resolved.source.id, "version": resolved.publication.record.key().version, "publication_digest": resolved.lock.publication_digest(), "output": output, "size": resolved.publication.record.artifact().size });
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|source| CliError::Serialize {
                message: source.to_string()
            })?
        );
    } else {
        println!(
            "Fetched verified {} to {}",
            resolved.publication.record.key(),
            output.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_install(
    cli: &Cli,
    store: &storage::SourceStore,
    paths: &storage::StationPaths,
    args: InstallArgs,
) -> Result<ExitCode, CliError> {
    let coordinate = args
        .coordinate
        .parse::<astrid_station_protocol::Coordinate>()?;
    let lock = args.lock.as_deref().map(network::read_lock).transpose()?;
    let resolved = if let Some(version) = args.version {
        network::resolve_exact(
            store,
            paths,
            &args.source_id,
            &coordinate,
            &version.parse()?,
            lock.as_ref(),
        )
        .await?
    } else {
        let requirement = semver::VersionReq::parse(&args.requirement).map_err(|source| {
            CliError::InvalidInput {
                field: "requirement",
                message: source.to_string(),
            }
        })?;
        network::resolve(
            store,
            paths,
            &args.source_id,
            &coordinate,
            &requirement,
            args.prerelease,
            lock.as_ref(),
        )
        .await?
    };
    let state = paths
        .source_state(&resolved.source.id)
        .join(v2::PRIVATE_HANDOFF_DIR);
    if !v2::is_private_station_stage(&state) {
        return Err(CliError::InvalidInput {
            field: "install-stage",
            message: "Station fetch must stage privately, not into Astrid CAS".to_owned(),
        });
    }
    model::reject_existing_symlink_ancestors(&state, "Station handoff")?;
    std::fs::create_dir_all(&state).map_err(|source| CliError::Io {
        path: state.clone(),
        source,
    })?;
    model::reject_existing_symlink_ancestors(&state, "Station handoff")?;
    let path = state.join(format!(
        "{}.capsule",
        resolved.lock.publication_digest().hex()
    ));
    let path = network::fetch_artifact(&resolved.publication.record, &path).await?;
    if cli.json {
        println!(
            "{}",
            serde_json::json!({ "source": resolved.source.id, "publication_digest": resolved.lock.publication_digest(), "handoff": "astrid capsule install", "path": path })
        );
    }
    let status = astrid_install_command(&args.astrid_bin, &path, args.approve_untrusted)
        .status()
        .map_err(|source| CliError::Process(source.to_string()))?;
    if !status.success() {
        return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
    }
    Ok(ExitCode::SUCCESS)
}

fn astrid_install_command(
    astrid_bin: &Path,
    artifact: &Path,
    approve_untrusted: bool,
) -> std::process::Command {
    let mut command = std::process::Command::new(astrid_bin);
    command.arg("capsule").arg("install").arg(artifact);
    if approve_untrusted {
        command.arg("--approve-untrusted");
    }
    command
}

fn run_publish(
    _cli: &Cli,
    _store: &storage::SourceStore,
    args: PublishArgs,
) -> Result<ExitCode, CliError> {
    use astrid_station_protocol::{
        ActorId, BuildProvenance, CanonicalSemVer, CapsuleName, Coordinate, Digest, GitObjectId,
        MirrorUrl, Namespace, PublisherIdentity, SourceProvenance, StationId,
    };
    use astrid_station_publish::{FilePreflight, PublishOptions, prepare, write_submission};
    let options = PublishOptions::new(
        args.artifact,
        StationId::new(args.station_id)?,
        MirrorUrl::new(args.station_base)?,
        Coordinate::new(
            Namespace::new(args.namespace)?,
            CapsuleName::new(args.name)?,
        ),
        CanonicalSemVer::parse(&args.version)?,
        args.artifact_urls
            .into_iter()
            .map(MirrorUrl::new)
            .collect::<Result<Vec<_>, _>>()?,
        PublisherIdentity::new(
            ActorId::new(args.publisher)?,
            args.signing_key.parse::<Digest>()?,
        ),
        SourceProvenance::new(
            MirrorUrl::new(args.source_repository)?,
            args.github_owner_id,
            args.github_repository_id,
            GitObjectId::new(args.source_commit)?,
            GitObjectId::new(args.source_tree)?,
            args.source_tag,
            args.source_subdirectory,
            args.source_digest.parse::<Digest>()?,
        )?,
        BuildProvenance::new(
            args.predicate_type,
            args.statement_digest.parse::<Digest>()?,
            MirrorUrl::new(args.builder_identity)?,
            args.attestation_identity,
        )?,
        args.runtime,
        args.abi,
        args.output_dir.clone(),
    );
    let prepared = prepare(&options, &FilePreflight::new(&args.output_dir))?;
    if args.dry_run {
        println!(
            "Dry run: {} ({:?})",
            prepared.record().key(),
            prepared.classification()
        );
    } else {
        let outcome = write_submission(&prepared)?;
        println!(
            "Prepared {} at {} ({outcome:?})",
            prepared.record().key(),
            prepared.output_path().display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_event(
    cli: &Cli,
    store: &storage::SourceStore,
    args: EventArgs,
) -> Result<ExitCode, CliError> {
    use astrid_station_protocol::{
        ActorId, CanonicalSemVer, CapsuleName, Coordinate, Digest, EventAuthorization, EventBody,
        EventEnvelope, Namespace, PublicationKey, SchemaVersion,
    };

    let identity = resolve_event_identity(store, &args)?;
    let coordinate = Coordinate::new(
        Namespace::new(args.namespace.clone())?,
        CapsuleName::new(args.name.clone())?,
    );
    let version = CanonicalSemVer::parse(&args.version)?;
    let target = PublicationKey::new(identity.station_id.clone(), coordinate, version);
    let actor = ActorId::new(args.actor.clone())?;
    let authorization = EventAuthorization::new(
        actor.clone(),
        args.authorization_evidence.clone(),
        args.authorization_signature_digest.parse::<Digest>()?,
    )?;
    let event = event_from_action(&args.action, actor.clone(), target, &identity.station_id)?;
    let (mut ledger, envelopes, events_dir, last_event_path) =
        load_event_state(&identity, &args.output_dir)?;
    let sequence = u64::try_from(envelopes.len())
        .map_err(|_| CliError::Bound {
            path: args.output_dir.clone(),
            size: envelopes.len() as u64,
            limit: MAX_EVENT_FILES as u64,
        })?
        .checked_add(1)
        .ok_or_else(|| CliError::InvalidInput {
            field: "event",
            message: "event sequence overflow".to_owned(),
        })?;
    let prior = envelopes
        .last()
        .map(|envelope| envelope.event_digest().clone());
    let envelope = EventEnvelope::seal(
        SchemaVersion::event_v1(),
        identity,
        sequence,
        args.recorded_at,
        actor,
        authorization,
        prior,
        EventBody::Publication(event),
    )?;
    let idempotent = envelopes.last().is_some_and(|last| {
        last.body() == envelope.body()
            && last.actor() == envelope.actor()
            && last.authorization() == envelope.authorization()
    });
    let output_path = if idempotent {
        last_event_path.unwrap_or_else(|| event_file_path(&events_dir, &envelope))
    } else {
        ledger.append_envelope(envelope.clone())?;
        let output_path = event_file_path(&events_dir, &envelope);
        if !args.dry_run {
            append_event_envelope(&events_dir, &envelope)?;
        }
        output_path
    };
    let rendered = rendered_event_envelope(&envelope, envelopes.last(), idempotent);
    if cli.json {
        let value = serde_json::json!({
            "dry_run": args.dry_run,
            "outcome": if idempotent { "idempotent" } else { "written" },
            "sequence": rendered.sequence(),
            "event_digest": rendered.event_digest(),
            "events_path": output_path,
            "envelope": rendered,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|source| CliError::Serialize {
                message: source.to_string(),
            })?
        );
    } else {
        println!(
            "Prepared event sequence {} ({}) at {}",
            rendered.sequence(),
            if args.dry_run {
                "dry-run"
            } else if idempotent {
                "idempotent"
            } else {
                "written"
            },
            output_path.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn rendered_event_envelope(
    proposed: &astrid_station_protocol::EventEnvelope,
    existing: Option<&astrid_station_protocol::EventEnvelope>,
    idempotent: bool,
) -> astrid_station_protocol::EventEnvelope {
    if idempotent {
        existing.cloned().unwrap_or_else(|| proposed.clone())
    } else {
        proposed.clone()
    }
}

fn resolve_event_identity(
    store: &storage::SourceStore,
    args: &EventArgs,
) -> Result<astrid_station_protocol::StationIdentity, CliError> {
    use astrid_station_protocol::{StationId, StationIdentity, TrustRootFingerprint};

    match (
        args.station_id.as_deref(),
        args.base_url.as_deref(),
        args.trust_root.as_deref(),
        args.source_id.as_deref(),
    ) {
        (Some(station_id), Some(base_url), Some(trust_root), None) => {
            let canonical = model::validate_base_url(base_url)?;
            if canonical != base_url {
                return Err(CliError::NonCanonicalUrl {
                    supplied: base_url.to_owned(),
                    canonical,
                });
            }
            Ok(StationIdentity::new(
                StationId::new(station_id.to_owned())?,
                TrustRootFingerprint::parse(trust_root)?,
            ))
        }
        (None, None, None, Some(source_id)) => {
            let source = store.get(source_id)?;
            Ok(StationIdentity::new(
                StationId::new(source.id)?,
                TrustRootFingerprint::parse(&source.root.fingerprint)?,
            ))
        }
        _ => Err(CliError::InvalidInput {
            field: "event identity",
            message: "provide --station-id/--base-url/--trust-root, or exactly one --source"
                .to_owned(),
        }),
    }
}

fn event_from_action(
    action: &EventAction,
    actor: astrid_station_protocol::ActorId,
    target: astrid_station_protocol::PublicationKey,
    station_id: &astrid_station_protocol::StationId,
) -> Result<astrid_station_protocol::StationEvent, CliError> {
    use astrid_station_protocol::{
        CapsuleName, Coordinate, MirrorUrl, Namespace, PublicationKey, StationEvent,
    };

    Ok(match action {
        EventAction::Yank { reason } => StationEvent::yank(actor, target, reason.clone()),
        EventAction::Unyank => StationEvent::unyank(actor, target),
        EventAction::Deprecate {
            replacement_namespace,
            replacement_name,
            replacement_version,
            note,
        } => {
            let replacement = match (
                replacement_namespace.as_deref(),
                replacement_name.as_deref(),
                replacement_version.as_deref(),
            ) {
                (None, None, None) => None,
                (Some(namespace), Some(name), Some(version)) => Some(PublicationKey::new(
                    station_id.clone(),
                    Coordinate::new(
                        Namespace::new(namespace.to_owned())?,
                        CapsuleName::new(name.to_owned())?,
                    ),
                    version.parse()?,
                )),
                _ => {
                    return Err(CliError::InvalidInput {
                        field: "replacement",
                        message:
                            "replacement namespace, name, and version must be supplied together"
                                .to_owned(),
                    });
                }
            };
            StationEvent::deprecate(actor, target, replacement, note.clone())
        }
        EventAction::Revoke { reason } => StationEvent::revoke(actor, target, reason.clone()),
        EventAction::Tombstone { reason } => StationEvent::tombstone(actor, target, reason.clone()),
        EventAction::AddMirror { mirror } => {
            StationEvent::add_mirror(actor, target, MirrorUrl::new(mirror.clone())?)
        }
    })
}

fn load_event_state(
    identity: &astrid_station_protocol::StationIdentity,
    output_dir: &Path,
) -> Result<
    (
        astrid_station_protocol::StationLedger,
        Vec<astrid_station_protocol::EventEnvelope>,
        PathBuf,
        Option<PathBuf>,
    ),
    CliError,
> {
    model::validate_path(output_dir, "repository output")?;
    reject_event_symlinks(output_dir)?;
    let mut ledger = astrid_station_protocol::StationLedger::new(identity.clone());
    let records_dir = output_dir.join("records");
    match fs::symlink_metadata(&records_dir) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(CliError::PathTraversal {
                kind: "records",
                path: records_dir,
            });
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(CliError::InvalidInput {
                field: "output-dir",
                message: "records path must be a directory".to_owned(),
            });
        }
        Ok(_) => load_event_records(&mut ledger, &records_dir)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // A missing records tree is a valid empty repository, but an event
            // targeting a publication still fails closed in StationLedger.
        }
        Err(error) => {
            return Err(CliError::Io {
                path: records_dir,
                source: error,
            });
        }
    }
    let events_dir = output_dir.join("events");
    let mut files = Vec::new();
    match fs::symlink_metadata(&events_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(CliError::PathTraversal {
                kind: "events",
                path: events_dir,
            });
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(CliError::InvalidInput {
                field: "output-dir",
                message: "events path must be a directory".to_owned(),
            });
        }
        Ok(_) => {
            for entry in fs::read_dir(&events_dir).map_err(|source| CliError::Io {
                path: events_dir.clone(),
                source,
            })? {
                let entry = entry.map_err(|source| CliError::Io {
                    path: events_dir.clone(),
                    source,
                })?;
                let path = entry.path();
                let metadata = fs::symlink_metadata(&path).map_err(|source| CliError::Io {
                    path: path.clone(),
                    source,
                })?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(CliError::InvalidInput {
                        field: "events",
                        message: format!("event directory contains non-file {}", path.display()),
                    });
                }
                let file_name =
                    entry
                        .file_name()
                        .into_string()
                        .map_err(|_| CliError::InvalidInput {
                            field: "events",
                            message: "event filename is not UTF-8".to_owned(),
                        })?;
                files.push((parse_event_filename(&file_name)?, path));
                if files.len() > MAX_EVENT_FILES {
                    return Err(CliError::Bound {
                        path: events_dir.clone(),
                        size: files.len() as u64,
                        limit: MAX_EVENT_FILES as u64,
                    });
                }
            }
        }
        Err(error) => {
            return Err(CliError::Io {
                path: events_dir,
                source: error,
            });
        }
    }
    files.sort_by_key(|((sequence, _), _)| *sequence);
    let mut envelopes = Vec::with_capacity(files.len());
    for ((expected_sequence, expected_digest), path) in &files {
        let metadata = fs::symlink_metadata(path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        if metadata.len() > MAX_EVENT_BYTES {
            return Err(CliError::Bound {
                path: path.clone(),
                size: metadata.len(),
                limit: MAX_EVENT_BYTES,
            });
        }
        let bytes = fs::read(path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        let envelope: astrid_station_protocol::EventEnvelope = serde_json::from_slice(&bytes)
            .map_err(|source| CliError::Json {
                path: path.clone(),
                message: source.to_string(),
            })?;
        if envelope.sequence() != *expected_sequence
            || envelope.event_digest().hex() != *expected_digest
        {
            return Err(CliError::InvalidInput {
                field: "events",
                message: format!(
                    "event filename does not match sealed envelope {}",
                    path.display()
                ),
            });
        }
        let expected = u64::try_from(envelopes.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or_else(|| CliError::InvalidInput {
                field: "events",
                message: "event sequence overflow".to_owned(),
            })?;
        if *expected_sequence != expected {
            return Err(CliError::InvalidInput {
                field: "events",
                message: format!("event sequence gap before {}", path.display()),
            });
        }
        ledger.append_envelope(envelope.clone())?;
        envelopes.push(envelope);
    }
    let last = files.last().map(|(_, path)| path.clone());
    Ok((ledger, envelopes, events_dir, last))
}

fn load_event_records(
    ledger: &mut astrid_station_protocol::StationLedger,
    records_dir: &Path,
) -> Result<(), CliError> {
    let mut count = 0usize;
    for namespace in read_directory(records_dir, "records")? {
        if !namespace.1.is_dir() {
            return Err(CliError::InvalidInput {
                field: "records",
                message: format!(
                    "namespace entry is not a directory: {}",
                    namespace.0.display()
                ),
            });
        }
        for capsule in read_directory(&namespace.0, "records")? {
            if !capsule.1.is_dir() {
                return Err(CliError::InvalidInput {
                    field: "records",
                    message: format!("capsule entry is not a directory: {}", capsule.0.display()),
                });
            }
            for record in read_directory(&capsule.0, "records")? {
                if !record.1.is_file()
                    || record
                        .0
                        .extension()
                        .and_then(|extension| extension.to_str())
                        != Some("json")
                {
                    return Err(CliError::InvalidInput {
                        field: "records",
                        message: format!("record entry is not a JSON file: {}", record.0.display()),
                    });
                }
                if record.1.len() > MAX_RECORD_BYTES {
                    return Err(CliError::Bound {
                        path: record.0,
                        size: record.1.len(),
                        limit: MAX_RECORD_BYTES,
                    });
                }
                let bytes = fs::read(&record.0).map_err(|source| CliError::Io {
                    path: record.0.clone(),
                    source,
                })?;
                let publication: astrid_station_protocol::PublicationRecord =
                    serde_json::from_slice(&bytes).map_err(|source| CliError::Json {
                        path: record.0.clone(),
                        message: source.to_string(),
                    })?;
                ledger.publish(publication)?;
                count = count.saturating_add(1);
                if count > MAX_RECORD_FILES {
                    return Err(CliError::Bound {
                        path: records_dir.to_path_buf(),
                        size: count as u64,
                        limit: MAX_RECORD_FILES as u64,
                    });
                }
            }
        }
    }
    Ok(())
}

fn read_directory(
    path: &Path,
    field: &'static str,
) -> Result<Vec<(PathBuf, fs::Metadata)>, CliError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let child = entry.path();
        let metadata = fs::symlink_metadata(&child).map_err(|source| CliError::Io {
            path: child.clone(),
            source,
        })?;
        if metadata.file_type().is_symlink() {
            return Err(CliError::PathTraversal {
                kind: field,
                path: child,
            });
        }
        entries.push((child, metadata));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn parse_event_filename(name: &str) -> Result<(u64, String), CliError> {
    let stem = name
        .strip_suffix(".json")
        .ok_or_else(|| CliError::InvalidInput {
            field: "events",
            message: format!("event filename must end in .json: {name}"),
        })?;
    let (sequence, digest) = stem.split_once('-').ok_or_else(|| CliError::InvalidInput {
        field: "events",
        message: format!("event filename must be <sequence>-<digest>.json: {name}"),
    })?;
    if sequence.len() != 20 || !sequence.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CliError::InvalidInput {
            field: "events",
            message: format!("event filename has invalid sequence: {name}"),
        });
    }
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(CliError::InvalidInput {
            field: "events",
            message: format!("event filename has invalid digest: {name}"),
        });
    }
    let sequence = sequence
        .parse::<u64>()
        .map_err(|source| CliError::InvalidInput {
            field: "events",
            message: source.to_string(),
        })?;
    Ok((sequence, digest.to_owned()))
}

fn event_file_path(
    events_dir: &Path,
    envelope: &astrid_station_protocol::EventEnvelope,
) -> PathBuf {
    events_dir.join(format!(
        "{:020}-{}.json",
        envelope.sequence(),
        envelope.event_digest().hex()
    ))
}

fn append_event_envelope(
    events_dir: &Path,
    envelope: &astrid_station_protocol::EventEnvelope,
) -> Result<(), CliError> {
    reject_event_symlinks(events_dir)?;
    fs::create_dir_all(events_dir).map_err(|source| CliError::Io {
        path: events_dir.to_path_buf(),
        source,
    })?;
    reject_event_symlinks(events_dir)?;
    let output = event_file_path(events_dir, envelope);
    let bytes = serde_json::to_vec_pretty(envelope).map_err(|source| CliError::Serialize {
        message: source.to_string(),
    })?;
    if bytes.len() as u64 > MAX_EVENT_BYTES {
        return Err(CliError::Bound {
            path: output,
            size: bytes.len() as u64,
            limit: MAX_EVENT_BYTES,
        });
    }
    let mut temporary = NamedTempFile::new_in(events_dir).map_err(|source| CliError::Io {
        path: events_dir.to_path_buf(),
        source,
    })?;
    temporary.write_all(&bytes).map_err(|source| CliError::Io {
        path: temporary.path().to_path_buf(),
        source,
    })?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|source| CliError::Io {
            path: temporary.path().to_path_buf(),
            source,
        })?;
    match temporary.persist_noclobber(&output) {
        Ok(_) => {}
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = fs::read(&output).map_err(|source| CliError::Io {
                path: output.clone(),
                source,
            })?;
            let existing: astrid_station_protocol::EventEnvelope =
                serde_json::from_slice(&existing).map_err(|source| CliError::Json {
                    path: output.clone(),
                    message: source.to_string(),
                })?;
            if existing != *envelope {
                return Err(CliError::InvalidInput {
                    field: "events",
                    message: format!(
                        "event output path is occupied by a different envelope: {}",
                        output.display()
                    ),
                });
            }
        }
        Err(error) => {
            return Err(CliError::Io {
                path: output,
                source: error.error,
            });
        }
    }
    File::open(events_dir)
        .and_then(|file| file.sync_all())
        .map_err(|source| CliError::Io {
            path: events_dir.to_path_buf(),
            source,
        })?;
    Ok(())
}

fn reject_event_symlinks(path: &Path) -> Result<(), CliError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if let Ok(metadata) = fs::symlink_metadata(&current)
            && metadata.file_type().is_symlink()
        {
            return Err(CliError::PathTraversal {
                kind: "event output",
                path: current,
            });
        }
    }
    Ok(())
}

async fn run_repository(cli: &Cli, command: RepositoryCommand) -> Result<ExitCode, CliError> {
    let config = v2::repository_authorization_config;
    match command {
        RepositoryCommand::Validate {
            base,
            candidate,
            station_id,
            event_authorization,
        } => {
            let report =
                validate_trees(&base, &candidate, &config(station_id, event_authorization)?)?;
            if cli.json {
                println!(
                    "{}",
                    report.to_json().map_err(|source| CliError::Serialize {
                        message: source.to_string()
                    })?
                );
            } else {
                println!(
                    "{:?}: {} new release(s), {} new event(s)",
                    report.outcome, report.new_releases, report.new_events
                );
                for diagnostic in &report.diagnostics {
                    println!(
                        "{} {}: {}",
                        diagnostic.code, diagnostic.path, diagnostic.message
                    );
                }
            }
            if report.outcome == ValidationOutcome::Rejected {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        RepositoryCommand::Generate {
            input,
            output,
            station_id,
            event_authorization,
        } => {
            let report =
                generate_pages(&input, &output, &config(station_id, event_authorization)?)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|source| {
                        CliError::Serialize {
                            message: source.to_string(),
                        }
                    })?
                );
            } else {
                println!(
                    "generated {} release(s), {} target(s), generation {}",
                    report.release_count, report.target_count, report.generation
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        RepositoryCommand::PrepareV2 {
            input,
            output,
            station_id,
            trust_root,
        } => {
            let station_id =
                StationId::new(station_id).map_err(|source| CliError::InvalidInput {
                    field: "station-id",
                    message: source.to_string(),
                })?;
            let trust_root = TrustRootFingerprint::parse(&trust_root).map_err(|source| {
                CliError::InvalidInput {
                    field: "trust-root",
                    message: source.to_string(),
                }
            })?;
            let config = V2ValidationConfig::new(StationIdentity::new(station_id, trust_root))
                .with_verifier(Ed25519EventV2Verifier::new());
            let report = generate_v2_pages(&input, &output, &config)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|source| {
                        CliError::Serialize {
                            message: source.to_string(),
                        }
                    })?
                );
            } else {
                println!(
                    "prepared {} unsigned v2 target(s), including {} recovery policy activation(s), generation {}",
                    report.target_count, report.recovery_activation_count, report.generation
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        RepositoryCommand::SignPages {
            input,
            output,
            station_id,
            root,
            targets_keys,
            snapshot_keys,
            timestamp_keys,
            targets_version,
            snapshot_version,
            timestamp_version,
            targets_expires,
            snapshot_expires,
            timestamp_expires,
            previous,
            bootstrap_not_deployed,
            event_authorization,
        } => {
            let report = sign_pages_async(
                &input,
                &output,
                &SignConfig {
                    station_id,
                    root_path: root,
                    targets_keys,
                    snapshot_keys,
                    timestamp_keys,
                    targets_version,
                    snapshot_version,
                    timestamp_version,
                    targets_expires,
                    snapshot_expires,
                    timestamp_expires,
                    previous,
                    bootstrap_not_deployed,
                    event_authorization,
                },
            )
            .await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|source| {
                        CliError::Serialize {
                            message: source.to_string(),
                        }
                    })?
                );
            } else {
                println!(
                    "signed {} target(s), targets {}, snapshot {}, timestamp {}",
                    report.target_count,
                    report.targets_version,
                    report.snapshot_version,
                    report.timestamp_version
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn help_exposes_standalone_station_surfaces() {
        let help = Cli::command().render_help().to_string();
        for command in [
            "source",
            "resolve",
            "fetch",
            "install",
            "publish",
            "event",
            "recovery",
            "repository",
        ] {
            assert!(help.contains(command), "top-level help omitted {command}");
        }
        let source_help = Cli::command()
            .find_subcommand_mut("source")
            .expect("source command")
            .render_help()
            .to_string();
        for command in ["add", "list", "remove", "update"] {
            assert!(
                source_help.contains(command),
                "source help omitted {command}"
            );
        }
        let repository_help = Cli::command()
            .find_subcommand_mut("repository")
            .expect("repository command")
            .render_help()
            .to_string();
        for command in ["validate", "generate", "prepare-v2", "sign-pages"] {
            assert!(
                repository_help.contains(command),
                "repository help omitted {command}"
            );
        }
        let mut command = Cli::command();
        let sign_help = command
            .find_subcommand_mut("repository")
            .expect("repository command")
            .find_subcommand_mut("sign-pages")
            .expect("sign-pages command")
            .render_long_help()
            .to_string();
        assert!(sign_help.contains("--bootstrap-not-deployed"));
        assert!(sign_help.contains("no prior deployment"));
        let prepare_help = Cli::command()
            .find_subcommand_mut("repository")
            .expect("repository command")
            .find_subcommand_mut("prepare-v2")
            .expect("prepare-v2 command")
            .render_long_help()
            .to_string();
        assert!(prepare_help.contains("--trust-root"));
        assert!(prepare_help.contains("unsigned canonical TUF inputs"));
        let recovery_help = Cli::command()
            .find_subcommand_mut("recovery")
            .expect("recovery command")
            .render_help()
            .to_string();
        for command in ["prepare", "assemble"] {
            assert!(
                recovery_help.contains(command),
                "recovery help omitted {command}"
            );
        }
    }

    #[tokio::test]
    async fn prepare_v2_cli_writes_unsigned_canonical_inputs_only() {
        let input = tempfile::tempdir().unwrap();
        let parent = tempfile::tempdir().unwrap();
        let output = parent.path().join("prepared");
        let output_arg = output.to_string_lossy().into_owned();
        let input_arg = input.path().to_string_lossy().into_owned();
        let cli = Cli::try_parse_from([
            "astrid-station",
            "repository",
            "prepare-v2",
            "--input",
            &input_arg,
            "--output",
            &output_arg,
            "--station-id",
            "astrid",
            "--trust-root",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .unwrap();
        let Command::Repository { command } = &cli.command else {
            panic!("prepare-v2 did not parse as a repository command");
        };
        assert_eq!(
            run_repository(&cli, command.clone()).await.unwrap(),
            ExitCode::SUCCESS
        );
        assert!(output.join("_tuf-input/targets.json").is_file());
        assert!(output.join("_tuf-input/snapshot.json").is_file());
        assert!(!output.join("metadata").exists());
    }

    #[test]
    fn offline_help_is_exact_lock_only_and_not_exposed_for_artifact_commands() {
        let resolve_help = Cli::command()
            .find_subcommand_mut("resolve")
            .expect("resolve command")
            .render_help()
            .to_string();
        assert!(resolve_help.contains("--offline"));
        assert!(
            Cli::try_parse_from([
                "astrid-station",
                "resolve",
                "--source",
                "astrid",
                "@official/demo",
                "--offline",
            ])
            .is_err(),
            "--offline parsed without its required --lock"
        );
        assert!(
            Cli::try_parse_from([
                "astrid-station",
                "resolve",
                "--source",
                "astrid",
                "@official/demo",
                "--lock",
                "Station.lock",
                "--offline",
            ])
            .is_ok()
        );
        for command in ["fetch", "install"] {
            let help = Cli::command()
                .find_subcommand_mut(command)
                .expect("artifact command")
                .render_help()
                .to_string();
            assert!(
                !help.contains("--offline"),
                "{command} falsely advertised offline artifact access"
            );
        }
    }

    #[test]
    fn install_authority_flag_is_opt_in_and_forwarded_exactly() {
        let help = Cli::command()
            .find_subcommand_mut("install")
            .expect("install command")
            .render_long_help()
            .to_string();
        assert!(help.contains("--approve-untrusted"));
        assert!(help.contains("does not grant signer trust or runtime capabilities"));
        assert!(!help.contains("--yes"));

        let artifact = Path::new("verified/demo.capsule");
        let default = astrid_install_command(Path::new("astrid"), artifact, false);
        let default_args = default
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            default_args,
            ["capsule", "install", "verified/demo.capsule"]
        );
        assert!(!default_args.iter().any(|argument| argument == "--yes"));
        assert!(
            !default_args
                .iter()
                .any(|argument| argument == "--approve-untrusted")
        );

        let explicit = astrid_install_command(Path::new("astrid"), artifact, true);
        let explicit_args = explicit
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            explicit_args,
            [
                "capsule",
                "install",
                "verified/demo.capsule",
                "--approve-untrusted",
            ]
        );
        assert!(!explicit_args.iter().any(|argument| argument == "--yes"));
    }

    #[test]
    fn publish_derives_primary_pages_url_and_accepts_no_external_mirror() {
        let help = Cli::command()
            .find_subcommand_mut("publish")
            .expect("publish command")
            .render_long_help()
            .to_string();
        assert!(help.contains("Canonical HTTPS Station Pages `/v1/` base URL"));
        assert!(help.contains("Optional external artifact mirror locator"));
        let parsed = Cli::try_parse_from([
            "astrid-station",
            "publish",
            "demo.capsule",
            "--station-id",
            "astrid",
            "--station-base",
            "https://station.example/v1/",
            "--namespace",
            "official",
            "--name",
            "demo",
            "--version",
            "1.0.0",
            "--publisher",
            "publisher:demo",
            "--signing-key",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "--source-repository",
            "https://github.com/astrid-runtime/demo",
            "--github-owner-id",
            "1",
            "--github-repository-id",
            "2",
            "--source-commit",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--source-tree",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "--source-tag",
            "v1.0.0",
            "--source-digest",
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "--predicate-type",
            "https://slsa.dev/provenance/v1",
            "--statement-digest",
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "--builder-identity",
            "https://github.com/astrid-runtime/demo/actions",
            "--attestation-identity",
            "attestation:demo",
            "--runtime",
            "astrid",
            "--abi",
            "wasm32-unknown-unknown",
            "--output-dir",
            "repository",
            "--dry-run",
        ]);
        assert!(
            parsed.is_ok(),
            "publish unexpectedly required --artifact-url: {parsed:?}"
        );
    }

    #[test]
    fn event_filename_parser_is_strict_and_lowercase() {
        let digest = "ab".repeat(32);
        assert_eq!(
            parse_event_filename(&format!("{:020}-{digest}.json", 7)).unwrap(),
            (7, digest)
        );
        for invalid in [
            "7-ab.json",
            "00000000000000000007-AB00000000000000000000000000000000000000000000000000000000000000.json",
            "00000000000000000007-ab00000000000000000000000000000000000000000000000000000000000000.txt",
            "00000000000000000007-ab00000000000000000000000000000000000000000000000000000000000000-extra.json",
        ] {
            assert!(parse_event_filename(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn event_replacement_requires_a_complete_target() {
        let actor = astrid_station_protocol::ActorId::new("reviewer").unwrap();
        let station = astrid_station_protocol::StationId::new("astrid").unwrap();
        let target = astrid_station_protocol::PublicationKey::new(
            station.clone(),
            "@official/demo".parse().unwrap(),
            "1.0.0".parse().unwrap(),
        );
        let action = EventAction::Deprecate {
            replacement_namespace: Some("official".to_owned()),
            replacement_name: None,
            replacement_version: Some("2.0.0".to_owned()),
            note: None,
        };
        assert!(event_from_action(&action, actor, target, &station).is_err());
    }

    #[test]
    fn idempotent_event_rendering_reports_the_existing_envelope() {
        use astrid_station_protocol::{
            ActorId, EventAuthorization, EventBody, EventEnvelope, SchemaVersion, StationEvent,
            StationId, StationIdentity, TrustRootFingerprint,
        };

        let identity = StationIdentity::new(
            StationId::new("astrid").unwrap(),
            TrustRootFingerprint::parse(&"ab".repeat(32)).unwrap(),
        );
        let actor = ActorId::new("reviewer").unwrap();
        let target = astrid_station_protocol::PublicationKey::new(
            identity.station_id.clone(),
            "@official/demo".parse().unwrap(),
            "1.0.0".parse().unwrap(),
        );
        let body = EventBody::Publication(StationEvent::yank(
            actor.clone(),
            target.clone(),
            Some("reason".to_owned()),
        ));
        let first = EventEnvelope::seal(
            SchemaVersion::event_v1(),
            identity.clone(),
            1,
            "2026-01-01T00:00:00Z",
            actor.clone(),
            EventAuthorization::new(
                actor.clone(),
                "review:1",
                "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .parse()
                    .unwrap(),
            )
            .unwrap(),
            None,
            body.clone(),
        )
        .unwrap();
        let proposed = EventEnvelope::seal(
            SchemaVersion::event_v1(),
            identity,
            2,
            "2026-01-01T00:00:01Z",
            actor.clone(),
            EventAuthorization::new(
                actor,
                "review:1",
                "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .parse()
                    .unwrap(),
            )
            .unwrap(),
            Some(first.event_digest().clone()),
            body,
        )
        .unwrap();
        let rendered = rendered_event_envelope(&proposed, Some(&first), true);
        assert_eq!(rendered.sequence(), 1);
        assert_eq!(rendered.event_digest(), first.event_digest());
    }
}
