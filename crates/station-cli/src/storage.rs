//! Atomic Station source/config storage and bounded usage scanning.

use serde_json::Value;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::model::{
    PinnedRoot, StationConfig, StationSource, reject_existing_symlink_ancestors, validate_base_url,
    validate_source_id,
};
use crate::{CliError, MAX_CONFIG_BYTES, MAX_LOCK_BYTES, MAX_LOCK_DEPTH, MAX_LOCK_FILES};

/// Files owned by the Station helper.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StationPaths {
    /// Source config TOML.
    pub config: PathBuf,
    /// Cross-process config mutation lock.
    pub config_lock: PathBuf,
    /// State root containing TUF trusted-state, datastore, and artifact cache.
    pub state_root: PathBuf,
}

impl StationPaths {
    /// Build paths under an explicit private helper home.
    pub fn from_home(home: &Path) -> Result<Self, CliError> {
        crate::model::validate_path(home, "Station home")?;
        reject_existing_symlink_ancestors(home, "Station home")?;
        Ok(Self {
            config: home.join("etc").join("sources.toml"),
            config_lock: home.join("etc").join("sources.lock"),
            state_root: home.join("var").join("sources"),
        })
    }

    /// Build paths from an explicit config path and state directory.
    pub fn from_explicit(config: PathBuf, state_root: PathBuf) -> Result<Self, CliError> {
        crate::model::validate_path(&config, "source config")?;
        crate::model::validate_path(&state_root, "Station state")?;
        reject_existing_symlink_ancestors(&config, "source config")?;
        reject_existing_symlink_ancestors(&state_root, "Station state")?;
        let config_lock = config.with_file_name("sources.lock");
        Ok(Self {
            config,
            config_lock,
            state_root,
        })
    }

    /// State paths for one source.  The source ID has already passed grammar validation.
    pub fn source_state(&self, id: &str) -> PathBuf {
        self.state_root.join(id)
    }
}

/// Persistent source store. Mutations lock and atomically replace the full config.
#[derive(Clone, Debug)]
pub struct SourceStore {
    paths: StationPaths,
}

impl SourceStore {
    /// Construct a store from owned paths.
    pub fn new(paths: StationPaths) -> Self {
        Self { paths }
    }

    /// Load and validate all configured sources.
    pub fn load(&self) -> Result<Vec<StationSource>, CliError> {
        let _guard = self.acquire_lock(false)?;
        let config = self.read_unlocked()?;
        let mut sources = config.sources;
        sources.sort_by(|left, right| {
            left.priority
                .cmp(&right.priority)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(sources)
    }

    /// Load one source by stable ID. There is intentionally no fallback search.
    pub fn get(&self, id: &str) -> Result<StationSource, CliError> {
        validate_source_id(id)?;
        self.load()?
            .into_iter()
            .find(|source| source.id == id)
            .ok_or_else(|| CliError::NotFound {
                kind: "Station source",
                id: id.to_owned(),
            })
    }

    /// Add a source with an exact pinned root.
    pub fn add(&self, source: StationSource) -> Result<StationSource, CliError> {
        source.validate()?;
        self.mutate(|config| {
            if config.sources.iter().any(|item| item.id == source.id) {
                return Err(CliError::DuplicateId(source.id.clone()));
            }
            config.sources.push(source.clone());
            config.validate()?;
            Ok(source.clone())
        })
    }

    /// Remove a source after a bounded reference scan.
    pub fn remove(&self, id: &str, scan_roots: &[PathBuf]) -> Result<RemoveOutcome, CliError> {
        validate_source_id(id)?;
        let _guard = self.acquire_lock(true)?;
        let mut config = self.read_unlocked()?;
        let position = config
            .sources
            .iter()
            .position(|source| source.id == id)
            .ok_or_else(|| CliError::NotFound {
                kind: "Station source",
                id: id.to_owned(),
            })?;
        let references = UsageScanner::new(scan_roots.iter().cloned()).references(id)?;
        if !references.is_empty() {
            return Ok(RemoveOutcome::Blocked {
                id: id.to_owned(),
                references,
            });
        }
        let source = config.sources.remove(position);
        config.validate()?;
        self.write_unlocked(&config)?;
        Ok(RemoveOutcome::Removed { source })
    }

    /// Replace one source's verified TUF snapshot.
    pub fn update_snapshot(
        &self,
        id: &str,
        snapshot: crate::model::VerifiedSnapshot,
    ) -> Result<StationSource, CliError> {
        validate_source_id(id)?;
        snapshot.validate()?;
        self.mutate(|config| {
            let source = config
                .sources
                .iter_mut()
                .find(|source| source.id == id)
                .ok_or_else(|| CliError::NotFound {
                    kind: "Station source",
                    id: id.to_owned(),
                })?;
            source.snapshot = Some(snapshot.clone());
            Ok(source.clone())
        })
    }

    fn mutate<R, F>(&self, mutate: F) -> Result<R, CliError>
    where
        F: FnOnce(&mut StationConfig) -> Result<R, CliError>,
    {
        let _guard = self.acquire_lock(true)?;
        let mut config = self.read_unlocked()?;
        let result = mutate(&mut config)?;
        config.validate()?;
        self.write_unlocked(&config)?;
        Ok(result)
    }

    fn read_unlocked(&self) -> Result<StationConfig, CliError> {
        reject_existing_symlink_ancestors(&self.paths.config, "source config")?;
        match fs::symlink_metadata(&self.paths.config) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(CliError::InvalidInput {
                        field: "config",
                        message: "source config must be a regular file".to_owned(),
                    });
                }
                if metadata.len() > MAX_CONFIG_BYTES {
                    return Err(CliError::Bound {
                        path: self.paths.config.clone(),
                        size: metadata.len(),
                        limit: MAX_CONFIG_BYTES,
                    });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(StationConfig::default());
            }
            Err(source) => {
                return Err(CliError::Io {
                    path: self.paths.config.clone(),
                    source,
                });
            }
        }
        let text = fs::read_to_string(&self.paths.config).map_err(|source| CliError::Io {
            path: self.paths.config.clone(),
            source,
        })?;
        let config: StationConfig =
            toml::from_str(&text).map_err(|source| CliError::CorruptConfig {
                path: self.paths.config.clone(),
                message: source.to_string(),
            })?;
        config.validate()?;
        Ok(config)
    }

    fn write_unlocked(&self, config: &StationConfig) -> Result<(), CliError> {
        let serialized = config.to_stable_toml()?;
        let parent = self
            .paths
            .config
            .parent()
            .ok_or_else(|| CliError::InvalidInput {
                field: "config",
                message: "config path has no parent".to_owned(),
            })?;
        reject_existing_symlink_ancestors(parent, "source config")?;
        reject_existing_symlink_ancestors(&self.paths.config, "source config")?;
        fs::create_dir_all(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        reject_existing_symlink_ancestors(parent, "source config")?;
        reject_existing_symlink_ancestors(&self.paths.config, "source config")?;
        restrict_directory(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        let mut temporary = tempfile::Builder::new()
            .prefix(".sources-")
            .suffix(".tmp")
            .tempfile_in(parent)
            .map_err(|source| CliError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        restrict_file(temporary.as_file()).map_err(|source| CliError::Io {
            path: temporary.path().to_path_buf(),
            source,
        })?;
        temporary
            .write_all(serialized.as_bytes())
            .and_then(|()| temporary.as_file().sync_all())
            .map_err(|source| CliError::Io {
                path: temporary.path().to_path_buf(),
                source,
            })?;
        reject_existing_symlink_ancestors(parent, "source config")?;
        reject_existing_symlink_ancestors(&self.paths.config, "source config")?;
        temporary
            .persist(&self.paths.config)
            .map_err(|error| CliError::Io {
                path: self.paths.config.clone(),
                source: error.error,
            })?;
        restrict_path(&self.paths.config).map_err(|source| CliError::Io {
            path: self.paths.config.clone(),
            source,
        })?;
        sync_directory(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })
    }

    fn acquire_lock(&self, exclusive: bool) -> Result<File, CliError> {
        let parent = self
            .paths
            .config_lock
            .parent()
            .ok_or_else(|| CliError::Lock {
                path: self.paths.config_lock.clone(),
                message: "lock path has no parent".to_owned(),
            })?;
        reject_existing_symlink_ancestors(parent, "source config lock")?;
        reject_existing_symlink_ancestors(&self.paths.config_lock, "source config lock")?;
        fs::create_dir_all(parent).map_err(|source| CliError::Lock {
            path: parent.to_path_buf(),
            message: source.to_string(),
        })?;
        reject_existing_symlink_ancestors(parent, "source config lock")?;
        reject_existing_symlink_ancestors(&self.paths.config_lock, "source config lock")?;
        restrict_directory(parent).map_err(|source| CliError::Lock {
            path: parent.to_path_buf(),
            message: source.to_string(),
        })?;
        if let Ok(metadata) = fs::symlink_metadata(&self.paths.config_lock)
            && metadata.file_type().is_symlink()
        {
            return Err(CliError::Lock {
                path: self.paths.config_lock.clone(),
                message: "config lock may not be a symlink".to_owned(),
            });
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&self.paths.config_lock)
            .map_err(|source| CliError::Lock {
                path: self.paths.config_lock.clone(),
                message: source.to_string(),
            })?;
        restrict_file(&file).map_err(|source| CliError::Lock {
            path: self.paths.config_lock.clone(),
            message: source.to_string(),
        })?;
        if exclusive {
            fs2::FileExt::lock_exclusive(&file).map_err(|source| CliError::Lock {
                path: self.paths.config_lock.clone(),
                message: source.to_string(),
            })?;
        } else {
            fs2::FileExt::lock_shared(&file).map_err(|source| CliError::Lock {
                path: self.paths.config_lock.clone(),
                message: source.to_string(),
            })?;
        }
        Ok(file)
    }
}

/// Outcome of source removal.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum RemoveOutcome {
    /// Source was removed.
    Removed { source: StationSource },
    /// Removal was blocked by an existing lock/reference.
    Blocked { id: String, references: Vec<String> },
}

/// Bounded read-only scanner used before source removal.
#[derive(Clone, Debug)]
pub struct UsageScanner {
    roots: Vec<PathBuf>,
    max_bytes: usize,
    max_depth: usize,
    max_files: usize,
}

impl UsageScanner {
    /// Construct a scanner with strict defaults.
    pub fn new(roots: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            roots: roots.into_iter().collect(),
            max_bytes: MAX_LOCK_BYTES,
            max_depth: MAX_LOCK_DEPTH,
            max_files: MAX_LOCK_FILES,
        }
    }

    /// Find source-id references.
    pub fn references(&self, id: &str) -> Result<Vec<String>, CliError> {
        let mut files = Vec::new();
        for root in &self.roots {
            if root.exists() {
                collect_paths(root, 0, &mut files, self.max_depth, self.max_files)?;
            }
        }
        files.sort();
        files.dedup();
        let mut references = Vec::new();
        for path in files {
            if file_references_id(&path, id, self.max_bytes)? {
                references.push(path.to_string_lossy().into_owned());
            }
        }
        Ok(references)
    }
}

fn collect_paths(
    path: &Path,
    depth: usize,
    output: &mut Vec<PathBuf>,
    max_depth: usize,
    max_files: usize,
) -> Result<(), CliError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.is_file() {
        if output.len() >= max_files {
            return Err(CliError::Usage(format!(
                "lock scan exceeded max file count {max_files}"
            )));
        }
        output.push(path.to_path_buf());
        return Ok(());
    }
    if !metadata.is_dir() {
        return Ok(());
    }
    if depth >= max_depth {
        return Err(CliError::Usage(format!(
            "lock scan exceeded max depth {max_depth}"
        )));
    }
    let mut children = Vec::new();
    for entry in fs::read_dir(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })? {
        children.push(
            entry
                .map_err(|source| CliError::Io {
                    path: path.to_path_buf(),
                    source,
                })?
                .path(),
        );
    }
    children.sort();
    for child in children {
        collect_paths(
            &child,
            depth.saturating_add(1),
            output,
            max_depth,
            max_files,
        )?;
    }
    Ok(())
}

fn file_references_id(path: &Path, id: &str, max_bytes: usize) -> Result<bool, CliError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if metadata.len() > max_bytes as u64 {
        return Ok(false);
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(false);
    };
    if let Ok(value) = serde_json::from_str::<Value>(text)
        && value_references_id(&value, id)
    {
        return Ok(true);
    }
    if let Ok(value) = toml::from_str::<toml::Value>(text) {
        let json = serde_json::to_value(value).map_err(|source| CliError::Serialize {
            message: source.to_string(),
        })?;
        if value_references_id(&json, id) {
            return Ok(true);
        }
    }
    Ok(text.lines().any(|line| {
        let line = line.trim();
        let Some((key, value)) = line.split_once('=').or_else(|| line.split_once(':')) else {
            return false;
        };
        let key = key.trim().to_ascii_lowercase().replace(['_', '-'], "");
        matches!(key.as_str(), "stationid" | "sourceid")
            && value.trim().trim_end_matches(',').trim_matches(['"', '\'']) == id
    }))
}

fn value_references_id(value: &Value, id: &str) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, value)| {
            let normalized = key.to_ascii_lowercase().replace(['_', '-'], "");
            let direct = matches!(normalized.as_str(), "stationid" | "sourceid")
                && value.as_str() == Some(id);
            let nested = normalized == "station"
                && ((value.get("id").and_then(Value::as_str) == Some(id))
                    || (value.get("station-id").and_then(Value::as_str) == Some(id))
                    || (value.get("station_id").and_then(Value::as_str) == Some(id)));
            direct || nested || value_references_id(value, id)
        }),
        Value::Array(values) => values.iter().any(|value| value_references_id(value, id)),
        _ => false,
    }
}

fn restrict_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn restrict_file(file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn restrict_path(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
    }
    Ok(())
}

/// Render source list in a deterministic human-readable form.
pub fn render_sources(sources: &[StationSource]) -> String {
    let mut output = String::from("ID  ENABLED  PRIORITY  BASE URL  ROOT FINGERPRINT\n");
    for source in sources {
        let _ = writeln!(
            output,
            "{}  {}  {}  {}  {}",
            source.id,
            if source.enabled { "yes" } else { "no" },
            source.priority,
            source.base_url,
            source.root.fingerprint
        );
    }
    output
}

/// Construct a source after URL/root validation.
pub fn build_source(
    id: String,
    base_url: String,
    root: PinnedRoot,
    enabled: bool,
    priority: i32,
) -> Result<StationSource, CliError> {
    validate_source_id(&id)?;
    let base_url = validate_base_url(&base_url)?;
    Ok(StationSource {
        id,
        base_url,
        root,
        enabled,
        priority,
        snapshot: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::root_fingerprint;
    use std::thread;
    use tempfile::TempDir;

    fn source(id: &str, base_url: &str, seed: u8, enabled: bool) -> StationSource {
        let bytes = vec![seed; 32];
        let root = PinnedRoot::from_bytes(&bytes, &root_fingerprint(&bytes)).unwrap();
        build_source(id.to_owned(), base_url.to_owned(), root, enabled, 100).unwrap()
    }

    fn store(home: &TempDir) -> SourceStore {
        SourceStore::new(StationPaths::from_home(home.path()).unwrap())
    }

    #[test]
    fn add_list_get_and_remove_round_trip_atomically() {
        let home = tempfile::tempdir().unwrap();
        let store = store(&home);
        let added = store
            .add(source("alpha", "https://alpha.example/", 1, true))
            .unwrap();
        assert_eq!(added.id, "alpha");
        assert_eq!(store.load().unwrap().len(), 1);
        assert_eq!(
            store.get("alpha").unwrap().base_url,
            "https://alpha.example/"
        );
        assert!(matches!(
            store.remove("alpha", &[]).unwrap(),
            RemoveOutcome::Removed { .. }
        ));
        assert!(matches!(
            store.get("alpha").unwrap_err(),
            CliError::NotFound { .. }
        ));
    }

    #[test]
    fn duplicate_id_root_and_base_url_are_rejected() {
        let home = tempfile::tempdir().unwrap();
        let store = store(&home);
        store
            .add(source("alpha", "https://alpha.example/", 1, true))
            .unwrap();
        assert!(matches!(
            store.add(source("alpha", "https://other.example/", 2, true)),
            Err(CliError::DuplicateId(_))
        ));
        assert!(matches!(
            store.add(source("beta", "https://beta.example/", 1, true)),
            Err(CliError::DuplicateTrustRoot { .. })
        ));
        assert!(matches!(
            store.add(source("gamma", "https://alpha.example/", 3, true)),
            Err(CliError::DuplicateUrl { .. })
        ));
    }

    #[test]
    fn disabled_source_remains_listable_but_is_not_enabled() {
        let home = tempfile::tempdir().unwrap();
        let store = store(&home);
        store
            .add(source("offline", "https://offline.example/", 8, false))
            .unwrap();
        let configured = store.get("offline").unwrap();
        assert!(!configured.enabled);
        assert_eq!(store.load().unwrap()[0].id, "offline");
    }

    #[test]
    fn removal_is_blocked_by_a_bounded_source_reference_scan() {
        let home = tempfile::tempdir().unwrap();
        let scan = tempfile::tempdir().unwrap();
        let store = store(&home);
        store
            .add(source("alpha", "https://alpha.example/", 1, true))
            .unwrap();
        let reference = scan.path().join("lock.json");
        fs::write(&reference, br#"{"source_id":"alpha"}"#).unwrap();
        let outcome = store.remove("alpha", &[scan.path().to_path_buf()]).unwrap();
        match outcome {
            RemoveOutcome::Blocked { id, references } => {
                assert_eq!(id, "alpha");
                assert_eq!(references, vec![reference.to_string_lossy().into_owned()]);
            }
            RemoveOutcome::Removed { .. } => panic!("source with a lock reference was removed"),
        }
        assert!(store.get("alpha").is_ok());
    }

    #[test]
    fn concurrent_adds_leave_a_parseable_complete_config() {
        let home = tempfile::tempdir().unwrap();
        let store = store(&home);
        let mut workers = Vec::new();
        for ordinal in 0..8u8 {
            let worker = store.clone();
            workers.push(thread::spawn(move || {
                let id = format!("source-{ordinal}");
                let url = format!("https://station-{ordinal}.example/");
                worker.add(source(&id, &url, ordinal.saturating_add(10), true))
            }));
        }
        for worker in workers {
            worker.join().unwrap().unwrap();
        }
        let sources = store.load().unwrap();
        assert_eq!(sources.len(), 8);
        assert!(sources.iter().all(|source| source.enabled));
    }

    #[cfg(unix)]
    #[test]
    fn operator_selected_config_and_state_reject_symlinked_parents() {
        use std::os::unix::fs::symlink;

        let home = tempfile::tempdir().unwrap();
        let redirected = home.path().join("redirected");
        fs::create_dir(&redirected).unwrap();
        let alias = home.path().join("alias");
        symlink(&redirected, &alias).unwrap();
        assert!(matches!(
            StationPaths::from_explicit(alias.join("sources.toml"), home.path().join("safe-state")),
            Err(CliError::PathTraversal { .. })
        ));
        assert!(matches!(
            StationPaths::from_explicit(home.path().join("sources.toml"), alias.join("state")),
            Err(CliError::PathTraversal { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn source_store_rechecks_a_parent_before_config_or_lock_writes() {
        use std::os::unix::fs::symlink;

        let home = tempfile::tempdir().unwrap();
        let late_parent = home.path().join("late-parent");
        let paths = StationPaths::from_explicit(
            late_parent.join("sources.toml"),
            home.path().join("state"),
        )
        .unwrap();
        let redirected = home.path().join("redirected");
        fs::create_dir(&redirected).unwrap();
        symlink(&redirected, &late_parent).unwrap();
        let store = SourceStore::new(paths);
        assert!(matches!(
            store.add(source("alpha", "https://alpha.example/", 1, true)),
            Err(CliError::PathTraversal { .. })
        ));
        assert!(!redirected.join("sources.toml").exists());
        assert!(!redirected.join("sources.lock").exists());
    }
}
