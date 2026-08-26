//! Durable publication and artifact output.

use std::fs::{self, File};
use std::io::{self, Write};

use tempfile::NamedTempFile;

use crate::{PreparedPublication, PublishError, reject_output_symlinks};

/// Outcome from atomically writing a prepared record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriteOutcome {
    /// A new record was atomically created at `path`.
    Written {
        /// Final record path.
        path: std::path::PathBuf,
    },
    /// The existing record was byte-for-byte idempotent; no write occurred.
    Idempotent {
        /// Existing record path.
        path: std::path::PathBuf,
    },
}

/// Atomically write a prepared publication and its content-addressed artifact.
///
/// # Errors
///
/// Returns an error when the output directory is unsafe, serialization fails,
/// or an immutable record races with a different writer.
pub fn write_submission(prepared: &PreparedPublication) -> Result<WriteOutcome, PublishError> {
    write_artifact_object(prepared)?;
    if prepared.classification == astrid_station_protocol::PublicationClassification::Idempotent {
        return Ok(WriteOutcome::Idempotent {
            path: prepared.output_path.clone(),
        });
    }
    let parent = prepared
        .output_path
        .parent()
        .ok_or_else(|| PublishError::Input("output path has no parent".into()))?;
    reject_output_symlinks(&prepared.output_dir, parent)?;
    fs::create_dir_all(parent)?;
    reject_output_symlinks(&prepared.output_dir, parent)?;
    let mut temporary = NamedTempFile::new_in(parent)?;
    temporary.write_all(&prepared.json_bytes()?)?;
    temporary.as_file().sync_all()?;
    match temporary.persist_noclobber(&prepared.output_path) {
        Ok(_) => {
            // Persisting a record is a transaction: flush the containing
            // directory so a power loss cannot leave a renamed-but-unlinked
            // submission behind.
            File::open(parent)?.sync_all()?;
            Ok(WriteOutcome::Written {
                path: prepared.output_path.clone(),
            })
        }
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            // A concurrent writer won the race. Re-read and require exact
            // idempotence rather than replacing another immutable record.
            let existing = fs::read(&prepared.output_path)?;
            let candidate =
                serde_json::from_slice::<astrid_station_protocol::PublicationRecord>(&existing)?;
            if candidate == prepared.record {
                Ok(WriteOutcome::Idempotent {
                    path: prepared.output_path.clone(),
                })
            } else {
                Err(PublishError::Equivocation(prepared.record.key()))
            }
        }
        Err(error) => Err(PublishError::Io(error.error)),
    }
}

fn write_artifact_object(prepared: &PreparedPublication) -> Result<(), PublishError> {
    let parent = prepared
        .artifact_output_path
        .parent()
        .ok_or_else(|| PublishError::Input("artifact output path has no parent".into()))?;
    reject_output_symlinks(&prepared.output_dir, parent)?;
    fs::create_dir_all(parent)?;
    reject_output_symlinks(&prepared.output_dir, parent)?;

    match fs::symlink_metadata(&prepared.artifact_output_path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(PublishError::Input(format!(
                "artifact object path is not a regular file: {}",
                prepared.artifact_output_path.display()
            )));
        }
        Ok(_) => {
            let existing = fs::read(&prepared.artifact_output_path)?;
            if existing == prepared.artifact_bytes {
                return Ok(());
            }
            return Err(PublishError::Input(format!(
                "content-addressed artifact object differs from prepared bytes: {}",
                prepared.artifact_output_path.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(PublishError::Io(error)),
    }

    let mut temporary = NamedTempFile::new_in(parent)?;
    temporary.write_all(&prepared.artifact_bytes)?;
    temporary.as_file().sync_all()?;
    match temporary.persist_noclobber(&prepared.artifact_output_path) {
        Ok(_) => {
            File::open(parent)?.sync_all()?;
            Ok(())
        }
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            let existing = fs::read(&prepared.artifact_output_path)?;
            if existing == prepared.artifact_bytes {
                Ok(())
            } else {
                Err(PublishError::Input(format!(
                    "content-addressed artifact object raced with different bytes: {}",
                    prepared.artifact_output_path.display()
                )))
            }
        }
        Err(error) => Err(PublishError::Io(error.error)),
    }
}
