//! Fail-closed Station CLI authorization and staging boundaries.
//!
//! Digest-only curator-review evidence is review material, not actor
//! authorization. Authoritative repository admission stays closed unless a
//! later v2 proof verifier is supplied by the tool/client crates.

use crate::CliError;
use astrid_station_tool::ValidationConfig;

/// Builds repository validation config without digest-only curator admission.
pub(crate) fn repository_authorization_config(
    station_id: String,
    policy: Option<String>,
) -> Result<ValidationConfig, CliError> {
    let config = ValidationConfig::default().with_station_id(station_id);
    match policy.as_deref() {
        None => Ok(config),
        Some("curator-review") => Err(CliError::InvalidInput {
            field: "event-authorization",
            message: "digest-only curator-review is not actor authorization; authoritative admission requires verified v2 proofs".to_owned(),
        }),
        Some(other) => Err(CliError::InvalidInput {
            field: "event-authorization",
            message: format!(
                "unsupported policy {other:?}; digest-only curator-review is refused"
            ),
        }),
    }
}

/// Private Station fetch staging directory name. This is not Astrid CAS.
pub(crate) const PRIVATE_HANDOFF_DIR: &str = "handoff";

/// Returns true when a path is the CLI's private Station stage, not wasm/WIT CAS.
pub(crate) fn is_private_station_stage(path: &std::path::Path) -> bool {
    path.file_name()
        .is_some_and(|name| name == PRIVATE_HANDOFF_DIR)
}

#[cfg(test)]
mod tests {
    use super::{PRIVATE_HANDOFF_DIR, is_private_station_stage, repository_authorization_config};
    use crate::CliError;
    use std::path::Path;

    #[test]
    fn digest_only_curator_review_admission_is_rejected() {
        let error =
            repository_authorization_config("astrid".to_owned(), Some("curator-review".to_owned()))
                .expect_err("digest-only curator-review must fail closed");
        match error {
            CliError::InvalidInput { field, message } => {
                assert_eq!(field, "event-authorization");
                assert!(message.contains("not actor authorization"), "{message}");
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn missing_proof_policy_does_not_install_digest_only_verifier() {
        let config = repository_authorization_config("astrid".to_owned(), None)
            .expect("absent policy remains fail-closed");
        assert!(config.authorization_verifier.is_none());
    }

    #[test]
    fn unknown_event_authorization_policy_is_rejected() {
        let error =
            repository_authorization_config("astrid".to_owned(), Some("tuf-only".to_owned()))
                .expect_err("unknown policy must fail closed");
        match error {
            CliError::InvalidInput { field, message } => {
                assert_eq!(field, "event-authorization");
                assert!(
                    message.contains("digest-only curator-review is refused"),
                    "{message}"
                );
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn station_stage_is_not_astrid_cas() {
        let stage = Path::new("/tmp/station-source/handoff");
        let cas = Path::new("/tmp/.astrid/cas/wasm");
        assert!(is_private_station_stage(stage));
        assert!(!is_private_station_stage(cas));
        assert_eq!(PRIVATE_HANDOFF_DIR, "handoff");
    }
}
