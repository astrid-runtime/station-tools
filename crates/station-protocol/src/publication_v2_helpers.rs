use super::*;

pub(super) fn digest_content_records(records: &[CapsuleContentRecord]) -> Digest {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(CAPSULE_CONTENT_DOMAIN);
    for record in records {
        put_u64(&mut bytes, record.path.len() as u64);
        bytes.extend_from_slice(record.path.as_bytes());
        bytes.extend_from_slice(&record.size.to_le_bytes());
        bytes.extend_from_slice(record.digest.as_bytes());
    }
    Digest::blake3(&bytes)
}

pub(super) fn digest_wit_files(files: &BTreeMap<String, Digest>) -> Digest {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(WIT_FILES_DOMAIN);
    put_u64(&mut bytes, files.len() as u64);
    for (path, digest) in files {
        put_text(&mut bytes, path);
        put_digest(&mut bytes, digest);
    }
    Digest::blake3(&bytes)
}

pub(super) fn validate_relative_path(path: &str, require_wit: bool) -> StationResult<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(StationError::InvalidEvent("unsafe relative archive path"));
    }
    if require_wit && (path.starts_with("wit/") || !path.ends_with(".wit") || path == ".wit") {
        return Err(StationError::InvalidEvent(
            "WIT path must be a safe relative path ending in lowercase .wit",
        ));
    }
    Ok(())
}

pub(super) fn put_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn put_text(bytes: &mut Vec<u8>, value: &str) {
    put_u64(bytes, value.len() as u64);
    bytes.extend_from_slice(value.as_bytes());
}

pub(super) fn put_optional_text(bytes: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            bytes.push(1);
            put_text(bytes, value);
        }
        None => bytes.push(0),
    }
}

pub(super) fn put_digest(bytes: &mut Vec<u8>, digest: &Digest) {
    put_text(bytes, digest.algorithm().as_str());
    put_u64(bytes, digest.as_bytes().len() as u64);
    bytes.extend_from_slice(digest.as_bytes());
}

pub(super) fn put_selected_digest(bytes: &mut Vec<u8>, selected: &SelectedTransportDigest) {
    put_text(
        bytes,
        match selected.algorithm {
            TransportAlgorithm::Sha256 => "sha256",
            TransportAlgorithm::Blake3 => "blake3",
        },
    );
    put_digest(bytes, &selected.digest);
}

pub(super) fn put_capability_projection(bytes: &mut Vec<u8>, projection: &CapabilityProjectionV2) {
    bytes.push(u8::from(projection.uplink));
    put_string_list(bytes, &projection.net);
    put_string_list(bytes, &projection.kv);
    put_string_list(bytes, &projection.fs_read);
    put_string_list(bytes, &projection.fs_write);
    put_string_list(bytes, &projection.host_process);
    bytes.push(u8::from(projection.allow_persistent));
    put_string_list(bytes, &projection.net_bind);
    put_string_list(bytes, &projection.net_connect);
    put_string_list(bytes, &projection.identity);
    bytes.push(u8::from(projection.allow_prompt_injection));
    put_digest(bytes, &projection.declaration_digest());
}

pub(super) fn put_ipc_projection(bytes: &mut Vec<u8>, projection: &IpcProjectionV2) {
    put_u64(bytes, projection.canonical.len() as u64);
    bytes.extend_from_slice(&projection.canonical);
    put_digest(bytes, &projection.digest);
}

pub(super) fn put_string_list(bytes: &mut Vec<u8>, values: &[String]) {
    put_u64(bytes, values.len() as u64);
    for value in values {
        put_text(bytes, value);
    }
}

pub(super) fn put_capability_flag(bytes: &mut Vec<u8>, name: &str, value: bool) {
    put_text(bytes, name);
    bytes.push(u8::from(value));
}

pub(super) fn put_capability_values(bytes: &mut Vec<u8>, name: &str, values: &[String]) {
    put_text(bytes, name);
    put_string_list(bytes, values);
}
