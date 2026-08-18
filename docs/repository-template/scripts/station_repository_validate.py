#!/usr/bin/env python3
"""Structural guardrails for a copyable Station repository.

This script deliberately does not verify cryptographic signatures.  A pinned
TUF implementation must perform that check before Pages publication.  The
guardrails here make accidental history rewrites, same-coordinate
equivocation, malformed event envelopes, private-key commits, and unsafe file
paths fail closed in pull-request CI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from typing import Any, Iterable
from urllib.parse import urlsplit


MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_ARTIFACT_BYTES = 50 * 1024 * 1024
MAX_JSON_DEPTH = 32
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
STATION_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
DIGEST_RE = re.compile(r"^(sha256|sha384|sha512|blake3):[0-9a-f]+$")
PRIVATE_CONTENT_RE = re.compile(
    rb"BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY|\"(?:private|secret)[_-]?key\"\s*:"
)
PRIVATE_PATH_RE = re.compile(r"(?:^|/)(?:\.secrets?|root[-_]?keys?|private[-_]?keys?)(?:/|$)|(?:private|secret|signing|root[-_]?key)", re.I)
ARTIFACT_PATH_RE = re.compile(
    r"^artifacts/blake3/(?P<prefix>[0-9a-f]{2})/(?P<digest>[0-9a-f]{64})\.capsule$"
)
KEY_EXTENSIONS = {
    ".asc",
    ".der",
    ".jks",
    ".jwk",
    ".key",
    ".kdb",
    ".p12",
    ".p8",
    ".pem",
    ".pfx",
    ".pk8",
}
KEY_DIRECTORY_NAMES = {
    ".secret",
    ".secrets",
    "credentials",
    "key",
    "keys",
    "private",
    "private-keys",
    "root-keys",
    "secrets",
    "signing-keys",
}
ROOT_TEXT_FILES = {
    ".gitignore",
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "OPERATIONS.md",
    "README.md",
    "SECURITY.md",
}
TRUST_ROLES = ("root", "timestamp", "snapshot", "targets")
TOOL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ROOT_FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SCAFFOLD_CONFIG = {
    "schema": "station-config-v1",
    "station_id": "REPLACE_STATION_ID",
    "pages_base_url": "https://REPLACE_OWNER.github.io/REPLACE_REPOSITORY/v1",
    "release_base_url": "https://github.com/REPLACE_OWNER/REPLACE_REPOSITORY/releases",
    "trust": {
        "root_fingerprint": "sha256:REPLACE_WITH_64_LOWERCASE_HEX",
        "root_threshold": 2,
    },
    "tool": {
        "repository": "https://github.com/REPLACE_OWNER/REPLACE_STATION_TOOL.git",
        "commit": "REPLACE_WITH_40_HEX_STATION_TOOL_COMMIT",
    },
}
SCAFFOLD_CONTENT_ROOTS = {
    "artifacts",
    "events",
    "namespaces",
    "packages",
    "records",
    "release-records",
    "releases",
}


class ValidationFailure(Exception):
    """One deterministic structural validation failure."""

    def __init__(self, code: str, path: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.path = path
        self.message = message

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


def _depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ValidationFailure("json_depth", "$", f"JSON nesting exceeds {MAX_JSON_DEPTH}")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ValidationFailure("json_key", "$", "JSON object key is not text")
            _depth(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _depth(child, depth + 1)


def _loads(path: Path, relative: str) -> Any:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ValidationFailure("read_failed", relative, str(exc)) from exc
    if len(data) > MAX_FILE_BYTES:
        raise ValidationFailure("file_too_large", relative, f"file exceeds {MAX_FILE_BYTES} bytes")
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationFailure("invalid_json", relative, str(exc)) from exc
    _depth(value)
    return value


def _git(root: Path, *args: str) -> str:
    process = subprocess.run(
        ["git", *args], cwd=root, check=False, capture_output=True, text=True
    )
    if process.returncode != 0:
        raise ValidationFailure("git_failed", "git", process.stderr.strip() or "git command failed")
    return process.stdout


def _files(root: Path) -> list[Path]:
    try:
        output = _git(root, "ls-files", "-co", "--exclude-standard", "-z")
    except ValidationFailure:
        output = "\0".join(str(path.relative_to(root)) for path in root.rglob("*"))
    paths: list[Path] = []
    for raw in output.split("\0"):
        if not raw:
            continue
        relative = Path(raw)
        if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
            raise ValidationFailure("path_traversal", raw, "repository path contains traversal")
        path = root / relative
        if path.is_symlink():
            raise ValidationFailure("symlink_rejected", raw, "repository files may not be symlinks")
        if path.is_file():
            paths.append(path)
    return sorted(paths, key=lambda path: str(path.relative_to(root)))


def _artifact_path(relative: str) -> bool:
    match = ARTIFACT_PATH_RE.fullmatch(relative)
    return bool(match and match.group("prefix") == match.group("digest")[:2])


def _approved_text_path(relative: str) -> bool:
    path = Path(relative)
    parts = path.parts
    if relative in ROOT_TEXT_FILES:
        return True
    if relative in {
        ".github/CODEOWNERS",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/pull_request_template.md",
        ".github/dependabot.yml",
        ".github/dependabot.yaml",
        "config/.gitignore",
        "config/README.md",
        "config/station.toml",
        "config/station.toml.example",
        "config/trust-root.json",
    }:
        return True
    if len(parts) == 3 and parts[:2] == (".github", "workflows"):
        return path.suffix.casefold() in {".yml", ".yaml"}
    if len(parts) == 3 and parts[:2] == (".github", "ISSUE_TEMPLATE"):
        return path.suffix.casefold() in {".md", ".yml", ".yaml"}
    if len(parts) == 2 and parts[0] == "layout":
        return path.suffix.casefold() == ".md"
    if len(parts) == 2 and parts[0] in {"scripts", "tests"}:
        return path.suffix.casefold() == ".py"
    if len(parts) == 4 and parts[0] in {"records", "releases", "release-records", "packages"}:
        return path.suffix.casefold() == ".json"
    if len(parts) == 2 and parts[0] in {"events", "namespaces"}:
        return path.suffix.casefold() == ".json"
    return False


def _source_tree_allowlist(root: Path, paths: Iterable[Path]) -> list[ValidationFailure]:
    failures: list[ValidationFailure] = []
    for path in paths:
        relative = path.relative_to(root).as_posix()
        relative_path = Path(relative)
        lowered_parts = {part.casefold() for part in relative_path.parts[:-1]}
        if relative_path.suffix.casefold() in KEY_EXTENSIONS or lowered_parts.intersection(
            KEY_DIRECTORY_NAMES
        ):
            failures.append(
                ValidationFailure(
                    "key_material_path",
                    relative,
                    "key-like extensions and directories are forbidden regardless of content",
                )
            )
            continue
        if _artifact_path(relative):
            try:
                size = path.stat().st_size
            except OSError as exc:
                failures.append(ValidationFailure("read_failed", relative, str(exc)))
                continue
            if size > MAX_ARTIFACT_BYTES:
                failures.append(
                    ValidationFailure(
                        "artifact_too_large",
                        relative,
                        f"capsule artifact exceeds {MAX_ARTIFACT_BYTES} bytes",
                    )
                )
            continue
        if not _approved_text_path(relative):
            failures.append(
                ValidationFailure(
                    "unapproved_source_path",
                    relative,
                    "source tree permits only approved text/config/workflow files and canonical capsule artifacts",
                )
            )
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            failures.append(ValidationFailure("read_failed", relative, str(exc)))
            continue
        if len(data) > MAX_FILE_BYTES:
            failures.append(
                ValidationFailure(
                    "file_too_large", relative, f"text file exceeds {MAX_FILE_BYTES} bytes"
                )
            )
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            failures.append(
                ValidationFailure(
                    "non_text_source", relative, "approved non-artifact files must be UTF-8 text"
                )
            )
            continue
        if "\x00" in text or any(ord(character) < 32 and character not in "\n\r\t" for character in text):
            failures.append(
                ValidationFailure(
                    "non_text_source",
                    relative,
                    "approved non-artifact files may not contain NUL or binary control bytes",
                )
            )
    return failures


def _private_key_scan(root: Path, paths: Iterable[Path]) -> list[ValidationFailure]:
    failures: list[ValidationFailure] = []
    for path in paths:
        relative = str(path.relative_to(root))
        if _artifact_path(path.relative_to(root).as_posix()):
            continue
        if PRIVATE_PATH_RE.search(relative):
            failures.append(ValidationFailure("private_key_path", relative, "private/root key material must remain offline"))
            continue
        try:
            sample = path.read_bytes()[:MAX_FILE_BYTES]
        except OSError as exc:
            failures.append(ValidationFailure("read_failed", relative, str(exc)))
            continue
        if PRIVATE_CONTENT_RE.search(sample):
            failures.append(ValidationFailure("private_key_content", relative, "private/signing key material is not committable"))
    return failures


def _changed_paths(root: Path, base_ref: str | None, head_ref: str | None) -> list[tuple[str, str]]:
    if not base_ref or not head_ref:
        return []
    output = _git(root, "diff", "--name-status", "--no-renames", base_ref, head_ref, "--")
    changes: list[tuple[str, str]] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        status, _, relative = line.partition("\t")
        changes.append((status[:1], relative))
    return changes


def _publication(value: Any, path: str) -> dict[str, Any]:
    if isinstance(value, dict) and isinstance(value.get("publication"), dict):
        value = value["publication"]
    if not isinstance(value, dict):
        raise ValidationFailure("publication_object", path, "publication must be an object")
    required = {"station_id", "coordinate", "version", "publication_digest"}
    missing = sorted(required - value.keys())
    if missing:
        raise ValidationFailure("publication_field", path, f"missing fields: {', '.join(missing)}")
    station_id = value["station_id"]
    if not isinstance(station_id, str) or not STATION_RE.fullmatch(station_id) or station_id in {".", ".."}:
        raise ValidationFailure("invalid_station_id", f"{path}.station_id", "invalid lower-case station id")
    coordinate = value["coordinate"]
    if not isinstance(coordinate, dict) or set(coordinate) != {"namespace", "name"}:
        raise ValidationFailure("coordinate_shape", f"{path}.coordinate", "coordinate must contain namespace and name")
    for field in ("namespace", "name"):
        item = coordinate[field]
        if not isinstance(item, str) or not NAME_RE.fullmatch(item):
            raise ValidationFailure("invalid_name", f"{path}.coordinate.{field}", "invalid lower-case name")
    version = value["version"]
    if not isinstance(version, str) or "+" in version or not SEMVER_RE.fullmatch(version):
        raise ValidationFailure("invalid_version", f"{path}.version", "invalid canonical SemVer")
    digest = value["publication_digest"]
    if not isinstance(digest, str) or not digest.startswith("blake3:") or not DIGEST_RE.fullmatch(digest) or len(digest.split(":", 1)[1]) != 64:
        raise ValidationFailure("invalid_digest", f"{path}.publication_digest", "publication digest must be tagged blake3")
    return value


def _publication_key(value: Any, path: str) -> None:
    if not isinstance(value, dict) or set(value) != {"station_id", "coordinate", "version"}:
        raise ValidationFailure("event_publication_key", path, "event publication key must contain station_id, coordinate, and version")
    station_id = value["station_id"]
    if not isinstance(station_id, str) or not STATION_RE.fullmatch(station_id) or station_id in {".", ".."}:
        raise ValidationFailure("invalid_station_id", f"{path}.station_id", "invalid lower-case station id")
    coordinate = value["coordinate"]
    if not isinstance(coordinate, dict) or set(coordinate) != {"namespace", "name"}:
        raise ValidationFailure("coordinate_shape", f"{path}.coordinate", "coordinate must contain namespace and name")
    for field in ("namespace", "name"):
        if not isinstance(coordinate[field], str) or not NAME_RE.fullmatch(coordinate[field]):
            raise ValidationFailure("invalid_name", f"{path}.coordinate.{field}", "invalid lower-case name")
    if not isinstance(value["version"], str) or not SEMVER_RE.fullmatch(value["version"]) or "+" in value["version"]:
        raise ValidationFailure("invalid_version", f"{path}.version", "invalid canonical SemVer")


def _records(root: Path, paths: Iterable[Path]) -> list[ValidationFailure]:
    failures: list[ValidationFailure] = []
    occupied: dict[tuple[str, str, str, str], str] = {}
    for path in paths:
        relative = str(path.relative_to(root))
        if not relative.startswith("records/") or path.suffix != ".json":
            continue
        try:
            value = _loads(path, relative)
            publication = _publication(value, relative)
        except ValidationFailure as failure:
            failures.append(failure)
            continue
        coordinate = publication["coordinate"]
        key = (publication["station_id"], coordinate["namespace"], coordinate["name"], publication["version"])
        digest = publication["publication_digest"]
        previous = occupied.get(key)
        if previous is not None and previous != digest:
            failures.append(ValidationFailure("equivocation", relative, "same station coordinate has conflicting publication digests"))
        occupied[key] = digest
    return failures


def _events(root: Path, paths: Iterable[Path]) -> list[ValidationFailure]:
    failures: list[ValidationFailure] = []
    prior_by_station: dict[str, str | None] = {}
    next_sequence: dict[str, int] = {}
    for path in paths:
        relative = str(path.relative_to(root))
        if not relative.startswith("events/") or path.suffix != ".json":
            continue
        try:
            value = _loads(path, relative)
        except ValidationFailure as failure:
            failures.append(failure)
            continue
        envelopes = value if isinstance(value, list) else [value]
        for offset, envelope in enumerate(envelopes):
            path_name = f"{relative}[{offset}]" if isinstance(value, list) else relative
            if not isinstance(envelope, dict):
                failures.append(ValidationFailure("event_wire", path_name, "event envelope must be an object"))
                continue
            required = {"schema", "station", "sequence", "recorded_at", "actor", "authorization", "prior_event_digest", "body", "event_digest"}
            if not required.issubset(envelope):
                failures.append(ValidationFailure("event_field", path_name, "event envelope is missing required fields"))
                continue
            if envelope["schema"] != "station-event-v1":
                failures.append(ValidationFailure("event_schema", f"{path_name}.schema", "must be station-event-v1"))
            station = envelope["station"]
            station_id = station.get("station_id") if isinstance(station, dict) else None
            if not isinstance(station_id, str) or not STATION_RE.fullmatch(station_id):
                failures.append(ValidationFailure("event_station", f"{path_name}.station.station_id", "invalid event station id"))
                continue
            sequence = envelope["sequence"]
            expected = next_sequence.get(station_id, 1)
            if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence != expected:
                failures.append(ValidationFailure("event_sequence", f"{path_name}.sequence", f"expected contiguous sequence {expected}"))
            next_sequence[station_id] = (sequence + 1) if isinstance(sequence, int) and not isinstance(sequence, bool) else expected
            prior = envelope["prior_event_digest"]
            expected_prior = prior_by_station.get(station_id)
            if (sequence == 1 and prior is not None) or (sequence != 1 and prior != expected_prior):
                failures.append(ValidationFailure("event_chain", f"{path_name}.prior_event_digest", "event chain does not match prior envelope"))
            event_digest = envelope["event_digest"]
            if not isinstance(event_digest, str) or not DIGEST_RE.fullmatch(event_digest) or not event_digest.startswith("blake3:") or len(event_digest.split(":", 1)[1]) != 64:
                failures.append(ValidationFailure("event_digest", f"{path_name}.event_digest", "invalid event digest"))
            prior_by_station[station_id] = event_digest if isinstance(event_digest, str) else expected_prior
            authorization = envelope["authorization"]
            if not isinstance(authorization, dict) or authorization.get("actor") != envelope.get("actor"):
                failures.append(ValidationFailure("event_actor", f"{path_name}.authorization.actor", "authorization actor must match envelope actor"))
            body = envelope["body"]
            if not isinstance(body, dict) or len(body) != 1 or not ("Publication" in body or "NamespaceTransfer" in body):
                failures.append(ValidationFailure("event_body", f"{path_name}.body", "body must be Publication or NamespaceTransfer"))
            elif "Publication" in body:
                publication_body = body["Publication"]
                if isinstance(publication_body, dict) and len(publication_body) == 1:
                    payload = next(iter(publication_body.values()))
                    if isinstance(payload, dict):
                        if payload.get("actor") != envelope.get("actor"):
                            failures.append(ValidationFailure("event_actor", f"{path_name}.body", "body actor must match envelope actor"))
                        try:
                            _publication_key(payload.get("publication"), f"{path_name}.body.Publication")
                        except ValidationFailure as failure:
                            failures.append(failure)
                else:
                    failures.append(ValidationFailure("event_body", f"{path_name}.body.Publication", "publication body must be an externally tagged event"))
    return failures


def _namespaces(root: Path, paths: Iterable[Path]) -> list[ValidationFailure]:
    failures: list[ValidationFailure] = []
    for path in paths:
        relative = str(path.relative_to(root))
        if not relative.startswith("namespaces/") or path.suffix != ".json":
            continue
        try:
            value = _loads(path, relative)
        except ValidationFailure as failure:
            failures.append(failure)
            continue
        claims = value if isinstance(value, list) else [value]
        for position, claim in enumerate(claims):
            claim_path = f"{relative}[{position}]" if isinstance(value, list) else relative
            if not isinstance(claim, dict) or not isinstance(claim.get("namespace"), str) or not NAME_RE.fullmatch(claim["namespace"]):
                failures.append(ValidationFailure("invalid_namespace_claim", claim_path, "namespace claim must use a canonical lower-case namespace"))
            if isinstance(claim, dict) and "reserved_authority" in claim and claim["reserved_authority"] is not None:
                authority = claim["reserved_authority"]
                if not isinstance(authority, str) or not STATION_RE.fullmatch(authority):
                    failures.append(ValidationFailure("invalid_namespace_authority", f"{claim_path}.reserved_authority", "reserved authority must be a lower-case station id"))
    return failures


def _https_url(value: Any, field: str, *, pages: bool = False) -> str:
    if not isinstance(value, str) or not value or "REPLACE_" in value:
        raise ValidationFailure("config_value", field, "must be a fully substituted HTTPS URL")
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationFailure("config_url", field, str(exc)) from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        or parsed.query
        or parsed.fragment
        or "%" in value
        or "\\" in value
        or any(part in {".", ".."} for part in parsed.path.split("/"))
    ):
        raise ValidationFailure(
            "config_url", field, "must be canonical HTTPS without credentials, port, query, fragment, escapes, or traversal"
        )
    if pages and not parsed.path.endswith("/v1"):
        raise ValidationFailure("config_url", field, "Pages base must end exactly in /v1")
    return value


def _scaffold(root: Path, paths: Iterable[Path]) -> list[ValidationFailure]:
    """Validate an explicitly inactive repository without weakening activation."""
    failures: list[ValidationFailure] = []
    for relative in ("config/station.toml", "config/trust-root.json"):
        if (root / relative).exists():
            failures.append(
                ValidationFailure(
                    "scaffold_activation_material",
                    relative,
                    "inactive scaffold may not contain activated configuration or trust material",
                )
            )
    for path in paths:
        relative = path.relative_to(root).as_posix()
        if relative.split("/", 1)[0] in SCAFFOLD_CONTENT_ROOTS:
            failures.append(
                ValidationFailure(
                    "scaffold_content",
                    relative,
                    "inactive scaffold content roots must remain empty",
                )
            )
    example_path = root / "config" / "station.toml.example"
    if not example_path.is_file():
        failures.append(
            ValidationFailure(
                "scaffold_placeholder_missing",
                "config/station.toml.example",
                "inactive scaffold requires the fail-closed example configuration",
            )
        )
        return failures
    try:
        data = example_path.read_bytes()
        if len(data) > MAX_FILE_BYTES:
            raise ValidationFailure(
                "file_too_large",
                "config/station.toml.example",
                "scaffold configuration exceeds size limit",
            )
        example = tomllib.loads(data.decode("utf-8"))
    except ValidationFailure as failure:
        failures.append(failure)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        failures.append(
            ValidationFailure(
                "scaffold_placeholder_invalid",
                "config/station.toml.example",
                str(exc),
            )
        )
    else:
        if example != SCAFFOLD_CONFIG:
            failures.append(
                ValidationFailure(
                    "scaffold_placeholder_changed",
                    "config/station.toml.example",
                    "inactive scaffold must retain every exact REPLACE_* activation placeholder",
                )
            )
    return failures


def _config(
    root: Path,
    expected_station_id: str | None,
    expected_pages_base_url: str | None,
    expected_tool_repository: str | None,
    expected_tool_sha: str | None,
    expected_root_fingerprint: str | None,
) -> list[ValidationFailure]:
    failures: list[ValidationFailure] = []
    path = root / "config" / "station.toml"
    expected = {
        "station_id": expected_station_id,
        "pages_base_url": expected_pages_base_url,
        "tool.repository": expected_tool_repository,
        "tool.commit": expected_tool_sha,
        "trust.root_fingerprint": expected_root_fingerprint,
    }
    if not path.is_file():
        if any(value is not None for value in expected.values()):
            failures.append(
                ValidationFailure(
                    "config_missing", "config/station.toml", "activated workflow requires exact Station configuration"
                )
            )
        return failures
    try:
        data = path.read_bytes()
        if len(data) > MAX_FILE_BYTES:
            raise ValidationFailure("file_too_large", "config/station.toml", "configuration exceeds size limit")
        config = tomllib.loads(data.decode("utf-8"))
    except ValidationFailure as failure:
        return [failure]
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return [ValidationFailure("config_parse", "config/station.toml", str(exc))]
    if not isinstance(config, dict) or set(config) != {
        "schema",
        "station_id",
        "pages_base_url",
        "release_base_url",
        "trust",
        "tool",
    }:
        return [
            ValidationFailure(
                "config_schema", "config/station.toml", "configuration has missing or unknown top-level keys"
            )
        ]
    trust = config.get("trust")
    tool = config.get("tool")
    if not isinstance(trust, dict) or set(trust) != {"root_fingerprint", "root_threshold"}:
        failures.append(ValidationFailure("config_schema", "config/station.toml.trust", "trust must contain exactly root_fingerprint and root_threshold"))
        trust = {}
    if not isinstance(tool, dict) or set(tool) != {"repository", "commit"}:
        failures.append(ValidationFailure("config_schema", "config/station.toml.tool", "tool must contain exactly repository and commit"))
        tool = {}
    if config.get("schema") != "station-config-v1":
        failures.append(ValidationFailure("config_schema", "config/station.toml.schema", "must be station-config-v1"))
    station_id = config.get("station_id")
    if not isinstance(station_id, str) or not STATION_RE.fullmatch(station_id) or station_id in {".", ".."} or "REPLACE_" in station_id:
        failures.append(ValidationFailure("config_value", "config/station.toml.station_id", "invalid or unsubstituted Station ID"))
    for field, value, pages in (
        ("config/station.toml.pages_base_url", config.get("pages_base_url"), True),
        ("config/station.toml.release_base_url", config.get("release_base_url"), False),
        ("config/station.toml.tool.repository", tool.get("repository"), False),
    ):
        try:
            _https_url(value, field, pages=pages)
        except ValidationFailure as failure:
            failures.append(failure)
    tool_sha = tool.get("commit")
    if not isinstance(tool_sha, str) or not TOOL_SHA_RE.fullmatch(tool_sha):
        failures.append(ValidationFailure("config_value", "config/station.toml.tool.commit", "tool commit must be 40 lower-case hexadecimal characters"))
    fingerprint = trust.get("root_fingerprint")
    if not isinstance(fingerprint, str) or not ROOT_FINGERPRINT_RE.fullmatch(fingerprint):
        failures.append(ValidationFailure("config_value", "config/station.toml.trust.root_fingerprint", "root fingerprint must be tagged SHA-256"))
    threshold = trust.get("root_threshold")
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
        failures.append(ValidationFailure("config_value", "config/station.toml.trust.root_threshold", "root threshold must be a positive integer"))
    root_path = root / "config" / "trust-root.json"
    if not root_path.is_file():
        failures.append(
            ValidationFailure(
                "trust_root_missing",
                "config/trust-root.json",
                "activated configuration requires the public signed trust root",
            )
        )
    else:
        try:
            root_bytes = root_path.read_bytes()
        except OSError as exc:
            failures.append(ValidationFailure("read_failed", "config/trust-root.json", str(exc)))
        else:
            actual = f"sha256:{hashlib.sha256(root_bytes).hexdigest()}"
            if (
                isinstance(fingerprint, str)
                and ROOT_FINGERPRINT_RE.fullmatch(fingerprint)
                and actual != fingerprint
            ):
                failures.append(
                    ValidationFailure(
                        "root_fingerprint_mismatch",
                        "config/trust-root.json",
                        f"exact root bytes hash to {actual}, expected {fingerprint}",
                    )
                )
            try:
                root_value = json.loads(root_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                failures.append(
                    ValidationFailure(
                        "trust_root_invalid",
                        "config/trust-root.json",
                        f"public signed TUF root is not valid UTF-8 JSON: {exc}",
                    )
                )
            else:
                signed = root_value.get("signed") if isinstance(root_value, dict) else None
                roles = signed.get("roles") if isinstance(signed, dict) else None
                root_role = roles.get("root") if isinstance(roles, dict) else None
                signed_threshold = (
                    root_role.get("threshold") if isinstance(root_role, dict) else None
                )
                if (
                    not isinstance(signed, dict)
                    or signed.get("_type") != "root"
                    or not isinstance(signed_threshold, int)
                    or isinstance(signed_threshold, bool)
                    or signed_threshold < 1
                ):
                    failures.append(
                        ValidationFailure(
                            "trust_root_invalid",
                            "config/trust-root.json",
                            "signed TUF root must contain a positive root role threshold",
                        )
                    )
                elif (
                    isinstance(threshold, int)
                    and not isinstance(threshold, bool)
                    and threshold != signed_threshold
                ):
                    failures.append(
                        ValidationFailure(
                            "root_threshold_mismatch",
                            "config/station.toml.trust.root_threshold",
                            f"configuration threshold {threshold} does not match signed root threshold {signed_threshold}",
                        )
                    )
    observed = {
        "station_id": station_id,
        "pages_base_url": config.get("pages_base_url"),
        "tool.repository": tool.get("repository"),
        "tool.commit": tool_sha,
        "trust.root_fingerprint": fingerprint,
    }
    for field, expected_value in expected.items():
        if expected_value is not None and observed.get(field) != expected_value:
            failures.append(ValidationFailure("workflow_config_mismatch", f"config/station.toml.{field}", f"workflow expects {expected_value!r}, configuration contains {observed.get(field)!r}"))
    return failures


def _signed_metadata(root: Path, metadata_dir: Path) -> list[ValidationFailure]:
    failures: list[ValidationFailure] = []
    for role in TRUST_ROLES:
        candidates = [metadata_dir / f"{role}.json"]
        if role in {"snapshot", "targets"}:
            candidates.extend(sorted(metadata_dir.glob(f"{role}.*.json")))
        path = next((candidate for candidate in candidates if candidate.is_file()), candidates[0])
        relative = str(path.relative_to(root)) if path.is_absolute() and path.is_relative_to(root) else str(path)
        if not path.is_file():
            failures.append(ValidationFailure("trust_role_missing", relative, f"{role}.json or versioned {role}.<version>.json is required"))
            continue
        try:
            value = _loads(path, relative)
        except ValidationFailure as failure:
            failures.append(failure)
            continue
        if not isinstance(value, dict) or not isinstance(value.get("signed"), dict) or not isinstance(value.get("signatures"), list) or not value["signatures"]:
            failures.append(ValidationFailure("unsigned_trust_role", relative, "role must contain signed metadata and at least one signature"))
    return failures


def validate(root: Path, base_ref: str | None, head_ref: str | None, require_signed: bool, protected_main: bool, metadata_dir: Path, expected_station_id: str | None = None, expected_pages_base_url: str | None = None, expected_tool_repository: str | None = None, expected_tool_sha: str | None = None, expected_root_fingerprint: str | None = None, scaffold: bool = False) -> list[ValidationFailure]:
    failures: list[ValidationFailure] = []
    paths = _files(root)
    failures.extend(_source_tree_allowlist(root, paths))
    failures.extend(_private_key_scan(root, paths))
    for status, relative in _changed_paths(root, base_ref, head_ref):
        if relative.startswith(
            ("records/", "releases/", "release-records/", "packages/", "events/", "namespaces/", "artifacts/")
        ) and status in {"M", "D"}:
            failures.append(ValidationFailure("append_only_violation", relative, "published records/events/namespaces/artifacts may only be added"))
        if relative.startswith("metadata/") and status in {"A", "M", "D"} and not protected_main:
            failures.append(ValidationFailure("metadata_generated_only", relative, "trust-role metadata is generated on protected main"))
    failures.extend(_records(root, paths))
    failures.extend(_events(root, paths))
    failures.extend(_namespaces(root, paths))
    expected = (
        expected_station_id,
        expected_pages_base_url,
        expected_tool_repository,
        expected_tool_sha,
        expected_root_fingerprint,
    )
    if scaffold and (any(value is not None for value in expected) or require_signed or protected_main):
        failures.append(
            ValidationFailure(
                "validation_mode_conflict",
                "--scaffold",
                "scaffold mode cannot accept activation expectations or signed-metadata modes",
            )
        )
    elif scaffold:
        failures.extend(_scaffold(root, paths))
    else:
        failures.extend(_config(root, *expected))
    if require_signed or protected_main:
        failures.extend(_signed_metadata(root, metadata_dir))
    return sorted(failures, key=lambda failure: (failure.path, failure.code, failure.message))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--base-ref")
    parser.add_argument("--head-ref")
    parser.add_argument("--metadata-dir", type=Path, default=Path("metadata"))
    parser.add_argument("--require-signed-metadata", action="store_true")
    parser.add_argument("--protected-main", action="store_true")
    parser.add_argument("--expected-station-id")
    parser.add_argument("--expected-pages-base-url")
    parser.add_argument("--expected-tool-repository")
    parser.add_argument("--expected-tool-sha")
    parser.add_argument("--expected-root-fingerprint")
    parser.add_argument(
        "--scaffold",
        action="store_true",
        help="require an explicitly inactive, empty, placeholder-preserving scaffold",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable result")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    metadata_dir = args.metadata_dir if args.metadata_dir.is_absolute() else root / args.metadata_dir
    try:
        failures = validate(
            root,
            args.base_ref,
            args.head_ref,
            args.require_signed_metadata,
            args.protected_main,
            metadata_dir,
            args.expected_station_id,
            args.expected_pages_base_url,
            args.expected_tool_repository,
            args.expected_tool_sha,
            args.expected_root_fingerprint,
            args.scaffold,
        )
    except ValidationFailure as failure:
        failures = [failure]
    result = {"ok": not failures, "errors": [failure.as_dict() for failure in failures]}
    if args.json:
        json.dump(result, sys.stdout, sort_keys=True, separators=(",", ":"))
        sys.stdout.write("\n")
    else:
        for failure in failures:
            print(f"{failure.code}: {failure.path}: {failure.message}", file=sys.stderr)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
