#!/usr/bin/env python3
"""Lint the copyable repository template without third-party dependencies."""

from __future__ import annotations

import re
from pathlib import Path
import sys


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*uses:\s*([^\s#]+)@([^\s#]+)")
EXPECTED_CONFIG_ARGUMENTS = (
    "--expected-station-id",
    "--expected-pages-base-url",
    "--expected-tool-repository",
    "--expected-tool-sha",
    "--expected-root-fingerprint",
)


def fail(message: str) -> None:
    raise SystemExit(f"template lint: {message}")


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    for ignore in (root / ".gitignore", root / "config" / ".gitignore"):
        if "*.der" not in ignore.read_text(encoding="utf-8").splitlines():
            fail(f"{ignore.relative_to(root)} must ignore raw DER key files")
    workflows = sorted((root / ".github" / "workflows").glob("*.yml"))
    if not workflows:
        fail("no workflow templates found")
    blocked_rotation = root / ".github" / "workflows" / "rotate-timestamp.yml"
    if blocked_rotation.exists():
        fail("rotate-timestamp.yml is blocked until a reviewed timestamp-only API exists")
    for workflow in workflows:
        text = workflow.read_text(encoding="utf-8")
        if "permissions:" not in text:
            fail(f"{workflow.name} must declare explicit permissions")
        if "gh api" in text or "api.github.com" in text or "github.rest" in text:
            fail(f"{workflow.name} must not use GitHub API for anonymous client data")
        if "STATION_TOOL_SHA" not in text:
            fail(f"{workflow.name} must pin the external station tool by commit SHA")
        for stale in ("bin/station-tool", "validate-pr", "tuf verify", "tuf rotate-timestamp"):
            if stale in text:
                fail(f"{workflow.name} invokes unavailable command or path: {stale}")
        for line in text.splitlines():
            match = USES_RE.match(line)
            if not match:
                continue
            ref = match.group(2)
            if not SHA_RE.fullmatch(ref):
                fail(f"{workflow.name} has an unpinned action: {match.group(1)}@{ref}")
    pages = (root / ".github" / "workflows" / "publish-pages.yml").read_text(encoding="utf-8")
    if "needs: sign-pages" not in pages or "environment:" not in pages:
        fail("publish-pages.yml must deploy only after sign-pages verification with an Environment")
    if "upload-pages-artifact" not in pages or "deploy-pages" not in pages:
        fail("publish-pages.yml must use the Pages artifact/deploy actions")
    if "cargo build --locked --release" not in pages or "target/release/astrid-station-tool" not in pages:
        fail("publish-pages.yml must build and invoke the pinned astrid-station-tool binary")
    for command in ("generate", "acquire-previous", "sign-pages"):
        if command not in pages:
            fail(f"publish-pages.yml must invoke astrid-station-tool {command}")
    for argument in (
        "--input",
        "--output",
        "--event-authorization curator-review",
        "--targets-key",
        "--snapshot-key",
        "--timestamp-key",
        "--targets-version",
        "--snapshot-version",
        "--timestamp-version",
        "--targets-expires",
        "--snapshot-expires",
        "--timestamp-expires",
    ):
        if argument not in pages:
            fail(f"publish-pages.yml is missing sign-pages argument {argument}")
    for required in (
        "actions: read",
        "deployments: read",
        "--base-url",
        "--bootstrap-not-deployed",
        "--previous",
        "GITHUB_API_URL",
        'test "${TARGETS_VERSION}" = "1"',
        'test "${SNAPSHOT_VERSION}" = "1"',
        'test "${TIMESTAMP_VERSION}" = "1"',
    ):
        if required not in pages:
            fail(f"publish-pages.yml is missing monotonic-bootstrap guard: {required}")
    pr = (root / ".github" / "workflows" / "validate-station-pr.yml").read_text(encoding="utf-8")
    if "cargo build --locked --release" not in pr or "target/release/astrid-station-tool" not in pr:
        fail("validate-station-pr.yml must build and invoke the pinned astrid-station-tool binary")
    if (
        " validate \\\n" not in pr
        or "--base" not in pr
        or "--candidate" not in pr
        or "--event-authorization curator-review" not in pr
    ):
        fail("validate-station-pr.yml must invoke validate --base PATH --candidate PATH with curator-review authorization")
    for workflow_name, workflow_text in (
        ("publish-pages.yml", pages),
        ("validate-station-pr.yml", pr),
    ):
        for argument in EXPECTED_CONFIG_ARGUMENTS:
            if argument not in workflow_text:
                fail(
                    f"{workflow_name} must bind activated station.toml with {argument}"
                )
    validator = root / "scripts" / "station_repository_validate.py"
    if not validator.is_file():
        fail("station_repository_validate.py is missing")
    print(f"ok: {len(workflows)} workflow templates, validator present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
