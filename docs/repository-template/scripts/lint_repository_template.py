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
        if workflow.name != "dco.yml" and "STATION_TOOL_SHA" not in text:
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
    if "pull_request" in pages or "pull_request_target" in pages:
        fail("publish-pages.yml must run only on protected push or manual dispatch")
    if "${{ vars." in pages:
        fail("publish-pages.yml identity and tool pins must be immutable reviewed values")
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
    if "${{ vars." in pr:
        fail("validate-station-pr.yml identity and tool pins must be immutable base values")
    if "cargo build --locked --release" not in pr or "target/release/astrid-station-tool" not in pr:
        fail("validate-station-pr.yml must build and invoke the pinned astrid-station-tool binary")
    if (
        " validate \\\n" not in pr
        or "--base" not in pr
        or "--candidate" not in pr
        or "--event-authorization curator-review" not in pr
    ):
        fail("validate-station-pr.yml must invoke validate --base PATH --candidate PATH with curator-review authorization")
    dco = (root / ".github" / "workflows" / "dco.yml").read_text(encoding="utf-8")
    for workflow_name, workflow_text in (
        ("validate-station-pr.yml", pr),
        ("dco.yml", dco),
    ):
        for required in (
            "pull_request_target:",
            "contents: read",
            "persist-credentials: false",
            "ref: ${{ github.event.pull_request.base.sha }}",
            "+refs/pull/${PR_NUMBER}/head:refs/station-pr/head",
        ):
            if required not in workflow_text:
                fail(f"{workflow_name} lacks base-owned PR guard: {required}")
        if "ref: ${{ github.event.pull_request.head.sha }}" in workflow_text:
            fail(f"{workflow_name} must never check out candidate code")
    for protected in (
        "'.github/workflows/**'",
        "'.github/CODEOWNERS'",
        "'.github/pull_request_template.md'",
        "'CONTRIBUTING.md'",
        "'SECURITY.md'",
        "'scripts/check_dco.py'",
        "'scripts/lint_repository_template.py'",
        "'scripts/station_repository_validate.py'",
    ):
        if protected not in pr:
            fail(f"validate-station-pr.yml does not protect {protected}")
    for scaffold_guard in (
        "STATION_ACTIVATED: false",
        "if: env.STATION_ACTIVATED == 'true'",
        'case "${STATION_ACTIVATED}" in',
        '--root "${base_dir}" --scaffold --json',
        '--root "${head_dir}" --scaffold --json',
        'test "${STATION_ID}" = "REPLACE_STATION_ID"',
        'git diff --check "${BASE_SHA}" "${HEAD_SHA}" --',
    ):
        if scaffold_guard not in pr:
            fail(f"validate-station-pr.yml lacks inactive-scaffold guard: {scaffold_guard}")
    if pr.count("if: env.STATION_ACTIVATED == 'true'") != 2:
        fail("validate-station-pr.yml must skip both Rust and station-tool setup while inactive")
    for required_presence in (
        'test -f "${head_dir}/config/station.toml"',
        'test -f "${head_dir}/config/trust-root.json"',
    ):
        if required_presence not in pr:
            fail(f"validate-station-pr.yml does not require activation: {required_presence}")
    for required_presence in (
        "test -f config/station.toml",
        "test -f config/trust-root.json",
    ):
        if required_presence not in pages:
            fail(f"publish-pages.yml does not require activation: {required_presence}")
    if 'python3 "${GITHUB_WORKSPACE}/scripts/station_repository_validate.py"' not in pr:
        fail("validate-station-pr.yml must execute the validator from immutable base")
    if "python3 scripts/check_dco.py" not in dco:
        fail("dco.yml must execute the base-owned DCO policy")
    if "pull_request:" in dco.replace("pull_request_target:", ""):
        fail("dco.yml must not execute candidate policy through pull_request")
    for workflow_name, workflow_text, expected_count in (
        ("publish-pages.yml", pages, 2),
        ("validate-station-pr.yml", pr, 1),
    ):
        toolchain_action = (
            "dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8"
        )
        if workflow_text.count(toolchain_action) != expected_count:
            fail(f"{workflow_name} must install Rust before every station-tool build")
        if workflow_text.count("toolchain: 1.88.0") != expected_count:
            fail(f"{workflow_name} must pin the truthful Rust 1.88.0 toolchain")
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
