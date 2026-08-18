#!/usr/bin/env python3
"""Enforce human sign-off and explicit AI/tool disclosure for a commit range."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys


TRAILER = re.compile(
    r"^(?P<name>[A-Za-z][A-Za-z .'-]{1,127}) <(?P<email>[^<>\s]+@[^<>\s]+)>$"
)
ZERO_SHA = "0" * 40
DISCLOSURE_TOOL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+/-]{1,79}$")
PLACEHOLDERS = {
    "ai",
    "assistant",
    "automation",
    "generated",
    "n/a",
    "na",
    "placeholder",
    "tbd",
    "todo",
    "tool",
    "unknown",
}
CONTRIBUTION_WORDS = {
    "changed",
    "drafted",
    "generated",
    "implemented",
    "modified",
    "refactored",
    "updated",
    "wrote",
}
REVIEW_WORDS = {"audited", "checked", "reviewed", "tested", "validated", "verified"}


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True, stderr=subprocess.STDOUT)


def is_bot_identity(name: str, email: str) -> bool:
    identity = f"{name} {email}".casefold()
    return any(
        marker in identity
        for marker in ("[bot]", "github-actions", "dependabot", "renovate[bot]")
    )


def validate_disclosure(value: str) -> str | None:
    if value == "none":
        return None
    if value.casefold() == "none":
        return "AI-Disclosure `none` must be exactly lowercase"
    if value.count(" | ") != 1:
        return "AI-Disclosure must be `none` or `Tool | material contribution and review detail`"
    tool, detail = (part.strip() for part in value.split(" | ", 1))
    if not DISCLOSURE_TOOL.fullmatch(tool) or tool.casefold() in PLACEHOLDERS:
        return "AI-Disclosure tool name is missing, vague, or a placeholder"
    words = re.findall(r"[A-Za-z][A-Za-z0-9_-]*", detail.casefold())
    if len(detail) < 24 or len(words) < 5 or detail.casefold() in PLACEHOLDERS:
        return "AI-Disclosure contribution detail is too vague or is a placeholder"
    if not CONTRIBUTION_WORDS.intersection(words):
        return "AI-Disclosure must describe the tool's material contribution"
    if not REVIEW_WORDS.intersection(words):
        return "AI-Disclosure must describe human review, verification, or testing"
    return None


def check_commit(commit: str) -> list[str]:
    message = git("show", "-s", "--format=%B", commit)
    author_email = git("show", "-s", "--format=%ae", commit).strip().casefold()
    lines = [line.strip() for line in message.splitlines()]
    signoffs = [
        line[len("Signed-off-by:") :].strip()
        for line in lines
        if line.startswith("Signed-off-by:")
    ]
    if not signoffs:
        return [f"{commit}: missing Signed-off-by trailer"]
    errors: list[str] = []
    if len({value.casefold() for value in signoffs}) != len(signoffs):
        errors.append(f"{commit}: duplicate Signed-off-by trailer")
    parsed = [match for value in signoffs if (match := TRAILER.fullmatch(value))]
    if len(parsed) != len(signoffs):
        errors.append(f"{commit}: every Signed-off-by must contain a valid full name and email")
    human = [
        match
        for match in parsed
        if not is_bot_identity(match.group("name"), match.group("email"))
    ]
    if not human:
        errors.append(f"{commit}: Signed-off-by must contain a human name and email")
    elif not any(match.group("email").casefold() == author_email for match in human):
        errors.append(f"{commit}: a human Signed-off-by email must match the commit author email")
    disclosures = [
        line[len("AI-Disclosure:") :].strip()
        for line in lines
        if line.startswith("AI-Disclosure:")
    ]
    if len(disclosures) != 1 or not disclosures[0]:
        errors.append(f"{commit}: exactly one non-empty AI-Disclosure trailer is required")
    else:
        disclosure_error = validate_disclosure(disclosures[0])
        if disclosure_error:
            errors.append(f"{commit}: {disclosure_error}")
    return errors


def commits_in_range(base: str, head: str) -> list[str]:
    """Return non-merge commits, including bootstrap pushes with a zero base."""
    revision = head if base == ZERO_SHA else f"{base}..{head}"
    return git("rev-list", "--no-merges", revision).splitlines()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args()
    commits = commits_in_range(args.base, args.head)
    errors = [error for commit in commits for error in check_commit(commit)]
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"DCO and AI disclosure checks passed for {len(commits)} commit(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
