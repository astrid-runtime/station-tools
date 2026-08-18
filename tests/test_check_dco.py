from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("check_dco", ROOT / "scripts" / "check_dco.py")
assert SPEC is not None and SPEC.loader is not None
CHECK_DCO = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK_DCO)


class DcoPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.repo = Path(self.temporary.name)
        self.git_cmd("git", "init", "-q", "-b", "main")
        self.git_cmd("git", "config", "user.name", "Human Author")
        self.git_cmd("git", "config", "user.email", "human@example.com")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def git_cmd(self, *args: str, input_text: str | None = None) -> str:
        return subprocess.check_output(args, cwd=self.repo, text=True, input=input_text).strip()

    def commit(self, message: str) -> str:
        marker = self.repo / "marker"
        marker.write_text(message, encoding="utf-8")
        self.git_cmd("git", "add", "marker")
        self.git_cmd("git", "commit", "-q", "-m", message)
        return self.git_cmd("git", "rev-parse", "HEAD")

    def in_repo(self, function, *args):
        previous = Path.cwd()
        os.chdir(self.repo)
        try:
            return function(*args)
        finally:
            os.chdir(previous)

    def test_valid_commit_and_zero_base_bootstrap_range(self) -> None:
        commit = self.commit(
            "valid\n\nSigned-off-by: Human Author <human@example.com>\nAI-Disclosure: none"
        )

    def test_meaningful_tool_disclosure_is_accepted(self) -> None:
        commit = self.commit(
            "valid\n\nSigned-off-by: Human Author <human@example.com>\n"
            "AI-Disclosure: Codex | implemented artifact validation; human reviewed and tested the security invariants"
        )
        self.assertEqual(self.in_repo(CHECK_DCO.check_commit, commit), [])
        self.assertEqual(self.in_repo(CHECK_DCO.check_commit, commit), [])
        self.assertEqual(
            self.in_repo(CHECK_DCO.commits_in_range, CHECK_DCO.ZERO_SHA, commit),
            [commit],
        )

    def test_mismatched_signoff_and_missing_disclosure_are_rejected(self) -> None:
        commit = self.commit("invalid\n\nSigned-off-by: Another Human <other@example.com>")
        errors = self.in_repo(CHECK_DCO.check_commit, commit)
        self.assertTrue(any("match the commit author" in error for error in errors))
        self.assertTrue(any("AI-Disclosure" in error for error in errors))

    def test_bot_only_signoff_is_rejected(self) -> None:
        commit = self.commit(
            "invalid\n\nSigned-off-by: github-actions[bot] <human@example.com>\nAI-Disclosure: automation"
        )
        errors = self.in_repo(CHECK_DCO.check_commit, commit)
        self.assertTrue(any("human name" in error for error in errors))
        self.assertTrue(any("must be `none` or" in error for error in errors))

    def test_vague_placeholder_and_missing_review_disclosures_are_rejected(self) -> None:
        for disclosure in (
            "TODO | implemented changes that were reviewed and tested",
            "Codex | generated code",
            "Codex | implemented repository validation and updated documentation",
            "Codex | human reviewed and verified repository security invariants",
            "None",
        ):
            with self.subTest(disclosure=disclosure):
                commit = self.commit(
                    "invalid\n\nSigned-off-by: Human Author <human@example.com>\n"
                    f"AI-Disclosure: {disclosure}"
                )
                self.assertTrue(self.in_repo(CHECK_DCO.check_commit, commit))

    def test_duplicate_or_malformed_trailers_are_rejected(self) -> None:
        duplicate_signoff = self.commit(
            "invalid\n\nSigned-off-by: Human Author <human@example.com>\n"
            "Signed-off-by: Human Author <human@example.com>\nAI-Disclosure: none"
        )
        self.assertTrue(
            any(
                "duplicate Signed-off-by" in error
                for error in self.in_repo(CHECK_DCO.check_commit, duplicate_signoff)
            )
        )
        duplicate_disclosure = self.commit(
            "invalid\n\nSigned-off-by: Human Author <human@example.com>\n"
            "AI-Disclosure: none\nAI-Disclosure: none"
        )
        self.assertTrue(
            any(
                "exactly one" in error
                for error in self.in_repo(CHECK_DCO.check_commit, duplicate_disclosure)
            )
        )
        malformed_signoff = self.commit(
            "invalid\n\nSigned-off-by: Human Author human@example.com\nAI-Disclosure: none"
        )
        self.assertTrue(
            any(
                "valid full name" in error
                for error in self.in_repo(CHECK_DCO.check_commit, malformed_signoff)
            )
        )


if __name__ == "__main__":
    unittest.main()
