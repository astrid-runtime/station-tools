from __future__ import annotations

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
BASE_SHA_REF = "ref: ${{ github.event.pull_request.base.sha }}"
PR_HEAD_FETCH = "+refs/pull/${PR_NUMBER}/head:refs/station-pr/head"


class WorkflowSecurityTests(unittest.TestCase):
    def workflow(self, name: str) -> str:
        return (WORKFLOWS / name).read_text(encoding="utf-8")

    def test_candidate_ci_does_not_persist_credentials_and_runs_full_gates(self) -> None:
        workflow = self.workflow("ci.yml")
        self.assertIn("  pull_request:\n", workflow)
        self.assertNotIn("\n  pull_request_target:\n", workflow)
        self.assertIn("permissions:\n  contents: read", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn("toolchain: 1.88.0", workflow)
        for command in (
            "cargo fmt --all -- --check",
            "cargo test --workspace --all-targets --locked",
            "cargo clippy --workspace --all-targets --all-features --locked -- -D warnings",
            "tests/test_workflow_security.py",
            "tests/conformance/test_runner.py",
        ):
            self.assertIn(command, workflow)

    def test_base_owned_policy_only_archives_and_inspects_candidate_data(self) -> None:
        workflow = self.workflow("pr-policy.yml")
        self.assertIn("  pull_request_target:\n", workflow)
        self.assertIn("contents: read", workflow)
        self.assertIn(BASE_SHA_REF, workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn(PR_HEAD_FETCH, workflow)
        self.assertIn("station-base.tar", workflow)
        self.assertIn("station-head.tar", workflow)
        for protected in (
            "'.github/workflows/**'",
            "'.github/CODEOWNERS'",
            "'CONTRIBUTING.md'",
            "'scripts/check_dco.py'",
            "'tests/test_workflow_security.py'",
        ):
            self.assertIn(protected, workflow)
        for forbidden in ("cargo ", "python3 ", "station-head/", "checkout refs/station-pr/head"):
            self.assertNotIn(forbidden, workflow)

    def test_dco_pr_executes_only_the_immutable_base_policy(self) -> None:
        workflow = self.workflow("dco.yml")
        self.assertIn("  pull_request_target:\n", workflow)
        self.assertIn("  push:\n", workflow)
        self.assertIn(BASE_SHA_REF, workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn(PR_HEAD_FETCH, workflow)
        self.assertIn(
            'python3 scripts/check_dco.py --base "${BASE_SHA}" --head "${HEAD_SHA}"',
            workflow,
        )
        self.assertNotIn("ref: ${{ github.event.pull_request.head.sha }}", workflow)


if __name__ == "__main__":
    unittest.main()
