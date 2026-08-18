from __future__ import annotations

import json
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def signed_root(threshold: int) -> bytes:
    return json.dumps(
        {
            "signed": {
                "_type": "root",
                "roles": {"root": {"threshold": threshold}},
            },
            "signatures": [{"keyid": "fixture", "sig": "00"}],
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


class RepositoryTemplateTests(unittest.TestCase):
    def scaffold_files(self, extra: dict[str, bytes | str] | None = None) -> dict[str, bytes | str]:
        files: dict[str, bytes | str] = {
            "README.md": "# Inactive Station\n",
            "config/station.toml.example": (
                ROOT / "config" / "station.toml.example"
            ).read_text(encoding="utf-8"),
        }
        files.update(extra or {})
        return files

    def validate_tree(
        self, files: dict[str, bytes | str], extra_args: list[str] | None = None
    ) -> dict:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative, content in files.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(content, bytes):
                    path.write_bytes(content)
                else:
                    path.write_text(content, encoding="utf-8")
            command = [
                sys.executable,
                str(ROOT / "scripts" / "station_repository_validate.py"),
                "--root",
                str(root),
                "--json",
            ]
            command.extend(extra_args or [])
            result = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertTrue(result.stdout, result.stderr)
            return json.loads(result.stdout)

    def test_template_lint(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "lint_repository_template.py")],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_structural_validator_is_clean_without_trust_material(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "station_repository_validate.py"),
                "--root",
                str(ROOT),
                "--json",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_allowlist_accepts_expected_text_and_canonical_capsule_only(self) -> None:
        digest = "ab" + "0" * 62
        result = self.validate_tree(
            {
                "README.md": "# Station\n",
                ".github/workflows/check.yml": "name: check\n",
                "records/demo/hello/1.0.0.json": "{}",
                f"artifacts/blake3/ab/{digest}.capsule": b"\x00\xffopaque capsule bytes",
            }
        )
        # The deliberately incomplete record is rejected by schema validation,
        # but every supplied path passed the source-tree allowlist.
        self.assertFalse(result["ok"])
        self.assertFalse(
            any(
                error["code"]
                in {"key_material_path", "unapproved_source_path", "non_text_source"}
                for error in result["errors"]
            )
        )

    def test_key_extensions_and_directories_are_rejected_regardless_of_content(self) -> None:
        for relative in (
            "release-notes.der",
            "config/harmless.pem",
            "layout/public.jwk",
            "credentials/README.md",
            "signing-keys/notes.md",
        ):
            with self.subTest(relative=relative):
                result = self.validate_tree({"README.md": "# Station\n", relative: "benign"})
                self.assertFalse(result["ok"])
                self.assertTrue(
                    any(error["code"] == "key_material_path" for error in result["errors"]),
                    result,
                )

    def test_binary_camouflage_and_malformed_artifact_paths_are_rejected(self) -> None:
        for relative, content, expected in (
            ("release-notes.bin", b"0\x82\x01\x00raw der", "unapproved_source_path"),
            ("README.md", b"\xff\xfe0\x82raw der", "non_text_source"),
            (
                f"artifacts/blake3/ff/{'ab' + '0' * 62}.capsule",
                b"opaque",
                "unapproved_source_path",
            ),
        ):
            with self.subTest(relative=relative):
                result = self.validate_tree({relative: content})
                self.assertFalse(result["ok"])
                self.assertTrue(
                    any(error["code"] == expected for error in result["errors"]), result
                )

    def test_der_files_are_ignored_and_validator_precedes_generation(self) -> None:
        ignores = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("*.der", ignores)
        workflow = (ROOT / ".github/workflows/publish-pages.yml").read_text(encoding="utf-8")
        self.assertLess(
            workflow.index("scripts/station_repository_validate.py"),
            workflow.index('"${RUNNER_TEMP}/station-tool/target/release/astrid-station-tool" generate'),
        )

    def test_activated_config_matches_every_workflow_expectation(self) -> None:
        root_bytes = signed_root(2)
        fingerprint = hashlib.sha256(root_bytes).hexdigest()
        tool_sha = "a" * 40
        pages = "https://station.example/repository/v1"
        repository = "https://github.com/example/station-tools.git"
        config = f'''schema = "station-config-v1"
station_id = "community"
pages_base_url = "{pages}"
release_base_url = "https://github.com/example/station/releases"

[trust]
root_fingerprint = "sha256:{fingerprint}"
root_threshold = 2

[tool]
repository = "{repository}"
commit = "{tool_sha}"
'''
        files = {
            "README.md": "# Station\n",
            "config/station.toml": config,
            "config/trust-root.json": root_bytes,
        }
        expected = [
            "--expected-station-id",
            "community",
            "--expected-pages-base-url",
            pages,
            "--expected-tool-repository",
            repository,
            "--expected-tool-sha",
            tool_sha,
            "--expected-root-fingerprint",
            f"sha256:{fingerprint}",
        ]
        result = self.validate_tree(files, expected)
        self.assertTrue(result["ok"], result)

        for index, wrong in (
            (1, "other"),
            (3, "https://other.example/v1"),
            (5, "https://github.com/other/tool.git"),
            (7, "b" * 40),
            (9, f"sha256:{'c' * 64}"),
        ):
            with self.subTest(flag=expected[index - 1]):
                mismatched = expected.copy()
                mismatched[index] = wrong
                result = self.validate_tree(files, mismatched)
                self.assertFalse(result["ok"])
                self.assertTrue(
                    any(
                        error["code"] == "workflow_config_mismatch"
                        for error in result["errors"]
                    ),
                    result,
                )

    def test_activated_config_rejects_unknown_keys_and_root_fingerprint_drift(self) -> None:
        root_bytes = signed_root(1)
        fingerprint = hashlib.sha256(root_bytes).hexdigest()
        base = f'''schema = "station-config-v1"
station_id = "community"
pages_base_url = "https://station.example/v1"
release_base_url = "https://station.example/releases"
[trust]
root_fingerprint = "sha256:{fingerprint}"
root_threshold = 1
[tool]
repository = "https://github.com/example/tool.git"
commit = "{'a' * 40}"
'''
        unknown = self.validate_tree(
            {
                "config/station.toml": base + "unexpected = true\n",
                "config/trust-root.json": root_bytes,
            }
        )
        self.assertTrue(
            any(error["code"] == "config_schema" for error in unknown["errors"]), unknown
        )
        drift = self.validate_tree(
            {
                "config/station.toml": base,
                "config/trust-root.json": root_bytes + b"\n",
            }
        )
        self.assertTrue(
            any(
                error["code"] == "root_fingerprint_mismatch" for error in drift["errors"]
            ),
            drift,
        )

    def test_activated_config_binds_authoritative_signed_root_threshold(self) -> None:
        root_bytes = signed_root(2)
        fingerprint = hashlib.sha256(root_bytes).hexdigest()
        config = f'''schema = "station-config-v1"
station_id = "community"
pages_base_url = "https://station.example/v1"
release_base_url = "https://station.example/releases"
[trust]
root_fingerprint = "sha256:{fingerprint}"
root_threshold = 1
[tool]
repository = "https://github.com/example/tool.git"
commit = "{'a' * 40}"
'''
        mismatch = self.validate_tree(
            {
                "config/station.toml": config,
                "config/trust-root.json": root_bytes,
            }
        )
        self.assertTrue(
            any(
                error["code"] == "root_threshold_mismatch"
                for error in mismatch["errors"]
            ),
            mismatch,
        )

        missing = self.validate_tree({"config/station.toml": config})
        self.assertTrue(
            any(error["code"] == "trust_root_missing" for error in missing["errors"]),
            missing,
        )

        malformed_bytes = b"{"
        malformed_config = config.replace(
            f"sha256:{fingerprint}",
            f"sha256:{hashlib.sha256(malformed_bytes).hexdigest()}",
        )
        malformed = self.validate_tree(
            {
                "config/station.toml": malformed_config,
                "config/trust-root.json": malformed_bytes,
            }
        )
        self.assertTrue(
            any(error["code"] == "trust_root_invalid" for error in malformed["errors"]),
            malformed,
        )

    def test_workflow_expectations_require_activated_config_and_public_root(self) -> None:
        expected = ["--expected-station-id", "community"]
        missing_config = self.validate_tree({"README.md": "# Station\n"}, expected)
        self.assertTrue(
            any(error["code"] == "config_missing" for error in missing_config["errors"]),
            missing_config,
        )

        root_bytes = signed_root(1)
        fingerprint = hashlib.sha256(root_bytes).hexdigest()
        config = f'''schema = "station-config-v1"
station_id = "community"
pages_base_url = "https://station.example/v1"
release_base_url = "https://station.example/releases"
[trust]
root_fingerprint = "sha256:{fingerprint}"
root_threshold = 1
[tool]
repository = "https://github.com/example/tool.git"
commit = "{'a' * 40}"
'''
        deleted_root = self.validate_tree({"config/station.toml": config}, expected)
        self.assertTrue(
            any(error["code"] == "trust_root_missing" for error in deleted_root["errors"]),
            deleted_root,
        )

    def test_explicit_scaffold_accepts_docs_only_with_exact_placeholders(self) -> None:
        result = self.validate_tree(self.scaffold_files(), ["--scaffold"])
        self.assertTrue(result["ok"], result)

        changed_example = self.scaffold_files()
        changed_example["config/station.toml.example"] = str(
            changed_example["config/station.toml.example"]
        ).replace("REPLACE_STATION_ID", "community")
        changed = self.validate_tree(changed_example, ["--scaffold"])
        self.assertTrue(
            any(
                error["code"] == "scaffold_placeholder_changed"
                for error in changed["errors"]
            ),
            changed,
        )

        missing = self.validate_tree({"README.md": "# docs\n"}, ["--scaffold"])
        self.assertTrue(
            any(
                error["code"] == "scaffold_placeholder_missing"
                for error in missing["errors"]
            ),
            missing,
        )

    def test_explicit_scaffold_rejects_activation_material_and_typed_content(self) -> None:
        digest = "ab" + "0" * 62
        cases: tuple[tuple[str, bytes | str, str], ...] = (
            ("config/station.toml", "schema = 'station-config-v1'\n", "scaffold_activation_material"),
            ("config/trust-root.json", "{}\n", "scaffold_activation_material"),
            ("records/demo/name/1.0.0.json", "{}\n", "scaffold_content"),
            ("events/0001.json", "{}\n", "scaffold_content"),
            ("namespaces/demo.json", "{}\n", "scaffold_content"),
            (f"artifacts/blake3/ab/{digest}.capsule", b"opaque", "scaffold_content"),
        )
        for relative, content, code in cases:
            with self.subTest(relative=relative):
                result = self.validate_tree(
                    self.scaffold_files({relative: content}), ["--scaffold"]
                )
                self.assertFalse(result["ok"])
                self.assertTrue(
                    any(error["code"] == code for error in result["errors"]), result
                )

        conflict = self.validate_tree(
            self.scaffold_files(),
            ["--scaffold", "--expected-station-id", "community"],
        )
        self.assertTrue(
            any(
                error["code"] == "validation_mode_conflict"
                for error in conflict["errors"]
            ),
            conflict,
        )

    def test_pr_workflows_execute_only_base_owned_policy_and_pinned_tool(self) -> None:
        validation = (
            ROOT / ".github" / "workflows" / "validate-station-pr.yml"
        ).read_text(encoding="utf-8")
        dco = (ROOT / ".github" / "workflows" / "dco.yml").read_text(
            encoding="utf-8"
        )
        for workflow in (validation, dco):
            self.assertIn("pull_request_target:", workflow)
            self.assertIn("ref: ${{ github.event.pull_request.base.sha }}", workflow)
            self.assertIn("persist-credentials: false", workflow)
            self.assertIn(
                "+refs/pull/${PR_NUMBER}/head:refs/station-pr/head", workflow
            )
            self.assertNotIn("ref: ${{ github.event.pull_request.head.sha }}", workflow)
        self.assertIn(
            'python3 "${GITHUB_WORKSPACE}/scripts/station_repository_validate.py"',
            validation,
        )
        self.assertIn("toolchain: 1.88.0", validation)
        self.assertIn("STATION_ACTIVATED: false", validation)
        self.assertEqual(
            validation.count("if: env.STATION_ACTIVATED == 'true'"), 2
        )
        self.assertIn('--root "${base_dir}" --scaffold --json', validation)
        self.assertIn('--root "${head_dir}" --scaffold --json', validation)
        self.assertIn("python3 scripts/check_dco.py", dco)
        publish = (
            ROOT / ".github" / "workflows" / "publish-pages.yml"
        ).read_text(encoding="utf-8")
        self.assertNotIn("--scaffold", publish)
        self.assertIn("test -f config/station.toml", publish)
        self.assertIn("test -f config/trust-root.json", publish)

    def test_template_dco_policy_accepts_human_accountability_and_rejects_omission(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)

            def git(*args: str) -> str:
                return subprocess.check_output(
                    ["git", *args], cwd=repository, text=True
                ).strip()

            git("init", "-q", "-b", "main")
            git("config", "user.name", "Human Author")
            git("config", "user.email", "human@example.com")
            marker = repository / "marker"
            marker.write_text("valid", encoding="utf-8")
            git("add", "marker")
            git(
                "commit",
                "-q",
                "-m",
                "valid\n\nSigned-off-by: Human Author <human@example.com>\nAI-Disclosure: none",
            )
            valid = git("rev-parse", "HEAD")
            policy = ROOT / "scripts" / "check_dco.py"
            accepted = subprocess.run(
                [
                    sys.executable,
                    str(policy),
                    "--base",
                    "0" * 40,
                    "--head",
                    valid,
                ],
                cwd=repository,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(accepted.returncode, 0, accepted.stderr)

            marker.write_text("invalid", encoding="utf-8")
            git("add", "marker")
            git("commit", "-q", "-m", "missing required trailers")
            invalid = git("rev-parse", "HEAD")
            rejected = subprocess.run(
                [
                    sys.executable,
                    str(policy),
                    "--base",
                    valid,
                    "--head",
                    invalid,
                ],
                cwd=repository,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("missing Signed-off-by", rejected.stderr)


if __name__ == "__main__":
    unittest.main()
