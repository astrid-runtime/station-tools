from __future__ import annotations

import json
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class RepositoryTemplateTests(unittest.TestCase):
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
        root_bytes = b'{"signed":{"_type":"root"},"signatures":[]}'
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
        root_bytes = b"{}"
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
                "config/trust-root.json": b'{"different":true}',
            }
        )
        self.assertTrue(
            any(
                error["code"] == "root_fingerprint_mismatch" for error in drift["errors"]
            ),
            drift,
        )


if __name__ == "__main__":
    unittest.main()
