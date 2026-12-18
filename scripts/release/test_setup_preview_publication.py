"""Negative controls for the public unsigned Setup pre-release boundary."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from zipfile import ZipFile

from verify_setup_preview import COMPILER_SHA, EXPECTED_PAYLOAD, REPO, unpack_verified, validate_artifact

ROOT = Path(__file__).resolve().parents[2]
TAG = "v1.2.6"
SHA = "a" * 40
SETUP = "WCleaner-1.2.6-Setup-x64-UNSIGNED.exe"


class SetupPublication(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.archive = self.dir / "fixture.zip"
        self.output = self.dir / "verified"
        self.env = {
            "RELEASE_TAG": TAG, "APPROVED_SHA": SHA, "GITHUB_RUN_ID": "112233", "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_REPOSITORY_ID": "12345", "ARTIFACT_ID": "9001",
        }
        self.metadata = {
            "id": 9001, "name": f"WCleaner-Inno-Dark-{TAG}-Setup-x64-UNSIGNED-publish-2", "expired": False,
            "workflow_run": {"id": 112233, "repository_id": 12345, "head_repository_id": 12345,
                             "head_branch": "main", "head_sha": SHA},
        }
        self.setup = b"fixture data, never executable"
        digest = hashlib.sha256(self.setup).hexdigest()
        self.build = {
            "repository": REPO, "source_sha": SHA, "application_version": TAG[1:],
            "setup_file_version": TAG[1:] + ".0", "release_tag": TAG, "authenticode": "NotSigned",
            "status": "unsigned pre-release; standalone testing only", "publication": "github-prerelease-only",
            "run_id": "112233", "run_attempt": "2", "sha256": digest,
            "installer": "Inno Setup 6.7.3 / Modern Dark", "compiler_installer_sha256": COMPILER_SHA,
            "staged_payload_sha256": {name: "b" * 64 for name in EXPECTED_PAYLOAD},
        }
        self.sidecar = f"{digest}  {SETUP}\n"

    def pack(self, additions=()):
        with ZipFile(self.archive, "w") as bundle:
            for filename, data in ((SETUP, self.setup), ("BUILD.json", json.dumps(self.build)),
                                   ("SHA256SUMS.txt", self.sidecar), *additions):
                bundle.writestr(filename, data)
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.metadata.update(digest=f"sha256:{digest}", size_in_bytes=self.archive.stat().st_size)
        self.env["ARTIFACT_DIGEST"] = digest

    def verify(self):
        unpack_verified(self.metadata, self.archive, self.output, self.env)

    def test_extracts_exact_verified_assets(self):
        self.pack()
        self.verify()
        self.assertEqual({p.name for p in self.output.iterdir()}, {SETUP, "BUILD.json", "SHA256SUMS.txt"})
        self.assertEqual((self.output / SETUP).read_bytes(), self.setup)

    def test_refuses_wrong_run_source_or_repository_and_legacy_version(self):
        self.pack()
        for field, value in {"id": 1, "head_repository_id": 1, "head_sha": "b" * 40, "head_branch": "attacker"}.items():
            with self.subTest(field=field):
                original = self.metadata["workflow_run"].copy()
                self.metadata["workflow_run"][field] = value
                with self.assertRaises(ValueError):
                    validate_artifact(self.metadata, self.env)
                self.metadata["workflow_run"] = original
        self.env["RELEASE_TAG"] = "v1.2.5"
        with self.assertRaises(ValueError):
            validate_artifact(self.metadata, self.env)

    def test_refuses_tampering_even_when_zip_checks_out(self):
        original = self.build.copy()
        for key, value in {"status": "unsigned preview; never publish", "run_attempt": "1",
                           "source_sha": "b" * 40, "setup_file_version": "1.2.5.0"}.items():
            with self.subTest(key=key):
                self.build = {**original, key: value}
                self.pack()
                with self.assertRaises(ValueError):
                    self.verify()
                self.assertFalse(self.output.exists())
        self.build = original
        self.setup += b"modified"
        self.pack()
        with self.assertRaisesRegex(ValueError, "Setup checksum"):
            self.verify()

    def test_refuses_modified_zip_or_unexpected_entries(self):
        self.pack()
        with self.archive.open("ab") as stream:
            stream.write(b"tampered")
        with self.assertRaisesRegex(ValueError, "archive did not match"):
            self.verify()
        self.pack(additions=(("../not-an-asset", "ignored"),))
        with self.assertRaisesRegex(ValueError, "unexpected file"):
            self.verify()
        self.assertFalse(self.output.exists())

    @unittest.skipIf(os.name == "nt" or not shutil.which("bash") or not shutil.which("jq"),
                     "POSIX workflow command fixture")
    def test_real_workflow_entry_point_refuses_writes_except_explicit_fresh_main(self):
        # Shell dispatcher is the actual production script. All remote calls are intercepted.
        self.pack()
        directory = self.dir / "fake-checkout"
        (directory / "scripts/release").mkdir(parents=True)
        for name in ("release_version.py", "verify_setup_preview.py", "publish_setup_preview.sh"):
            shutil.copyfile(ROOT / "scripts/release" / name, directory / "scripts/release" / name)
        (directory / "scripts/release/check_release_tag.py").write_text("# local fixture for the tested release tag validator\n")
        (self.dir / "metadata.json").write_text(json.dumps(self.metadata))
        runner = self.dir / "gh"
        runner.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
root = pathlib.Path(os.environ["FIXTURE"])
if args[:2] == ["release", "create"]:
    with (root / "writes").open("a") as out:
        out.write(json.dumps(args) + "\\n")
elif args[0] == "api" and args[-1].endswith("/zip"):
    sys.stdout.buffer.write((root / "fixture.zip").read_bytes())
elif args[0] == "api" and args[-1].endswith("artifacts/9001"):
    print((root / "metadata.json").read_text())
elif args[0] == "api" and args[-1].endswith("/branches/main"):
    print(json.dumps({"name":"main", "protected":True, "commit":{"sha":os.environ["LIVE_SHA"]}}))
elif args[0] == "api" and "/git/ref/tags/" in args[-1]:
    print(json.dumps({"object":{"type":"commit","sha":os.environ["GITHUB_SHA"]}}))
elif args[0] == "api" and args[-1] == ".[].tag_name":
    if os.environ["EXISTING"]: print(os.environ["RELEASE_TAG"])
else:
    raise SystemExit("unexpected fixture gh arguments")
''')
        runner.chmod(0o755)
        env = {**os.environ, **self.env, "PATH": str(self.dir) + os.pathsep + os.environ["PATH"],
               "FIXTURE": str(self.dir), "RUNNER_TEMP": str(self.dir), "GH_TOKEN": "offline-fixture",
               "GITHUB_REPOSITORY": REPO, "GITHUB_SHA": SHA, "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF_PROTECTED": "true", "PUBLIC_PREVIEW": "true",
               "EXISTING": "", "LIVE_SHA": SHA}

        def call(**overrides):
            return subprocess.run(["bash", "scripts/release/publish_setup_preview.sh"], cwd=directory,
                                  env={**env, **overrides}, capture_output=True, check=False)

        writes = self.dir / "writes"
        self.assertNotEqual(call(GITHUB_EVENT_NAME="pull_request").returncode, 0)
        self.assertNotEqual(call(GITHUB_REF_PROTECTED="false").returncode, 0)
        self.assertNotEqual(call(LIVE_SHA="b" * 40).returncode, 0)
        existing = call(EXISTING="1")
        self.assertEqual(existing.returncode, 0, existing.stderr)
        self.assertFalse(writes.exists())
        ready = call()
        self.assertEqual(ready.returncode, 0, ready.stderr)
        commands = writes.read_text().splitlines()
        self.assertEqual(len(commands), 1)
        args = json.loads(commands[0])
        self.assertEqual(args[:3], ["release", "create", TAG])
        self.assertTrue({"--verify-tag", "--prerelease", "--latest=false"} <= set(args))
        self.assertEqual({Path(asset).name for asset in args[-3:]}, {SETUP, "BUILD.json", "SHA256SUMS.txt"})


if __name__ == "__main__":
    unittest.main()
