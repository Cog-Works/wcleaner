"""Offline checks: these fixtures contain headers only, never runnable programs."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import patch
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

import store_candidate as pack
from release_version import view


class StorePackageTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name).resolve()
        self.target = self.source / "WCleaner-1.2.3.0-x64.msix"
        self.git("init", "-b", "main", "-q")
        self.git("config", "core.autocrlf", "false")
        hooks = self.source / "unused-hooks"
        hooks.mkdir()
        self.git("config", "core.hooksPath", str(hooks))
        (self.source / "Cargo.toml").write_bytes(b'[workspace.package]\nversion = "1.2.3"\n')
        (self.source / "Cargo.lock").write_bytes(b'version = 4\n[[package]]\nname = "wcleaner-core"\nversion = "1.2.3"\n')
        (self.source / pack.LAB_MANIFEST.parent).mkdir(parents=True)
        shutil.copyfile(pack.ROOT / pack.LAB_MANIFEST, self.source / pack.LAB_MANIFEST)
        shutil.copytree(pack.ROOT / pack.STORE, self.source / pack.STORE)
        self.git("add", ".")
        self.git("-c", "user.name=WCleaner tests", "-c", "user.email=noreply@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "Package fixture")
        sha = self.git("rev-parse", "HEAD")
        settings = {
            "PRODUCT_SOURCE_SHA": sha, "PRODUCT_REQUESTED_SHA": sha,
            "PRODUCT_SOURCE_LANE": "protected-main", "GITHUB_SHA": sha,
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": "suryavamsi6/wcleaner",
            "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
            "RELEASE_TAG": "v1.2.3", "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
        }
        self.enterContext(patch.dict(os.environ, settings))
        self.enterContext(patch.object(pack, "ROOT", self.source))

        # Just enough PE header bytes to exercise the packaging checks. Do
        # not launch these files or upload the fixture archive.
        header = bytearray(1024)
        header[:2] = b"MZ"
        header[60:64] = (128).to_bytes(4, "little")
        header[128:134] = bytes.fromhex("504500006486")
        header[152:154] = bytes.fromhex("0b02")
        outputs = self.source / "target/x86_64-pc-windows-msvc/release"
        outputs.mkdir(parents=True)
        for exe in pack.EXES:
            (outputs / exe).write_bytes(header)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.source), *args], text=True).strip()

    def invoke(self, action, target=None):
        argv = ["store_candidate.py", action, str(self.source)]
        if target is not None:
            argv.append(str(target))
        with patch.object(sys, "argv", [*argv, "--channel", "store"]), redirect_stdout(StringIO()) as output:
            pack.main()
        return output.getvalue().strip()

    def fixture_archive(self, files, *, altered=None, missing_map_entry=None, target=None):
        blocks = ET.Element("{http://schemas.microsoft.com/appx/2010/blockmap}BlockMap")
        for path, content in files.items():
            if path != missing_map_entry:
                ET.SubElement(blocks, "{http://schemas.microsoft.com/appx/2010/blockmap}File",
                              Name=path.replace("/", "\\"), Size=str(len(content)))
        types = ET.Element("{http://schemas.openxmlformats.org/package/2006/content-types}Types")
        with zipfile.ZipFile(target or self.target, "w") as zip_file:
            for path, content in files.items():
                zip_file.writestr(path, b"altered fixture" if path == altered else content)
            zip_file.writestr("AppxBlockMap.xml", ET.tostring(blocks))
            zip_file.writestr("[Content_Types].xml", ET.tostring(types))

    def test_known_release_produces_verified_provenance_and_brand(self):
        files, _ = pack.payload(self.source, "store")
        self.assertEqual(self.invoke("version"), "1.2.3.0")
        directory = self.source / "store-payload"
        self.invoke("stage", directory)
        self.assertEqual(sorted(str(p.relative_to(directory).as_posix())
                                for p in directory.rglob("*") if p.is_file()), sorted(files))
        for name, size in pack.LOGOS.items():
            self.assertEqual(files[f"Assets/{name}"], (self.source / pack.STORE / "Assets" / name).read_bytes())
            self.assertNotEqual(files[f"Assets/{name}"], pack.logo(size))
        self.fixture_archive(files)
        self.invoke("verify", self.target)
        receipt = json.loads((self.source / "BUILD.json").read_bytes())
        self.assertEqual(receipt["source_sha"], self.git("rev-parse", "HEAD"))
        self.assertEqual(receipt["source_tree"], self.git("rev-parse", "HEAD^{tree}"))
        self.assertEqual(receipt["source_ref"], "refs/heads/main")
        self.assertEqual(receipt["source_lane"], "protected-main")
        self.assertEqual(receipt["package_kind"], "store-draft")
        self.assertEqual(receipt["package_version"], "1.2.3.0")
        self.assertEqual(receipt["package_identity"], "CogWorks.WCleaner")
        self.assertEqual(receipt["workflow_run_id"], "123")
        self.assertEqual(receipt["sha256"], hashlib.sha256(self.target.read_bytes()).hexdigest())
        self.assertEqual(set(receipt["payload_sha256"]), set(files))

    def test_fails_closed_if_manual_dispatch_proof_is_inconsistent(self):
        for key, val in [
            ("PRODUCT_SOURCE_LANE", "pr-head"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_REPOSITORY", "other/wcleaner"),
            ("GITHUB_REF", "refs/heads/preview"),
            ("GITHUB_REF_PROTECTED", "false"),
            ("GITHUB_SHA", "0" * 40),
            ("PRODUCT_REQUESTED_SHA", "1" * 40),
            ("PRODUCT_SOURCE_SHA", "2" * 40),
        ]:
            with self.subTest(key=key), patch.dict(os.environ, {key: val}):
                self.assertRaises(ValueError, pack.info, self.source, "store")

    def test_rejects_dirty_source(self):
        (self.source / "Cargo.toml").write_text('[workspace.package]\nversion = "0.2.1"\n')
        with self.assertRaisesRegex(ValueError, "version/authored Cargo inputs"):
            self.invoke("version")

    def test_tag_push_stamps_the_exact_dynamic_release_version(self):
        for path, content in view("v1.2.4", self.source).items():
            (self.source / path).write_bytes(content)
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/tags/v1.2.4",
                                     "RELEASE_TAG": "v1.2.4", "GITHUB_REF_PROTECTED": "false"}):
            raw, receipt = pack.info(self.source, "store")
        self.assertIn(b'Version="1.2.4.0"', raw)
        self.assertIn(b'WCleaner 1.2.4 (MSIX 1.2.4.0)', raw)
        self.assertEqual(receipt["release_tag"], "v1.2.4")
        self.assertEqual(receipt["source_sha"], self.git("rev-parse", "HEAD"))

    def test_lab_lane_keeps_its_old_version_logos_and_status(self):
        with patch.dict(os.environ, {"PRODUCT_SOURCE_LANE": "pr-head", "GITHUB_REF_PROTECTED": "false"}):
            files, receipt = pack.payload(self.source)
        self.assertEqual(receipt["package_version"], "1.2.1.0")
        self.assertIn("lab", receipt["status"])
        self.assertNotIn("package_kind", receipt)
        for name, size in pack.LOGOS.items():
            self.assertEqual(files[f"Assets/{name}"], pack.logo(size))

    def test_verify_rejects_tampering_and_incomplete_block_map(self):
        files, _ = pack.payload(self.source, "store")
        self.fixture_archive(files, altered=pack.EXES[0])
        with self.assertRaisesRegex(ValueError, "Packaged bytes differ"):
            self.invoke("verify", self.target)
        self.fixture_archive(files, missing_map_entry=pack.EXES[0])
        with self.assertRaisesRegex(ValueError, "block map"):
            self.invoke("verify", self.target)
        self.assertFalse((self.source / "BUILD.json").exists())

    def test_rejects_wrong_filename_and_non_brand_logo_encoding(self):
        files, _ = pack.payload(self.source, "store")
        old = self.source / "WCleaner-1.2.1.0-x64-LAB-UNSIGNED.msix"
        self.fixture_archive(files, target=old)
        with self.assertRaisesRegex(ValueError, "Store package must be named"):
            self.invoke("verify", old)
        (self.source / pack.STORE / "Assets" / "StoreLogo.png").write_bytes(pack.logo(50))
        with self.assertRaisesRegex(ValueError, "Wrong Store logo format"):
            pack.store_logo("StoreLogo.png", 50)


if __name__ == "__main__":
    main()
