"""Unsigned, offline regression tests. Mutate in-memory XML, never the machine."""

import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
import xml.etree.ElementTree as ET

from check_setup_payload import PAYLOADS, WINDOWS_CUI, WINDOWS_GUI, verify_binary, verify_files
from check_installer_authoring import (
    LIFECYCLE_TEST,
    NS,
    WXS,
    validate_lifecycle_harness,
    validate_wxs,
)


class InstallerAuthoringTests(unittest.TestCase):
    def test_committed_package(self):
        validate_wxs(WXS)

    def test_setup_rejects_unbundled_runtimes_and_wrong_subsystem(self):
        # Both ordinary and delayed imports matter on a clean machine.
        pe = SimpleNamespace(
            path="synthetic", machine=0x8664, thunk_size=8, subsystem=WINDOWS_GUI,
            ordinary_imports=lambda: [("KERNEL32.dll", [])],
            delay_imports=lambda: [("api-ms-win-core-synch-l1-2-0.dll", [])],
        )
        verify_binary(pe, WINDOWS_GUI)
        with self.assertRaisesRegex(ValueError, "subsystem"):
            verify_binary(pe, WINDOWS_CUI)
        for dll in ("VCRUNTIME140.dll", "api-ms-win-crt-stdio-l1-1-0.dll", "sqlite3.dll"):
            with self.subTest(dll=dll):
                pe.delay_imports = lambda: [(dll, [])]
                with self.assertRaisesRegex(ValueError, "runtime import"):
                    verify_binary(pe, WINDOWS_GUI)

    def test_setup_rejects_incomplete_cabinet_or_payload_mismatch(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            staged = directory / "bin"
            extracted = directory / "File"
            staged.mkdir()
            extracted.mkdir()
            for file_id, (name, _) in PAYLOADS.items():
                (staged / name).write_bytes(b"expected")
                (extracted / file_id).write_bytes(b"changed")
            with patch("check_setup_payload.PEFile", return_value=SimpleNamespace(data=b"changed")):
                with self.assertRaisesRegex(ValueError, "embedded bytes differ"):
                    verify_files(extracted, staged)
            (extracted / "WorkerFile").unlink()
            with self.assertRaisesRegex(ValueError, "missing embedded"):
                verify_files(extracted, staged)

    def test_committed_lifecycle_harness(self):
        validate_lifecycle_harness(LIFECYCLE_TEST.read_text(encoding="utf-8"))

    def test_rejects_lifecycle_harness_without_disposable_guard(self):
        text = LIFECYCLE_TEST.read_text(encoding="utf-8")
        text = text.replace("-ConfirmDisposableVM", "-ConfirmUnsafeHost")
        with self.assertRaisesRegex(ValueError, "ConfirmDisposableVM"):
            validate_lifecycle_harness(text)

    def test_rejects_lifecycle_preflight_creation_ownership(self):
        text = LIFECYCLE_TEST.read_text(encoding="utf-8")
        text = text.replace(
            "if (Test-Path $sentinelPath)",
            "if ($sentinelCreated -and (Test-Path $sentinelPath))",
            1,
        )
        with self.assertRaisesRegex(ValueError, "preflight"):
            validate_lifecycle_harness(text)

    def test_rejects_lifecycle_cleanup_without_creation_ownership(self):
        text = LIFECYCLE_TEST.read_text(encoding="utf-8")
        text = text.replace(
            "if ($settingsCreated -and (Test-Path $settingsPath))",
            "if (Test-Path $settingsPath)",
        )
        with self.assertRaisesRegex(ValueError, "settings"):
            validate_lifecycle_harness(text)

    def test_rejects_lifecycle_steps_out_of_order(self):
        text = LIFECYCLE_TEST.read_text(encoding="utf-8")
        settings_step = "Invoke-Step 'create valid synthetic settings'"
        install_step = "Invoke-Step 'install older MSI'"
        text = text.replace(settings_step, "@@SETTINGS_STEP@@", 1)
        text = text.replace(install_step, settings_step, 1)
        text = text.replace("@@SETTINGS_STEP@@", install_step, 1)
        with self.assertRaisesRegex(ValueError, "out of order"):
            validate_lifecycle_harness(text)

    def test_rejects_unsafe_or_unserviceable_package(self):
        for path, field, value in [
            ("Package", "UpgradeCode", "AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB"),
            ("MediaTemplate", "EmbedCab", "no"),
            ("Icon", "SourceFile", "not-our-icon.ico"),
            ("Property[@Id='ARPPRODUCTICON']", "Value", "other.ico"),
            ("Shortcut", "Icon", "not-our-icon.ico"),
            ("MajorUpgrade", "AllowDowngrades", "yes"),
            ("MajorUpgrade", "AllowSameVersionUpgrades", "yes"),
            ("StandardDirectory[@Id='ProgramFiles64Folder']", "Id", "ProgramFilesFolder"),
            ("ComponentGroupRef[@Id='Binaries']", "Id", "Shortcuts"),
            ("Component[@Id='WorkerExe']", "Permanent", "yes"),
            ("Component[@Id='StartMenuShortcut']", "Permanent", "yes"),
            ("File[@Id='WorkerFile']", "KeyPath", "no"),
            ("Shortcut", "Target", "[INSTALLFOLDER]wcleaner-elevated-worker.exe"),
            ("RemoveFolder", "Directory", "LocalAppDataFolder"),
            ("Custom", "Condition", "1"),
        ]:
            with self.subTest(element=path, field=field):
                root = ET.parse(WXS).getroot()
                root.find(f".//wix:{path}", NS).set(field, value)
                with self.assertRaises(ValueError):
                    validate_wxs(io.BytesIO(ET.tostring(root)))

    def test_rejects_changed_repair_identities(self):
        for node in ET.parse(WXS).getroot().findall(".//wix:Component", NS):
            with self.subTest(component=node.get("Id")):
                root = ET.parse(WXS).getroot()
                component = root.find(f".//wix:Component[@Id='{node.get('Id')}']", NS)
                component.set("Guid", "AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB")
                with self.assertRaisesRegex(ValueError, "component identities"):
                    validate_wxs(io.BytesIO(ET.tostring(root)))

    def test_rejects_missing_retargeted_or_extra_registry_authoring(self):
        for mutation in ("missing", "profile", "key", "name", "key_path", "extra", "key_removal"):
            with self.subTest(mutation=mutation):
                root = ET.parse(WXS).getroot()
                menu = root.find(".//wix:Component[@Id='StartMenuShortcut']", NS)
                value = menu.find("wix:RegistryValue", NS)
                if mutation == "missing":
                    menu.remove(value)
                elif mutation == "extra":
                    ET.SubElement(menu, value.tag, value.attrib)
                elif mutation == "key_removal":
                    ET.SubElement(menu, f"{{{NS['wix']}}}RegistryKey", ForceDeleteOnUninstall="yes")
                else:
                    field, new = {
                        "profile": ("Root", "HKCU"),
                        "key": ("Key", r"Software\OtherProduct"),
                        "name": ("Name", "settings"),
                        "key_path": ("KeyPath", "no"),
                    }[mutation]
                    value.set(field, new)
                with self.assertRaisesRegex(ValueError, "registry entry"):
                    validate_wxs(io.BytesIO(ET.tostring(root)))

    def test_rejects_swapped_executables_even_with_identical_payload_set(self):
        root = ET.parse(WXS).getroot()
        cli = root.find(".//wix:File[@Id='CliFile']", NS)
        worker = root.find(".//wix:File[@Id='WorkerFile']", NS)
        worker_source = worker.get("Source")
        worker.set("Source", cli.get("Source"))
        cli.set("Source", worker_source)
        with self.assertRaisesRegex(ValueError, "CliFile"):
            validate_wxs(io.BytesIO(ET.tostring(root)))

    def test_rejects_default_cleanup_of_personal_backups_or_settings(self):
        for element in ["RemoveFile", "RemoveFolder", "RemoveFolderEx", "RemoveRegistryKey", "RemoveRegistryValue"]:
            with self.subTest(element=element):
                root = ET.parse(WXS).getroot()
                worker = root.find(".//wix:Component[@Id='WorkerExe']", NS)
                ET.SubElement(worker, f"{{{NS['wix']}}}{element}", On="uninstall", Name="*")
                with self.assertRaises(ValueError):
                    validate_wxs(io.BytesIO(ET.tostring(root)))


if __name__ == "__main__":
    unittest.main()
