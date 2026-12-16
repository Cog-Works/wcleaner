"""Unsigned, offline regression tests. Mutate in-memory XML, never the machine."""

import io
import unittest
import xml.etree.ElementTree as ET

from check_installer_authoring import NS, WXS, validate_wxs


class InstallerAuthoringTests(unittest.TestCase):
    def test_committed_package(self):
        validate_wxs(WXS)

    def test_rejects_unsafe_or_unserviceable_package(self):
        for path, field, value in [
            ("Package", "UpgradeCode", "AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB"),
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
