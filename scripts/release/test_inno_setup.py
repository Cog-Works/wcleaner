"""Static contract tests for the non-executing Inno preview lane."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = (ROOT / "installer/setup.iss").read_text()
RUNNER = (ROOT / "scripts/release/setup_preview.ps1").read_text()


class InnoPreviewContract(unittest.TestCase):
    def test_brand_arch_and_payload(self):
        self.assertIn("\nWizardStyle=modern dark\n", SCRIPT)
        self.assertIn("\nSetupIconFile=WCleaner.ico\n", SCRIPT)
        self.assertIn("\nArchitecturesInstallIn64BitMode=x64os\n", SCRIPT)
        self.assertIn("\nPrivilegesRequired=admin\n", SCRIPT)
        self.assertEqual(re.findall(r'^Source: "\{#Payload\}\\([^"]+)"', SCRIPT, re.MULTILINE),
                         ["wcleaner-desktop.exe", "wcleaner-cli.exe", "wcleaner-elevated-worker.exe"])

    def test_no_automated_migration_cleanup_or_legacy_publication(self):
        for section in ("UninstallRun", "InstallDelete", "UninstallDelete"):
            self.assertNotIn(f"\n[{section}]\n", SCRIPT)
        self.assertIn("MsiEnumRelatedProducts(MsiUpgradeCode", SCRIPT)
        self.assertIn("ComparePackedVersion(PriorPacked, CurrentPacked) > 0", SCRIPT)
        self.assertIn("if (-not $AllowUnsigned)", RUNNER)
        self.assertIn("unsigned preview; never publish", RUNNER)

    def test_only_offers_to_start_the_desktop_without_admin_rights(self):
        section = re.search(r"^\[Run\]\n(.*?)(?=^\[)", SCRIPT, re.MULTILINE | re.DOTALL).group(1)
        entries = [line for line in section.splitlines() if line and not line.startswith(";")]
        self.assertEqual(len(entries), 1)
        self.assertTrue(entries[0].startswith('Filename: "{app}\\wcleaner-desktop.exe"; Description: '))
        self.assertNotIn("Parameters:", entries[0])
        # A checkbox on the last page, never in a silent install, and never elevated.
        self.assertEqual(entries[0].rsplit("Flags: ", 1)[1],
                         "postinstall nowait skipifsilent runasoriginaluser")

    def test_the_setup_window_embeds_the_installer_built_just_before(self):
        steps = ['"/DDrop=$innerDrop"', "$env:WCLEANER_INNER_SETUP = $inner",
                 "--profile setup --locked", "check_inno_setup.py --window $output $inner"]
        places = [RUNNER.index(step) for step in steps]
        self.assertEqual(places, sorted(places))


if __name__ == "__main__":
    unittest.main()
