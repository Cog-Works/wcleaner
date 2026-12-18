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
        for section in ("Run", "UninstallRun", "InstallDelete", "UninstallDelete"):
            self.assertNotIn(f"\n[{section}]\n", SCRIPT)
        self.assertIn("MsiEnumRelatedProducts(MsiUpgradeCode", SCRIPT)
        self.assertIn("ComparePackedVersion(PriorPacked, CurrentPacked) > 0", SCRIPT)
        self.assertIn("if (-not $AllowUnsigned)", RUNNER)
        self.assertIn("unsigned preview; never publish", RUNNER)


if __name__ == "__main__":
    unittest.main()
