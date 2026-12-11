import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from oci_manifest_referrer_validator.cli import main

ROOT = Path(__file__).resolve().parents[1]


class CLITests(unittest.TestCase):
    def test_version_module(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "oci_manifest_referrer_validator", "--version"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        self.assertIn("1.0.0", completed.stdout)

    def test_acceptance_cli_writes_success_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_path = Path(temporary_directory) / "acceptance.json"
            exit_code = main(["acceptance", "--seed", "321", "--json", str(report_path)])
            self.assertEqual(exit_code, 0)
            payload = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(payload["success"])
            self.assertTrue(all(payload["checks"].values()))


if __name__ == "__main__":
    unittest.main()
