import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).with_name("audit.py")

class Integration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "payload"
        self.root.mkdir()
        self.manifest = self.base / "baseline.json"

    def run_cli(self, action, *options):
        return subprocess.run([sys.executable, str(CLI), action, str(self.root),
                               str(self.manifest), *options], capture_output=True, text=True)

    def test_drift(self):
        (self.root / "change").write_text("old")
        (self.root / "delete").touch()
        self.assertEqual(self.run_cli("snapshot").returncode, 0)
        self.assertEqual(self.run_cli("verify").returncode, 0)
        (self.root / "change").write_text("new")
        (self.root / "change").chmod(0o700)
        (self.root / "delete").unlink()
        (self.root / "new").touch()
        result = self.run_cli("verify")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["changes"], [
            {"path": "change", "changes": ["content", "permissions"]},
            {"path": "delete", "changes": ["missing"]},
            {"path": "new", "changes": ["added"]},
        ])

    def test_no_overwrites(self):
        self.manifest.write_text("keep me")
        self.assertEqual(self.run_cli("snapshot").returncode, 2)
        self.assertEqual(self.manifest.read_text(), "keep me")

    def test_untrusted_entries(self):
        (self.root / "elsewhere").symlink_to(self.base)
        self.assertEqual(self.run_cli("snapshot").returncode, 2)
        self.manifest.write_text('{"version":1,"version":1,"files":{}}')
        self.assertIn("duplicate JSON key", self.run_cli("verify").stderr)

    def test_invalid_manifest_paths(self):
        for name in ("../outside", "/absolute", "a//b", "a/../b"):
            self.manifest.write_text(json.dumps({"version":1,"files":{
                name: {"sha256":"0"*64,"mode":420}}}))
            result = self.run_cli("verify")
            self.assertEqual(result.returncode, 2)
            self.assertIn("unsafe baseline path", result.stderr)

    def make_key(self, byte=b"x"):
        path = self.base / "key"
        path.write_bytes(byte * 32)
        return ("--key-file", str(path))

    def test_authenticated_roundtrip_and_deterministic_output(self):
        (self.root / "app").write_text("release")
        key = self.make_key()
        self.assertEqual(self.run_cli("snapshot", *key).returncode, 0)
        first = self.manifest.read_bytes()
        self.manifest.unlink()
        self.assertEqual(self.run_cli("snapshot", *key).returncode, 0)
        self.assertEqual(self.manifest.read_bytes(), first)
        self.assertEqual(json.loads(first)["version"], 2)
        report = self.run_cli("verify", *key)
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertTrue(json.loads(report.stdout)["authenticated"])

    def test_tamper_wrong_key_and_missing_key_are_errors(self):
        (self.root / "app").write_text("release")
        key = self.make_key()
        self.assertEqual(self.run_cli("snapshot", *key).returncode, 0)
        self.assertIn("requires --key-file", self.run_cli("verify").stderr)
        self.assertIn("authentication failed", self.run_cli("verify", *self.make_key(b"y")).stderr)
        self.make_key()
        doc = json.loads(self.manifest.read_text())
        doc["files"]["app"]["mode"] ^= 1
        self.manifest.write_text(json.dumps(doc))
        result = self.run_cli("verify", *key)
        self.assertEqual(result.returncode, 2)
        self.assertIn("authentication failed", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_authenticated_mode_rejects_unsigned_downgrade(self):
        self.assertEqual(self.run_cli("snapshot").returncode, 0)
        result = self.run_cli("verify", *self.make_key())
        self.assertEqual(result.returncode, 2)
        self.assertIn("unsigned baseline rejected", result.stderr)

    def test_drift_policy_reports_even_nonblocking_findings(self):
        self.assertEqual(self.run_cli("snapshot").returncode, 0)
        (self.root / "added").touch()
        outcome = self.run_cli("verify", "--fail-on", "content", "--fail-on", "missing")
        self.assertEqual(outcome.returncode, 0)
        report = json.loads(outcome.stdout)
        self.assertEqual(report["status"], "drift")
        self.assertEqual(report["summary"]["added"], 1)
        self.assertTrue(report["policy"]["passed"])
        self.assertEqual(self.run_cli("verify", "--fail-on", "added").returncode, 1)

    def test_key_location_and_length_validation(self):
        inside = self.root / "not-for-commits"
        inside.write_bytes(b"x" * 32)
        self.assertEqual(self.run_cli("snapshot", "--key-file", str(inside)).returncode, 2)
        outside = self.base / "short"
        outside.write_bytes(b"x" * 31)
        self.assertIn("32 binary bytes", self.run_cli("snapshot", "--key-file", str(outside)).stderr)

    def test_snapshot_rejects_verify_only_flag(self):
        self.assertEqual(self.run_cli("snapshot", "--fail-on", "content").returncode, 2)
        self.assertFalse(self.manifest.exists())

if __name__ == "__main__":
    unittest.main()
