import os
import shutil
import tempfile
import unittest

from server import dynamic, manifest as mf


@unittest.skipIf(os.environ.get("CI", "").lower() == "true",
                 "dynamic Chrome test runs on a local desktop")
@unittest.skipUnless(dynamic.find_chrome(), "Chrome/Chromium not installed")
class DynamicTests(unittest.TestCase):
    def test_fixture_checks(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "fixtures", "evil-ext")
        man = mf.analyze_manifest(root, "manifest.json")
        files = [{"path": name, "size": 0} for name in (
            "manifest.json", "bg.js", "cs.js", "paywall.js", "config.json",
            "probe.txt", "vendor/jquery-1.12.4.min.js")]
        out_dir = tempfile.mkdtemp()
        try:
            result = dynamic.run(root, man, files, "", out_dir, timeout=45)
        finally:
            shutil.rmtree(out_dir, ignore_errors=True)

        self.assertTrue(result["ok"], result.get("errors"))
        self.assertLess(result["duration"], 45)
        checks = {c["id"]: c for c in result["checks"]}
        self.assertEqual(checks["DYN010"]["status"], "confirmed")
        self.assertEqual(checks["DYN020"]["status"], "confirmed")
        self.assertEqual(checks["DYN021"]["status"], "confirmed")
        self.assertEqual(checks["DYN030"]["status"], "confirmed")
        self.assertEqual(checks["DYN050"]["status"], "confirmed")
        self.assertIn("config.json", checks["DYN020"]["evidence"])

        findings = dynamic.to_findings(result)
        ids = {f["rule_id"] for f in findings}
        self.assertIn("DYN020", ids)
        self.assertIn("DYN030", ids)


if __name__ == "__main__":
    unittest.main()
