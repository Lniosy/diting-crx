import os
import shutil
import tempfile
import unittest

from server import crx, manifest as mf, static
from tests.helpers import FIXTURE, zip_dir


class StaticScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        crx.unpack(zip_dir(FIXTURE), os.path.join(cls.tmp, "root"))
        cls.root = os.path.join(cls.tmp, "root")
        cls.manifest = mf.analyze_manifest(cls.root, "manifest.json")
        cls.files = []
        for base, _, names in os.walk(cls.root):
            for name in names:
                path = os.path.join(base, name)
                cls.files.append({"path": os.path.relpath(path, cls.root),
                                  "size": os.path.getsize(path)})
        cls.out = static.scan(cls.root, cls.files, cls.manifest)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_core_rules_fire(self):
        ids = {f["rule_id"] for f in self.out["findings"]}
        required = {"CODE001", "CODE006", "CODE007", "MSG002", "MSG004",
                    "PERM001", "PERM002", "PERM003", "PERM015", "PERM016",
                    "PERM018", "SUP002"}
        missing = required - ids
        self.assertFalse(missing, "missing rules: %s" % sorted(missing))

    def test_score_and_verdict(self):
        self.assertGreaterEqual(self.out["score"], 70)
        self.assertEqual(self.out["verdict"], "高危")

    def test_paywall_capability(self):
        keys = {c["key"] for c in self.out["capabilities"]}
        self.assertIn("paywall_bypass", keys)

    def test_secrets_are_masked(self):
        secrets = [f for f in self.out["findings"] if f["category"] == "凭据泄露"]
        self.assertTrue(secrets)
        raw = "test-only-placeholder-key"
        for finding in secrets:
            self.assertNotIn(raw, finding["snippet"])
            self.assertNotIn(raw, finding["evidence"])

    def test_findings_are_bounded_and_ranked(self):
        severities = [f["severity"] for f in self.out["findings"]]
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.assertEqual(severities, sorted(severities, key=lambda s: order[s]))
        self.assertLessEqual(len(self.out["findings"]), 200)


if __name__ == "__main__":
    unittest.main()
