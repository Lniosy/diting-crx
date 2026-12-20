import os
import shutil
import tempfile
import unittest

from server import crx, manifest as mf, static
from tests.helpers import zip_dir

PAID = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "paid-ext")
QUIET = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "quiet-ext")


def scan_dir(path: str):
    tmp = tempfile.mkdtemp()
    root = os.path.join(tmp, "root")
    result = crx.unpack(zip_dir(path), root)
    man = mf.analyze_manifest(result.root, result.manifest_path)
    man["manifest_path"] = result.manifest_path
    out = static.scan(result.root, result.files, man)
    return tmp, result, out


class BillingScanTests(unittest.TestCase):
    def test_paid_extension_flags_client_side_billing(self):
        tmp, _, out = scan_dir(PAID)
        try:
            ids = {f["rule_id"] for f in out["findings"]}
            for rule_id in ("BILL001", "BILL002", "BILL003", "BILL004", "BILL005"):
                self.assertIn(rule_id, ids, rule_id)
            self.assertIn("paid_billing", {c["key"] for c in out["capabilities"]})
            self.assertGreaterEqual(out["score"], 30)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_quiet_extension_avoids_noisy_rules(self):
        tmp, result, out = scan_dir(QUIET)
        try:
            ids = {f["rule_id"] for f in out["findings"]}
            self.assertNotIn("PERM014", ids)
            self.assertNotIn("OBF003", ids)
            self.assertNotIn("MSG001", ids)
            self.assertNotIn("MSG005", ids)
            self.assertFalse(any(rule_id.startswith("BILL") for rule_id in ids))
            manifest_hits = [f for f in out["findings"] if f["file"] == "manifest.json"]
            self.assertTrue(all(f["line"] >= 1 for f in manifest_hits))
            self.assertEqual(result.manifest_path, "manifest.json")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
