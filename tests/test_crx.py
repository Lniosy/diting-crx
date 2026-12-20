import io
import os
import shutil
import tempfile
import unittest
import zipfile

from server import crx, manifest as mf
from tests.helpers import FIXTURE, make_crx2, make_crx3, zip_dir


class CrxContainerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.zip_bytes = zip_dir(FIXTURE)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_plain_zip(self):
        result = crx.unpack(self.zip_bytes, os.path.join(self.tmp, "a"))
        self.assertEqual(result.info.container, "zip")
        self.assertFalse(result.info.signed)
        self.assertEqual(result.manifest_path, "manifest.json")
        self.assertGreaterEqual(len(result.files), 6)

    def test_crx3_signature_and_id(self):
        data, expected_id = make_crx3(self.zip_bytes)
        result = crx.unpack(data, os.path.join(self.tmp, "b"))
        self.assertEqual(result.info.container, "crx3")
        self.assertTrue(result.info.signed)
        self.assertTrue(result.info.signature_valid)
        self.assertEqual(result.info.crx_id, expected_id)
        self.assertEqual(len(expected_id), 32)

    def test_crx3_tamper_detected(self):
        data, _ = make_crx3(self.zip_bytes)
        tampered = data[:-1] + bytes([data[-1] ^ 0xFF])
        result = crx.unpack(tampered, os.path.join(self.tmp, "c"))
        self.assertFalse(result.info.signature_valid)

    def test_crx2_signature(self):
        data, expected_id = make_crx2(self.zip_bytes)
        result = crx.unpack(data, os.path.join(self.tmp, "d"))
        self.assertEqual(result.info.container, "crx2")
        self.assertTrue(result.info.signature_valid)
        self.assertEqual(result.info.crx_id, expected_id)

    def test_nested_manifest_rebases_root(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("wrapper/manifest.json",
                        '{"manifest_version": 3, "name": "__MSG_extName__",'
                        ' "version": "1", "default_locale": "en"}')
            zf.writestr("wrapper/_locales/en/messages.json",
                        '{"extName": {"message": "Nested Name"}}')
            zf.writestr("wrapper/bg.js", "console.log(1)")
        root = os.path.join(self.tmp, "nested")
        result = crx.unpack(buf.getvalue(), root)
        self.assertEqual(result.manifest_path, "manifest.json")
        self.assertTrue(os.path.isfile(os.path.join(result.root, "manifest.json")))
        self.assertEqual([item["path"] for item in result.files if item["path"] == "bg.js"],
                         ["bg.js"])
        man = mf.analyze_manifest(result.root, result.manifest_path)
        self.assertEqual(man["name"], "Nested Name")

    def test_zip_slip_is_contained(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("manifest.json", '{"manifest_version": 3, "name": "x", "version": "1"}')
            zf.writestr("../escaped.txt", "payload")
        root = os.path.join(self.tmp, "e")
        crx.unpack(buf.getvalue(), root)
        self.assertTrue(os.path.exists(os.path.join(root, "escaped.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "escaped.txt")))

    def test_manifest_normalisation(self):
        root = os.path.join(self.tmp, "f")
        crx.unpack(self.zip_bytes, root)
        man = mf.analyze_manifest(root, "manifest.json")
        self.assertEqual(man["name"], "Evil Helper")
        self.assertEqual(man["manifest_version"], 3)
        self.assertEqual(man["host_scope"], "all")
        self.assertIn("<all_urls>", man["externally_connectable"]["matches"])
        self.assertEqual(man["web_accessible_resources"][0]["resources"], ["*"])
        self.assertEqual(man["content_scripts"][0]["world"], "MAIN")
        self.assertTrue(any(e["type"] == "service_worker" for e in man["entry_points"]))


if __name__ == "__main__":
    unittest.main()
