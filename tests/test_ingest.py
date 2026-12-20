import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from server import db, dynamic, llm, pipeline
from tests.helpers import FIXTURE, zip_dir


class _Handler(BaseHTTPRequestHandler):
    payload = b""

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Length", str(len(self.payload)))
        self.end_headers()
        self.wfile.write(self.payload)

    def log_message(self, *args):
        return


class ChromeFinderTests(unittest.TestCase):
    def test_finds_user_chrome_when_present(self):
        found = dynamic.find_chrome()
        local = os.path.join(os.environ.get("LOCALAPPDATA", ""),
                             "Google", "Chrome", "Application", "chrome.exe")
        if os.path.isfile(local):
            self.assertTrue(found)
            self.assertTrue(os.path.isfile(found))


class UrlIngestTests(unittest.TestCase):
    def test_direct_url_downloads_package(self):
        _Handler.payload = zip_dir(FIXTURE)
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        tmp = tempfile.mkdtemp()
        old = os.environ.get("DITING_ALLOW_PRIVATE_URL")
        os.environ["DITING_ALLOW_PRIVATE_URL"] = "1"
        try:
            db.init(tmp)
            cfg = llm.load_config(tmp)
            cfg["dynamic"] = {"enabled": False}
            url = "http://127.0.0.1:%d/eimadpbcbfnmbkopoojfekhnkhdbieeh.zip" % server.server_port
            task_id = db.create_task("url", url)
            pipeline.run_pipeline(task_id, "url", {"url": url}, tmp, cfg)
            task = db.get_task(task_id)
            self.assertEqual(task["status"], "done", task.get("error"))
            self.assertEqual(task["result"]["sample"]["name"], "Evil Helper")
        finally:
            if old is None:
                os.environ.pop("DITING_ALLOW_PRIVATE_URL", None)
            else:
                os.environ["DITING_ALLOW_PRIVATE_URL"] = old
            server.shutdown()
            server.server_close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_private_url_is_rejected(self):
        with self.assertRaises(ValueError):
            pipeline._download_package("http://127.0.0.1/sample.zip")


class CoverageTests(unittest.TestCase):
    def test_not_applicable_is_not_marked_covered(self):
        rows = pipeline._coverage({
            "checks": [
                {"kind": "csp", "status": "not_applicable"},
                {"kind": "war", "status": "confirmed"},
            ]
        })
        by_item = {row["item"]: row["status"] for row in rows}
        self.assertEqual(by_item["扩展页 CSP"], "不适用")
        self.assertEqual(by_item["web_accessible_resources 暴露面"], "已覆盖")
        self.assertEqual(by_item["计费与授权静态分析"], "已覆盖")


if __name__ == "__main__":
    unittest.main()
