import os
import shutil
import tempfile
import unittest

from docx import Document

from server import db, llm, pipeline
from tests.helpers import FIXTURE, zip_dir


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.data_dir = os.path.join(cls.tmp, "data")
        cls.zip_path = os.path.join(cls.tmp, "evil.zip")
        with open(cls.zip_path, "wb") as fh:
            fh.write(zip_dir(FIXTURE))
        db.init(cls.data_dir)
        cfg = llm.load_config(cls.data_dir)
        cfg["dynamic"] = {"enabled": False}
        cls.task_id = db.create_task("file", cls.zip_path, "Evil Helper")
        pipeline.run_pipeline(cls.task_id, "file",
                              {"path": cls.zip_path, "filename": "evil.zip"},
                              cls.data_dir, cfg)
        cls.task = db.get_task(cls.task_id)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_task_completes(self):
        self.assertEqual(self.task["status"], "done")
        self.assertEqual(self.task["verdict"], "高危")
        self.assertGreaterEqual(self.task["score"], 70)

    def test_findings_and_summary(self):
        result = self.task["result"]
        self.assertGreaterEqual(len(result["findings"]), 15)
        self.assertTrue(result["summary"])
        self.assertEqual(result["agent"]["mode"], "rules")
        self.assertIn("paywall_bypass", {c["key"] for c in result["capabilities"]})

    def test_reports_written(self):
        result = self.task["result"]
        md_path = os.path.join(self.data_dir, "tasks", self.task_id, "report.md")
        docx_path = os.path.join(self.data_dir, "tasks", self.task_id, "report.docx")
        self.assertTrue(os.path.isfile(md_path))
        self.assertTrue(os.path.isfile(docx_path))
        with open(md_path, encoding="utf-8") as fh:
            markdown = fh.read()
        self.assertIn("## 三、漏洞发现", markdown)
        self.assertIn("## 四、动态验证记录", markdown)
        self.assertIn("Evil Helper", markdown)
        document = Document(docx_path)
        self.assertGreater(len(document.paragraphs), 20)
        self.assertGreaterEqual(len(document.tables), 2)

    def test_events_recorded(self):
        events = db.get_events(self.task_id)
        agents = {event["agent"] for event in events}
        self.assertIn("拆包 Agent", agents)
        self.assertIn("报告 Agent", agents)
        self.assertGreaterEqual(len(events), 8)


if __name__ == "__main__":
    unittest.main()
