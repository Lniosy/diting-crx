#!/usr/bin/env python3
"""Run the audit pipeline on a local CRX/ZIP/directory without the web server.

    python3 scripts/e2e.py tests/fixtures/evil-ext
    python3 scripts/e2e.py sample.crx --no-dynamic
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from server import db, llm, pipeline  # noqa: E402


def zip_dir(path: str) -> str:
    target = os.path.join(tempfile.mkdtemp(), "sample.zip")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
        for base, _, names in os.walk(path):
            for name in names:
                full = os.path.join(base, name)
                zf.write(full, os.path.relpath(full, path))
    return target


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("sample", help=".crx / .zip / directory")
    parser.add_argument("--data", default="", help="data directory (default: temp)")
    parser.add_argument("--no-dynamic", action="store_true")
    args = parser.parse_args()

    sample = os.path.abspath(args.sample)
    if os.path.isdir(sample):
        sample = zip_dir(sample)
    if not os.path.isfile(sample):
        print("sample not found: %s" % sample)
        return 2

    data_dir = args.data or os.path.join(tempfile.mkdtemp(), "data")
    db.init(data_dir)
    cfg = llm.load_config(data_dir)
    cfg["dynamic"] = {"enabled": not args.no_dynamic, "headless": True}

    task_id = db.create_task("file", sample, os.path.basename(sample))
    print("task %s" % task_id)
    pipeline.run_pipeline(task_id, "file", {"path": sample}, data_dir, cfg)

    task = db.get_task(task_id)
    if not task or task.get("status") != "done":
        print("failed: %s" % (task or {}).get("error"))
        return 1

    result = task["result"]
    sample_info = result["sample"]
    print("\n%s v%s  %s  score=%s" % (
        sample_info.get("name"), sample_info.get("version"),
        result.get("verdict"), result.get("score")))
    print("signature: %s (%s)" % (sample_info.get("signature"),
                                  sample_info.get("signature_note")))
    print("findings: %d" % len(result["findings"]))
    for finding in result["findings"][:12]:
        print("  %-8s %-9s %-10s %s" % (
            finding["id"], finding["severity"], finding["rule_id"],
            finding["title"]))
    print("\nreport: %s" % os.path.join(data_dir, "tasks", task_id, "report.md"))
    print("docx:   %s" % os.path.join(data_dir, "tasks", task_id, "report.docx"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
