"""FastAPI application: API, live events and the built web workbench."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import threading
import uuid
from typing import Dict, Optional

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import db, dynamic, llm, pipeline, rules, static, webstore

VERSION = "1.0.0"
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.environ.get("DITING_DATA", os.path.join(BASE_DIR, "data"))
WEB_DIR = os.path.join(BASE_DIR, "web", "dist")
MAX_UPLOAD = 200 * 1024 * 1024

app = FastAPI(title="谛听 Diting", version=VERSION)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8787", "http://localhost:8787",
                   "http://127.0.0.1:5173", "http://localhost:5173"],
    allow_methods=["*"], allow_headers=["*"])


class ScanUrl(BaseModel):
    url: str


class LLMConfigIn(BaseModel):
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    model: Optional[str] = None
    enabled: Optional[bool] = None


class DynamicConfigIn(BaseModel):
    enabled: Optional[bool] = None
    headless: Optional[bool] = None


@app.on_event("startup")
def _startup() -> None:
    os.makedirs(os.path.join(DATA_DIR, "tasks"), exist_ok=True)
    os.makedirs(os.path.join(DATA_DIR, "uploads"), exist_ok=True)
    os.makedirs(os.path.join(DATA_DIR, "cache"), exist_ok=True)
    db.init(DATA_DIR)


def _cfg() -> Dict[str, object]:
    cfg = llm.load_config(DATA_DIR)
    dyn = cfg.setdefault("dynamic", {})
    dyn.setdefault("enabled", True)
    dyn.setdefault("headless", True)
    return cfg


@app.get("/api/health")
def health() -> Dict[str, object]:
    cfg = _cfg()
    return {
        "ok": True,
        "version": VERSION,
        "chrome": dynamic.find_chrome(),
        "llm": llm.public_status(cfg),
        "dynamic": cfg.get("dynamic", {}),
        "data_dir": DATA_DIR,
    }


@app.get("/api/stats")
def stats() -> Dict[str, object]:
    return db.stats()


@app.get("/api/rules")
def rule_list() -> Dict[str, object]:
    seen = set()
    items = []
    for rule in rules.all_rules():
        if rule.id in seen:
            continue
        seen.add(rule.id)
        items.append({
            "id": rule.id, "title": rule.title, "severity": rule.severity,
            "category": rule.category, "description": rule.description,
            "impact": rule.impact, "remediation": rule.remediation,
            "cwe": rule.cwe, "tags": rule.tags, "source": rule.kind,
        })
    return {"rules": items, "count": len(items)}


@app.get("/api/prompt")
def prompt() -> Dict[str, object]:
    return {"prompt": llm.SECURITY_SYSTEM_PROMPT}


@app.get("/api/config")
def get_config() -> Dict[str, object]:
    cfg = _cfg()
    return {"llm": llm.public_status(cfg), "dynamic": cfg.get("dynamic", {}),
            "chrome": dynamic.find_chrome()}


@app.post("/api/config/llm")
def set_config(body: LLMConfigIn) -> Dict[str, object]:
    payload = {k: v for k, v in body.dict().items() if v is not None}
    status = llm.save_config(DATA_DIR, payload)
    return {"ok": True, "llm": status}


@app.post("/api/config/dynamic")
def set_dynamic(body: DynamicConfigIn) -> Dict[str, object]:
    cfg = llm.load_config(DATA_DIR)
    dyn = cfg.setdefault("dynamic", {})
    for key, value in body.dict().items():
        if value is not None:
            dyn[key] = value
    with open(os.path.join(DATA_DIR, "config.json"), "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
    return {"ok": True, "dynamic": dyn}


@app.post("/api/config/test")
def test_config() -> Dict[str, object]:
    cfg = _cfg()
    if not llm.is_configured(cfg):
        raise HTTPException(400, "未配置 API Key")
    try:
        reply = llm.chat(cfg, [
            {"role": "system", "content": llm.SECURITY_SYSTEM_PROMPT},
            {"role": "user", "content": "回复 JSON：{\"ok\": true, \"role\": \"crx-auditor\"}"},
        ])
        return {"ok": True, "reply": reply[:400]}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:400]}


@app.get("/api/store/search")
async def store_search(q: str = "", limit: int = 12) -> Dict[str, object]:
    if not q.strip():
        return {"items": []}
    from starlette.concurrency import run_in_threadpool
    try:
        items = await run_in_threadpool(webstore.search, q, limit)
        return {"items": items}
    except Exception as exc:
        raise HTTPException(502, "商店搜索失败：%s" % str(exc)[:200])


@app.get("/api/store/detail/{ext_id}")
async def store_detail(ext_id: str) -> Dict[str, object]:
    from starlette.concurrency import run_in_threadpool
    try:
        return await run_in_threadpool(webstore.detail, ext_id)
    except Exception as exc:
        raise HTTPException(502, "商店信息获取失败：%s" % str(exc)[:200])


def _start_task(source: str, ref: str, payload: Dict[str, object],
                name: str = "") -> Dict[str, object]:
    task_id = db.create_task(source, ref, name)
    cfg = _cfg()

    def worker() -> None:
        try:
            pipeline.run_pipeline(task_id, source, payload, DATA_DIR, cfg)
        except Exception:
            pass

    threading.Thread(target=worker, daemon=True).start()
    return {"task_id": task_id}


@app.post("/api/scan/url")
def scan_url(body: ScanUrl) -> Dict[str, object]:
    raw = body.url.strip()
    ext_id = webstore.parse_id(raw)
    if ext_id and ("chromewebstore" in raw or "chrome.google.com" in raw
                   or raw == ext_id):
        return _start_task("webstore", raw, {"ext_id": ext_id, "url": raw})
    if raw.startswith(("http://", "https://")) and raw.lower().split("?")[0].endswith(
            (".crx", ".zip")):
        return _start_task("url", raw, {"url": raw})
    if ext_id:
        return _start_task("webstore", raw, {"ext_id": ext_id, "url": raw})
    raise HTTPException(400, "请输入 Chrome 应用商店链接、扩展 ID 或 CRX 直链")


@app.post("/api/scan/upload")
def scan_upload(file: UploadFile = File(...)) -> Dict[str, object]:
    name = file.filename or "sample.crx"
    ext = os.path.splitext(name)[1].lower()
    if ext not in (".crx", ".zip"):
        raise HTTPException(400, "只接受 .crx 或 .zip 文件")
    target = os.path.join(DATA_DIR, "uploads", uuid.uuid4().hex + ext)
    size = 0
    with open(target, "wb") as fh:
        while True:
            chunk = file.file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_UPLOAD:
                fh.close()
                os.remove(target)
                raise HTTPException(413, "文件超过 200 MB 限制")
            fh.write(chunk)
    if size < 16:
        os.remove(target)
        raise HTTPException(400, "文件为空或过小")
    return _start_task("file", name, {"path": target, "filename": name}, name)


@app.get("/api/tasks")
def list_tasks(limit: int = 50, offset: int = 0) -> Dict[str, object]:
    return {"tasks": db.list_tasks(max(1, min(limit, 200)), offset)}


@app.get("/api/tasks/{task_id}")
def task_detail(task_id: str) -> Dict[str, object]:
    task = db.get_task(task_id)
    if not task:
        raise HTTPException(404, "任务不存在")
    return task


@app.get("/api/tasks/{task_id}/events")
def task_events(task_id: str, after: int = 0) -> Dict[str, object]:
    task = db.get_task(task_id)
    if not task:
        raise HTTPException(404, "任务不存在")
    return {"events": db.get_events(task_id, after),
            "status": task.get("status"), "progress": task.get("progress"),
            "stage": task.get("stage")}


@app.get("/api/tasks/{task_id}/stream")
async def task_stream(task_id: str) -> StreamingResponse:
    if not db.get_task(task_id):
        raise HTTPException(404, "任务不存在")

    async def generate():
        last = 0
        try:
            while True:
                events = db.get_events(task_id, last)
                for event in events:
                    last = int(event["seq"])
                    yield "data: %s\n\n" % json.dumps(event, ensure_ascii=False)
                task = db.get_task(task_id)
                if not task or task.get("status") in ("done", "failed"):
                    yield "event: end\ndata: {}\n\n"
                    break
                await asyncio.sleep(0.6)
        except asyncio.CancelledError:
            return

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


def _task_file(task_id: str, filename: str):
    task = db.get_task(task_id)
    if not task:
        raise HTTPException(404, "任务不存在")
    path = os.path.join(DATA_DIR, "tasks", task_id, filename)
    if not os.path.isfile(path):
        raise HTTPException(404, "文件不存在")
    return path, task


@app.get("/api/tasks/{task_id}/report.md")
def report_md(task_id: str):
    path, task = _task_file(task_id, "report.md")
    name = (task.get("sample_name") or "report").replace("/", "_")
    return FileResponse(path, media_type="text/markdown; charset=utf-8",
                        filename="%s-report.md" % name)


@app.get("/api/tasks/{task_id}/report.docx")
def report_docx(task_id: str):
    path, task = _task_file(task_id, "report.docx")
    name = (task.get("sample_name") or "report").replace("/", "_")
    return FileResponse(
        path, media_type="application/vnd.openxmlformats-officedocument"
                        ".wordprocessingml.document",
        filename="%s-report.docx" % name)


@app.get("/api/tasks/{task_id}/asset/{asset_path:path}")
def task_asset(task_id: str, asset_path: str):
    base = os.path.realpath(os.path.join(DATA_DIR, "tasks", task_id))
    path = os.path.realpath(os.path.join(base, asset_path))
    if not path.startswith(base + os.sep) or not os.path.isfile(path):
        raise HTTPException(404, "资源不存在")
    return FileResponse(path)


@app.delete("/api/tasks/{task_id}")
def remove_task(task_id: str) -> Dict[str, object]:
    if not db.delete_task(task_id):
        raise HTTPException(404, "任务不存在")
    shutil.rmtree(os.path.join(DATA_DIR, "tasks", task_id), ignore_errors=True)
    return {"ok": True}


if os.path.isdir(WEB_DIR):
    app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
