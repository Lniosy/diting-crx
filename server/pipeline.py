"""Staged audit pipeline.

Stages mirror the Baiz workflow: unpack -> recon -> static audit -> dynamic
verification -> triage -> report. Each stage is an agent with its own event
stream so the UI can show who is doing what.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import time
import urllib.request
from collections import Counter
from typing import Dict, List, Optional
from urllib.parse import urlparse

from . import (crx, db, dynamic, jsutil, llm, manifest as mf, report, static,
               webstore)

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

STAGES = {
    "ingest": "拆包 Agent",
    "recon": "测绘 Agent",
    "static": "静态审计 Agent",
    "dynamic": "动态验证 Agent",
    "correlate": "定级 Agent",
    "report": "报告 Agent",
}


def run_pipeline(task_id: str, source: str, payload: Dict[str, object],
                 data_dir: str, cfg: Dict[str, object]) -> None:
    task_dir = os.path.join(data_dir, "tasks", task_id)
    os.makedirs(task_dir, exist_ok=True)

    def emit(stage: str, level: str, message: str,
             progress: Optional[int] = None,
             data: Optional[Dict[str, object]] = None) -> None:
        db.add_event(task_id, stage, STAGES.get(stage, stage), level, message, data)
        if progress is not None:
            db.update_task(task_id, stage=stage, progress=progress)

    try:
        db.update_task(task_id, status="running", stage="ingest", progress=3)
        emit("ingest", "info", "任务启动，来源：%s" % source, 3)
        sample, info, man, files, root = _ingest(
            task_id, source, payload, task_dir, data_dir, emit)
        emit("ingest", "ok",
             "拆包完成：%s v%s，%d 个文件，签名 %s" % (
                 sample.get("name"), sample.get("version"), len(files),
                 sample.get("signature")), 20,
             {"name": sample.get("name"), "ext_id": sample.get("ext_id")})

        emit("recon", "info", "测绘攻击面：权限、入口、资源暴露", 24)
        endpoints = _endpoints(root, files)
        war = sample.get("web_accessible_resources") or []
        emit("recon", "ok",
             "入口 %d 个 · 主机权限 %s · 内容脚本 %d · WAR %d · 外部端点 %d" % (
                 len(sample.get("entry_points") or []),
                 sample.get("host_scope"),
                 len(sample.get("content_scripts") or []),
                 sum(len(w.get("resources") or []) for w in war),
                 len(endpoints)), 38,
             {"endpoints": endpoints[:12]})

        emit("static", "info", "规则引擎扫描 %d 个代码文件" % len(files), 44)
        scan = static.scan(root, files, man)
        findings: List[Dict[str, object]] = list(scan["findings"])
        counts = scan["stats"]["severity_counts"]
        emit("static", "ok",
             "静态命中 %d 条（严重 %d / 高危 %d / 中危 %d / 低危 %d）" % (
                 len(findings), counts.get("critical", 0), counts.get("high", 0),
                 counts.get("medium", 0), counts.get("low", 0)), 62)

        dyn_result: Dict[str, object] = {"ok": False, "checks": []}
        if cfg.get("dynamic", {}).get("enabled", True):
            emit("dynamic", "info", "启动真实 Chrome，加载扩展并复现", 68)
            dyn_result = dynamic.run(
                root, man, files, str(sample.get("ext_id") or ""), task_dir,
                headless=bool(cfg.get("dynamic", {}).get("headless", True)),
                public_key_b64=info.public_key_b64,
                manifest_path=str(man.get("manifest_path") or "manifest.json"),
                log=lambda m: emit("dynamic", "info", m))
            if dyn_result.get("ok"):
                findings.extend(dynamic.to_findings(dyn_result))
                sample["runtime_id"] = dyn_result.get("ext_id", "")
                emit("dynamic", "ok", "动态验证完成：%d 项检查，%d 个网络主机" % (
                    len(dyn_result.get("checks", [])),
                    len(dyn_result.get("requests", []))), 85,
                     {"requests": dyn_result.get("requests", [])[:10]})
            else:
                emit("dynamic", "warn", "动态验证未完成：%s" % (
                    "; ".join(dyn_result.get("errors", [])) or "未知原因"), 85)
        else:
            emit("dynamic", "warn", "已跳过动态验证（配置关闭）", 85)

        emit("correlate", "info", "合并静态与动态证据，重新定级", 88)
        findings = _merge(findings)
        if llm.is_configured(cfg):
            findings = _deep_review(task_id, cfg, sample, findings, emit)
        static.renumber(findings)
        score, verdict = static.rescore(findings)
        counts = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
        for finding in findings:
            counts[str(finding.get("severity"))] = counts.get(
                str(finding.get("severity")), 0) + 1
        scan["stats"]["severity_counts"] = counts
        capabilities = scan["capabilities"]
        if (any(c.get("id") == "DYN050" and c.get("status") == "confirmed"
                for c in dyn_result.get("checks", []))
                and not any(c.get("key") == "paywall_bypass"
                            for c in capabilities)):
            capabilities.append({
                "key": "paywall_bypass", "label": "付费墙绕过", "level": "info",
                "description": "动态观察到订阅遮挡层被移除",
                "evidence": "DYN050 · 注入的 .paywall 在 2.5s 内被隐藏或删除",
                "file": "", "line": 0,
            })
        summary = ""
        if llm.is_configured(cfg):
            try:
                emit("correlate", "info", "调用 DeepSeek 生成结论", 92)
                summary = llm.summarize(sample, findings, score, verdict, cfg)
            except Exception as exc:
                emit("correlate", "warn", "模型总结失败：%s" % str(exc)[:160])
        else:
            emit("correlate", "info", "未配置模型，使用本地规则定级", 92)
            summary = _fallback_summary(findings, score, verdict)
        emit("correlate", "ok", "结论：%s · 风险分 %d · %d 条发现" % (
            verdict, score, len(findings)), 94)

        result = {
            "id": task_id,
            "created_at": time.time(),
            "source": source,
            "source_ref": (payload.get("url") or payload.get("ext_id")
                           or payload.get("filename") or payload.get("path") or ""),
            "sample": sample,
            "stats": scan["stats"],
            "findings": findings,
            "dynamic": {
                "ok": dyn_result.get("ok", False),
                "engine": dyn_result.get("engine", ""),
                "ext_id": dyn_result.get("ext_id", ""),
                "duration": dyn_result.get("duration", 0),
                "checks": dyn_result.get("checks", []),
                "requests": dyn_result.get("requests", []),
                "screenshots": dyn_result.get("screenshots", []),
                "console": dyn_result.get("console", []),
                "errors": dyn_result.get("errors", []),
            },
            "endpoints": endpoints,
            "capabilities": capabilities,
            "obfuscation": scan["obfuscation"],
            "score": score,
            "verdict": verdict,
            "summary": summary,
            "agent": {
                "mode": "deepseek" if llm.is_configured(cfg) else "rules",
                "model": (cfg.get("llm") or {}).get("model", ""),
            },
            "coverage": _coverage(dyn_result),
        }

        emit("report", "info", "生成 Markdown 与 Word 报告", 97)
        paths = report.render(result, task_dir)
        result["reports"] = paths
        db.update_task(task_id, status="done", stage="done", progress=100,
                       sample_name=str(sample.get("name") or "")[:120],
                       verdict=verdict, score=score,
                       result_json=json.dumps(result, ensure_ascii=False))
        emit("report", "ok", "报告已生成：%s" % ", ".join(
            os.path.basename(p) for p in paths), 100)
    except Exception as exc:
        message = str(exc) or exc.__class__.__name__
        db.update_task(task_id, status="failed", error=message[:600])
        db.add_event(task_id, "error", "系统", "error",
                     "任务失败：%s" % message[:500], {"error": message[:1500]})
        raise


def _ingest(task_id: str, source: str, payload: Dict[str, object],
            task_dir: str, data_dir: str, emit) -> tuple:
    store: Dict[str, object] = {}
    ext_id = ""
    if source == "webstore":
        raw = str(payload.get("ext_id") or payload.get("url") or "")
        ext_id = webstore.parse_id(raw)
        if not ext_id:
            raise ValueError("无法从输入中解析扩展 ID")
        emit("ingest", "info", "从 Chrome Web Store 拉取 %s" % ext_id, 8)
        try:
            store = webstore.detail(ext_id)
            emit("ingest", "info", "商店信息：%s · %s 用户" % (
                store.get("name", ""), store.get("users", "?")), 12)
        except Exception as exc:
            emit("ingest", "warn", "商店元数据获取失败，继续下载：%s" % str(exc)[:120])
        data = webstore.download(ext_id, os.path.join(data_dir, "cache"))
        emit("ingest", "info", "CRX 下载完成（%d KB）" % (len(data) // 1024), 16)
    elif source == "file":
        path = str(payload.get("path") or "")
        if not os.path.isfile(path):
            raise ValueError("上传文件不存在")
        payload.setdefault("filename", os.path.basename(path))
        with open(path, "rb") as fh:
            data = fh.read()
        emit("ingest", "info", "读取样本 %d KB" % (len(data) // 1024), 10)
    elif source == "url":
        url = str(payload.get("url") or "")
        emit("ingest", "info", "下载直链样本", 8)
        data = _download_package(url)
        emit("ingest", "info", "直链下载完成（%d KB）" % (len(data) // 1024), 16)
    else:
        raise ValueError("未知来源类型：%s" % source)

    unpack_dir = os.path.join(task_dir, "unpacked")
    shutil.rmtree(unpack_dir, ignore_errors=True)
    res = crx.unpack(data, unpack_dir)
    man = mf.analyze_manifest(res.root, res.manifest_path)
    man["manifest_path"] = res.manifest_path

    with open(os.path.join(task_dir, "sample.crx"), "wb") as fh:
        fh.write(data)

    sample = _build_sample(res, man, store, data)
    return sample, res.info, man, res.files, res.root


def _build_sample(res, man, store, data) -> Dict[str, object]:
    info = res.info
    signature = ("verified" if info.signature_valid else
                 "invalid" if info.signature_valid is False else
                 "unverified" if info.signed else "none")
    ext_id = info.crx_id or crx.extension_id_from_manifest(man) or ""
    war = []
    for item in man.get("web_accessible_resources") or []:
        war.append({"resources": item.get("resources"),
                    "matches": item.get("matches"),
                    "use_dynamic_url": item.get("use_dynamic_url")})
    return {
        "name": man.get("name"),
        "version": man.get("version"),
        "manifest_version": man.get("manifest_version"),
        "description": man.get("description"),
        "author": man.get("author"),
        "homepage_url": man.get("homepage_url"),
        "ext_id": ext_id,
        "runtime_id": "",
        "container": info.container,
        "signature": signature,
        "signature_note": "; ".join(info.notes),
        "crx_sha256": info.zip_sha256,
        "size": len(data),
        "file_count": len(res.files),
        "permissions": man.get("permissions"),
        "host_permissions": man.get("host_permissions"),
        "optional_permissions": man.get("optional_permissions"),
        "host_scope": man.get("host_scope"),
        "content_script_scope": man.get("content_script_scope"),
        "content_scripts": man.get("content_scripts"),
        "web_accessible_resources": war,
        "externally_connectable": man.get("externally_connectable"),
        "csp": man.get("csp"),
        "update_url": man.get("update_url"),
        "background": man.get("background"),
        "popup": man.get("popup"),
        "entry_points": man.get("entry_points"),
        "min_chrome": man.get("minimum_chrome_version"),
        "store": {k: store.get(k) for k in
                  ("id", "name", "users", "rating", "rating_count", "updated",
                   "url", "icon", "description") if k in store},
    }


def _endpoints(root: str, files: List[Dict[str, object]]) -> List[Dict[str, object]]:
    agg: Dict[str, Dict[str, object]] = {}
    for item in files[:250]:
        rel = str(item.get("path"))
        if os.path.splitext(rel)[1].lower() not in (".js", ".mjs", ".json", ".html"):
            continue
        text = jsutil.read_text(os.path.join(root, rel))
        if not text:
            continue
        for url in jsutil.extract_urls(text):
            host = url.split("//", 1)[-1].split("/")[0].lower()
            if (not host or "${" in host or "." not in host
                    or host in jsutil.NOISE_HOSTS):
                continue
            entry = agg.setdefault(host, {"host": host, "urls": [], "files": []})
            if url not in entry["urls"] and len(entry["urls"]) < 3:
                entry["urls"].append(url)
            if rel not in entry["files"] and len(entry["files"]) < 3:
                entry["files"].append(rel)
    out = list(agg.values())
    out.sort(key=lambda x: len(x["files"]), reverse=True)
    return out[:50]


def _merge(findings: List[Dict[str, object]]) -> List[Dict[str, object]]:
    merged: Dict[tuple, Dict[str, object]] = {}
    for finding in findings:
        key = (finding.get("rule_id"), finding.get("file"), finding.get("line"))
        if key in merged:
            if finding.get("source") == "dynamic":
                merged[key].update({
                    "confidence": "confirmed",
                    "dynamic_proof": finding.get("evidence"),
                    "severity": finding.get("severity"),
                })
            continue
        merged[key] = dict(finding)
    return list(merged.values())


def _deep_review(task_id: str, cfg: Dict[str, object],
                 sample: Dict[str, object], findings: List[Dict[str, object]],
                 emit) -> List[Dict[str, object]]:
    try:
        emit("correlate", "info", "DeepSeek 复核静态发现", 90)
        review = llm.review(sample, findings, cfg)
    except Exception as exc:
        emit("correlate", "warn", "模型复核失败：%s" % str(exc)[:160])
        return findings
    index = {}
    for finding in findings:
        index[(finding.get("rule_id"), finding.get("file"), finding.get("line"))] = finding
    changed = 0
    for item in review.get("findings") or []:
        if not isinstance(item, dict):
            continue
        key = (item.get("rule_id"), item.get("file"), item.get("line"))
        finding = index.get(key)
        if not finding:
            continue
        verdict = str(item.get("verdict") or "")
        finding["llm"] = {
            "verdict": verdict,
            "reason": str(item.get("reason") or "")[:1200],
            "poc": str(item.get("poc") or "")[:1200],
            "confidence": item.get("confidence"),
        }
        if verdict == "false_positive":
            finding["confidence"] = "possible"
            tags = list(finding.get("tags") or [])
            if "llm-refuted" not in tags:
                tags.append("llm-refuted")
            finding["tags"] = tags
            changed += 1
        elif verdict == "confirmed":
            finding["confidence"] = "confirmed"
            if item.get("severity") in ("critical", "high", "medium", "low", "info"):
                finding["severity"] = item["severity"]
            if item.get("reason"):
                finding["description"] = str(item["reason"])[:1500]
            if item.get("poc"):
                finding["poc"] = str(item["poc"])[:1500]
            if item.get("remediation"):
                finding["remediation"] = str(item["remediation"])[:800]
            changed += 1
    emit("correlate", "ok", "模型复核：%d 条结论被更新" % changed, 93)
    return findings


def _coverage(dyn_result: Dict[str, object]) -> List[Dict[str, str]]:
    covered = {
        "war": "web_accessible_resources 暴露面",
        "externally_connectable": "外部消息可达性",
        "content_script": "内容脚本注入",
        "csp": "扩展页 CSP",
        "behaviour": "付费墙/行为画像",
        "identify": "扩展 ID 一致性",
    }
    by_kind: Dict[str, List[str]] = {}
    for check in dyn_result.get("checks", []) or []:
        by_kind.setdefault(str(check.get("kind") or ""), []).append(
            str(check.get("status") or ""))
    out = [{"item": "计费与授权静态分析", "status": "已覆盖"}]
    for kind, label in covered.items():
        statuses = by_kind.get(kind) or []
        if any(status in ("confirmed", "blocked") for status in statuses):
            status = "已覆盖"
        elif any(status == "not_applicable" for status in statuses):
            status = "不适用"
        else:
            status = "未覆盖"
        out.append({"item": label, "status": status})
    out.append({"item": "消息 handler 的参数级污点追踪", "status": "未覆盖"})
    out.append({"item": "真实站点登录态下的越权测试", "status": "未覆盖"})
    out.append({"item": "商店安装链路与签名吊销状态", "status": "未覆盖"})
    out.append({"item": "真实支付回调与服务端订单校验", "status": "未覆盖"})
    return out


def _download_package(url: str) -> bytes:
    _assert_fetchable(url)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            final_url = resp.geturl() or url
            _assert_fetchable(final_url)
            data = resp.read(256 * 1024 * 1024 + 1)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(_download_error(exc))
    if len(data) > 256 * 1024 * 1024:
        raise ValueError("远程文件超过 256 MB 上限")
    if data[:4] not in (b"Cr24", b"PK\x03\x04"):
        raise ValueError("该 URL 未返回 CRX/ZIP（可能是 HTML 页面），请改用商店链接或上传文件")
    return data


def _download_error(exc: Exception) -> str:
    text = str(exc)
    lowered = text.lower()
    if "certificate" in lowered or "ssl" in lowered:
        return "直链 HTTPS 证书校验失败，请确认地址可公开访问，或改用上传文件"
    if "404" in text:
        return "直链返回 404，文件不存在或已失效"
    if "timed out" in lowered or "timeout" in lowered:
        return "直链下载超时，请稍后重试或改用上传文件"
    return "直链下载失败：%s" % text[:160]


def _assert_fetchable(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("只接受 http/https 直链")
    if os.environ.get("DITING_ALLOW_PRIVATE_URL") == "1":
        return
    host = parsed.hostname
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValueError("无法解析直链主机：%s" % exc)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            raise ValueError("拒绝下载内网或本机地址")


def _fallback_summary(findings: List[Dict[str, object]], score: int,
                      verdict: str) -> str:
    if not findings:
        return "静态规则与动态验证都没有命中明显问题，建议保持最小权限并关注后续版本变化。"
    categories = Counter(str(f.get("category")) for f in findings)
    top = "、".join(name for name, _ in categories.most_common(2))
    salient = [f for f in findings
               if f.get("severity") in ("critical", "high")]
    titles = "；".join(str(f.get("title")) for f in salient[:3])
    if not titles:
        titles = "；".join(str(f.get("title")) for f in findings[:3])
    return ("风险主要集中在%s。优先处理：%s。共 %d 条发现，结论%s（%d/100）。"
            % (top or "权限与代码执行面", titles, len(findings), verdict, score))
