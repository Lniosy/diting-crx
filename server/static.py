"""Static analysis: run rules, build findings, profile behaviour."""
from __future__ import annotations

import math
import os
import re
from typing import Dict, List, Optional

from . import jsutil
from .rules import (ALL_RULES, CAPABILITY_RULES, MANIFEST_RULES,
                    SEVERITY_WEIGHT, Hit, Rule, ScanContext)

PERMISSION_API = {
    "debugger": r"chrome\s*\.\s*debugger",
    "nativeMessaging": r"(?:sendNativeMessage|connectNative)",
    "webRequest": r"chrome\s*\.\s*webRequest",
    "webRequestBlocking": r"chrome\s*\.\s*webRequest",
    "cookies": r"chrome\s*\.\s*cookies",
    "history": r"chrome\s*\.\s*history",
    "tabs": r"chrome\s*\.\s*tabs",
    "clipboardRead": r"(?:clipboard\s*\.\s*readText|execCommand\s*\(\s*['\"]paste)",
    "scripting": r"chrome\s*\.\s*scripting",
    "downloads": r"chrome\s*\.\s*downloads",
    "management": r"chrome\s*\.\s*management",
    "proxy": r"chrome\s*\.\s*proxy",
    "storage": r"chrome\s*\.\s*storage",
    "alarms": r"chrome\s*\.\s*alarms",
    "identity": r"chrome\s*\.\s*identity",
    "bookmarks": r"chrome\s*\.\s*bookmarks",
    "notifications": r"chrome\s*\.\s*notifications",
    "contextMenus": r"chrome\s*\.\s*contextMenus",
    "declarativeNetRequest": r"chrome\s*\.\s*declarativeNetRequest",
    "webNavigation": r"chrome\s*\.\s*webNavigation",
    "fontSettings": r"chrome\s*\.\s*fontSettings",
    "privacy": r"chrome\s*\.\s*privacy",
    "browsingData": r"chrome\s*\.\s*browsingData",
    "contentSettings": r"chrome\s*\.\s*contentSettings",
    "sessions": r"chrome\s*\.\s*sessions",
    "topSites": r"chrome\s*\.\s*topSites",
    "pageCapture": r"chrome\s*\.\s*pageCapture",
    "tabCapture": r"chrome\s*\.\s*tabCapture",
    "desktopCapture": r"chrome\s*\.\s*desktopCapture",
    "userScripts": r"chrome\s*\.\s*userScripts",
}

CAPABILITY_META = {
    "paywall_bypass": ("付费墙绕过", "info",
                       "检测到移除订阅墙/付费墙遮挡层的逻辑"),
    "adblock": ("广告与追踪器拦截", "info", "包含广告域名或拦截规则"),
    "fingerprint": ("浏览器指纹相关 API", "info",
                    "读取 Canvas/WebGL/音频等接口，可能用于图像处理，也可能用于追踪"),
    "automation": ("页面自动化操作", "info", "自动点击、填表或提交"),
    "harvest": ("页面数据采集", "high", "批量读取输入框/剪贴板/表单内容"),
    "anti_debug": ("反调试与反分析", "low", "包含 debugger 或 devtools 检测"),
    "remote_config": ("远程配置驱动", "medium", "远端配置可改变扩展行为"),
    "paid_billing": ("收费与授权", "medium",
                     "扩展包含会员、许可证或试用校验，需要确认是否只在客户端判断"),
}


def _used_permissions(ctx: ScanContext) -> set:
    used = set()
    blob = "\n".join(ctx.masked(p) for p in ctx.code_files[:120])
    for perm, pattern in PERMISSION_API.items():
        if re.search(pattern, blob):
            used.add(perm)
    return used


def _hits_to_findings(rule: Rule, hits: List[Hit]) -> List[Dict[str, object]]:
    out = []
    for hit in hits:
        vendored = any(h in hit.file.lower() for h in
                       ("vendor/", "node_modules/", "jquery", "lodash", ".min.js"))
        confidence = rule.confidence
        tags = list(rule.tags)
        severity = rule.severity
        if vendored:
            tags.append("vendored")
            confidence = "possible"
        out.append({
            "rule_id": rule.id,
            "title": rule.title,
            "severity": severity,
            "category": rule.category,
            "confidence": confidence,
            "description": rule.description,
            "impact": rule.impact,
            "remediation": rule.remediation,
            "cwe": rule.cwe,
            "tags": tags,
            "file": hit.file,
            "line": hit.line,
            "snippet": hit.snippet,
            "evidence": hit.evidence,
            "source": "static",
            "references": rule.references,
        })
    return out


def _scan_code_rule(rule: Rule, ctx: ScanContext) -> List[Hit]:
    hits: List[Hit] = []
    exts = rule.exts or {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue",
                         ".html", ".htm"}
    count = 0
    for rel in ctx.code_files:
        if os.path.splitext(rel)[1].lower() not in exts:
            continue
        if count >= rule.max_hits:
            break
        text = ctx.read(rel)
        if not text:
            continue
        masked = ctx.commented(rel) if rule.needs_strings else ctx.masked(rel)
        per_file = 0
        seen_lines = set()
        for pattern, label in rule.patterns:
            if per_file >= rule.per_file or count >= rule.max_hits:
                break
            for m in re.finditer(pattern, masked, re.I):
                if per_file >= rule.per_file or count >= rule.max_hits:
                    break
                line = jsutil.line_of(text, m.start())
                if line in seen_lines:
                    continue
                lo = max(0, m.start() - rule.window)
                hi = min(len(masked), m.end() + rule.window)
                window = masked[lo:hi]
                if rule.require_near and not re.search(rule.require_near, window, re.I):
                    continue
                if rule.forbid_near and re.search(rule.forbid_near, window, re.I):
                    continue
                seen_lines.add(line)
                per_file += 1
                count += 1
                hits.append(Hit(file=rel, line=line,
                                snippet=jsutil.snippet(text, line),
                                evidence=label))
    return hits


def scan(root: str, files: List[Dict[str, object]],
         manifest: Dict[str, object]) -> Dict[str, object]:
    ctx = ScanContext(root, files, manifest)
    manifest["_used_permissions"] = sorted(_used_permissions(ctx))

    findings: List[Dict[str, object]] = []

    for rule in MANIFEST_RULES:
        if rule.manifest_check is None:
            continue
        try:
            hits = rule.manifest_check(manifest) or []
        except Exception:
            hits = []
        findings.extend(_hits_to_findings(rule, hits))

    for rule in ALL_RULES:
        hits = _scan_code_rule(rule, ctx)
        findings.extend(_hits_to_findings(rule, hits))

    findings.extend(_secret_findings(ctx))
    findings.extend(_obfuscation_findings(ctx))
    findings = _drop_checked_listeners(findings, ctx)
    _locate_manifest_hits(findings, ctx)

    findings = _dedupe(findings)
    for idx, finding in enumerate(findings, 1):
        finding["id"] = "F-%03d" % idx
        finding["weight"] = _weight(finding)

    score = _score(findings)
    return {
        "findings": findings,
        "score": score,
        "verdict": _verdict(score, findings),
        "stats": _stats(findings, files, manifest),
        "endpoints": _endpoints(ctx),
        "capabilities": _capabilities(ctx, findings),
        "obfuscation": _obfuscation_report(ctx),
        "secrets": [f for f in findings if f["category"] == "凭据泄露"],
    }


def rescore(findings: List[Dict[str, object]]) -> tuple:
    """Recompute weight, score and verdict after dynamic/LLM merging."""
    for finding in findings:
        finding["weight"] = _weight(finding)
    score = _score(findings)
    return score, _verdict(score, findings)


def renumber(findings: List[Dict[str, object]]) -> None:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order.get(str(f.get("severity")), 9),
                                 str(f.get("rule_id"))))
    for idx, finding in enumerate(findings, 1):
        finding["id"] = "F-%03d" % idx


def _weight(finding: Dict[str, object]) -> int:
    base = SEVERITY_WEIGHT.get(str(finding["severity"]), 1)
    factor = {"confirmed": 1.0, "likely": 0.8, "possible": 0.5}.get(
        str(finding["confidence"]), 0.8)
    if "vendored" in finding.get("tags", []):
        factor *= 0.5
    return int(round(base * factor))


VULN_PREFIXES = ("CODE", "MSG", "EXFIL", "SEC", "SUP", "OBF", "BILL")


def _score(findings: List[Dict[str, object]]) -> int:
    """Distinct-rule scoring: repeated hits of one rule must not multiply risk."""
    best: Dict[str, int] = {}
    cats: Dict[str, str] = {}
    for f in findings:
        if "llm-refuted" in (f.get("tags") or []):
            continue
        rid = str(f["rule_id"])
        cats[rid] = str(f["category"])
        best[rid] = max(best.get(rid, 0), int(f.get("weight", 0)))
    vuln = 0
    surface = 0
    for rid, weight in best.items():
        if rid.startswith(VULN_PREFIXES):
            vuln += weight
        else:
            surface += weight
    raw = vuln + surface * 0.35
    if raw <= 0:
        return 0
    score = 100 * (1 - math.exp(-raw / 70.0))
    if vuln == 0:
        score = min(score, 45)
    return int(round(score))


def _verdict(score: int, findings: List[Dict[str, object]]) -> str:
    if not findings:
        return "未发现明显风险"
    active = [f for f in findings if "llm-refuted" not in (f.get("tags") or [])]
    critical = any(
        f.get("severity") == "critical"
        and f.get("confidence") in ("confirmed", "likely") for f in active)
    confirmed_high = any(
        f.get("severity") in ("critical", "high")
        and f.get("confidence") == "confirmed" for f in active)
    if critical:
        return "高危"
    if score >= 55:
        return "高危"
    if score >= 30 or confirmed_high:
        return "中危"
    if score >= 8:
        return "低危"
    return "需人工复核"


def _dedupe(findings: List[Dict[str, object]]) -> List[Dict[str, object]]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ordered = sorted(findings, key=lambda x: (order.get(str(x["severity"]), 9),
                                              str(x["rule_id"])))
    occurrences: Dict[str, int] = {}
    for f in ordered:
        rid = str(f["rule_id"])
        occurrences[rid] = occurrences.get(rid, 0) + 1
    per_rule_cap = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 1}
    seen = set()
    counts: Dict[str, int] = {}
    out = []
    for f in ordered:
        rid = str(f["rule_id"])
        if counts.get(rid, 0) >= per_rule_cap.get(str(f["severity"]), 2):
            continue
        key = (f["rule_id"], f["file"], f["line"])
        if key in seen:
            continue
        seen.add(key)
        counts[rid] = counts.get(rid, 0) + 1
        f["occurrences"] = occurrences[rid]
        out.append(f)
        if len(out) >= 200:
            break
    return out


SECRET_RULE = Rule("SEC001", "硬编码凭据", "high", "凭据泄露",
                   "扩展包内明文存放密钥/token，任何能下载 CRX 的人都能提取。",
                   "凭据可被用于调用付费 API、访问云资源或伪造身份。",
                   "立即轮换并从打包产物中移除；改由后端代理调用。",
                   cwe="CWE-798", tags=["secret"])


def _secret_findings(ctx: ScanContext) -> List[Dict[str, object]]:
    out = []
    seen = set()
    for rel in ctx.text_files[:300]:
        text = ctx.read(rel)
        if not text:
            continue
        for hit in jsutil.find_secrets(text):
            line = jsutil.line_of(text, int(hit["index"]))
            key = (hit["kind"], rel, line)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "rule_id": "SEC-" + str(hit["kind"]).upper(),
                "title": "硬编码 " + str(hit["label"]),
                "severity": "high" if hit["kind"] != "generic_secret" else "medium",
                "category": "凭据泄露",
                "confidence": "confirmed",
                "description": "在 %s 中发现 %s 形态的字符串。" % (rel, hit["label"]),
                "impact": SECRET_RULE.impact,
                "remediation": SECRET_RULE.remediation,
                "cwe": "CWE-798",
                "tags": ["secret", str(hit["kind"])],
                "file": rel,
                "line": line,
                "snippet": jsutil.snippet(text, line).replace(
                    str(hit["match"]), _mask_secret(str(hit["match"]))),
                "evidence": _mask_secret(str(hit["match"])),
                "source": "static",
                "references": [],
            })
            if len(out) >= 40:
                return out
    return out


def _mask_secret(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "***"
    return value[:6] + "…" + value[-4:]


def _obfuscation_findings(ctx: ScanContext) -> List[Dict[str, object]]:
    out = []
    for rel in ctx.code_files:
        text = ctx.read(rel)
        if not text or len(text) < 2000:
            continue
        sig = jsutil.obfuscation_signals(text)
        score = int(sig["score"])
        if score < 36:
            continue
        out.append({
            "rule_id": "OBF100",
            "title": "代码混淆/打包痕迹",
            "severity": "medium" if score >= 54 else "low",
            "category": "对抗分析",
            "confidence": "likely",
            "description": "该文件呈现以下特征：" + "、".join(sig["signals"]),
            "impact": "混淆会隐藏真实行为，显著提高人工审计成本。",
            "remediation": "要求提供可读源码；对混淆包做动态行为验证。",
            "cwe": "CWE-506",
            "tags": ["obfuscation"],
            "file": rel,
            "line": 1,
            "snippet": (text[:200] + "…") if len(text) > 200 else text,
            "evidence": "score=%d" % score,
            "source": "static",
            "references": [],
        })
        if len(out) >= 6:
            break
    return out


def _stats(findings: List[Dict[str, object]], files, manifest) -> Dict[str, object]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[str(f["severity"])] = counts.get(str(f["severity"]), 0) + 1
    return {
        "severity_counts": counts,
        "file_count": len(files),
        "js_files": sum(1 for f in files if str(f["path"]).endswith(".js")),
        "total_bytes": sum(int(f.get("size", 0)) for f in files),
    }


def _endpoints(ctx: ScanContext) -> List[Dict[str, object]]:
    agg: Dict[str, Dict[str, object]] = {}
    for rel in ctx.text_files[:300]:
        text = ctx.read(rel)
        if not text:
            continue
        for url in jsutil.extract_urls(text):
            host = re.sub(r"^https?://", "", url).split("/")[0].lower()
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.\-]*[a-z0-9])?(?::\d+)?", host):
                continue
            entry = agg.setdefault(host, {"host": host, "urls": [], "files": []})
            if url not in entry["urls"] and len(entry["urls"]) < 5:
                entry["urls"].append(url)
            if rel not in entry["files"] and len(entry["files"]) < 5:
                entry["files"].append(rel)
    out = [v for v in agg.values() if v["host"] not in jsutil.NOISE_HOSTS]
    out.sort(key=lambda x: len(x["files"]), reverse=True)
    return out[:60]


def _capabilities(ctx: ScanContext, findings) -> List[Dict[str, object]]:
    """Profile what the extension can do, separate from vulnerability findings."""
    rule_map = {r.id: r for r in CAPABILITY_RULES}
    out: Dict[str, Dict[str, object]] = {}

    def add(key: str, evidence: str, file: str, line: int) -> None:
        label, level, desc = CAPABILITY_META[key]
        out[key] = {"key": key, "label": label, "level": level,
                    "description": desc, "evidence": evidence,
                    "file": file, "line": line}

    for rule_id, key in (("CAP001", "paywall_bypass"), ("CAP002", "adblock"),
                         ("CAP003", "fingerprint"), ("CAP004", "automation")):
        rule = rule_map.get(rule_id)
        if not rule:
            continue
        found = None
        for rel in ctx.code_files[:150]:
            text = ctx.read(rel)
            if not text:
                continue
            masked = ctx.commented(rel) if rule.needs_strings else ctx.masked(rel)
            for pattern, _ in rule.patterns:
                m = re.search(pattern, masked, re.I)
                if m:
                    found = (rel, jsutil.line_of(text, m.start()))
                    break
            if found:
                break
        if found:
            add(key, "%s:%d 命中 %s" % (found[0], found[1], rule_id),
                found[0], found[1])

    categories = {str(f.get("category")) for f in findings}
    rule_ids = {str(f.get("rule_id")) for f in findings}
    if "数据外泄" in categories and (
            "EXFIL001" in rule_ids or "EXFIL003" in rule_ids):
        add("harvest", "静态发现输入/剪贴板采集组合", "", 0)
    if "OBF003" in rule_ids:
        add("anti_debug", "静态发现反调试语句", "", 0)
    if "SUP001" in rule_ids:
        add("remote_config", "静态发现远程配置拉取", "", 0)
    billing = [f for f in findings if str(f.get("rule_id", "")).startswith("BILL")]
    if billing:
        first = billing[0]
        add("paid_billing",
            "静态发现 %d 条计费/授权相关逻辑" % len(billing),
            str(first.get("file") or ""), int(first.get("line") or 0))
    return list(out.values())


MANIFEST_NEEDLES = {
    "PERM001": ("host_permissions", "<all_urls>", "*://*/*"),
    "PERM002": ("debugger",),
    "PERM003": ("nativeMessaging",),
    "PERM004": ("webRequest",),
    "PERM005": ("management",),
    "PERM006": ("proxy",),
    "PERM007": ("cookies",),
    "PERM008": ("history", "topSites"),
    "PERM009": ("clipboardRead",),
    "PERM010": ("scripting",),
    "PERM011": ("declarativeNetRequest",),
    "PERM012": ("manifest_version",),
    "PERM013": ("unsafe-eval", "content_security_policy"),
    "PERM014": ("unsafe-inline", "content_security_policy"),
    "PERM015": ("externally_connectable",),
    "PERM016": ("web_accessible_resources",),
    "PERM017": ("content_scripts", "<all_urls>"),
    "PERM018": ("world", "MAIN"),
    "PERM019": ("all_frames",),
    "PERM021": ("update_url",),
    "PERM022": ("\"key\"",),
    "PERM023": ("permissions",),
    "PERM024": ("permissions",),
}


def _locate_manifest_hits(findings: List[Dict[str, object]], ctx: ScanContext) -> None:
    manifest_path = str(ctx.manifest.get("manifest_path") or "manifest.json")
    text = ctx.read(manifest_path)
    if not text:
        return
    lines = text.splitlines()
    for finding in findings:
        if str(finding.get("file")) != "manifest.json":
            continue
        needles = MANIFEST_NEEDLES.get(str(finding.get("rule_id")), ())
        line_no = 1
        for needle in needles:
            found = next((idx for idx, line in enumerate(lines, 1) if needle in line), 0)
            if found:
                line_no = found
                break
        finding["file"] = manifest_path
        finding["line"] = line_no
        finding["snippet"] = jsutil.snippet(text, line_no)


def _drop_checked_listeners(findings: List[Dict[str, object]],
                            ctx: ScanContext) -> List[Dict[str, object]]:
    kept = []
    for finding in findings:
        if finding.get("rule_id") != "MSG001":
            kept.append(finding)
            continue
        text = ctx.read(str(finding.get("file") or ""))
        if text and _named_listener_checks_sender(text, int(finding.get("line") or 1)):
            continue
        kept.append(finding)
    return kept


def _named_listener_checks_sender(text: str, line: int) -> bool:
    lines = text.splitlines()
    if line < 1 or line > len(lines):
        return False
    window = "\n".join(lines[line - 1:min(len(lines), line + 2)])
    match = re.search(r"addListener\s*\(\s*([A-Za-z_$][\w$]*)\s*\)", window)
    if not match:
        return False
    name = match.group(1)
    body = _function_body(text, name)
    if not body:
        return False
    return bool(re.search(r"sender\s*\.\s*(?:id|origin|url|tab)", body))


def _function_body(text: str, name: str) -> str:
    patterns = (
        r"function\s+%s\s*\(" % re.escape(name),
        r"(?:const|let|var)\s+%s\s*=" % re.escape(name),
        r"%s\s*=\s*(?:async\s*)?(?:function|\()" % re.escape(name),
    )
    start = -1
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            start = match.start()
            break
    if start < 0:
        return ""
    return text[start:start + 1800]


def _obfuscation_report(ctx: ScanContext) -> Dict[str, object]:
    total = 0
    worst = 0
    files = 0
    for rel in ctx.code_files:
        text = ctx.read(rel)
        if not text or len(text) < 1000:
            continue
        sig = jsutil.obfuscation_signals(text)
        if sig["score"]:
            files += 1
            total += int(sig["score"])
            worst = max(worst, int(sig["score"]))
    return {"files": files, "avg_score": int(total / files) if files else 0,
            "worst": worst}
