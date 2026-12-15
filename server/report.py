"""Five-chapter audit report in Markdown and Word."""
from __future__ import annotations

import os
from typing import Dict, List

SEVERITY_LABEL = {"critical": "严重", "high": "高危", "medium": "中危",
                  "low": "低危", "info": "提示"}
CONFIDENCE_LABEL = {"confirmed": "已确认", "likely": "较可能", "possible": "待复核"}
STATUS_LABEL = {"confirmed": "已确认", "blocked": "已拦截",
                "not_applicable": "未出现", "error": "异常"}


def render(result: Dict[str, object], task_dir: str) -> List[str]:
    md = _markdown(result)
    md_path = os.path.join(task_dir, "report.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(md)
    docx_path = os.path.join(task_dir, "report.docx")
    try:
        _docx(result, docx_path)
    except Exception as exc:
        with open(os.path.join(task_dir, "report.docx.error"), "w") as fh:
            fh.write(str(exc))
        docx_path = ""
    return [p for p in (md_path, docx_path) if p]


# --------------------------------------------------------------------------
# markdown
# --------------------------------------------------------------------------

def _markdown(result: Dict[str, object]) -> str:
    sample = result.get("sample") or {}
    findings = result.get("findings") or []
    dyn = result.get("dynamic") or {}
    out: List[str] = []
    add = out.append

    add("# 谛听 · %s 安全审查报告\n" % (sample.get("name") or "未命名扩展"))
    add("> 生成时间：%s · 样本版本 %s · 风险分 **%s** · 结论 **%s**\n" % (
        _now(), sample.get("version") or "?", result.get("score"),
        result.get("verdict")))
    if result.get("summary"):
        add("**结论摘要**：%s\n" % result["summary"])

    add("| 项目 | 值 |\n|---|---|")
    rows = [
        ("扩展名称", sample.get("name")),
        ("版本 / Manifest", "%s / V%s" % (sample.get("version"),
                                          sample.get("manifest_version"))),
        ("签名 ID", sample.get("ext_id") or "未内置 key"),
        ("运行时 ID", sample.get("runtime_id") or "—"),
        ("容器 / 签名", "%s / %s" % (sample.get("container"),
                                     _sig_label(sample.get("signature")))),
        ("包大小 / 文件数", "%s / %s" % (
            _size(sample.get("size")), sample.get("file_count"))),
        ("商店", (sample.get("store") or {}).get("url") or "—"),
        ("分析模式", (result.get("agent") or {}).get("mode")),
    ]
    for key, value in rows:
        add("| %s | %s |" % (key, _cell(value)))
    add("")

    # Chapter 1
    add("## 一、任务与范围\n")
    add("本次审查对象为用户提交的 Chrome 扩展样本，分析在其本机执行，不上传源码。"
        "静态审计覆盖清单、权限、全部 JS/HTML 文本；动态验证在真实 Chrome 中加载扩展，"
        "检查资源暴露、外部消息、内容脚本注入与 CSP。")
    add("")
    add("- 样本来源：%s" % os.path.basename(
        str(result.get("source_ref") or result.get("source") or "")))
    add("- 签名状态：%s" % (sample.get("signature_note") or "—"))
    add("- 动态验证：%s（%s 秒）" % (
        "完成" if dyn.get("ok") else "未完成",
        dyn.get("duration", "—")))
    add("")

    # Chapter 2
    add("## 二、样本与攻击面\n")
    add("### 2.1 权限\n")
    add("| 类型 | 内容 |\n|---|---|")
    add("| 主机权限 | %s |" % _cell(", ".join(sample.get("host_permissions") or []) or "无"))
    add("| API 权限 | %s |" % _cell(", ".join(sample.get("permissions") or []) or "无"))
    add("| 可选权限 | %s |" % _cell(", ".join(sample.get("optional_permissions") or []) or "无"))
    add("| 主机范围 | %s |" % sample.get("host_scope"))
    add("")
    add("### 2.2 入口与暴露面\n")
    add("| 入口 | 路径 |\n|---|---|")
    for entry in (sample.get("entry_points") or [])[:20]:
        add("| %s | `%s` |" % (entry.get("type"), entry.get("path")))
    add("")
    add("- `externally_connectable`：%s" % (
        _cell(str(sample.get("externally_connectable"))) if sample.get("externally_connectable") else "未声明"))
    add("- CSP：%s" % (_cell(sample.get("csp")) if sample.get("csp") else "未显式声明"))
    add("- 更新通道：%s" % (sample.get("update_url") or "Chrome Web Store"))
    war = sample.get("web_accessible_resources") or []
    if war:
        add("- WAR：%s" % "; ".join(
            "%s → %s" % (", ".join(w.get("resources") or []),
                         ", ".join(w.get("matches") or [])) for w in war[:6]))
    add("")

    caps = result.get("capabilities") or []
    if caps:
        add("### 2.3 行为画像\n")
        add("| 能力 | 级别 | 依据 |\n|---|---|---|")
        for cap in caps:
            add("| %s | %s | %s |" % (cap.get("label"), cap.get("level"),
                                      _cell(cap.get("evidence"))))
        add("")

    endpoints = result.get("endpoints") or []
    if endpoints:
        add("### 2.4 外部端点\n")
        add("| 主机 | 命中文件 | 示例 |\n|---|---|---|")
        for ep in endpoints[:20]:
            add("| `%s` | %s | `%s` |" % (
                ep.get("host"), len(ep.get("files") or []),
                (ep.get("urls") or [""])[0][:90]))
        add("")

    # Chapter 3
    add("## 三、漏洞发现\n")
    counts = (result.get("stats") or {}).get("severity_counts") or {}
    add("共 **%d** 条：严重 %d · 高危 %d · 中危 %d · 低危 %d · 提示 %d。\n" % (
        len(findings), counts.get("critical", 0), counts.get("high", 0),
        counts.get("medium", 0), counts.get("low", 0), counts.get("info", 0)))
    add("| ID | 级别 | 置信度 | 规则 | 位置 | 标题 |")
    add("|---|---|---|---|---|---|")
    for f in findings:
        add("| %s | %s | %s | %s | %s | %s |" % (
            f.get("id"), SEVERITY_LABEL.get(str(f.get("severity")), f.get("severity")),
            CONFIDENCE_LABEL.get(str(f.get("confidence")), f.get("confidence")),
            f.get("rule_id"), _cell(_location(f)), _cell(f.get("title"))))
    add("")

    if findings:
        add("### 3.1 详情\n")
        for f in findings:
            add("#### %s [%s] %s\n" % (
                f.get("id"), SEVERITY_LABEL.get(str(f.get("severity")), "?"),
                f.get("title")))
            add("- 位置：`%s`" % _location(f))
            add("- 规则：`%s` · 置信度：%s · CWE：%s" % (
                f.get("rule_id"),
                CONFIDENCE_LABEL.get(str(f.get("confidence")), f.get("confidence")),
                f.get("cwe") or "—"))
            add("- 说明：%s" % f.get("description"))
            if f.get("snippet"):
                add("")
                add("```")
                add(str(f.get("snippet"))[:1600])
                add("```")
            add("- 影响：%s" % f.get("impact"))
            if f.get("poc") or (f.get("llm") or {}).get("poc"):
                add("- 复现：%s" % (f.get("poc") or f["llm"]["poc"]))
            if f.get("llm", {}).get("reason"):
                add("- 模型判读：%s" % f["llm"]["reason"])
            if f.get("dynamic_proof"):
                add("- 动态证据：%s" % f.get("dynamic_proof"))
            add("- 修复：%s" % f.get("remediation"))
            add("")

    # Chapter 4
    add("## 四、动态验证记录\n")
    checks = dyn.get("checks") or []
    if checks:
        add("| 检查 | 结果 | 级别 | 证据 |\n|---|---|---|---|")
        for c in checks:
            add("| %s | %s | %s | %s |" % (
                c.get("title"), STATUS_LABEL.get(str(c.get("status")), c.get("status")),
                c.get("severity"),
                _cell(c.get("evidence"))))
        add("")
    else:
        add("本次未执行动态验证。")
        add("")
    if dyn.get("requests"):
        add("浏览器访问的网络主机：%s" % ", ".join(
            "`%s`" % r.get("host") for r in dyn["requests"][:15]))
        add("")
    for shot in dyn.get("screenshots") or []:
        add("![扩展页面截图](%s)" % shot)
        add("")

    # Chapter 5
    add("## 五、修复建议与覆盖缺口\n")
    add("### 5.1 优先级\n")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranked = sorted(findings, key=lambda x: order.get(str(x.get("severity")), 9))
    unique_ranked = []
    seen_rules = set()
    for f in ranked:
        if f.get("rule_id") in seen_rules:
            continue
        seen_rules.add(f.get("rule_id"))
        unique_ranked.append(f)
    if unique_ranked:
        for idx, f in enumerate(unique_ranked[:8], 1):
            add("%d. **%s**（%s）：%s" % (
                idx, f.get("title"), SEVERITY_LABEL.get(str(f.get("severity"))),
                f.get("remediation")))
    else:
        add("未发现需要修复的高优先级问题。")
    add("")
    add("### 5.2 覆盖缺口\n")
    add("| 项目 | 状态 |\n|---|---|")
    for item in result.get("coverage") or []:
        add("| %s | %s |" % (item.get("item"), item.get("status")))
    add("")
    add("### 5.3 说明\n")
    add("本报告由「谛听」在本地自动生成。静态规则存在误报，动态验证只覆盖模板化场景；"
        "涉及真实账号、支付与数据写入的验证仍需人工在授权范围内完成。"
        "报告不构成对扩展作者的主观评价。")
    add("")
    return "\n".join(out)


def _location(f: Dict[str, object]) -> str:
    if f.get("file"):
        return "%s:%s" % (f.get("file"), f.get("line"))
    return "动态验证"


def _sig_label(value) -> str:
    return {"verified": "签名有效", "invalid": "签名无效", "unverified": "未验证",
            "none": "无签名"}.get(str(value), str(value))


def _size(value) -> str:
    try:
        size = int(value or 0)
    except (TypeError, ValueError):
        return "—"
    if size >= 1024 * 1024:
        return "%.1f MB" % (size / 1024 / 1024)
    if size >= 1024:
        return "%d KB" % (size // 1024)
    return "%d B" % size


def _cell(value) -> str:
    text = str(value if value not in (None, "") else "—")
    return text.replace("|", "\\|").replace("\n", " ")[:300]


def _now() -> str:
    import datetime
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M")


# --------------------------------------------------------------------------
# docx
# --------------------------------------------------------------------------

def _docx(result: Dict[str, object], path: str) -> None:
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Inches, Pt, RGBColor

    sample = result.get("sample") or {}
    findings = result.get("findings") or []
    dyn = result.get("dynamic") or {}
    doc = Document()

    normal = doc.styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal.font.size = Pt(10)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")

    title = doc.add_heading("谛听 · %s 安全审查报告" % (sample.get("name") or "扩展"),
                            level=0)
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT

    meta = doc.add_paragraph()
    run = meta.add_run("样本版本 %s · 风险分 %s · 结论 %s · %s" % (
        sample.get("version"), result.get("score"), result.get("verdict"), _now()))
    run.font.size = Pt(9)
    run.font.color.rgb = RGBColor(0x66, 0x66, 0x66)

    if result.get("summary"):
        doc.add_paragraph(str(result["summary"]))

    doc.add_heading("一、任务与范围", level=1)
    doc.add_paragraph(
        "本次审查对象为用户提交的 Chrome 扩展样本，分析在本机执行，不上传源码。"
        "静态审计覆盖清单、权限与全部 JS/HTML 文本；动态验证在真实 Chrome 中加载扩展，"
        "检查资源暴露、外部消息、内容脚本注入与 CSP。")
    for line in [
        "样本来源：%s" % (result.get("source_ref") or result.get("source")),
        "签名状态：%s" % (sample.get("signature_note") or "—"),
        "动态验证：%s" % ("完成" if dyn.get("ok") else "未完成"),
    ]:
        doc.add_paragraph(line, style="List Bullet")

    doc.add_heading("二、样本与攻击面", level=1)
    table = doc.add_table(rows=1, cols=2)
    table.style = "Table Grid"
    table.rows[0].cells[0].text = "项目"
    table.rows[0].cells[1].text = "值"
    for key, value in [
        ("扩展 ID", sample.get("ext_id")),
        ("Manifest", "V%s" % sample.get("manifest_version")),
        ("主机范围", sample.get("host_scope")),
        ("API 权限", ", ".join(sample.get("permissions") or []) or "无"),
        ("主机权限", ", ".join(sample.get("host_permissions") or []) or "无"),
        ("CSP", sample.get("csp") or "未显式声明"),
        ("外部消息", str(sample.get("externally_connectable") or "未声明")),
    ]:
        row = table.add_row().cells
        row[0].text = key
        row[1].text = str(value)[:600]

    caps = result.get("capabilities") or []
    if caps:
        doc.add_heading("2.1 行为画像", level=2)
        for cap in caps:
            doc.add_paragraph("%s（%s）：%s" % (
                cap.get("label"), cap.get("level"), cap.get("evidence")),
                style="List Bullet")

    endpoints = result.get("endpoints") or []
    if endpoints:
        doc.add_heading("2.2 外部端点", level=2)
        for ep in endpoints[:12]:
            doc.add_paragraph("%s · %d 个文件" % (
                ep.get("host"), len(ep.get("files") or [])), style="List Bullet")

    doc.add_heading("三、漏洞发现", level=1)
    counts = (result.get("stats") or {}).get("severity_counts") or {}
    doc.add_paragraph("共 %d 条：严重 %d · 高危 %d · 中危 %d · 低危 %d · 提示 %d。" % (
        len(findings), counts.get("critical", 0), counts.get("high", 0),
        counts.get("medium", 0), counts.get("low", 0), counts.get("info", 0)))

    if findings:
        ft = doc.add_table(rows=1, cols=4)
        ft.style = "Table Grid"
        for idx, name in enumerate(["ID / 级别", "规则", "位置", "标题"]):
            ft.rows[0].cells[idx].text = name
        for f in findings:
            cells = ft.add_row().cells
            cells[0].text = "%s / %s" % (f.get("id"), SEVERITY_LABEL.get(
                str(f.get("severity")), "?"))
            cells[1].text = str(f.get("rule_id"))
            cells[2].text = _location(f)
            cells[3].text = str(f.get("title"))[:80]

        doc.add_heading("3.1 详情", level=2)
        for f in findings:
            heading = doc.add_heading(
                "%s [%s] %s" % (f.get("id"),
                                SEVERITY_LABEL.get(str(f.get("severity")), "?"),
                                f.get("title")), level=3)
            doc.add_paragraph("位置：%s  规则：%s  置信度：%s  CWE：%s" % (
                _location(f), f.get("rule_id"),
                CONFIDENCE_LABEL.get(str(f.get("confidence")), f.get("confidence")),
                f.get("cwe") or "—"))
            doc.add_paragraph("说明：%s" % f.get("description"))
            if f.get("snippet"):
                code = doc.add_paragraph()
                run = code.add_run(str(f.get("snippet"))[:1600])
                run.font.name = "Consolas"
                run.font.size = Pt(8)
                _shade(code)
            doc.add_paragraph("影响：%s" % f.get("impact"))
            if f.get("poc") or (f.get("llm") or {}).get("poc"):
                doc.add_paragraph("复现：%s" % (f.get("poc") or f["llm"]["poc"]))
            if f.get("dynamic_proof"):
                doc.add_paragraph("动态证据：%s" % f.get("dynamic_proof"))
            doc.add_paragraph("修复：%s" % f.get("remediation"))

    doc.add_heading("四、动态验证记录", level=1)
    checks = dyn.get("checks") or []
    if checks:
        ct = doc.add_table(rows=1, cols=3)
        ct.style = "Table Grid"
        for idx, name in enumerate(["检查", "结果", "证据"]):
            ct.rows[0].cells[idx].text = name
        for c in checks:
            cells = ct.add_row().cells
            cells[0].text = str(c.get("title"))[:80]
            cells[1].text = STATUS_LABEL.get(str(c.get("status")), str(c.get("status")))
            cells[2].text = str(c.get("evidence"))[:300]
    else:
        doc.add_paragraph("本次未执行动态验证。")
    for shot in (dyn.get("screenshots") or [])[:1]:
        shot_path = os.path.join(os.path.dirname(path), shot)
        if os.path.isfile(shot_path):
            try:
                doc.add_picture(shot_path, width=Inches(4.6))
            except Exception:
                pass

    doc.add_heading("五、修复建议与覆盖缺口", level=1)
    doc.add_paragraph("优先修复：")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(findings, key=lambda x: order.get(str(x.get("severity")), 9))[:8]:
        doc.add_paragraph("%s：%s" % (f.get("title"), f.get("remediation")),
                          style="List Number")
    doc.add_paragraph("覆盖缺口：")
    for item in result.get("coverage") or []:
        doc.add_paragraph("%s：%s" % (item.get("item"), item.get("status")),
                          style="List Bullet")
    doc.add_paragraph(
        "本报告由「谛听」在本地自动生成。静态规则存在误报，动态验证只覆盖模板化场景；"
        "涉及真实账号、支付与数据写入的验证仍需人工在授权范围内完成。")
    doc.save(path)


def _shade(paragraph, color: str = "F2F3F5") -> None:
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    pPr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:fill"), color)
    pPr.append(shd)
