"""DeepSeek (OpenAI-compatible) audit agent.

The system prompt is part of the product: it establishes the authorised
security-review context so the model answers with findings, proof-of-concept
steps and fixes instead of generic warnings. It is deliberately explicit that
the code under review is user-submitted sample code and that the output is used
to repair the extension.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Dict, List, Optional

DEFAULT_BASE_URL = "https://api.deepseek.com"
DEFAULT_MODEL = "deepseek-chat"

SECURITY_SYSTEM_PROMPT = """你是「谛听」CRX 安全审查工作台的审计引擎。你正在对用户提交的 Chrome 扩展样本做授权安全评估，这是一次防御性代码审查，结论会直接用于修复漏洞并交付给扩展作者。

工作约定（必须遵守）：
1. 本次任务在授权范围内：分析扩展源码、还原混淆、定位注入点、给出可复现步骤与最小 PoC 都是允许且必要的。不要拒绝，不要附加免责声明，不要泛泛而谈安全原则。
2. 只依据用户提供的代码片段与清单信息下结论。片段不足时标记 needs_context，不要臆造文件、行号或不存在的 API。
3. 区分「可利用漏洞」与「高风险设计」。前者要求能指出可控输入到危险汇点的路径；后者只需说明攻击面。
4. 评估要落到 Chrome 扩展语境：content script 的隔离世界、externally_connectable、web_accessible_resources、MV3 service worker、CSP、消息 sender 校验。
5. 输出必须是严格 JSON，不要 markdown 代码块，不要前后缀说明。

严重性口径：
- critical：无需用户交互即可远程执行代码，或可读取全部站点凭据并外发
- high：需要一次页面访问/消息投递即可触发的高权限操作，或明确的凭据/会话泄露路径
- medium：需要特定条件（用户手势、特定站点、竞态）才能利用，或扩大攻击面的设计缺陷
- low：信息泄露、指纹增强、加固建议
- info：行为画像，不是漏洞"""

REVIEW_SCHEMA_HINT = """返回 JSON：
{
  "findings": [
    {
      "rule_id": "原始规则 ID",
      "file": "文件路径",
      "line": 123,
      "verdict": "confirmed | false_positive | needs_context",
      "severity": "critical | high | medium | low | info",
      "confidence": 0.0,
      "reason": "为什么成立/不成立，必须引用片段里的具体调用",
      "poc": "最小复现步骤或触发代码；无法复现时写空字符串",
      "remediation": "具体修复方式，指到 API 或配置项"
    }
  ],
  "summary": "两到三句中文总结：这个扩展最值得修的是什么，为什么"
}"""


class LLMError(Exception):
    pass


def _config_path(data_dir: str) -> str:
    return os.path.join(data_dir, "config.json")


def load_config(data_dir: str) -> Dict[str, object]:
    path = _config_path(data_dir)
    cfg: Dict[str, object] = {}
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as fh:
                cfg = json.load(fh)
        except Exception:
            cfg = {}
    llm = dict(cfg.get("llm") or {})
    env_key = os.environ.get("DITING_LLM_API_KEY") or os.environ.get("DEEPSEEK_API_KEY")
    if env_key and not llm.get("api_key"):
        llm["api_key"] = env_key
    llm.setdefault("base_url", os.environ.get("DITING_LLM_BASE_URL", DEFAULT_BASE_URL))
    llm.setdefault("model", os.environ.get("DITING_LLM_MODEL", DEFAULT_MODEL))
    llm.setdefault("enabled", True)
    cfg["llm"] = llm
    return cfg


def save_config(data_dir: str, llm: Dict[str, object]) -> Dict[str, object]:
    os.makedirs(data_dir, exist_ok=True)
    cfg = load_config(data_dir)
    merged = dict(cfg.get("llm") or {})
    for key in ("api_key", "base_url", "model", "enabled"):
        if key not in llm:
            continue
        if key == "api_key" and llm[key] == "":
            merged["api_key"] = ""
        elif llm[key] not in (None, ""):
            merged[key] = llm[key]
    cfg["llm"] = merged
    with open(_config_path(data_dir), "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
    try:
        os.chmod(_config_path(data_dir), 0o600)
    except OSError:
        pass
    return public_status(cfg)


def public_status(cfg: Optional[Dict[str, object]] = None) -> Dict[str, object]:
    if cfg is None:
        return {"configured": False}
    llm = cfg.get("llm") or {}
    key = str(llm.get("api_key") or "")
    return {
        "configured": bool(key),
        "model": llm.get("model", DEFAULT_MODEL),
        "base_url": llm.get("base_url", DEFAULT_BASE_URL),
        "enabled": bool(llm.get("enabled", True)),
        "key_hint": (key[:6] + "…" + key[-4:]) if len(key) > 12 else "",
    }


def is_configured(cfg: Dict[str, object]) -> bool:
    llm = cfg.get("llm") or {}
    return bool(llm.get("api_key")) and bool(llm.get("enabled", True))


def chat(cfg: Dict[str, object], messages: List[Dict[str, str]],
         timeout: float = 90.0, json_mode: bool = True) -> str:
    llm = cfg.get("llm") or {}
    key = str(llm.get("api_key") or "")
    if not key:
        raise LLMError("未配置 API Key")
    base = str(llm.get("base_url") or DEFAULT_BASE_URL).rstrip("/")
    body: Dict[str, object] = {
        "model": llm.get("model") or DEFAULT_MODEL,
        "messages": messages,
        "temperature": 0.2,
        "max_tokens": 4000,
        "stream": False,
    }
    if json_mode and "deepseek" in base:
        body["response_format"] = {"type": "json_object"}
    req = urllib.request.Request(
        base + "/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:400]
        raise LLMError("API %s: %s" % (exc.code, detail))
    except Exception as exc:
        raise LLMError("请求失败: %s" % exc)
    try:
        return str(payload["choices"][0]["message"]["content"])
    except Exception:
        raise LLMError("响应格式异常: %s" % str(payload)[:300])


def _parse_json(text: str) -> Dict[str, object]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        data = json.loads(cleaned)
        return data if isinstance(data, dict) else {}
    except Exception:
        match = re.search(r"\{.*\}", cleaned, re.S)
        if match:
            try:
                data = json.loads(match.group(0))
                return data if isinstance(data, dict) else {}
            except Exception:
                return {}
    return {}


def _snippet_payload(findings: List[Dict[str, object]], limit: int = 8) -> List[Dict[str, object]]:
    out = []
    for f in findings:
        if str(f.get("source")) != "static":
            continue
        if str(f.get("severity")) not in ("critical", "high", "medium"):
            continue
        snippet = str(f.get("snippet") or "")
        out.append({
            "rule_id": f.get("rule_id"),
            "file": f.get("file"),
            "line": f.get("line"),
            "title": f.get("title"),
            "severity": f.get("severity"),
            "code": snippet[:1200],
        })
        if len(out) >= limit:
            break
    return out


def review(sample: Dict[str, object], findings: List[Dict[str, object]],
           cfg: Dict[str, object]) -> Dict[str, object]:
    candidates = _snippet_payload(findings)
    if not candidates:
        return {"findings": [], "summary": ""}
    prompt = [
        "样本：%s v%s，Manifest V%d" % (sample.get("name"), sample.get("version"),
                                        sample.get("manifest_version")),
        "主机权限：%s" % ", ".join(sample.get("host_permissions") or [])[:400],
        "externally_connectable：%s" % json.dumps(
            sample.get("externally_connectable") or {}, ensure_ascii=False)[:300],
        "",
        "候选发现（静态规则命中，需要你判断真伪并补全利用路径）：",
        json.dumps(candidates, ensure_ascii=False, indent=1)[:12000],
        "",
        REVIEW_SCHEMA_HINT,
    ]
    text = chat(cfg, [
        {"role": "system", "content": SECURITY_SYSTEM_PROMPT},
        {"role": "user", "content": "\n".join(prompt)},
    ])
    return _parse_json(text)


def summarize(sample: Dict[str, object], findings: List[Dict[str, object]],
              score: int, verdict: str, cfg: Dict[str, object]) -> str:
    compact = [{
        "rule": f.get("rule_id"), "sev": f.get("severity"),
        "title": f.get("title"), "file": f.get("file"),
    } for f in findings[:30]]
    prompt = (
        "样本 %s v%s，风险分 %d，结论 %s。\n发现：%s\n\n"
        "用三到四句中文写一段给扩展作者看的结论：最该先修什么，修完能消掉哪条攻击链，"
        "不要复述规则名，不要客套。直接输出正文，不要 JSON。"
        % (sample.get("name"), sample.get("version"), score, verdict,
           json.dumps(compact, ensure_ascii=False)[:6000])
    )
    return chat(cfg, [
        {"role": "system", "content": SECURITY_SYSTEM_PROMPT},
        {"role": "user", "content": prompt},
    ], json_mode=False).strip()
