"""Detection rules.

Each rule is data-driven. Code rules run against masked source so comments and
string literals do not create hits, while line numbers still map to the file.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from . import jsutil

SEVERITY_WEIGHT = {"critical": 40, "high": 24, "medium": 12, "low": 5, "info": 1}

CODE_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".html", ".htm"}
VENDOR_HINTS = ("vendor/", "/lib/", "libs/", "node_modules/", "jquery", "lodash",
                "bootstrap", "moment", ".min.js", "third_party", "third-party")


@dataclass
class Hit:
    file: str
    line: int
    snippet: str
    evidence: str = ""
    extra: Dict[str, str] = field(default_factory=dict)


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    category: str
    description: str
    impact: str
    remediation: str
    cwe: str = ""
    tags: List[str] = field(default_factory=list)
    patterns: List[Tuple[str, str]] = field(default_factory=list)
    require_near: str = ""
    forbid_near: str = ""
    window: int = 400
    max_hits: int = 8
    per_file: int = 2
    exts: Optional[set] = None
    manifest_check: Optional[Callable] = None
    kind: str = "code"
    confidence: str = "likely"
    references: List[str] = field(default_factory=list)
    weight: int = 0
    needs_strings: bool = False

    def effective_weight(self) -> int:
        return self.weight or SEVERITY_WEIGHT.get(self.severity, 1)


class ScanContext:
    def __init__(self, root: str, files: Sequence[Dict[str, object]],
                 manifest: Dict[str, object]):
        self.root = root
        self.files = list(files)
        self.manifest = manifest
        self._text: Dict[str, str] = {}
        self._masked: Dict[str, str] = {}
        self._commented: Dict[str, str] = {}
        self.paths = [str(f["path"]) for f in files]
        self.code_files = [p for p in self.paths
                           if os.path.splitext(p)[1].lower() in CODE_EXT]
        self.text_files = [p for p in self.paths
                           if os.path.splitext(p)[1].lower() in jsutil.TEXT_EXT]

    def read(self, rel: str) -> str:
        if rel not in self._text:
            self._text[rel] = jsutil.read_text(os.path.join(self.root, rel))
        return self._text[rel]

    def masked(self, rel: str) -> str:
        if rel not in self._masked:
            self._masked[rel] = jsutil.mask_js(self.read(rel), mask_strings=True)
        return self._masked[rel]

    def commented(self, rel: str) -> str:
        """Comments removed, string literals kept (for URL / selector rules)."""
        if rel not in self._commented:
            self._commented[rel] = jsutil.mask_js(self.read(rel),
                                                  mask_strings=False)
        return self._commented[rel]

    def has(self, rel: str) -> bool:
        return os.path.exists(os.path.join(self.root, rel))


def _is_vendored(rel: str) -> bool:
    low = rel.lower()
    return any(h in low for h in VENDOR_HINTS)


# --------------------------------------------------------------------------
# helpers for manifest rules
# --------------------------------------------------------------------------

def _perms(m) -> set:
    return set(m.get("permissions", [])) | set(m.get("optional_permissions", []))


def _hosts(m) -> List[str]:
    return list(m.get("host_permissions", []))


def _broad_hosts(m) -> bool:
    scope = m.get("host_scope")
    if scope == "all":
        return True
    for h in _hosts(m):
        if h in ("<all_urls>", "*://*/*") or h.startswith("*://"):
            return True
        if re.match(r"^https?://\*", h):
            return True
    return False


def _csp(m) -> str:
    return (m.get("csp") or "").lower()


def _add(hits: List[Hit], file: str, line: int, snippet: str, evidence: str) -> None:
    hits.append(Hit(file=file, line=line, snippet=snippet, evidence=evidence))


# --------------------------------------------------------------------------
# manifest rules
# --------------------------------------------------------------------------

def _m_broad_hosts(m):
    if not _broad_hosts(m):
        return []
    return [Hit("manifest.json", 1, '"host_permissions": %s' % (_hosts(m) or m.get("content_script_scope")),
                "扩展可读取/修改所有网站内容")]


def _m_debugger(m):
    if "debugger" not in _perms(m):
        return []
    return [Hit("manifest.json", 1, '"permissions": [..., "debugger", ...]',
                "可通过 CDP 完全控制标签页")]


def _m_native(m):
    if "nativeMessaging" not in _perms(m):
        return []
    return [Hit("manifest.json", 1, '"permissions": [..., "nativeMessaging", ...]',
                "可与本机 Native Host 进程通信")]


def _m_webrequest(m):
    if not (_perms(m) & {"webRequest", "webRequestBlocking"}) or not _broad_hosts(m):
        return []
    return [Hit("manifest.json", 1, '"permissions": [..., "webRequestBlocking", ...]',
                "可拦截并改写全部 HTTP 流量")]


def _m_management(m):
    if "management" not in _perms(m):
        return []
    return [Hit("manifest.json", 1, '"permissions": [..., "management", ...]',
                "可枚举/禁用/卸载其他扩展")]


def _m_proxy(m):
    if "proxy" not in _perms(m):
        return []
    return [Hit("manifest.json", 1, '"permissions": [..., "proxy", ...]',
                "可修改浏览器代理设置")]


def _m_cookies(m):
    if "cookies" not in _perms(m) or not _broad_hosts(m):
        return []
    return [Hit("manifest.json", 1, '"permissions": [..., "cookies", ...]',
                "可读取所有站点 Cookie")]


def _m_history(m):
    if not (_perms(m) & {"history", "topSites"}):
        return []
    return [Hit("manifest.json", 1, '"permissions": [..., "history", ...]',
                "可读取完整浏览历史")]


def _m_clipboard(m):
    if "clipboardRead" not in _perms(m):
        return []
    return [Hit("manifest.json", 1, '"permissions": [..., "clipboardRead", ...]',
                "可静默读取剪贴板")]


def _m_scripting(m):
    if "scripting" not in _perms(m) or not _broad_hosts(m):
        return []
    return [Hit("manifest.json", 1, '"permissions": [..., "scripting", ...]',
                "可向任意页面注入脚本")]


def _m_dnr(m):
    if not (_perms(m) & {"declarativeNetRequest", "declarativeNetRequestWithHostAccess"}):
        return []
    if not _broad_hosts(m):
        return []
    return [Hit("manifest.json", 1, "declarativeNetRequest + 全站主机权限",
                "可改写/重定向全部网络请求")]


def _m_mv2(m):
    if int(m.get("manifest_version", 2)) != 2:
        return []
    return [Hit("manifest.json", 1, '"manifest_version": 2',
                "MV2 已停止支持，无法获得安全更新")]


def _m_csp_eval(m):
    csp = _csp(m)
    if "unsafe-eval" not in csp:
        return []
    return [Hit("manifest.json", 1, csp[:200], "扩展页允许 eval，配合注入可执行任意代码")]


def _m_csp_weak(m):
    csp = _csp(m)
    # MV3 未声明 CSP 时，Chrome 默认就是 script-src 'self'，不能当成漏洞。
    if not csp:
        return []
    if "unsafe-inline" in csp:
        return [Hit("manifest.json", 1, csp[:200], "允许内联脚本执行")]
    return []


def _m_externally(m):
    ec = m.get("externally_connectable") or {}
    matches = ec.get("matches") or []
    if any(x in ("<all_urls>", "*://*/*") for x in matches) or ec.get("ids") == ["*"]:
        return [Hit("manifest.json", 1, '"externally_connectable": {"matches": %s}' % matches,
                    "任意网站都可以向扩展发送消息")]
    return []


def _m_war_wildcard(m):
    war = m.get("web_accessible_resources") or []
    for item in war:
        res = item.get("resources") or []
        if "*" in res or any(r.endswith("/*") for r in res):
            return [Hit("manifest.json", 1, '"web_accessible_resources": %s' % res[:4],
                        "扩展资源可被任意页面探测/加载")]
    return []


def _m_cs_all(m):
    for cs in m.get("content_scripts") or []:
        if any(x in ("<all_urls>", "*://*/*") for x in cs.get("matches", [])):
            return [Hit("manifest.json", 1, "content_scripts matches: <all_urls>",
                        "内容脚本注入所有网站")]
    return []


def _m_cs_main(m):
    for cs in m.get("content_scripts") or []:
        if str(cs.get("world", "")).upper() == "MAIN":
            return [Hit("manifest.json", 1, 'content_scripts world: "MAIN"',
                        "脚本运行在页面主世界，可直接被页面脚本影响")]
    return []


def _m_all_frames(m):
    for cs in m.get("content_scripts") or []:
        if cs.get("all_frames") and any(x in ("<all_urls>", "*://*/*")
                                        for x in cs.get("matches", [])):
            return [Hit("manifest.json", 1, "content_scripts all_frames + <all_urls>",
                        "注入每个 iframe，包括第三方支付/登录框")]
    return []


def _m_update_url(m):
    url = str(m.get("update_url") or "")
    if not url:
        return []
    if "clients2.google.com" in url or "google.com/service/update2" in url:
        return []
    return [Hit("manifest.json", 1, '"update_url": "%s"' % url[:160],
                "通过非商店渠道自动更新，可下发任意新代码")]


def _m_key(m):
    if not m.get("key"):
        return []
    return [Hit("manifest.json", 1, '"key": "<base64 DER>"',
                "固定扩展 ID，便于自签名分发（不一定是问题）")]


def _m_permission_count(m):
    sensitive = [p for p in _perms(m) if p in
                 {"debugger", "nativeMessaging", "proxy", "management", "webRequest",
                  "webRequestBlocking", "cookies", "history", "tabs", "clipboardRead",
                  "scripting", "downloads", "identity", "contentSettings", "privacy",
                  "browsingData", "pageCapture", "tabCapture", "desktopCapture"}]
    if len(sensitive) < 6:
        return []
    return [Hit("manifest.json", 1, "高危权限 %d 项: %s" % (len(sensitive), ", ".join(sorted(sensitive))),
                "权限集合远超常见插件，攻击面很大")]


def _m_overpermission(m):
    used = _permission_usage(m)
    declared = [p for p in _perms(m) if p not in ("storage", "alarms")]
    unused = [p for p in declared if p not in used]
    if len(unused) < 3:
        return []
    return [Hit("manifest.json", 1, "声明但未使用: %s" % ", ".join(sorted(unused))[:200],
                "未使用的高危权限会被供应链攻击直接利用")]


def _permission_usage(m) -> set:
    """Best-effort: which declared permissions appear in code."""
    return set(m.get("_used_permissions", []))


# --------------------------------------------------------------------------
# code rules
# --------------------------------------------------------------------------

def code_rule(rid, title, severity, category, description, impact, remediation,
              patterns, cwe="", tags=(), require_near="", forbid_near="",
              window=400, exts=None, confidence="likely", references=(),
              max_hits=8, per_file=2, strings=False) -> Rule:
    return Rule(rid, title, severity, category, description, impact, remediation,
                cwe=cwe, tags=list(tags), patterns=list(patterns),
                require_near=require_near, forbid_near=forbid_near,
                window=window, exts=exts, confidence=confidence,
                references=list(references), max_hits=max_hits,
                per_file=per_file, needs_strings=strings)


CODE_RULES: List[Rule] = [
    code_rule(
        "CODE001", "动态代码执行 eval()", "high", "代码执行",
        "使用 eval() 解析并执行字符串，字符串可能来自消息、存储或网络响应。",
        "攻击者控制的数据进入 eval 即可在扩展上下文执行任意代码，通常可绕过 CSP。",
        "改用 JSON.parse 或显式分派表；禁止把外部输入拼进 eval。",
        [(r"\beval\s*\(", "eval(")], cwe="CWE-95",
        tags=["sink", "rce"],
        references=["https://developer.chrome.com/docs/extensions/develop/migrate/improve-security"]),
    code_rule(
        "CODE002", "Function 构造函数执行代码", "high", "代码执行",
        "new Function(...) 与 eval 等价，可执行任意字符串代码。",
        "外部输入进入 Function 构造器等同于远程代码执行。",
        "移除动态构造；如需模板，使用受限表达式解析器。",
        [(r"\bnew\s+Function\s*\(", "new Function("),
         (r"\bFunction\s*\(\s*['\"]", "Function('...')")], cwe="CWE-95",
        tags=["sink", "rce"]),
    code_rule(
        "CODE003", "字符串形式定时器", "medium", "代码执行",
        "setTimeout/setInterval 接收字符串时会像 eval 一样执行。",
        "拼接用户数据的定时器字符串可导致代码执行。",
        "传入函数引用而不是字符串。",
        [(r"\b(?:setTimeout|setInterval)\s*\(\s*['\"`]", "setTimeout('...')")],
        cwe="CWE-95", tags=["sink"]),
    code_rule(
        "CODE004", "innerHTML 注入点", "medium", "XSS",
        "把变量写入 innerHTML，若包含页面或消息数据会形成 DOM XSS。",
        "内容脚本中的 DOM XSS 可读取页面数据、伪造界面、劫持会话。",
        "改用 textContent 或经过净化的 DOM 构建。",
        [(r"\.innerHTML\s*\+?=", "innerHTML =")], cwe="CWE-79",
        tags=["sink", "xss"], confidence="possible", max_hits=10, per_file=3),
    code_rule(
        "CODE005", "HTML 拼接 / document.write", "medium", "XSS",
        "outerHTML、insertAdjacentHTML、document.write 直接拼接 HTML。",
        "未净化的 HTML 拼接会导致 DOM XSS。",
        "使用 DOM API 或可信模板引擎并做转义。",
        [(r"\.outerHTML\s*=", "outerHTML ="),
         (r"\.insertAdjacentHTML\s*\(", "insertAdjacentHTML("),
         (r"\bdocument\.write(?:ln)?\s*\(", "document.write(")],
        cwe="CWE-79", tags=["sink", "xss"], confidence="possible"),
    code_rule(
        "CODE006", "executeScript 注入字符串代码", "high", "代码执行",
        "chrome.scripting.executeScript / tabs.executeScript 使用 code 字段。",
        "把字符串作为代码注入页面，等于在目标站点执行任意脚本。",
        "改用 files + 静态资源，避免运行时拼接代码。",
        [(r"executeScript\s*\([\s\S]{0,240}?\bcode\s*:", "executeScript({code:")],
        cwe="CWE-95", tags=["sink", "injection"]),
    code_rule(
        "CODE007", "importScripts 加载远程脚本", "critical", "远程代码",
        "Service Worker 通过 importScripts 拉取远程 URL 并执行。",
        "远程服务器被劫持或投毒即可在扩展内执行任意代码，且可随时更换载荷。",
        "把依赖打包进扩展，禁止运行时加载远程 JS。",
        [(r"importScripts\s*\(\s*['\"`]https?://", "importScripts(http...)")],
        cwe="CWE-829", tags=["remote-code", "supply-chain"], strings=True),
    code_rule(
        "CODE008", "动态插入远程 script", "high", "远程代码",
        "运行时创建 <script src='http...'> 并挂载到页面或扩展页。",
        "远程脚本在扩展权限下执行，等同远程代码执行。",
        "打包脚本并使用本地路径；如必须远程加载，加 SRI 与白名单。",
        [(r"createElement\s*\(\s*['\"]script['\"]\s*\)", "createElement('script')")],
        require_near=r"(?:\.src\s*=|setAttribute\s*\(\s*['\"]src['\"])",
        window=500, cwe="CWE-829", tags=["remote-code"], strings=True),
    code_rule(
        "CODE009", "网络响应直接进入执行器", "critical", "远程代码",
        "fetch/XHR 的响应被 eval/Function 执行，形成下载-执行链。",
        "攻击者控制远端响应即可在扩展内执行代码，是恶意插件的典型形态。",
        "对响应做严格 schema 校验，禁止执行远端代码。",
        [(r"(?:fetch|XMLHttpRequest|axios)[\s\S]{0,200}?\beval\s*\(", "fetch ... eval(")],
        window=400, cwe="CWE-94", tags=["remote-code", "chain"]),
    code_rule(
        "CODE010", "WebAssembly 动态实例化", "low", "代码执行",
        "实例化来自网络或字符串的 Wasm 模块。",
        "Wasm 可隐藏恶意逻辑，绕过常规 JS 审计。",
        "确认 Wasm 来源可信并校验哈希。",
        [(r"WebAssembly\s*\.\s*(?:instantiate|compile)", "WebAssembly.instantiate")],
        cwe="CWE-829", tags=["evasion"]),
    code_rule(
        "CODE011", "javascript: / srcdoc 注入", "medium", "XSS",
        "把数据拼进 javascript: URL 或 iframe srcdoc。",
        "可在文档上下文执行脚本。",
        "禁止拼接协议头与 srcdoc 内容。",
        [(r"javascript\s*:", "javascript:"), (r"\.srcdoc\s*=", "srcdoc =")],
        cwe="CWE-79", tags=["sink"], confidence="possible", strings=True),
    code_rule(
        "CODE012", "URL 参数进入 DOM 汇点", "medium", "XSS",
        "location.hash/search 的值未经处理进入 HTML 汇点。",
        "攻击者可构造链接让扩展在目标站点执行脚本。",
        "对 URL 参数做白名单与转义。",
        [(r"location\s*\.\s*(?:hash|search|href)", "location.hash/search")],
        require_near=r"(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\()",
        window=500, cwe="CWE-79", tags=["xss", "chain"], confidence="possible"),

    code_rule(
        "MSG001", "onMessage 监听缺少 sender 校验", "medium", "消息隔离",
        "chrome.runtime.onMessage 回调未检查 sender.id / sender.origin。",
        "其他扩展或可外部连接的页面可伪造消息，触发特权逻辑。",
        "校验 sender.id 是否等于自身，外部消息走 onMessageExternal 并验 origin。",
        [(r"runtime\s*\.\s*onMessage\s*\.\s*addListener\s*\(",
          "runtime.onMessage.addListener(")],
        forbid_near=r"sender\s*\.\s*(?:id|origin|url|tab)",
        window=1200, cwe="CWE-345", tags=["messaging"], confidence="possible",
        per_file=1),
    code_rule(
        "MSG002", "postMessage 使用通配 origin", "medium", "消息隔离",
        "window.postMessage(..., '*') 会把消息发给任意来源。",
        "敏感数据可能被恶意 iframe 或 opener 读取。",
        "明确指定目标 origin，并在接收端校验 event.origin。",
        [(r"postMessage\s*\([^)]*,\s*['\"]\*['\"]", "postMessage(..., '*')")],
        cwe="CWE-346", tags=["messaging"], strings=True),
    code_rule(
        "MSG003", "message 监听未校验 origin", "high", "消息隔离",
        "addEventListener('message') 回调未检查 event.origin / event.source。",
        "任意页面可通过 iframe 或 window.open 发送消息，触发扩展逻辑。",
        "校验 event.origin 白名单与 event.source。",
        [(r"addEventListener\s*\(\s*['\"]message['\"]", "addEventListener('message')")],
        forbid_near=r"(?:event|e|evt|msg)\s*\.\s*(?:origin|source)",
        window=700, cwe="CWE-346", tags=["messaging"], confidence="possible"),
    code_rule(
        "MSG004", "onMessageExternal 外部消息入口", "high", "消息隔离",
        "扩展暴露 onMessageExternal，网站或其他扩展可直接调用。",
        "若未校验 sender.origin/id，外部页面可驱动扩展的高权限能力。",
        "严格校验 sender.origin 白名单，并对消息做 schema 验证。",
        [(r"onMessageExternal\s*\.\s*addListener\s*\(", "onMessageExternal.addListener(")],
        forbid_near=r"(?:sender|origin)\s*\.\s*(?:origin|id|url)",
        window=700, cwe="CWE-345", tags=["messaging"], confidence="possible"),
    code_rule(
        "MSG005", "向标签页广播消息", "low", "消息隔离",
        "tabs.sendMessage 未限定 tabId 或未校验目标，可能把数据发给任意页面。",
        "敏感数据可能被非预期页面接收。",
        "限定目标 tabId 并校验 URL。",
        [(r"tabs\s*\.\s*sendMessage\s*\(\s*(?:null|undefined|\*)",
          "tabs.sendMessage(未限定标签)")],
        cwe="CWE-346", tags=["messaging"], confidence="possible"),

    code_rule(
        "EXFIL001", "收集表单/输入框内容", "high", "数据外泄",
        "批量读取 input/textarea 的值，常见于凭据或支付信息采集。",
        "若同时存在网络发送，可构成静默凭据窃取。",
        "确认业务必要性；对采集范围做白名单并在 UI 明示。",
        [(r"querySelectorAll\s*\(\s*['\"][^'\"]*input", "querySelectorAll('input')"),
         (r"getElementsByTagName\s*\(\s*['\"]input", "getElementsByTagName('input')"),
         (r"\.value\b", ".value")],
        require_near=r"(?:fetch|XMLHttpRequest|sendBeacon|\.send\s*\()",
        window=800, cwe="CWE-359", tags=["privacy", "harvest"], confidence="possible",
        max_hits=6),
    code_rule(
        "EXFIL002", "全局键盘监听", "medium", "数据外泄",
        "在 document/window 上监听 keydown/keypress，可能记录用户输入。",
        "可捕获密码、聊天内容等敏感输入。",
        "仅在必要元素上监听，禁止记录按键内容。",
        [(r"addEventListener\s*\(\s*['\"](?:keydown|keypress|keyup)['\"]",
          "addEventListener('keydown')")],
        cwe="CWE-359", tags=["privacy", "keylog"], confidence="possible"),
    code_rule(
        "EXFIL003", "读取剪贴板并外发", "high", "数据外泄",
        "读取剪贴板内容并存在网络发送行为。",
        "剪贴板常含密码、验证码、钱包地址，可被静默替换或窃取。",
        "读取前必须由用户手势触发并在 UI 明示。",
        [(r"navigator\s*\.\s*clipboard\s*\.\s*readText", "clipboard.readText()"),
         (r"document\s*\.\s*execCommand\s*\(\s*['\"]paste", "execCommand('paste')")],
        require_near=r"(?:fetch|sendBeacon|XMLHttpRequest)", window=800,
        cwe="CWE-359", tags=["privacy", "clipboard"]),
    code_rule(
        "EXFIL004", "读取 Cookie", "medium", "数据外泄",
        "调用 chrome.cookies.getAll / document.cookie 批量读取会话。",
        "会话 Cookie 可被用于账号接管。",
        "最小化域名范围，避免持久化或外发。",
        [(r"cookies\s*\.\s*getAll\s*\(", "cookies.getAll("),
         (r"document\s*\.\s*cookie", "document.cookie")],
        require_near=r"(?:fetch|sendBeacon|XMLHttpRequest|\.send\s*\()", window=700,
        cwe="CWE-359", tags=["privacy", "session"], confidence="possible"),
    code_rule(
        "EXFIL005", "读取历史/标签页信息", "medium", "数据外泄",
        "查询浏览历史或全部标签页 URL。",
        "可推断用户身份、兴趣与正在访问的敏感系统。",
        "仅申请必要权限，避免上传原始 URL。",
        [(r"history\s*\.\s*search\s*\(", "history.search("),
         (r"tabs\s*\.\s*query\s*\(", "tabs.query(")],
        require_near=r"(?:fetch|sendBeacon|XMLHttpRequest)", window=700,
        cwe="CWE-359", tags=["privacy"], confidence="possible"),
    code_rule(
        "EXFIL006", "sendBeacon 外发数据", "medium", "数据外泄",
        "使用 navigator.sendBeacon 静默上报数据。",
        "卸载/关闭页面时仍可发送，常用于遥测或外泄。",
        "确认上报字段与目的地，提供关闭开关。",
        [(r"sendBeacon\s*\(", "sendBeacon(")],
        cwe="CWE-201", tags=["exfil"], confidence="possible"),
    code_rule(
        "EXFIL007", "硬编码 Webhook 回传", "high", "数据外泄",
        "代码中包含 Discord/Telegram/Slack webhook 或机器人 token。",
        "攻击者或作者可把用户数据直接推到外部频道。",
        "移除硬编码 webhook；如需上报，使用受控后端并做鉴权。",
        [(r"discord(?:app)?\.com/api/webhooks", "discord webhook"),
         (r"api\.telegram\.org/bot", "telegram bot api"),
         (r"hooks\.slack\.com/services", "slack webhook")],
        cwe="CWE-798", tags=["exfil", "secret"], strings=True),
    code_rule(
        "EXFIL008", "裸 IP 作为回传端点", "high", "数据外泄",
        "直接向 IP 地址发送请求，规避域名信誉与证书校验。",
        "常见于 C2/数据回传，难以溯源和封禁。",
        "使用具名域名与 HTTPS，禁止裸 IP 通信。",
        [(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", "http://1.2.3.4")],
        cwe="CWE-201", tags=["exfil", "c2"], strings=True),
    code_rule(
        "EXFIL009", "页面内容编码后外发", "medium", "数据外泄",
        "btoa/encodeURIComponent 处理 DOM 内容后发送。",
        "编码常用于规避内容检测，配合网络请求即数据外泄。",
        "审查编码目的与接收方。",
        [(r"btoa\s*\([^)]*(?:innerHTML|innerText|textContent|document\.body)",
          "btoa(document...)")],
        cwe="CWE-201", tags=["exfil", "obfuscation"], confidence="possible"),

    code_rule(
        "SUP001", "远程配置驱动行为", "medium", "供应链",
        "从远端拉取配置/规则并据此改变执行路径。",
        "服务端可在不发版的情况下改变扩展行为，包括开启数据采集。",
        "对配置做签名校验与字段白名单。",
        [(r"fetch\s*\([^)]*(?:config|settings|rules|manifest)\.json", "fetch(config.json)")],
        cwe="CWE-829", tags=["supply-chain", "remote-config"],
        confidence="possible", strings=True),
    code_rule(
        "SUP002", "从 CDN 加载脚本", "medium", "供应链",
        "从第三方 CDN 或 GitHub raw 加载 JS。",
        "CDN 被投毒或仓库被接管即可污染所有用户。",
        "自托管并锁定版本，或使用 SRI。",
        [(r"https?://(?:cdn|unpkg|jsdelivr|raw\.githubusercontent|cdnjs)[^\"'\s]*\.js",
          "CDN script")],
        cwe="CWE-829", tags=["supply-chain"], strings=True),
    code_rule(
        "SUP003", "已知存在漏洞的前端库版本", "medium", "供应链",
        "打包了旧版 jQuery/lodash 等存在公开漏洞的库。",
        "旧库漏洞可被页面利用，放大扩展攻击面。",
        "升级到维护中的版本。",
        [(r"jQuery\s+v?([12]\.\d+\.\d+)", "jQuery 1.x/2.x"),
         (r"lodash[^\n]{0,40}?(\d+\.\d+\.\d+)", "lodash")],
        cwe="CWE-1104", tags=["supply-chain"], confidence="possible"),

    code_rule(
        "OBF001", "混淆器特征 (_0x 标识符)", "medium", "对抗分析",
        "存在 javascript-obfuscator 风格的十六进制标识符与字符串数组。",
        "混淆会隐藏真实行为，正常业务代码很少这样处理。",
        "要求提供未混淆源码并说明混淆原因。",
        [(r"\b_0x[a-f0-9]{4,}\b", "_0x...")], cwe="CWE-506",
        tags=["obfuscation"], confidence="possible", max_hits=4),
    code_rule(
        "OBF002", "atob + eval 解码执行", "high", "对抗分析",
        "Base64 解码后直接执行，是隐藏载荷的典型手法。",
        "可绕过静态扫描，载荷内容在运行时才可见。",
        "还原载荷并审计；正常代码不应运行时解码执行。",
        [(r"\batob\s*\(", "atob(")],
        require_near=r"(?:eval|Function)\s*\(", window=300,
        cwe="CWE-506", tags=["obfuscation", "rce"]),
    code_rule(
        "OBF003", "反调试 / 反分析", "low", "对抗分析",
        "包含 debugger 语句、devtools 检测或 Function.prototype.toString 篡改。",
        "用于阻碍人工与自动化分析。",
        "在审查环境禁用反调试逻辑后再观察行为。",
        [(r"\bdebugger\s*;", "debugger;"),
         (r"devtools\s*\.\s*(?:open|opened)", "devtools open check"),
         (r"outerWidth\s*-\s*(?:window\s*\.\s*)?innerWidth", "devtools size check"),
         (r"Function\s*\.\s*prototype\s*\.\s*toString", "Function.prototype.toString")],
        cwe="CWE-506", tags=["anti-analysis"], confidence="possible"),
    code_rule(
        "OBF004", "动态属性访问隐藏调用", "medium", "对抗分析",
        "通过 window['ev'+'al'] 之类拼接属性名调用敏感函数。",
        "用于绕过关键字检测。",
        "还原调用目标并审计。",
        [(r"\[\s*['\"][a-z_$]{2,8}['\"]\s*\+\s*['\"][a-z_$]{2,8}['\"]\s*\]",
          "obj['ev'+'al']")],
        cwe="CWE-506", tags=["obfuscation"], confidence="possible"),
]


# --------------------------------------------------------------------------
# behaviour / capability rules (informational, drive the profile panel)
# --------------------------------------------------------------------------

CAPABILITY_RULES: List[Rule] = [
    code_rule(
        "CAP001", "付费墙绕过行为", "info", "行为画像",
        "代码中出现付费墙/订阅墙相关选择器或站点规则，用于移除遮挡层。",
        "属于浏览体验增强类行为；本身不构成漏洞，但会影响页面完整性与内容方策略。",
        "无（行为类发现，供画像与合规判断）。",
        [(r"paywall|paywall_|subscribe-wall|subscriber-only|regwall|metered",
          "paywall markers")],
        tags=["capability", "paywall"], confidence="confirmed", max_hits=3,
        strings=True),
    code_rule(
        "CAP002", "广告/追踪器拦截", "info", "行为画像",
        "包含广告域名或拦截规则，可能改写页面请求。",
        "属于功能类行为；配合全站权限时可观察全部流量。",
        "无（行为类发现）。",
        [(r"doubleclick|googlesyndication|adsbygoogle|adserver|prebid",
          "ad domains")],
        tags=["capability", "adblock"], confidence="confirmed", max_hits=3,
        strings=True),
    code_rule(
        "CAP003", "浏览器指纹采集", "medium", "行为画像",
        "读取 Canvas/WebGL/AudioContext/硬件并发数等指纹面。",
        "可用于跨站追踪用户，通常与隐私政策不符。",
        "说明采集目的，做聚合与最小化。",
        [(r"toDataURL\s*\(|getImageData\s*\(|WEBGL_debug_renderer_info|"
          r"AudioContext|hardwareConcurrency", "fingerprint surface")],
        tags=["capability", "privacy"], confidence="possible", strings=True),
    code_rule(
        "CAP004", "自动化操作页面", "info", "行为画像",
        "自动点击、填表或提交表单。",
        "可能被用于刷单、抢购或绕过人机校验。",
        "无（行为类发现）。",
        [(r"\.click\s*\(\s*\)|requestSubmit\s*\(|dispatchEvent\s*\(",
          "auto click/submit")],
        tags=["capability", "automation"], confidence="possible", max_hits=4),
]


BILLING_RULES: List[Rule] = [
    code_rule(
        "BILL001", "会员状态只存在本地", "high", "计费授权",
        "用 chrome.storage 或本地变量保存 premium/pro/vip 状态，并据此开关付费功能。",
        "用户或页面脚本改本地标记后，可能直接获得未付费能力。",
        "付费状态以服务端校验为准，客户端只缓存短期票据，并校验签名与过期时间。",
        [(r"\b(?:isPremium|isPro|isVip|paidUser|hasPaid|premiumUser|subscriptionActive)\b",
          "本地会员标记"),
         (r"chrome\s*\.\s*storage[\s\S]{0,80}?(?:premium|license|plan|vip|paid)",
          "storage 中的付费字段")],
        cwe="CWE-602", tags=["billing", "client-trust"], confidence="likely",
        strings=True, max_hits=6),
    code_rule(
        "BILL002", "许可证只在客户端校验", "high", "计费授权",
        "扩展在本地比较 license/activation key，没有看到服务端验票。",
        "密钥格式或硬编码校验可被绕过，未购买用户也能打开收费功能。",
        "许可证向作者服务器核验，客户端不得单独决定授权结果。",
        [(r"\b(?:licenseKey|licenceKey|serialKey|unlockCode)\b",
          "本地许可证字段"),
         (r"\bactivationKey\b", "本地激活码字段"),
         (r"\b(?:validate|verify|check)(?:License|Licence|Serial)\s*\(",
          "本地许可证校验函数")],
        require_near=r"(?:premium|license|licence|paid|subscri|billing|\bpro\b|\bvip\b|unlock)",
        window=500, cwe="CWE-602", tags=["billing", "license"],
        confidence="likely", strings=True),
    code_rule(
        "BILL003", "试用期只按本地时间计算", "medium", "计费授权",
        "试用到期依赖本地日期、安装时间或 storage 里的 trial 字段。",
        "回拨系统时间或改本地存储即可延长试用。",
        "试用起点和剩余次数由服务端记录，客户端时间只用于展示。",
        [(r"(?:trialEnds|trialExpiry|trial_end|trialDays|installDate|firstRunAt)",
          "本地试用字段"),
         (r"Date\.now\s*\(\s*\)[\s\S]{0,60}?trial|trial[\s\S]{0,60}?Date\.now\s*\(",
          "用本地时间判断试用")],
        cwe="CWE-602", tags=["billing", "trial"], confidence="possible",
        strings=True),
    code_rule(
        "BILL004", "支付或结账地址写在扩展内", "medium", "计费授权",
        "代码里出现 Stripe/Paddle/Gumroad 等结账或订阅接口。",
        "扩展本身不能代替服务端确认到账；若支付成功只改本地状态，就会形成计费绕过。",
        "支付结果只信支付商回调到自己的服务器，再由服务器签发授权。",
        [(r"checkout\.stripe\.com|api\.stripe\.com|buy\.stripe\.com", "stripe checkout"),
         (r"paddle\.com/checkout|gumroad\.com/l/|lemonsqueezy\.com", "hosted checkout")],
        cwe="CWE-345", tags=["billing", "payment"], confidence="possible",
        strings=True),
    code_rule(
        "BILL005", "付费功能可被消息直接打开", "high", "计费授权",
        "消息处理里根据调用方传入的字段打开 premium/pro 功能。",
        "其他扩展或页面若能发消息，就可以跳过付费开关。",
        "消息里不要接受调用方自报的会员状态；每次以本地已校验的服务端票据为准。",
        [(r"onMessage(?:External)?\s*\.\s*addListener[\s\S]{0,240}?(?:premium|isPro|license|unlock)",
          "消息打开付费功能")],
        cwe="CWE-345", tags=["billing", "messaging"], confidence="possible",
        strings=True),
]


ALL_RULES: List[Rule] = CODE_RULES + BILLING_RULES

MANIFEST_RULES: List[Rule] = [
    Rule("PERM001", "全站主机权限", "high", "权限面",
         "扩展声明了 <all_urls> / *://*/* 主机权限。",
         "可读取、修改用户访问的任意页面，包括网银、邮箱、后台系统。",
         "收窄到必要域名；用 activeTab 替代全站权限。",
         cwe="CWE-250", tags=["permission"], manifest_check=_m_broad_hosts),
    Rule("PERM002", "debugger 权限", "critical", "权限面",
         "声明 debugger 权限，可附加到任意标签页并使用 CDP。",
         "等同于浏览器内完全控制：读写 DOM、Cookie、网络、执行脚本。",
         "除非是 DevTools 类产品，否则移除。",
         cwe="CWE-250", tags=["permission", "rce"], manifest_check=_m_debugger),
    Rule("PERM003", "nativeMessaging 权限", "high", "权限面",
         "可与本机 Native Host 通信。",
         "若 Host 校验不严，可从浏览器逃逸到操作系统。",
         "确认 Native Host 的消息校验与路径约束。",
         cwe="CWE-269", tags=["permission", "escape"], manifest_check=_m_native),
    Rule("PERM004", "webRequest 全量流量拦截", "high", "权限面",
         "webRequest/webRequestBlocking 配合全站主机权限。",
         "可读取并改写所有请求，包括认证头与表单提交。",
         "迁移到 declarativeNetRequest 并限定规则范围。",
         cwe="CWE-319", tags=["permission", "mitm"], manifest_check=_m_webrequest),
    Rule("PERM005", "management 权限", "medium", "权限面",
         "可枚举、启用、禁用、卸载其他扩展。",
         "可压制安全类扩展（广告拦截、密码管理器）。",
         "移除或严格限制调用场景。",
         cwe="CWE-269", tags=["permission"], manifest_check=_m_management),
    Rule("PERM006", "proxy 权限", "high", "权限面",
         "可修改浏览器代理配置。",
         "可把所有流量导向攻击者代理，实现中间人。",
         "移除；确需代理时限定 PAC 来源。",
         cwe="CWE-319", tags=["permission", "mitm"], manifest_check=_m_proxy),
    Rule("PERM007", "cookies + 全站权限", "medium", "权限面",
         "可读取所有站点 Cookie。",
         "会话 Cookie 泄露可直接导致账号接管。",
         "限定域名；避免持久化原始 Cookie。",
         cwe="CWE-359", tags=["permission", "session"], manifest_check=_m_cookies),
    Rule("PERM008", "history 权限", "medium", "权限面",
         "可读取完整浏览历史。",
         "可推断身份、内网系统与敏感访问。",
         "移除或改为本地聚合统计。",
         cwe="CWE-359", tags=["permission", "privacy"], manifest_check=_m_history),
    Rule("PERM009", "clipboardRead 权限", "medium", "权限面",
         "可静默读取剪贴板。",
         "剪贴板常含密码、验证码、钱包地址。",
         "移除；改用用户手势触发的异步剪贴板 API。",
         cwe="CWE-359", tags=["permission", "privacy"], manifest_check=_m_clipboard),
    Rule("PERM010", "scripting + 全站权限", "medium", "权限面",
         "可向任意页面注入脚本。",
         "配合页面数据可构造自动化攻击链。",
         "限定注入域名与脚本内容。",
         cwe="CWE-250", tags=["permission", "injection"], manifest_check=_m_scripting),
    Rule("PERM011", "declarativeNetRequest 全站改写", "medium", "权限面",
         "可声明规则改写/重定向全部请求。",
         "可替换页面资源、注入广告或劫持下载。",
         "限定规则与域名范围。",
         cwe="CWE-319", tags=["permission"], manifest_check=_m_dnr),
    Rule("PERM012", "MV2 旧清单", "low", "清单合规",
         "使用 Manifest V2。",
         "MV2 已停止支持，无法获得安全更新，且权限模型更宽。",
         "迁移到 MV3。",
         cwe="CWE-1104", tags=["manifest"], manifest_check=_m_mv2),
    Rule("PERM013", "CSP 允许 unsafe-eval", "high", "清单合规",
         "extension_pages 的 CSP 包含 unsafe-eval。",
         "一旦存在注入点，攻击者可直接执行任意字符串代码。",
         "移除 unsafe-eval；确需动态执行时改为解释器。",
         cwe="CWE-693", tags=["csp"], manifest_check=_m_csp_eval),
    Rule("PERM014", "CSP 允许内联脚本", "medium", "清单合规",
         "扩展页 CSP 包含 unsafe-inline。",
         "降低 XSS 利用门槛。",
         "设置 script-src 'self'；禁止 unsafe-inline。",
         cwe="CWE-693", tags=["csp"], manifest_check=_m_csp_weak),
    Rule("PERM015", "externally_connectable 全站开放", "high", "消息隔离",
         "任意网站都可以向扩展发送消息。",
         "外部页面可驱动扩展的高权限逻辑。",
         "收窄 matches 到必要域名，并校验 sender.origin。",
         cwe="CWE-345", tags=["messaging"], manifest_check=_m_externally),
    Rule("PERM016", "web_accessible_resources 通配", "medium", "资源暴露",
         "WAR 使用 * 或目录通配。",
         "任意页面可探测扩展存在、加载资源，甚至读取打包的配置。",
         "只暴露必要文件，并使用 use_dynamic_url。",
         cwe="CWE-200", tags=["war"], manifest_check=_m_war_wildcard),
    Rule("PERM017", "内容脚本注入所有站点", "medium", "权限面",
         "content_scripts matches 为 <all_urls>。",
         "每个页面都会执行扩展脚本，攻击面覆盖全部站点。",
         "收窄 matches；用 programmatic injection 按需注入。",
         cwe="CWE-250", tags=["permission", "content-script"], manifest_check=_m_cs_all),
    Rule("PERM018", "内容脚本运行在 MAIN world", "high", "消息隔离",
         "content_scripts world 为 MAIN。",
         "脚本与页面共享 JS 上下文，页面可直接调用或篡改扩展逻辑。",
         "使用默认 ISOLATED world，通过 postMessage 受控通信。",
         cwe="CWE-668", tags=["content-script", "isolation"], manifest_check=_m_cs_main),
    Rule("PERM019", "内容脚本注入所有 iframe", "medium", "权限面",
         "all_frames + <all_urls>。",
         "会注入支付、登录等第三方 iframe，可能读取敏感表单。",
         "关闭 all_frames 或限定 match_about_blank / 域名。",
         cwe="CWE-250", tags=["content-script"], manifest_check=_m_all_frames),
    Rule("PERM021", "非商店更新通道", "medium", "供应链",
         "update_url 指向非 Chrome Web Store 地址。",
         "作者或攻击者可下发任意新版本代码。",
         "通过商店分发；自托管需签名与校验。",
         cwe="CWE-829", tags=["supply-chain"], manifest_check=_m_update_url),
    Rule("PERM022", "固定公钥分发", "info", "清单合规",
         "manifest 内含 key 字段。",
         "用于固定扩展 ID，常见于企业/自签名分发。",
         "无（信息项）。",
         cwe="CWE-1104", tags=["manifest"], manifest_check=_m_key),
    Rule("PERM023", "高危权限过度集中", "medium", "权限面",
         "同时声明 6 项以上高危权限。",
         "单点失陷即可组合出完整攻击链。",
         "按最小权限原则拆分能力。",
         cwe="CWE-250", tags=["permission"], manifest_check=_m_permission_count),
    Rule("PERM024", "声明但未使用的权限", "low", "权限面",
         "多项高危权限在代码中从未出现。",
         "多余权限会被供应链攻击直接利用。",
         "删除未使用权限。",
         cwe="CWE-250", tags=["permission"], manifest_check=_m_overpermission),
]


def all_rules() -> List[Rule]:
    return MANIFEST_RULES + ALL_RULES
