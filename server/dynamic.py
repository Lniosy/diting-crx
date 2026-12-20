"""Dynamic verification in a real Chrome instance.

The extension is loaded through the Chrome DevTools Protocol
(`Extensions.loadUnpacked`, Chrome 137+). From there we can prove, not guess:

  * which web-accessible resources a normal web page can fetch
  * whether `externally_connectable` really accepts messages from a web page
  * whether content scripts are injected into a live document
  * whether the extension page CSP still allows eval
  * which hosts the extension talks to while a page is open

Everything runs locally; the browser profile is a throwaway directory.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional

CHROME_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
]

SENSITIVE_RESOURCE = re.compile(
    r"(config|secret|token|credential|passwd|password|private|internal|admin|"
    r"\.env|\.pem|\.key$|keys?\.json|settings?\.json|api\.json)", re.I)


class _ProbeHandler(BaseHTTPRequestHandler):
    BODY = (b"<!doctype html><html><head><meta charset='utf-8'>"
            b"<title>diting probe</title></head><body>"
            b"<h1>probe</h1><input name='q' value='diting-canary'>"
            b"<article id='content'>premium content</article></body></html>")

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(self.BODY)))
        self.end_headers()
        self.wfile.write(self.BODY)

    def log_message(self, *args):  # silence
        return


def find_chrome() -> str:
    """Locate a Chrome/Chromium binary, including per-user Windows installs."""
    ordered: List[str] = []
    for key in ("DITING_CHROME", "CHROME_PATH"):
        value = os.environ.get(key, "").strip().strip('"')
        if value:
            ordered.append(value)
    ordered.extend(CHROME_CANDIDATES)
    local = os.environ.get("LOCALAPPDATA", "")
    if local:
        ordered.append(os.path.join(local, "Google", "Chrome", "Application", "chrome.exe"))
        ordered.append(os.path.join(local, "Chromium", "Application", "chrome.exe"))
    program_files = os.environ.get("PROGRAMFILES", "")
    if program_files:
        ordered.append(os.path.join(program_files, "Google", "Chrome", "Application", "chrome.exe"))
    seen = set()
    for path in ordered:
        if not path or path in seen:
            continue
        seen.add(path)
        if os.path.isfile(path):
            return path
    for name in ("chrome", "google-chrome", "google-chrome-stable",
                 "chromium", "chromium-browser", "chrome.exe"):
        found = shutil.which(name)
        if found and os.path.isfile(found):
            return found
    return ""


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _stop(proc) -> None:
    try:
        proc.kill()
    except Exception:
        pass


def _wait_devtools(port: int, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/json/version" % port,
                                   timeout=1)
            return True
        except Exception:
            time.sleep(0.2)
    return False


def _expand_war(manifest: Dict[str, object], files: List[Dict[str, object]],
                limit: int = 12) -> List[Dict[str, object]]:
    paths = [str(f["path"]) for f in files]
    out: List[Dict[str, object]] = []
    seen = set()
    for item in manifest.get("web_accessible_resources") or []:
        resources = item.get("resources") or []
        matches = item.get("matches") or []
        dynamic = bool(item.get("use_dynamic_url"))
        for res in resources:
            if res == "*":
                candidates = paths
            elif "*" in res:
                candidates = [p for p in paths if fnmatch.fnmatch(p, res)]
            else:
                candidates = [res] if res in paths else []
            for path in candidates[:limit]:
                if path in seen:
                    continue
                seen.add(path)
                out.append({"path": path, "matches": matches,
                            "dynamic": dynamic})
                if len(out) >= limit:
                    return out
    return out


def run(root: str, manifest: Dict[str, object], files: List[Dict[str, object]],
        crx_id: str, out_dir: str, headless: bool = True,
        public_key_b64: str = "", manifest_path: str = "manifest.json",
        timeout: float = 75.0, log=None) -> Dict[str, object]:
    started = time.time()
    result: Dict[str, object] = {
        "ok": False, "engine": "", "ext_id": "", "checks": [],
        "requests": [], "screenshots": [], "console": [], "errors": [],
        "duration": 0.0,
    }

    def emit(msg: str) -> None:
        if log:
            log(msg)

    chrome = find_chrome()
    if not chrome:
        result["errors"].append("未找到 Chrome/Chromium 可执行文件")
        result["duration"] = round(time.time() - started, 2)
        return result
    result["engine"] = chrome

    os.makedirs(out_dir, exist_ok=True)
    shot_dir = os.path.join(out_dir, "shots")
    os.makedirs(shot_dir, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base_url = "http://127.0.0.1:%d/" % server.server_port

    port = _free_port()
    profile = tempfile.mkdtemp(prefix="diting-profile-")
    args = [
        chrome,
        "--remote-debugging-port=%d" % port,
        "--user-data-dir=%s" % profile,
        "--enable-unsafe-extension-debugging",
        "--no-first-run", "--no-default-browser-check",
        "--disable-background-timer-throttling",
        "--lang=en-US",
    ]
    if headless:
        args.append("--headless=new")
    if os.environ.get("CI") or os.environ.get("DITING_CHROME_NO_SANDBOX"):
        # Containers usually cannot use Chrome's sandbox or /dev/shm.
        args.extend(["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
    args.append("about:blank")
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    restore_manifest: Optional[bytes] = None
    watchdog = threading.Timer(timeout, lambda: _stop(proc))
    watchdog.daemon = True
    watchdog.start()
    try:
        if not _wait_devtools(port):
            result["errors"].append("Chrome DevTools 端口未就绪")
            return result
        emit("Chrome 已启动，加载扩展")
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.connect_over_cdp("http://127.0.0.1:%d" % port)
            ctx = browser.contexts[0] if browser.contexts else browser.new_context()
            requests: List[str] = []
            ctx.on("request", lambda r: requests.append(r.url)
                   if not r.url.startswith(("chrome-extension://", "devtools://")) else None)

            browser_cdp = browser.new_browser_cdp_session()
            ext_id = crx_id
            # Keep the runtime id equal to the signed CRX id by pinning the
            # public key into the unpacked manifest, exactly like a real install.
            restore_manifest = _pin_public_key(root, manifest_path, public_key_b64)
            try:
                loaded = browser_cdp.send("Extensions.loadUnpacked",
                                          {"path": os.path.abspath(root)})
                ext_id = loaded.get("id") or crx_id
                result["ext_id"] = ext_id
                emit("扩展已加载，ID %s" % ext_id)
                if crx_id and ext_id != crx_id and (manifest.get("key") or public_key_b64):
                    _check(result, "DYN000", "identify", "扩展 ID 与签名不一致", "medium",
                           "confirmed", "CRX 签名 ID 为 %s，运行时 ID 为 %s" % (crx_id, ext_id),
                           "签名公钥与 manifest key 不匹配，可能被重新打包")
            except Exception as exc:
                result["errors"].append("Extensions.loadUnpacked 失败: %s" % exc)
                text = str(exc)
                if "wasn't found" in text or "not found" in text:
                    _check(result, "DYN001", "identify",
                           "当前 Chrome 不支持 CDP Extensions", "info", "error",
                           "需要 Chrome 137+；请升级浏览器后重跑动态验证",
                           "动态验证未执行，静态结论仍然有效")
                else:
                    _check(result, "DYN001", "identify", "Chrome 拒绝加载扩展",
                           "medium", "error", text[:300],
                           "包本身无法被浏览器接受，静态结论需要人工复核")
                emit("扩展加载失败：%s" % exc)
                return result

            page = ctx.new_page()
            page.set_default_timeout(15000)
            console: List[str] = []
            script_hits: List[str] = []

            def on_console(message):
                if message.type in ("error", "warning"):
                    console.append("%s: %s" % (message.type, message.text[:240]))
                url = str((message.location or {}).get("url") or "")
                if url.startswith("chrome-extension://"):
                    script_hits.append(url)

            def on_pageerror(exc):
                text = str(exc)
                stack = str(getattr(exc, "stack", "") or "")
                console.append("pageerror: %s" % text[:240])
                if "chrome-extension://" in stack or "chrome-extension://" in text:
                    script_hits.append((stack or text)[:240])

            page.on("console", on_console)
            page.on("pageerror", on_pageerror)

            # ---- content script isolation worlds -------------------------
            contexts: List[dict] = []
            session = ctx.new_cdp_session(page)
            session.on("Runtime.executionContextCreated",
                       lambda e: contexts.append(e["context"]))
            try:
                session.send("Runtime.enable")
                page.goto(base_url, wait_until="domcontentloaded",
                          timeout=20000)
                time.sleep(1.2)
            except Exception:
                pass
            injected = [c for c in contexts
                        if str(c.get("origin", "")).startswith("chrome-extension://")]
            cs_applicable = any(
                _pattern_match(base_url, cs.get("matches") or [])
                for cs in (manifest.get("content_scripts") or []))
            main_world = any(str(cs.get("world", "")).upper() == "MAIN"
                             for cs in (manifest.get("content_scripts") or []))
            if injected or script_hits:
                proof = ("隔离世界 %s" % injected[0].get("origin")
                         if injected else "脚本来源 %s" % script_hits[0])
                _check(result, "DYN010", "content_script", "内容脚本已注入测试页",
                       "info", "confirmed",
                       "在 %s 检测到执行证据：%s" % (base_url, proof),
                       "扩展在真实页面上执行，静态路径可被配置利用")
            elif not cs_applicable:
                _check(result, "DYN010", "content_script", "测试页不在内容脚本 matches 内",
                       "info", "not_applicable",
                       "内容脚本只注入特定站点，本地测试页未命中", "")
            elif main_world:
                _check(result, "DYN010", "content_script",
                       "MAIN world 脚本无隔离世界标记", "info", "not_applicable",
                       "脚本与页面共享上下文，未捕获到错误栈；行为结果见付费墙检查", "")
            else:
                _check(result, "DYN010", "content_script", "未检测到内容脚本注入",
                       "info", "not_applicable", "测试页未出现扩展隔离世界", "")

            # ---- web accessible resources --------------------------------
            war_all = _expand_war(manifest, files)
            war = [w for w in war_all
                   if _pattern_match(base_url, w.get("matches") or [])]
            if war_all and not war:
                _check(result, "DYN020", "war", "WAR 仅对特定站点开放", "info",
                       "not_applicable",
                       "测试页 origin 不在 web_accessible_resources.matches 内", "")
            if war:
                exposed = []
                for item in war:
                    path = item["path"]
                    url = "chrome-extension://%s/%s" % (ext_id, path)
                    res = page.evaluate(
                        """async (u) => {
                               const ctrl = new AbortController();
                               const timer = setTimeout(() => ctrl.abort(), 3000);
                               try {
                                   const r = await fetch(u, {
                                       cache: 'no-store',
                                       signal: ctrl.signal,
                                   });
                                   const t = await r.text();
                                   return {ok: true, status: r.status, size: t.length};
                               } catch (e) {
                                   return {ok: false, error: String(e)};
                               } finally {
                                   clearTimeout(timer);
                               }
                           }""",
                        url)
                    if res.get("ok"):
                        exposed.append({"path": path, "status": res["status"],
                                        "size": res.get("size", 0),
                                        "sensitive": bool(SENSITIVE_RESOURCE.search(path))})
                sensible = [e for e in exposed if e["sensitive"]]
                if sensible:
                    _check(result, "DYN020", "war", "敏感资源可被任意网页读取", "high",
                           "confirmed",
                           "网页可 fetch：%s" % ", ".join(e["path"] for e in sensible[:6]),
                           "WAR 暴露配置/密钥类文件，任意网站都能读取扩展内部数据")
                if exposed:
                    _check(result, "DYN021", "war", "web_accessible_resources 对网页开放",
                           "medium", "confirmed",
                           "%d 个资源可被网页读取：%s" % (
                               len(exposed), ", ".join(e["path"] for e in exposed[:8])),
                           "网页可探测扩展存在并加载资源；通配暴露会扩大指纹面")
                else:
                    _check(result, "DYN021", "war", "WAR 资源未被网页直接读取",
                           "info", "blocked",
                           "声明了 %d 个资源，但测试页 fetch 全部失败" % len(war), "")
            elif not war_all:
                _check(result, "DYN020", "war", "未声明 web_accessible_resources",
                       "info", "not_applicable", "", "")

            # ---- externally_connectable ---------------------------------
            ec = manifest.get("externally_connectable") or {}
            if ec.get("matches") and _pattern_match(
                    base_url, ec.get("matches") or []):
                probe = page.evaluate(
                    """(id) => new Promise(resolve => {
                        let done = false;
                        const finish = (value) => {
                            if (!done) { done = true; resolve(value); }
                        };
                        try {
                            if (!chrome.runtime || !chrome.runtime.sendMessage) {
                                return finish({state: 'NO_RUNTIME'});
                            }
                            const timer = setTimeout(
                                () => finish({state: 'TIMEOUT'}), 2500);
                            chrome.runtime.sendMessage(id, {type: 'diting-probe'}, resp => {
                                clearTimeout(timer);
                                const err = chrome.runtime.lastError;
                                finish({state: 'SENT',
                                        response: resp === undefined ? null : resp,
                                        error: err ? err.message : null});
                            });
                        } catch (e) { finish({state: 'THROW', error: String(e)}); }
                    })""", ext_id)
                err = str(probe.get("error") or "")
                blocked = ("not allowed" in err.lower() or "access" in err.lower()
                           or probe.get("state") == "NO_RUNTIME")
                if blocked:
                    _check(result, "DYN030", "externally_connectable",
                           "externally_connectable 未被外部页面命中", "info", "blocked",
                           err or probe.get("state", ""), "")
                else:
                    if probe.get("state") == "TIMEOUT":
                        err = "消息已投递，2.5 秒内没有回调（监听器未调用 sendResponse）"
                    _check(result, "DYN030", "externally_connectable",
                           "任意网页可向扩展发送消息", "high", "confirmed",
                           "测试页调用 chrome.runtime.sendMessage 返回：%s" % (
                               err or probe.get("response") or "已投递"),
                           "外部页面可驱动扩展的高权限消息处理逻辑")
            elif ec.get("matches"):
                _check(result, "DYN030", "externally_connectable",
                       "外部消息仅对特定站点开放", "info", "not_applicable",
                       "测试页 origin 不在 externally_connectable.matches 内", "")
            else:
                _check(result, "DYN030", "externally_connectable",
                       "未开放 externally_connectable", "info", "not_applicable", "", "")

            # ---- extension pages + CSP ----------------------------------
            entry = _first_page(manifest)
            if entry:
                ext_page = ctx.new_page()
                ext_page.set_default_timeout(15000)
                try:
                    ext_page.goto("chrome-extension://%s/%s" % (ext_id, entry),
                                  wait_until="domcontentloaded")
                    time.sleep(0.8)
                    shot = os.path.join(shot_dir, "extension-page.png")
                    ext_page.screenshot(path=shot, full_page=False)
                    result["screenshots"].append(os.path.relpath(shot, out_dir))
                    # CDP evaluation bypasses CSP, so test a real inline
                    # <script> element instead: it is subject to script-src.
                    inline = ext_page.evaluate(
                        """() => new Promise(resolve => {
                               window.__diting_inline = 0;
                               const s = document.createElement('script');
                               s.textContent = 'window.__diting_inline = 1;';
                               (document.head || document.documentElement).appendChild(s);
                               setTimeout(() => resolve(window.__diting_inline), 400);
                           })""")
                    if inline == 1:
                        _check(result, "DYN040", "csp", "扩展页允许内联脚本", "high",
                               "confirmed", "扩展页注入的 inline <script> 成功执行",
                               "CSP 未限制内联脚本，存在注入点时可执行任意代码")
                    else:
                        _check(result, "DYN040", "csp", "扩展页 CSP 已阻止内联脚本",
                               "info", "blocked", "inline script 未执行", "")
                except Exception as exc:
                    _check(result, "DYN040", "csp", "扩展页无法打开", "info", "error",
                           str(exc)[:200], "")
                finally:
                    ext_page.close()
            else:
                _check(result, "DYN040", "csp", "无可打开的扩展页面", "info",
                       "not_applicable", "", "")

            # ---- paywall bypass behaviour -------------------------------
            paywall = page.evaluate(
                """() => new Promise(resolve => {
                    const host = document.createElement('div');
                    host.id = 'diting-paywall-host';
                    host.innerHTML = '<div class="paywall" id="diting-paywall" ' +
                        'style="position:fixed;inset:0;background:#fff;z-index:999999">' +
                        '<h2>Subscribe to continue</h2></div>' +
                        '<article id="diting-article"><p>premium content</p></article>';
                    document.body.appendChild(host);
                    const probe = () => {
                        const el = document.getElementById('diting-paywall');
                        if (!el) return true;
                        const cs = getComputedStyle(el);
                        return cs.display === 'none' || cs.visibility === 'hidden' ||
                               cs.opacity === '0' || el.offsetHeight === 0;
                    };
                    let removed = probe();
                    const obs = new MutationObserver(() => { removed = removed || probe(); });
                    obs.observe(document.body, {childList: true, subtree: true,
                                                attributes: true});
                    setTimeout(() => { obs.disconnect(); resolve({removed}); }, 2500);
                })""")
            if paywall.get("removed"):
                caps = manifest.setdefault("_dynamic_capabilities", [])
                if isinstance(caps, list):
                    caps.append("paywall_bypass")
                _check(result, "DYN050", "behaviour", "动态观察到付费墙遮挡被移除",
                       "info", "confirmed",
                       "测试页注入的 .paywall 遮挡层在 2.5s 内被隐藏或删除",
                       "该扩展具备反付费墙行为（能力画像，非漏洞）")
            else:
                _check(result, "DYN050", "behaviour", "未观察到付费墙处理行为",
                       "info", "not_applicable", "", "")

            result["requests"] = _top_hosts(requests)
            result["console"] = console[:20]
            browser.close()
        result["ok"] = True
    except Exception as exc:
        result["errors"].append("动态验证异常: %s" % exc)
        emit("动态验证异常：%s" % exc)
    finally:
        watchdog.cancel()
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
        if restore_manifest is not None:
            try:
                with open(os.path.join(root, manifest_path), "wb") as fh:
                    fh.write(restore_manifest)
            except OSError:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        import shutil
        shutil.rmtree(profile, ignore_errors=True)
        result["duration"] = round(time.time() - started, 2)
    return result


def _first_page(manifest: Dict[str, object]) -> str:
    for entry in manifest.get("entry_points") or []:
        if entry.get("type") in ("popup", "options", "side_panel"):
            path = str(entry.get("path") or "")
            if path:
                return path
    return ""


def _pattern_match(url: str, patterns: List[str]) -> bool:
    """Rough MV3 match-pattern check against the local probe origin."""
    for pattern in patterns or []:
        if pattern in ("<all_urls>", "*://*/*"):
            return True
        regex = re.escape(pattern).replace(r"\*", ".*")
        try:
            if re.fullmatch(regex, url):
                return True
        except re.error:
            continue
    return False


def _pin_public_key(root: str, manifest_path: str,
                    public_key_b64: str) -> Optional[bytes]:
    """Pin the signed public key into the unpacked manifest.

    Unpacked extensions derive their id from the directory path unless a `key`
    is present. Real installs keep the signed id, so we mirror that to keep
    runtime ids stable and comparable. Returns the original manifest bytes.
    """
    if not public_key_b64:
        return None
    path = os.path.join(root, manifest_path)
    try:
        with open(path, "rb") as fh:
            original = fh.read()
        data = json.loads(original.decode("utf-8-sig"))
    except Exception:
        return None
    if not isinstance(data, dict) or data.get("key"):
        return None
    data["key"] = public_key_b64
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    except Exception:
        return None
    return original


def _top_hosts(urls: List[str]) -> List[Dict[str, object]]:
    agg: Dict[str, int] = {}
    for url in urls:
        m = re.match(r"https?://([^/:]+)", url)
        if not m:
            continue
        host = m.group(1).lower()
        agg[host] = agg.get(host, 0) + 1
    out = [{"host": h, "count": c} for h, c in agg.items()]
    out.sort(key=lambda x: x["count"], reverse=True)
    return out[:40]


def _collect_console(page) -> List[str]:
    return []


def _check(result: Dict[str, object], cid: str, kind: str, title: str,
           severity: str, status: str, evidence: str, impact: str) -> None:
    result["checks"].append({
        "id": cid, "kind": kind, "title": title, "severity": severity,
        "status": status, "evidence": evidence, "impact": impact,
    })


def to_findings(result: Dict[str, object]) -> List[Dict[str, object]]:
    """Convert confirmed dynamic checks into findings."""
    remediation = {
        "war": "收窄 web_accessible_resources 到必要文件，并设置 use_dynamic_url",
        "externally_connectable": "收窄 matches 到必要域名，并校验 sender.origin",
        "csp": "设置 script-src 'self'，移除 unsafe-inline / unsafe-eval",
        "identify": "核对 CRX 签名公钥与 manifest key，重新签名分发",
    }
    out = []
    for check in result.get("checks", []):
        if check.get("status") != "confirmed":
            continue
        if check.get("severity") not in ("critical", "high", "medium"):
            continue
        out.append({
            "rule_id": check["id"],
            "title": check["title"],
            "severity": check["severity"],
            "category": "动态验证",
            "confidence": "confirmed",
            "description": "%s。%s" % (check["title"], check.get("impact") or ""),
            "impact": check.get("impact") or "已在真实浏览器中复现。",
            "remediation": remediation.get(
                str(check["kind"]), "按静态同类问题修复，并在修复后用本平台复测。"),
            "cwe": "CWE-693" if check["kind"] == "csp" else "CWE-345",
            "tags": ["dynamic", check["kind"]],
            "file": "",
            "line": 0,
            "snippet": check.get("evidence", ""),
            "evidence": check.get("evidence", ""),
            "poc": check.get("evidence", ""),
            "source": "dynamic",
            "references": [],
            "dynamic_proof": check.get("evidence", ""),
        })
    return out
