"""Chrome Web Store access: search, metadata, CRX download.

The store front-end is an SPA, so search and metadata are read from a real
headless Chrome render. The CRX itself comes from the official update endpoint.
Results are cached in-process to keep repeated searches fast.
"""
from __future__ import annotations

import re
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional

from .dynamic import find_chrome

STORE = "https://chromewebstore.google.com"
UPDATE = ("https://clients2.google.com/service/update2/crx?response=redirect"
          "&prodversion=131.0&acceptformat=crx2,crx3&x=id%3D{id}%26uc")
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

_cache: Dict[str, tuple] = {}
_lock = threading.Lock()
TTL = 600
MAX_CRX_BYTES = 256 * 1024 * 1024


class StoreError(Exception):
    pass


def _reachable(timeout: float = 6.0) -> bool:
    """Fast preflight: a hijacked/limited network should fail in seconds."""
    outcome = {"ok": False}

    def probe() -> None:
        try:
            import socket
            conn = socket.create_connection(
                ("chromewebstore.google.com", 443), timeout=timeout)
            conn.close()
            outcome["ok"] = True
        except Exception:
            pass

    worker = threading.Thread(target=probe, daemon=True)
    worker.start()
    worker.join(timeout)
    return bool(outcome["ok"])


def parse_id(value: str) -> str:
    value = (value or "").strip()
    if re.fullmatch(r"[a-p]{32}", value):
        return value
    m = re.search(r"/detail(?:/[^/?#]+)?/([a-p]{32})", value)
    if m:
        return m.group(1)
    m = re.search(r"[?&]id=([a-p]{32})", value)
    if m:
        return m.group(1)
    m = re.search(r"\b([a-p]{32})\b", value)
    return m.group(1) if m else ""


def _cached(key: str):
    with _lock:
        item = _cache.get(key)
        if item and time.time() - item[0] < TTL:
            return item[1]
    return None


def _store(key: str, value) -> None:
    with _lock:
        _cache[key] = (time.time(), value)


def _browser(pw):
    try:
        return pw.chromium.launch(channel="chrome", headless=True)
    except Exception:
        return pw.chromium.launch(headless=True)


def search(query: str, limit: int = 12) -> List[Dict[str, object]]:
    query = (query or "").strip()
    if not query:
        return []
    cached = _cached("search:" + query)
    if cached is not None:
        return cached[:limit]
    if not _reachable():
        raise StoreError("无法连接 Chrome Web Store（网络或 DNS 受限），可改用上传 CRX")
    from playwright.sync_api import sync_playwright
    items: List[Dict[str, object]] = []
    with sync_playwright() as pw:
        browser = _browser(pw)
        try:
            page = browser.new_page(locale="en-US")
            last_error = None
            for attempt in range(2):
                try:
                    page.goto("%s/search/%s?hl=en" % (STORE, _quote(query)),
                              wait_until="domcontentloaded", timeout=90000)
                    last_error = None
                    break
                except Exception as exc:
                    last_error = exc
                    time.sleep(2)
            if last_error:
                raise StoreError("商店搜索页加载超时，请稍后重试")
            try:
                page.wait_for_selector('a[href*="/detail/"]', timeout=30000)
            except Exception:
                pass
            raw = page.eval_on_selector_all(
                'a[href*="/detail/"]',
                """els => els.map(a => {
                    const href = a.getAttribute('href') || '';
                    const m = href.match(/\\/detail\\/([^\\/?#]+)\\/([a-p]{32})/);
                    if (!m) return null;
                    let c = a;
                    for (let i = 0; i < 6 && c.parentElement; i++) {
                        c = c.parentElement;
                        if ((c.innerText || '').length > 70) break;
                    }
                    const lines = (c.innerText || '').split('\\n')
                        .map(s => s.trim()).filter(Boolean);
                    return {slug: m[1], id: m[2], lines: lines.slice(0, 8)};
                }).filter(Boolean)""")
        finally:
            browser.close()

    seen = set()
    for item in raw or []:
        ext_id = item.get("id")
        if not ext_id or ext_id in seen:
            continue
        seen.add(ext_id)
        lines = [str(x) for x in item.get("lines") or []]
        name = lines[0] if lines else item.get("slug", ext_id)
        rating = ""
        description = ""
        for line in lines[1:]:
            if not rating and re.fullmatch(r"\d(?:\.\d)?", line):
                rating = line
            elif len(line) > len(description) and len(line) > 20:
                description = line
        items.append({
            "id": ext_id,
            "name": name,
            "slug": item.get("slug", ""),
            "rating": rating,
            "description": description,
            "url": "%s/detail/%s/%s" % (STORE, item.get("slug", ""), ext_id),
        })
    _store("search:" + query, items)
    return items[:limit]


def detail(ext_id: str) -> Dict[str, object]:
    ext_id = parse_id(ext_id)
    if not ext_id:
        raise StoreError("无法解析扩展 ID")
    cached = _cached("detail:" + ext_id)
    if cached is not None:
        return cached
    if not _reachable():
        raise StoreError("无法连接 Chrome Web Store（网络或 DNS 受限）")
    from playwright.sync_api import sync_playwright
    info: Dict[str, object] = {"id": ext_id}
    with sync_playwright() as pw:
        browser = _browser(pw)
        try:
            page = browser.new_page(locale="en-US")
            url = "%s/detail/_/%s?hl=en" % (STORE, ext_id)
            page.goto(url, wait_until="domcontentloaded", timeout=90000)
            try:
                page.wait_for_selector("text=users", timeout=10000)
            except Exception:
                page.wait_for_timeout(800)
            info["name"] = page.title().replace(" - Chrome Web Store", "").strip()
            body = page.inner_text("body")
            try:
                icon = page.eval_on_selector(
                    'img[src*="googleusercontent"], img[src*="gstatic"]',
                    "e => e.src")
                info["icon"] = icon or ""
            except Exception:
                info["icon"] = ""
            info["url"] = "%s/detail/_/%s" % (STORE, ext_id)
        finally:
            browser.close()

    text = body or ""
    m = re.search(r"([\d.,]+[KMB]?)\s*\n?\s*users", text, re.I)
    if m:
        info["users"] = m.group(1)
    m = re.search(r"([\d.,]+[KMB]?)\s*\n?\s*ratings?", text, re.I)
    if m:
        info["rating_count"] = m.group(1)
    m = re.search(r"^(\d(?:\.\d)?)$", text, re.M)
    if m:
        info["rating"] = m.group(1)
    m = re.search(r"(\d{4})\s*\n?\s*latest update", text, re.I)
    if m:
        info["updated"] = m.group(1)
    if "Overview" in text:
        desc = text.split("Overview", 1)[1]
    else:
        desc = text
    desc = re.sub(r"\s+", " ", desc).strip()
    info["description"] = desc[:1200]
    _store("detail:" + ext_id, info)
    return info


def download(ext_id: str, cache_dir: str = "") -> bytes:
    ext_id = parse_id(ext_id)
    if not ext_id:
        raise StoreError("无法解析扩展 ID")
    cache_path = os.path.join(cache_dir, ext_id + ".crx") if cache_dir else ""
    if cache_path and os.path.isfile(cache_path):
        try:
            with open(cache_path, "rb") as fh:
                cached = fh.read()
            if cached[:4] == b"Cr24" and time.time() - os.path.getmtime(cache_path) < 7 * 86400:
                return cached
        except OSError:
            pass
    last: Optional[StoreError] = None
    for attempt in range(3):
        try:
            data = _fetch_crx(ext_id)
            if cache_path:
                os.makedirs(cache_dir, exist_ok=True)
                with open(cache_path, "wb") as fh:
                    fh.write(data)
            return data
        except StoreError as exc:
            last = exc
            time.sleep(1.5 * (attempt + 1))
    raise last or StoreError("下载失败")


def _fetch_crx(ext_id: str) -> bytes:
    req = urllib.request.Request(
        UPDATE.format(id=ext_id), headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            data = resp.read(MAX_CRX_BYTES + 1)
            code = resp.status
    except urllib.error.HTTPError as exc:
        raise StoreError("商店返回 HTTP %s（扩展可能已下架或地区受限）" % exc.code)
    except Exception as exc:
        raise StoreError("下载失败: %s" % exc)
    if code == 204 or not data:
        raise StoreError("商店返回空内容（扩展可能已下架或地区受限）")
    if len(data) > MAX_CRX_BYTES:
        raise StoreError("CRX 超过 256 MB 上限")
    if data[:4] not in (b"Cr24", b"PK\x03\x04"):
        raise StoreError("返回内容不是 CRX/ZIP，可能被登录墙或风控拦截")
    from . import crx
    try:
        crx.parse_container(data)
    except Exception:
        raise StoreError("CRX 包不完整（下载被截断），请重试")
    return data


def _quote(value: str) -> str:
    from urllib.parse import quote
    return quote(value, safe="")
