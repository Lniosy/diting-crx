"""Manifest normalization: turn MV2/MV3 variants into one audit model."""
from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional

MATCH_ALL = ("<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/*")

# Permissions that grant reach beyond the extension's own origin.
SENSITIVE_PERMISSIONS = {
    "debugger", "nativeMessaging", "management", "proxy", "webRequest",
    "webRequestBlocking", "declarativeNetRequest", "declarativeNetRequestWithHostAccess",
    "cookies", "history", "tabs", "clipboardRead", "clipboardWrite", "downloads",
    "identity", "scripting", "contentSettings", "privacy", "bookmarks", "sessions",
    "topSites", "pageCapture", "tabCapture", "desktopCapture", "offscreen",
    "userScripts", "declarativeContent", "fontSettings", "browsingData", "geolocation",
    "notifications", "webNavigation", "activeTab", "unlimitedStorage", "storage",
}

HIGH_RISK_PERMISSIONS = {
    "debugger", "nativeMessaging", "proxy", "management", "webRequestBlocking",
    "cookies", "history", "clipboardRead", "pageCapture", "tabCapture",
    "desktopCapture", "userScripts", "browsingData", "privacy", "contentSettings",
}


def _msg(value, messages: Dict[str, str]) -> str:
    if not isinstance(value, str):
        return ""
    m = re.fullmatch(r"__MSG_(.+?)__", value.strip())
    if not m:
        return value
    return messages.get(m.group(1).lower(), messages.get(m.group(1), value))


def _load_messages(root: str, locale: str) -> Dict[str, str]:
    if not locale:
        return {}
    path = os.path.join(root, "_locales", locale, "messages.json")
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8-sig") as fh:
            raw = json.load(fh)
    except Exception:
        return {}
    out = {}
    for key, val in raw.items():
        if isinstance(val, dict) and isinstance(val.get("message"), str):
            out[key.lower()] = val["message"]
            out[key] = val["message"]
    return out


def _as_list(value) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _normalize_war(raw) -> List[Dict[str, object]]:
    """web_accessible_resources -> [{resources:[...], matches:[...]}]"""
    out: List[Dict[str, object]] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                out.append({"resources": [item], "matches": ["<all_urls>"],
                            "legacy": True})
            elif isinstance(item, dict):
                out.append({
                    "resources": _as_list(item.get("resources")),
                    "matches": _as_list(item.get("matches")),
                    "use_dynamic_url": bool(item.get("use_dynamic_url")),
                })
    elif isinstance(raw, dict):
        out.append({"resources": _as_list(raw.get("resources")),
                    "matches": _as_list(raw.get("matches")),
                    "use_dynamic_url": bool(raw.get("use_dynamic_url"))})
    return out


def _normalize_content_scripts(raw) -> List[Dict[str, object]]:
    out = []
    for cs in raw if isinstance(raw, list) else []:
        if not isinstance(cs, dict):
            continue
        out.append({
            "matches": _as_list(cs.get("matches")),
            "exclude_matches": _as_list(cs.get("exclude_matches")),
            "js": _as_list(cs.get("js")),
            "css": _as_list(cs.get("css")),
            "run_at": cs.get("run_at", "document_idle"),
            "all_frames": bool(cs.get("all_frames")),
            "match_about_blank": bool(cs.get("match_about_blank")),
            "world": cs.get("world", "ISOLATED"),
        })
    return out


def _normalize_background(raw) -> Dict[str, object]:
    if not isinstance(raw, dict):
        return {}
    if raw.get("service_worker"):
        return {"type": "service_worker", "path": raw["service_worker"],
                "type_module": raw.get("type") == "module"}
    scripts = _as_list(raw.get("scripts"))
    if scripts:
        return {"type": "scripts", "scripts": scripts,
                "persistent": bool(raw.get("persistent", True))}
    if raw.get("page"):
        return {"type": "page", "path": raw["page"]}
    return {}


def host_scope(matches: List[str]) -> str:
    if not matches:
        return "none"
    for m in matches:
        if m in ("<all_urls>", "*://*/*"):
            return "all"
    if any(re.match(r"^(https?|\*|\w+):\/\/\*?\/?\*?$", m) for m in matches):
        return "all"
    if any(m.startswith("http://*") or m.startswith("https://*") for m in matches):
        return "all"
    if any(m.startswith("*://*") for m in matches):
        return "all"
    return "specific"


def analyze_manifest(root: str, manifest_path: str) -> Dict[str, object]:
    full = os.path.join(root, manifest_path)
    try:
        with open(full, encoding="utf-8-sig") as fh:
            raw = json.load(fh)
    except Exception as exc:
        raise ValueError("manifest.json is not valid JSON: %s" % exc)
    if not isinstance(raw, dict):
        raise ValueError("manifest.json must be a JSON object")

    locale = raw.get("default_locale", "")
    messages = _load_messages(os.path.dirname(full) or root, locale)

    perms = _as_list(raw.get("permissions"))
    optional = _as_list(raw.get("optional_permissions"))
    host_perms = _as_list(raw.get("host_permissions"))

    # MV2 keeps host patterns in permissions.
    mv2_hosts = [p for p in perms if "://" in p or p == "<all_urls>"]
    if mv2_hosts:
        host_perms = host_perms + mv2_hosts
        perms = [p for p in perms if p not in mv2_hosts]

    csp_raw = raw.get("content_security_policy")
    csp = ""
    if isinstance(csp_raw, str):
        csp = csp_raw
    elif isinstance(csp_raw, dict):
        csp = csp_raw.get("extension_pages", "") or ""

    action = raw.get("action") if isinstance(raw.get("action"), dict) else {}
    browser_action = raw.get("browser_action") if isinstance(raw.get("browser_action"), dict) else {}
    page_action = raw.get("page_action") if isinstance(raw.get("page_action"), dict) else {}
    popup = (action.get("default_popup") or browser_action.get("default_popup")
             or page_action.get("default_popup") or "")

    background = _normalize_background(raw.get("background"))
    content_scripts = _normalize_content_scripts(raw.get("content_scripts"))
    war = _normalize_war(raw.get("web_accessible_resources"))

    ec = raw.get("externally_connectable")
    externally_connectable = {}
    if isinstance(ec, dict):
        externally_connectable = {
            "matches": _as_list(ec.get("matches")),
            "ids": _as_list(ec.get("ids")),
        }

    entry_points = []
    if popup:
        entry_points.append({"type": "popup", "path": popup})
    if background.get("type") == "service_worker":
        entry_points.append({"type": "service_worker", "path": background["path"]})
    elif background.get("type") == "scripts":
        for p in background.get("scripts", []):
            entry_points.append({"type": "background_script", "path": p})
    elif background.get("type") == "page":
        entry_points.append({"type": "background_page", "path": background["path"]})
    if raw.get("options_page"):
        entry_points.append({"type": "options", "path": raw["options_page"]})
    options_ui = raw.get("options_ui")
    if isinstance(options_ui, dict) and options_ui.get("page"):
        entry_points.append({"type": "options", "path": options_ui["page"]})
    if raw.get("devtools_page"):
        entry_points.append({"type": "devtools", "path": raw["devtools_page"]})
    side_panel = raw.get("side_panel")
    if isinstance(side_panel, dict) and side_panel.get("default_path"):
        entry_points.append({"type": "side_panel", "path": side_panel["default_path"]})
    for cs in content_scripts:
        for js in cs.get("js", []):
            entry_points.append({"type": "content_script", "path": js})

    script_matches: List[str] = []
    for cs in content_scripts:
        script_matches.extend(cs.get("matches", []))

    name = _msg(raw.get("name"), messages) or "unknown"
    description = _msg(raw.get("description"), messages)

    return {
        "name": name,
        "short_name": _msg(raw.get("short_name"), messages),
        "version": str(raw.get("version", "")),
        "version_name": str(raw.get("version_name", "") or ""),
        "manifest_version": int(raw.get("manifest_version", 2) or 2),
        "description": description,
        "author": _msg(raw.get("author"), messages),
        "homepage_url": raw.get("homepage_url", ""),
        "default_locale": locale,
        "permissions": perms,
        "optional_permissions": optional,
        "host_permissions": host_perms,
        "host_scope": host_scope(host_perms),
        "content_script_scope": host_scope(script_matches),
        "content_scripts": content_scripts,
        "web_accessible_resources": war,
        "externally_connectable": externally_connectable,
        "csp": csp,
        "update_url": raw.get("update_url", ""),
        "key": bool(raw.get("key")),
        "background": background,
        "popup": popup,
        "entry_points": entry_points,
        "minimum_chrome_version": raw.get("minimum_chrome_version", ""),
        "icons": raw.get("icons", {}) if isinstance(raw.get("icons"), dict) else {},
        "raw": raw,
    }
