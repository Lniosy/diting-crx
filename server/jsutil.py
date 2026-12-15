"""Small JavaScript text utilities.

No parser dependency: comment/string masking keeps byte offsets stable so a
regex hit can be mapped straight back to a line in the original file.
"""
from __future__ import annotations

import math
import os
import re
from collections import Counter
from typing import Dict, Iterable, List, Optional, Tuple

TEXT_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm",
            ".json", ".css", ".txt", ".xml", ".svg", ".vue"}
CODE_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue"}


def read_text(path: str, limit: int = 8 * 1024 * 1024) -> str:
    try:
        size = os.path.getsize(path)
        if size > limit:
            with open(path, "rb") as fh:
                data = fh.read(limit)
        else:
            with open(path, "rb") as fh:
                data = fh.read()
    except OSError:
        return ""
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def mask_js(code: str, mask_strings: bool = True) -> str:
    """Replace comments (and optionally string bodies) with spaces.

    Newlines are preserved, so indices and line numbers still line up.
    """
    out = list(code)
    i, n = 0, len(code)

    def blank(start: int, end: int) -> None:
        for j in range(start, min(end, n)):
            if out[j] != "\n":
                out[j] = " "

    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            start = i
            while i < n and code[i] != "\n":
                i += 1
            blank(start, i)
        elif ch == "/" and nxt == "*":
            start = i
            i += 2
            while i < n - 1 and not (code[i] == "*" and code[i + 1] == "/"):
                i += 1
            i = min(i + 2, n)
            blank(start, i)
        elif ch in ("'", '"', "`"):
            quote = ch
            start = i
            i += 1
            while i < n:
                if code[i] == "\\":
                    i += 2
                    continue
                if code[i] == quote:
                    i += 1
                    break
                if quote != "`" and code[i] == "\n":
                    break
                i += 1
            if mask_strings:
                # keep the quotes, blank the body
                blank(start + 1, i - 1)
            else:
                i = i
        else:
            i += 1
    return "".join(out)


def line_of(text: str, index: int) -> int:
    if index <= 0:
        return 1
    return text.count("\n", 0, index) + 1


def snippet(text: str, line: int, context: int = 1, width: int = 240) -> str:
    lines = text.splitlines()
    if not lines:
        return ""
    idx = max(0, min(len(lines) - 1, line - 1))
    lo = max(0, idx - context)
    hi = min(len(lines), idx + context + 1)
    out = []
    for n in range(lo, hi):
        marker = ">" if n == idx else " "
        content = lines[n].strip()
        if len(content) > width:
            content = content[:width] + "…"
        out.append("%s %4d | %s" % (marker, n + 1, content))
    return "\n".join(out)


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def looks_minified(text: str) -> bool:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return False
    if len(lines) <= 3 and len(text) > 4000:
        return True
    avg = sum(len(ln) for ln in lines) / len(lines)
    return avg > 400 and len(text) > 2000


URL_RE = re.compile(r"https?://[^\s\"'`)<>\]}]+", re.I)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|co|cn|ru|xyz|top|info|biz|app|dev|me|cc|tv|site|online|shop|club|live|pro)\b",
    re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# hostnames that are noise for "where does data go"
NOISE_HOSTS = {
    "www.w3.org", "schemas.google.com", "www.google.com", "google.com",
    "gstatic.com", "googleapis.com", "googleusercontent.com", "fonts.gstatic.com",
    "github.com", "githubusercontent.com", "mozilla.org", "example.com",
    "localhost", "127.0.0.1", "0.0.0.0", "schema.org", "json-schema.org",
    "w3.org", "raw.githubusercontent.com", "twitter.com", "x.com",
    "youtube.com", "facebook.com", "apple.com", "example.org",
}


def extract_urls(text: str, limit: int = 400) -> List[str]:
    found = []
    seen = set()
    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:!?)]}\"'")
        if len(url) > 8 and url not in seen:
            seen.add(url)
            found.append(url)
        if len(found) >= limit:
            break
    return found


def extract_domains(text: str, limit: int = 200) -> List[str]:
    out, seen = [], set()
    for m in DOMAIN_RE.finditer(text):
        host = m.group(0).lower()
        if host in NOISE_HOSTS or host in seen:
            continue
        seen.add(host)
        out.append(host)
        if len(out) >= limit:
            break
    return out


SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    ("aws_access_key", "AWS Access Key ID", r"\bAKIA[0-9A-Z]{16}\b"),
    ("google_api_key", "Google API Key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("github_token", "GitHub Token", r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    ("slack_token", "Slack Token", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    ("stripe_key", "Stripe Key", r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ("jwt", "JSON Web Token", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ("private_key", "Private Key Block",
     r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("telegram_bot", "Telegram Bot Token", r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b"),
    ("discord_webhook", "Discord Webhook",
     r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+"),
    ("firebase", "Firebase Realtime DB", r"https://[a-z0-9\-]+\.firebaseio\.com"),
    ("basic_auth_url", "Credentials in URL", r"https?://[^/\s:@]+:[^/\s:@]+@[^\s/]+"),
    ("generic_secret", "Hardcoded Secret Assignment",
     r"(?:api[_-]?key|apikey|secret|token|passwd|password|access[_-]?key)"
     r"[\"']?\s*[:=]\s*[\"'][A-Za-z0-9_\-./+=]{16,}[\"']"),
]


def find_secrets(text: str) -> List[Dict[str, object]]:
    hits = []
    for key, label, pattern in SECRET_PATTERNS:
        for m in re.finditer(pattern, text, re.I):
            value = m.group(0)
            hits.append({
                "kind": key, "label": label,
                "match": value[:120],
                "index": m.start(),
            })
    return hits


def obfuscation_signals(text: str) -> Dict[str, object]:
    signals = []
    if re.search(r"\b_0x[a-f0-9]{4,}\b", text, re.I):
        signals.append("hex-identifier (_0x...)")
    if len(re.findall(r"\\x[0-9a-f]{2}", text, re.I)) > 40:
        signals.append("escaped-byte string blobs")
    if "String.fromCharCode(" in text:
        signals.append("String.fromCharCode decoding")
    if re.search(r"\batob\s*\(", text) and re.search(r"\beval\s*\(", text):
        signals.append("atob + eval chain")
    if re.search(r"\[\s*['\"][A-Za-z_$][\w$]*['\"]\s*\]\s*\(", text):
        signals.append("bracket property calls")
    if looks_minified(text):
        signals.append("minified / single-line bundle")
    if re.search(r"debugger\s*;", text):
        signals.append("debugger statement")
    if re.search(r"Function\s*\(\s*['\"]return", text):
        signals.append("Function constructor bootstrap")
    big_strings = re.findall(r"['\"]([A-Za-z0-9+/=]{200,})['\"]", text)
    if big_strings:
        signals.append("large base64-ish string literal")
    return {"signals": signals, "score": min(100, len(signals) * 18)}


def capability_hits(text: str) -> Dict[str, int]:
    """Rough behaviour fingerprint used for the capability panel."""
    low = text.lower()
    groups = {
        "paywall_bypass": [
            "paywall", "bypasspaywall", "bypass_paywall", "subscribe-wall",
            "subscriber-only", "regwall", "metered", "article-body",
        ],
        "adblock": [
            "adblock", "ad-block", "adsbygoogle", "doubleclick", "googlesyndication",
            "adserver", "prebid", "adsystem",
        ],
        "fingerprint": [
            "canvas", "webgl", "audiocontext", "fingerprint", "navigator.hardwareconcurrency",
            "navigator.plugins", "offscreencanvas",
        ],
        "automation": [
            "autoclick", "auto-click", "autofill", "form.fill", "click()",
            "dispatchEvent", "requestSubmit",
        ],
        "harvest": [
            "input.value", "queryselectorall('input", 'queryselectorall("input',
            "getelementsbytagname('input", "keydown", "keypress", "clipboard",
        ],
        "anti_debug": [
            "debugger", "devtools", "console.profile", "function.prototype.tostring",
        ],
        "remote_config": [
            "remotConfig".lower(), "remote_config", "feature_flag", "config.json",
        ],
    }
    counts = {}
    for name, needles in groups.items():
        counts[name] = sum(low.count(n.lower()) for n in needles)
    return counts
