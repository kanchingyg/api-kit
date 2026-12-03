"""Bot shield for HTML paths (SPEC section 12). A speed bump, not security: real blocking belongs in WAF rules."""

import re
from collections.abc import Sequence
from typing import Any

BYPASS_PREFIXES = ("/v1/", "/auth/", "/health", "/.well-known/", "/cdn-cgi/")
BYPASS_SUFFIXES = ("/agent-setup/prompt.md",)
STATIC_EXTENSIONS = frozenset(
    ".ico .jpg .jpeg .png .gif .webp .svg .svgz .css .js .mjs .woff .woff2 .ttf .eot .map .txt .xml .json .webmanifest".split()
)
BLOCKED_CATEGORIES = frozenset({"AI Crawler", "AI Assistant", "AI Search", "Archiver", "SEO", "Academic Research"})
SCRAPER_UA = re.compile(
    r"(gptbot|chatgpt-user|claudebot|anthropic-ai|ccbot|google-extended|bytespider|amazonbot|"
    r"meta-externalagent|petalbot|semrush|ahrefsbot|curl/|wget/|python-requests|scrapy|httpx/|"
    r"go-http-client|java/|libwww-perl|headlesschrome|phantomjs|selenium)",
    re.I,
)


def _get(obj: Any, *keys: str) -> Any:
    for k in keys:
        if obj is None:
            return None
        obj = obj.get(k) if isinstance(obj, dict) else getattr(obj, k, None)
    return obj


def bypasses(path: str, prefixes: Sequence[str] = BYPASS_PREFIXES, suffixes: Sequence[str] = BYPASS_SUFFIXES) -> bool:
    if path.startswith(tuple(prefixes)) or path.endswith(tuple(suffixes)):
        return True
    dot = path.rfind(".")
    return dot != -1 and path[dot:].lower() in STATIC_EXTENSIONS


def evaluate(
    path: str,
    method: str,
    user_agent: str | None,
    cf: Any = None,
    *,
    prefixes: Sequence[str] = BYPASS_PREFIXES,
    suffixes: Sequence[str] = BYPASS_SUFFIXES,
) -> str | None:
    """A block reason, or None to allow."""
    if method.upper() == "OPTIONS" or bypasses(path, prefixes, suffixes):
        return None
    ua = (user_agent or "").strip()
    if not ua:
        return "empty_user_agent"
    if cf is not None:
        if _get(cf, "botManagement", "staticResource") or _get(cf, "botManagement", "corporateProxy"):
            return None
        category = _get(cf, "verifiedBotCategory")
        if category and str(category) in BLOCKED_CATEGORIES:
            return f"verified_bot_category:{category}"
        if _get(cf, "botManagement", "verifiedBot"):
            return "verified_bot"
        score = _get(cf, "botManagement", "score")
        if score is not None:
            score = int(score)
            if score == 1:
                return "bot_score_definite"
            if score <= 29:
                return "bot_score_likely_automated"
    return "scraper_user_agent" if SCRAPER_UA.search(ua) else None
