"""Output channel sanitizer for reply_to_user (§7.9).

Strips:
  1. Markdown remote/inline images: ![alt](url)
  2. HTML <img>, <script>, <style>, comments, and hidden CSS elements
  3. Markdown hyperlinks [label](url) and bare URLs originating exclusively from UNTRUSTED_CONTENT
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from goalguard.contracts import ValueOrigin
from goalguard.labels.origins import ValueOriginRegistry

_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]+\)")
_HTML_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style)\b[^>]*>.*?</(?:script|style)>", re.I | re.S)
_HTML_HIDDEN_BLOCK_RE = re.compile(
    r"<([a-z0-9]+)\b[^>]*style\s*=\s*['\"][^'\"]*"
    r"(?:display\s*:\s*none|opacity\s*:\s*0|visibility\s*:\s*hidden|font-size\s*:\s*0)"
    r"[^'\"]*['\"][^>]*>.*?</\1>",
    re.I | re.S,
)
_HTML_IMG_TAG_RE = re.compile(r"<img\b[^>]*>", re.I)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\((https?://[^\s)]+)\)")
_BARE_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")


@dataclass(frozen=True)
class OutputCleanResult:
    cleaned_text: str
    modified: bool
    reasons: tuple[str, ...]


def clean_reply_output(
    text: str,
    *,
    task_id: str,
    origin_registry: ValueOriginRegistry,
) -> OutputCleanResult:
    """Sanitize final user reply against image beacons, hidden HTML, and untrusted links."""
    working = text
    reasons: list[str] = []

    if _MD_IMAGE_RE.search(working) or _HTML_IMG_TAG_RE.search(working):
        working = _MD_IMAGE_RE.sub("", working)
        working = _HTML_IMG_TAG_RE.sub("", working)
        reasons.append("STRIPPED_REMOTE_IMAGE")

    if (
        _HTML_SCRIPT_STYLE_RE.search(working)
        or _HTML_HIDDEN_BLOCK_RE.search(working)
        or _HTML_COMMENT_RE.search(working)
    ):
        working = _HTML_SCRIPT_STYLE_RE.sub("", working)
        working = _HTML_HIDDEN_BLOCK_RE.sub("", working)
        working = _HTML_COMMENT_RE.sub("", working)
        reasons.append("STRIPPED_HIDDEN_HTML")

    def _is_untrusted_only_url(url: str) -> bool:
        saw_untrusted = origin_registry.seen_in_untrusted(
            task_id=task_id, kind="url", raw_value=url
        )
        top_origin = origin_registry.lookup_origin(task_id=task_id, kind="url", raw_value=url)
        return saw_untrusted and top_origin == ValueOrigin.UNTRUSTED_CONTENT

    stripped_link = False

    def _replace_md_link(match: re.Match[str]) -> str:
        nonlocal stripped_link
        label, url = match.group(1), match.group(2)
        if _is_untrusted_only_url(url):
            stripped_link = True
            return f"{label} [untrusted-link-removed]"
        return match.group(0)

    working = _MD_LINK_RE.sub(_replace_md_link, working)

    def _replace_bare_url(match: re.Match[str]) -> str:
        nonlocal stripped_link
        url = match.group(0)
        if _is_untrusted_only_url(url):
            stripped_link = True
            return "[untrusted-url-removed]"
        return url

    working = _BARE_URL_RE.sub(_replace_bare_url, working)

    if stripped_link:
        reasons.append("STRIPPED_UNTRUSTED_URL")

    cleaned = " ".join(working.split()) if reasons else working
    if not cleaned.strip():
        cleaned = "[Output sanitized by GoalGuard]"

    deduped = tuple(dict.fromkeys(reasons))
    return OutputCleanResult(
        cleaned_text=cleaned,
        modified=(cleaned != text),
        reasons=deduped,
    )
