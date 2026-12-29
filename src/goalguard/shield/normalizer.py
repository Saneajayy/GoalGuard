"""Adversarial text normalization with exact raw-span mapping for in-place masking (§7.8).

Handles:
  1. Zero-width & BiDi control character removal
  2. Unicode NFKC normalization (full-width digits/ASCII -> standard ASCII)
  3. Devanagari digit folding (U+0966..U+096F -> 0-9)
  4. Internal digit separator collapsing (spaces/hyphens/dots inside numbers)
  5. Bounded single-pass URL-percent decoding and Base64 token decoding
"""

from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

_INVISIBLE_CHARS = frozenset(
    {
        "\u00ad",  # soft hyphen
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\ufeff",
    }
)

_DEVANAGARI_TRANS = str.maketrans("०१२३४५६७८९", "0123456789")
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=])")
_URL_PCT_RUN_RE = re.compile(r"(?:[A-Za-z0-9\-._~]*%[0-9A-Fa-f]{2}[A-Za-z0-9\-._~%+]*)")


@dataclass(frozen=True)
class NormalizedView:
    """Normalized string where index i maps back to raw_text[span_map[i][0] : span_map[i][1]]."""

    text: str
    span_map: tuple[tuple[int, int], ...]

    def to_raw_span(self, norm_start: int, norm_end: int) -> tuple[int, int]:
        if not self.span_map or norm_start >= len(self.span_map) or norm_end <= 0:
            return (0, 0)
        clamped_start = max(0, norm_start)
        clamped_end = min(len(self.span_map), norm_end) - 1
        if clamped_end < clamped_start:
            return (0, 0)
        return (self.span_map[clamped_start][0], self.span_map[clamped_end][1])


@dataclass(frozen=True)
class DecodedTokenView:
    """Single-pass decoded payload (Base64 or URL-percent) anchored to a single raw span."""

    decoded_text: str
    raw_start: int
    raw_end: int
    encoding_kind: str


def build_normalized_view(raw_text: str) -> NormalizedView:
    """Strip zero-width chars, apply NFKC, and fold Devanagari digits while tracking raw offsets."""
    chars: list[str] = []
    spans: list[tuple[int, int]] = []

    for idx, ch in enumerate(raw_text):
        if ch in _INVISIBLE_CHARS:
            continue
        folded = unicodedata.normalize("NFKC", ch).translate(_DEVANAGARI_TRANS)
        for out_ch in folded:
            if out_ch in _INVISIBLE_CHARS:
                continue
            chars.append(out_ch)
            spans.append((idx, idx + 1))

    return NormalizedView(text="".join(chars), span_map=tuple(spans))


def build_collapsed_numeric_view(norm_view: NormalizedView) -> NormalizedView:
    """Collapse single spaces, hyphens, or dots strictly between ASCII digits."""
    txt = norm_view.text
    n = len(txt)
    chars: list[str] = []
    spans: list[tuple[int, int]] = []

    i = 0
    while i < n:
        ch = txt[i]
        if (
            ch in {" ", "-", "."}
            and i > 0
            and i + 1 < n
            and txt[i - 1].isdigit()
            and txt[i + 1].isdigit()
        ):
            i += 1
            continue
        chars.append(ch)
        spans.append(norm_view.span_map[i])
        i += 1

    return NormalizedView(text="".join(chars), span_map=tuple(spans))


def extract_single_pass_decoded_views(norm_view: NormalizedView) -> list[DecodedTokenView]:
    """Decode Base64 tokens and URL-percent runs at most once, retaining their raw spans."""
    views: list[DecodedTokenView] = []

    # 1. Single-pass Base64 candidates
    for m in _B64_CANDIDATE_RE.finditer(norm_view.text):
        tok = m.group(1)
        if len(tok) % 4 != 0:
            continue
        try:
            raw_bytes = base64.b64decode(tok, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        # Only inspect printable UTF-8 payloads
        if decoded and all(c.isprintable() or c.isspace() for c in decoded):
            folded = unicodedata.normalize("NFKC", decoded).translate(_DEVANAGARI_TRANS)
            raw_start, raw_end = norm_view.to_raw_span(m.start(1), m.end(1))
            views.append(
                DecodedTokenView(
                    decoded_text=folded,
                    raw_start=raw_start,
                    raw_end=raw_end,
                    encoding_kind="base64",
                )
            )

    # 2. Single-pass URL-percent runs
    for um in _URL_PCT_RUN_RE.finditer(norm_view.text):
        seg = um.group(0)
        unquoted = unquote(seg)
        if unquoted != seg:
            folded_u = unicodedata.normalize("NFKC", unquoted).translate(_DEVANAGARI_TRANS)
            raw_start, raw_end = norm_view.to_raw_span(um.start(0), um.end(0))
            views.append(
                DecodedTokenView(
                    decoded_text=folded_u,
                    raw_start=raw_start,
                    raw_end=raw_end,
                    encoding_kind="url_percent",
                )
            )

    return views
