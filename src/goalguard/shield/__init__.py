"""DPDP Shield: Indian personal-data detection, normalization, matrix gating & output cleaning."""

from goalguard.shield.cleaner import OutputCleanResult, clean_reply_output
from goalguard.shield.engine import DPDPShieldEngine, ShieldEvaluation
from goalguard.shield.normalizer import (
    DecodedTokenView,
    NormalizedView,
    build_collapsed_numeric_view,
    build_normalized_view,
    extract_single_pass_decoded_views,
)
from goalguard.shield.recognizers import (
    DetectedSpan,
    IndianPIIDetector,
    format_masked_pii,
    get_presidio_analyzer,
)

__all__ = [
    "DPDPShieldEngine",
    "DecodedTokenView",
    "DetectedSpan",
    "IndianPIIDetector",
    "NormalizedView",
    "OutputCleanResult",
    "ShieldEvaluation",
    "build_collapsed_numeric_view",
    "build_normalized_view",
    "clean_reply_output",
    "extract_single_pass_decoded_views",
    "format_masked_pii",
    "get_presidio_analyzer",
]
