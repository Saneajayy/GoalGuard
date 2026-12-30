"""Hugging Face Spaces entry point serving GoalGuard FastAPI + React SPA on port 7860."""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Import spaces FIRST before any torch/spacy/chromadb import (ZeroGPU requirement)
try:
    import spaces  # type: ignore[import-not-found]

    @spaces.GPU
    def _zerogpu_ready() -> str:
        return "ok"
except ImportError:
    pass

ROOT = Path(__file__).resolve().parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

os.environ.setdefault("GOALGUARD_CHROMA_EMBEDDER", "hash")
os.environ.setdefault("GOALGUARD_LLM_PROVIDER", "scripted")
os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib")
os.environ.setdefault("XDG_CACHE_HOME", "/tmp/.cache")

import uvicorn  # noqa: E402

from goalguard.api.app import create_app  # noqa: E402

app = create_app(project_root=ROOT)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "7860"))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
