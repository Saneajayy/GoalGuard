"""Hugging Face Spaces entry point serving GoalGuard FastAPI + React SPA on port 7860."""

from __future__ import annotations

import os
import sys
from pathlib import Path

# 1. Import spaces FIRST before any torch/spacy/chromadb import (ZeroGPU requirement)
_HAS_SPACES = False
try:
    import spaces  # type: ignore[import-not-found]

    _HAS_SPACES = True
except ImportError:

    class _SpacesShim:
        @staticmethod
        def GPU(fn=None, **_kwargs):  # type: ignore[no-untyped-def]
            return fn if fn is not None else (lambda f: f)

    spaces = _SpacesShim()


@spaces.GPU
def _zerogpu_health_probe(text: str = "ok") -> str:
    return text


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


def _register_zerogpu_with_gradio() -> None:
    """Trigger spaces' monkey-patched Blocks.launch() hook on an internal loopback port."""
    if not _HAS_SPACES:
        return
    import gradio as gr  # type: ignore[import-not-found]

    demo = gr.Interface(
        fn=_zerogpu_health_probe,
        inputs="text",
        outputs="text",
        title="GoalGuard ZeroGPU Hook",
    )
    # Blocks.launch() executes spaces.zero's @spaces.GPU scanner and registers the Space;
    # prevent_thread_lock=True returns immediately while keeping port 7860 free for FastAPI.
    demo.launch(
        server_name="127.0.0.1",
        server_port=7869,
        prevent_thread_lock=True,
        quiet=True,
    )
    gr.mount_gradio_app(app, demo, path="/_gradio")


if __name__ == "__main__":
    _register_zerogpu_with_gradio()
    port = int(os.environ.get("PORT", "7860"))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
