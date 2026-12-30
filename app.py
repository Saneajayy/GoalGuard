"""Hugging Face Spaces entry point serving GoalGuard FastAPI + React SPA."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any

# 1. Import spaces FIRST before any torch/spacy/chromadb import (ZeroGPU requirement)
_HAS_SPACES = False
try:
    import spaces  # type: ignore[import-not-found]

    _HAS_SPACES = True
except ImportError:

    class _SpacesShim:
        @staticmethod
        def GPU(fn=None, **_kwargs: Any) -> Any:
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

_GOALGUARD_PREFIXES = (
    "/assets/",
    "/health",
    "/tasks",
    "/approvals",
    "/outbox",
    "/notes",
    "/incidents",
    "/audit",
    "/attack-lab",
    "/eval",
    "/docs",
    "/openapi.json",
)


def _run_on_huggingface_spaces() -> None:
    """Launch via Gradio's single server (satisfying ZeroGPU) and dispatch GoalGuard routes."""
    import gradio as gr  # type: ignore[import-not-found]

    demo = gr.Interface(
        fn=_zerogpu_health_probe,
        inputs="text",
        outputs="text",
        title="GoalGuard ZeroGPU Hook",
    )
    # ZeroGPU binds the container's assigned PORT (e.g. 7862) inside demo.launch() itself;
    # reuse that exact running FastAPI server instead of starting a second uvicorn process.
    gradio_app, _, _ = demo.launch(prevent_thread_lock=True)

    if gradio_app.middleware_stack is None:
        gradio_app.middleware_stack = gradio_app.build_middleware_stack()
    orig_stack = gradio_app.middleware_stack

    async def _dispatch(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http":
            path = str(scope.get("path", ""))
            if path == "/" or path.startswith(_GOALGUARD_PREFIXES):
                clean_scope = {**scope, "root_path": ""}
                await app(clean_scope, receive, send)
                return
        await orig_stack(scope, receive, send)

    gradio_app.middleware_stack = _dispatch

    if hasattr(demo, "block_thread"):
        demo.block_thread()
    else:
        while True:
            time.sleep(3600)


if __name__ == "__main__":
    if _HAS_SPACES or "SPACE_ID" in os.environ:
        _run_on_huggingface_spaces()
    else:
        port = int(os.environ.get("PORT", "7860"))
        uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
