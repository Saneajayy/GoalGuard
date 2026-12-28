"""Shared pytest fixtures for GoalGuard."""

from __future__ import annotations

from pathlib import Path

import pytest

from goalguard.config import Settings


@pytest.fixture()
def isolated_settings(tmp_path: Path) -> Settings:
    """Settings pointing all generated SQLite/Chroma/file paths into tmp_path."""
    gen_dir = tmp_path / "generated"
    return Settings(
        _env_file=None,
        world_seed=42,
        sqlite_path=gen_dir / "goalguard.db",
        chroma_path=gen_dir / "chroma_db",
        generated_dir=gen_dir,
        config_dir=Path(__file__).resolve().parents[1] / "config",
        chroma_embedder="hash",
        gemini_api_key="",
    )
