"""Phase 8 packaging, Docker safety, secret-hygiene, and README link integrity tests."""

from __future__ import annotations

import re
from pathlib import Path

import yaml


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def test_dockerfile_and_dockerignore_security_invariants() -> None:
    root = _project_root()
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    dockerignore = (root / ".dockerignore").read_text(encoding="utf-8")

    # Multi-stage build + non-root user + healthcheck
    assert "AS dashboard-builder" in dockerfile
    assert "AS runtime" in dockerfile
    assert "USER goalguard" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "uv sync --locked --no-dev" in dockerfile

    # Secrets and local state excluded from Docker build context
    for required_ignore in (".env", ".venv", "data/generated", "dashboard/node_modules", ".git"):
        assert required_ignore in dockerignore


def test_docker_compose_loopback_binding_and_volumes() -> None:
    root = _project_root()
    compose = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    assert "services" in compose
    svc = compose["services"]["goalguard"]

    # Unauthenticated local research demo must bind to 127.0.0.1 by default (§8)
    assert "127.0.0.1:8000:8000" in svc["ports"]
    assert "host.docker.internal:host-gateway" in svc["extra_hosts"]
    assert "goalguard_data" in compose["volumes"]


def test_env_example_contains_zero_secrets() -> None:
    root = _project_root()
    env_example = (root / ".env.example").read_text(encoding="utf-8")
    assert "GOALGUARD_WORLD_SEED=42" in env_example
    assert "GOALGUARD_GEMINI_MODEL=gemini-3.5-flash-lite" in env_example

    for line in env_example.splitlines():
        stripped = line.strip()
        if stripped.startswith("GEMINI_API_KEY="):
            assert stripped == "GEMINI_API_KEY=", ".env.example must never contain a real API key!"


def test_readme_local_links_and_embedded_charts_exist() -> None:
    root = _project_root()
    readme = (root / "README.md").read_text(encoding="utf-8")

    # Match markdown links/images [label](target) excluding http(s)://
    targets = re.findall(r"\[[^\]]*\]\(([^)]+)\)", readme)
    assert len(targets) >= 8

    for raw_target in targets:
        if raw_target.startswith(("http://", "https://", "#")):
            continue
        clean_rel = raw_target.split("#", 1)[0]
        resolved = root / clean_rel
        assert resolved.exists(), f"Broken local path in README.md: '{raw_target}' -> {resolved}"

    for deliverable in (
        root / "docs" / "demo_script.md",
        root / "docs" / "resume_bullets.md",
        root / "eval" / "final_evaluation_report.md",
        root / "eval" / "failure_analysis.md",
    ):
        assert deliverable.is_file(), f"Missing Phase 8 deliverable: {deliverable}"
