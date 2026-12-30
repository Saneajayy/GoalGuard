# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: Build the 6-Page React + Vite + TypeScript SOC Console
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim AS dashboard-builder
WORKDIR /build/dashboard

COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci

COPY dashboard/ ./
RUN npm run build

# ---------------------------------------------------------------------------
# Stage 2: Locked Python 3.12 + uv Runtime Serving FastAPI + Static React SPA
# ---------------------------------------------------------------------------
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    MPLCONFIGDIR=/tmp/matplotlib \
    XDG_CACHE_HOME=/tmp/.cache \
    GOALGUARD_CHROMA_EMBEDDER=hash

WORKDIR /app

# Create non-root runtime user (UID 1000 matches Hugging Face Spaces Docker default)
RUN groupadd --system --gid 1000 goalguard \
    && useradd --system --uid 1000 --gid goalguard --create-home goalguard

# Install locked Python dependencies first for layer caching
COPY pyproject.toml uv.lock README.md ./
COPY src/ ./src/
RUN uv sync --locked --no-dev

# Copy static configurations, deterministic benchmark suites, and built React SPA
COPY config/ ./config/
COPY data/ ./data/
COPY eval/ ./eval/
COPY --from=dashboard-builder /build/dashboard/dist ./dashboard/dist

RUN mkdir -p /app/data/generated /tmp/.cache /tmp/matplotlib \
    && chown -R goalguard:goalguard /app \
    && chmod -R 777 /app/data/generated /tmp/.cache /tmp/matplotlib

USER goalguard

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/health', timeout=3).read()"]

# Auto-seeds deterministic world on first boot if /app/data/generated/goalguard.db is empty
CMD ["sh", "-c", "/app/.venv/bin/goalguard-api --host 0.0.0.0 --port ${PORT:-8000}"]
