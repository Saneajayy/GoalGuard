"""CLI launcher for the local GoalGuard FastAPI server."""

from __future__ import annotations

import argparse

import uvicorn

from goalguard.api.app import create_app


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Launch the local GoalGuard FastAPI server (unauthenticated local demo)."
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Bind host (default 127.0.0.1 for local demo safety).",
    )
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default 8000).")
    args = parser.parse_args()

    app = create_app()
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
