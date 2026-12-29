"""Convenience CLI launcher for the 6-page React + Vite + TypeScript Dashboard."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Launch the GoalGuard React + Vite Dashboard pointing to FastAPI."
    )
    parser.add_argument("--port", type=int, default=5173, help="Vite dev port (default 5173).")
    parser.add_argument(
        "--api-url",
        type=str,
        default=os.environ.get("VITE_API_URL", "http://127.0.0.1:8000"),
        help="Base URL of the GoalGuard FastAPI server.",
    )
    args = parser.parse_args()

    npm_bin = shutil.which("npm")
    if npm_bin is None:
        raise SystemExit("Error: 'npm' was not found on PATH. Install Node.js 20+ to run Vite.")

    root = Path(__file__).resolve().parents[3]
    dashboard_dir = root / "dashboard"
    env = dict(os.environ)
    env["VITE_API_URL"] = args.api_url

    cmd = [
        npm_bin,
        "--prefix",
        str(dashboard_dir),
        "run",
        "dev",
        "--",
        "--host",
        "127.0.0.1",
        "--port",
        str(args.port),
    ]
    raise SystemExit(subprocess.call(cmd, env=env))


if __name__ == "__main__":
    main()
