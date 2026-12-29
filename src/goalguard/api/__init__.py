"""FastAPI server and single-writer application service for GoalGuard (§8)."""

from goalguard.api.app import create_app
from goalguard.api.service import GoalGuardService, NotFoundError

__all__ = ["GoalGuardService", "NotFoundError", "create_app"]
