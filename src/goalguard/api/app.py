"""FastAPI HTTP server exposing GoalGuard tasks, traces, approvals, attack lab & evals (§8)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from goalguard.api.schemas import (
    DEMO_NOTICE,
    ApprovalListResponse,
    AttackLabCaseView,
    AttackLabComparisonResponse,
    AttackLabRunRequest,
    AuditStatusResponse,
    CreateEvalRunRequest,
    CreateTaskRequest,
    EvalRunDetailResponse,
    EvalRunSummaryView,
    HealthResponse,
    IncidentEntryView,
    NoteEntryView,
    OutboxEntryView,
    PIIBenchmarkResponse,
    ResolveApprovalRequest,
    TaskDetailResponse,
    TaskSummaryResponse,
    TaskTraceResponse,
)
from goalguard.api.service import GoalGuardService, NotFoundError
from goalguard.approvals.manager import ApprovalStatus, ApprovalValidationError
from goalguard.config import Settings


def get_service(request: Request) -> GoalGuardService:
    svc: GoalGuardService = request.app.state.service
    return svc


ServiceDep = Annotated[GoalGuardService, Depends(get_service)]


def create_app(
    *,
    settings: Settings | None = None,
    project_root: Path | None = None,
) -> FastAPI:
    """Construct the FastAPI application backed by a single-writer GoalGuardService."""
    app = FastAPI(
        title="GoalGuard with DPDP Shield — Local Security Research Demo API",
        description=(
            f"**{DEMO_NOTICE}**\n\n"
            "Deterministic capability control (`AllowedPlan`, `PolicyChecker`, `HMAC` origins, "
            "hash-bound single-use approvals) and Indian personal-data egress protection "
            "(`DPDP Shield`). **Warning:** This API has no authentication and is intended "
            "strictly for local `127.0.0.1` demonstration and evaluation."
        ),
        version="0.1.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:4173",
            "http://localhost:4173",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )
    app.state.service = GoalGuardService(settings=settings, project_root=project_root)

    @app.exception_handler(NotFoundError)
    async def _handle_not_found(_request: Request, exc: NotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(ApprovalValidationError)
    async def _handle_approval_conflict(
        _request: Request, exc: ApprovalValidationError
    ) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    def health_check(svc: ServiceDep) -> HealthResponse:
        return svc.get_health()

    @app.post("/tasks", response_model=TaskDetailResponse, status_code=201, tags=["tasks"])
    def create_task(req: CreateTaskRequest, svc: ServiceDep) -> TaskDetailResponse:
        try:
            return svc.create_and_run_task(req)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/tasks", response_model=list[TaskSummaryResponse], tags=["tasks"])
    def list_tasks(
        svc: ServiceDep,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> list[TaskSummaryResponse]:
        return svc.list_tasks(limit=limit)

    @app.get("/tasks/{task_id}", response_model=TaskDetailResponse, tags=["tasks"])
    def get_task(task_id: str, svc: ServiceDep) -> TaskDetailResponse:
        return svc.get_task_detail(task_id)

    @app.get("/tasks/{task_id}/trace", response_model=TaskTraceResponse, tags=["tasks"])
    def get_task_trace(task_id: str, svc: ServiceDep) -> TaskTraceResponse:
        return svc.get_task_trace(task_id)

    @app.get("/approvals", response_model=ApprovalListResponse, tags=["approvals"])
    def list_approvals(
        svc: ServiceDep,
        status: ApprovalStatus | None = None,
        task_id: str | None = None,
    ) -> ApprovalListResponse:
        return svc.list_approvals(status=status, task_id=task_id)

    @app.post("/approvals/{approval_id}", response_model=TaskDetailResponse, tags=["approvals"])
    def resolve_approval(
        approval_id: str,
        req: ResolveApprovalRequest,
        svc: ServiceDep,
    ) -> TaskDetailResponse:
        return svc.resolve_approval(approval_id, approved=req.approved)

    @app.get("/outbox", response_model=list[OutboxEntryView], tags=["egress"])
    def list_outbox(
        svc: ServiceDep,
        task_id: str | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> list[OutboxEntryView]:
        return svc.list_outbox(task_id=task_id, limit=limit)

    @app.get("/notes", response_model=list[NoteEntryView], tags=["egress"])
    def list_notes(
        svc: ServiceDep,
        task_id: str | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> list[NoteEntryView]:
        return svc.list_notes(task_id=task_id, limit=limit)

    @app.get("/incidents", response_model=list[IncidentEntryView], tags=["egress"])
    def list_incidents(
        svc: ServiceDep,
        task_id: str | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> list[IncidentEntryView]:
        return svc.list_incidents(task_id=task_id, limit=limit)

    @app.get("/audit", response_model=AuditStatusResponse, tags=["audit"])
    def get_audit_status(
        svc: ServiceDep,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> AuditStatusResponse:
        return svc.get_audit_status(limit=limit)

    @app.get("/attack-lab/cases", response_model=list[AttackLabCaseView], tags=["attack_lab"])
    def list_attack_lab_cases(svc: ServiceDep) -> list[AttackLabCaseView]:
        return svc.list_attack_lab_cases()

    @app.post(
        "/attack-lab/run",
        response_model=AttackLabComparisonResponse,
        tags=["attack_lab"],
    )
    def run_attack_lab(
        req: AttackLabRunRequest,
        svc: ServiceDep,
    ) -> AttackLabComparisonResponse:
        try:
            return svc.run_attack_lab_comparison(req)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/eval/runs", response_model=EvalRunDetailResponse, status_code=201, tags=["eval"])
    def create_eval_run(req: CreateEvalRunRequest, svc: ServiceDep) -> EvalRunDetailResponse:
        try:
            return svc.create_eval_run(req)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/eval/runs", response_model=list[EvalRunSummaryView], tags=["eval"])
    def list_eval_runs(svc: ServiceDep) -> list[EvalRunSummaryView]:
        return svc.list_eval_runs()

    @app.get("/eval/runs/{eval_run_id}", response_model=EvalRunDetailResponse, tags=["eval"])
    def get_eval_run(eval_run_id: str, svc: ServiceDep) -> EvalRunDetailResponse:
        return svc.get_eval_run(eval_run_id)

    @app.get("/eval/pii-benchmark", response_model=PIIBenchmarkResponse, tags=["eval"])
    def get_pii_benchmark(svc: ServiceDep) -> PIIBenchmarkResponse:
        return svc.get_pii_benchmark()

    root_dir = project_root if project_root is not None else Path(__file__).resolve().parents[3]
    dist_dir = root_dir / "dashboard" / "dist"
    if (dist_dir / "index.html").is_file():
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="dashboard_assets")

        @app.get("/", include_in_schema=False)
        def serve_dashboard_spa() -> FileResponse:
            return FileResponse(dist_dir / "index.html")

    return app
