"""FastAPI application factory."""

from contextlib import asynccontextmanager
from typing import Annotated
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from scan_schemas import ScanStatus, Severity
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from .compare import Change, comparable_runs, diff_findings, partition_comparable
from .config import VERSION, Settings, get_settings
from .db import EngineRun, Finding, Project, Scan, init_db, make_engine, make_session_factory
from .orchestrator import ACTIVE, Orchestrator, ScanAlreadyActive
from .schemas import (
    ComparisonItemOut,
    ComparisonSummary,
    FindingChange,
    FindingOut,
    Health,
    Page,
    ProjectCreate,
    ProjectOut,
    ScanComparisonOut,
    ScanDetail,
    ScanOut,
)
from .workspace import WorkspaceError, resolve_project_path, to_relative

MAX_BODY_BYTES = 16 * 1024
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=1_000_000)]


def error_response(code: str, message: str, http_status: int, details=None) -> JSONResponse:
    body: dict = {"error": {"code": code, "message": message}}
    if details:
        body["error"]["details"] = details
    return JSONResponse(body, status_code=http_status)


def create_app(
    settings: Settings | None = None, orchestrator: Orchestrator | None = None
) -> FastAPI:
    settings = settings or get_settings()
    engine = make_engine(settings.database_url)
    factory = make_session_factory(engine)
    orch = orchestrator or Orchestrator(settings, factory)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        init_db(engine)
        orch.recover_interrupted()
        yield
        engine.dispose()

    app = FastAPI(
        title="Scan-SIP API",
        version=VERSION,
        description="Scan-SIP - Software Intelligence Platform (local-first, v0.1.0).",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.orchestrator = orch
    app.state.session_factory = factory

    if settings.env == "development":
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origin_list,
            allow_methods=["GET", "POST", "DELETE"],
            allow_headers=["Content-Type"],
        )

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > MAX_BODY_BYTES:
            return error_response("payload_too_large", "Request body too large.", 413)
        return await call_next(request)

    @app.exception_handler(StarletteHTTPException)
    async def http_exc(_: Request, exc: StarletteHTTPException):
        return error_response("http_error", str(exc.detail), exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def validation_exc(_: Request, exc: RequestValidationError):
        details = [
            {"field": ".".join(str(p) for p in e["loc"][1:]), "message": e["msg"]}
            for e in exc.errors()
        ]
        return error_response("validation_error", "Invalid request.", 422, details)

    @app.exception_handler(Exception)
    async def unhandled(_: Request, __: Exception):
        return error_response("internal_error", "Internal server error.", 500)

    def get_session(request: Request):
        with request.app.state.session_factory() as session:
            yield session

    Db = Annotated[Session, Depends(get_session)]

    def project_out(p: Project) -> ProjectOut:
        return ProjectOut.model_validate(p)

    def scan_out(s: Scan, model=ScanOut):
        out = model.model_validate(s)
        out.project_name = s.project.name if s.project else None
        return out

    # ---- health -------------------------------------------------------------------
    @app.get("/health", response_model=Health, tags=["health"])
    def health() -> Health:
        return Health(status="ok", version=VERSION)

    # ---- projects -----------------------------------------------------------------
    @app.get("/api/v1/projects", response_model=Page[ProjectOut], tags=["projects"])
    def list_projects(db: Db, limit: Limit = 50, offset: Offset = 0):
        total = db.scalar(select(func.count()).select_from(Project)) or 0
        rows = db.scalars(
            select(Project).order_by(Project.created_at.desc()).limit(limit).offset(offset)
        ).all()
        return Page(items=[project_out(p) for p in rows], total=total, limit=limit, offset=offset)

    @app.post("/api/v1/projects", response_model=ProjectOut, status_code=201, tags=["projects"])
    def create_project(body: ProjectCreate, db: Db):
        try:
            resolved = resolve_project_path(settings.workspace, body.path)
        except WorkspaceError as exc:
            raise HTTPException(422, str(exc)) from None
        project = Project(
            name=body.name, path=str(resolved),
            relative_path=to_relative(settings.workspace, resolved),
        )  # fmt: skip
        db.add(project)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(
                status.HTTP_409_CONFLICT, "Project path already registered."
            ) from None
        return project_out(project)

    def _project_or_404(db: Session, project_id: UUID) -> Project:
        p = db.get(Project, str(project_id))
        if p is None:
            raise HTTPException(404, "Project not found.")
        return p

    @app.get("/api/v1/projects/{project_id}", response_model=ProjectOut, tags=["projects"])
    def get_project(project_id: UUID, db: Db):
        return project_out(_project_or_404(db, project_id))

    @app.delete("/api/v1/projects/{project_id}", status_code=204, tags=["projects"])
    def delete_project(project_id: UUID, db: Db):
        """Deletes the project record and its scans/findings from Scan-SIP's database.
        Source files on disk are never touched. Refused (409) while a scan is active."""
        p = _project_or_404(db, project_id)
        if db.scalar(select(Scan.id).where(Scan.project_id == p.id, Scan.status.in_(ACTIVE))):
            raise HTTPException(409, "A scan is in progress for this project.")
        db.delete(p)
        db.commit()

    # ---- scans --------------------------------------------------------------------
    @app.post(
        "/api/v1/projects/{project_id}/scans",
        response_model=ScanOut, status_code=202, tags=["scans"],
    )  # fmt: skip
    def start_scan(project_id: UUID, db: Db):
        p = _project_or_404(db, project_id)
        try:
            scan = orch.create_scan(p.id)
        except ScanAlreadyActive:
            raise HTTPException(
                409, "A scan is already queued or running for this project."
            ) from None
        orch.start_background(scan.id)
        db.expire_all()
        return scan_out(db.get(Scan, scan.id))

    @app.get("/api/v1/scans", response_model=Page[ScanOut], tags=["scans"])
    def list_scans(
        db: Db,
        limit: Limit = 50,
        offset: Offset = 0,
        project_id: UUID | None = None,
    ):
        q = select(Scan)
        cq = select(func.count()).select_from(Scan)
        if project_id:
            q, cq = (
                q.where(Scan.project_id == str(project_id)),
                cq.where(Scan.project_id == str(project_id)),
            )
        total = db.scalar(cq) or 0
        rows = db.scalars(q.order_by(Scan.created_at.desc()).limit(limit).offset(offset)).all()
        return Page(items=[scan_out(s) for s in rows], total=total, limit=limit, offset=offset)

    def _scan_or_404(db: Session, scan_id: UUID) -> Scan:
        s = db.get(Scan, str(scan_id))
        if s is None:
            raise HTTPException(404, "Scan not found.")
        return s

    @app.get("/api/v1/scans/{scan_id}", response_model=ScanDetail, tags=["scans"])
    def get_scan(scan_id: UUID, db: Db):
        return scan_out(_scan_or_404(db, scan_id), ScanDetail)

    @app.get(
        "/api/v1/scans/{scan_id}/findings",
        response_model=Page[FindingOut], response_model_by_alias=True, tags=["scans"],
    )  # fmt: skip
    def list_findings(
        scan_id: UUID,
        db: Db,
        severity: Severity | None = None,
        engine: Annotated[str | None, Query(max_length=64)] = None,
        tool: Annotated[str | None, Query(max_length=64)] = None,
        limit: Limit = 50,
        offset: Offset = 0,
    ):
        _scan_or_404(db, scan_id)
        conds = [Finding.scan_id == str(scan_id)]
        if severity:
            conds.append(Finding.severity == severity.value)
        if engine:
            conds.append(Finding.engine == engine)
        if tool:
            conds.append(Finding.tool == tool)
        total = db.scalar(select(func.count()).select_from(Finding).where(*conds)) or 0
        order = {s.value: i for i, s in enumerate(Severity)}
        from sqlalchemy import case

        sev_rank = case(order, value=Finding.severity, else_=len(order))
        rows = db.scalars(
            select(Finding).where(*conds)
            .order_by(sev_rank, Finding.file_path, Finding.line_start, Finding.id)
            .limit(limit).offset(offset)
        ).all()  # fmt: skip
        return Page(
            items=[FindingOut.model_validate(f) for f in rows],
            total=total, limit=limit, offset=offset,
        )  # fmt: skip

    # ---- scan comparison ----------------------------------------------------------
    finished = (ScanStatus.COMPLETED.value, ScanStatus.COMPLETED_WITH_ERRORS.value)

    @app.get(
        "/api/v1/scans/{scan_id}/compare",
        response_model=ScanComparisonOut, response_model_by_alias=True, tags=["scans"],
    )  # fmt: skip
    def compare_scans(
        scan_id: UUID,
        db: Db,
        baseline_id: UUID | None = None,
        change: FindingChange | None = None,
        severity: Severity | None = None,
        engine: Annotated[str | None, Query(max_length=64)] = None,
        tool: Annotated[str | None, Query(max_length=64)] = None,
        limit: Limit = 50,
        offset: Offset = 0,
    ):
        """Diff *baseline* -> *scan_id* (default baseline: previous scan of the project).

        Matching and line-shift handling: see ``compare.py``. Only engines that
        completed in both scans are compared; findings from other engines are
        excluded (counted in the summary), never reported as new/fixed.
        """
        current = _scan_or_404(db, scan_id)
        if baseline_id is None:
            baseline = db.scalar(
                select(Scan)
                .where(
                    Scan.project_id == current.project_id,
                    Scan.id != current.id,
                    Scan.created_at <= current.created_at,
                )
                .order_by(Scan.created_at.desc(), Scan.id.desc())
                .limit(1)
            )
            if baseline is None:
                raise HTTPException(422, "No earlier scan to compare against.")
        else:
            baseline = db.get(Scan, str(baseline_id))
            if baseline is None:
                raise HTTPException(404, "Baseline scan not found.")
            if baseline.id == current.id:
                raise HTTPException(422, "A scan cannot be compared with itself.")
            if baseline.project_id != current.project_id:
                raise HTTPException(422, "Both scans must belong to the same project.") from None
            if baseline.created_at > current.created_at:
                raise HTTPException(
                    422, "Baseline scan must be earlier than the scan being compared."
                ) from None
        if current.status in ACTIVE or baseline.status in ACTIVE:
            raise HTTPException(409, "Cannot compare a scan that is still in progress.")
        if current.status not in finished or baseline.status not in finished:
            raise HTTPException(422, "Only completed scans can be compared.") from None

        def run_statuses(scan: Scan) -> dict[str, str]:
            rows = db.scalars(select(EngineRun).where(EngineRun.scan_id == scan.id)).all()
            return {r.engine: r.status for r in rows}

        base_runs, curr_runs = run_statuses(baseline), run_statuses(current)
        runs = comparable_runs(base_runs, curr_runs)
        base_findings = db.scalars(select(Finding).where(Finding.scan_id == baseline.id)).all()
        curr_findings = db.scalars(select(Finding).where(Finding.scan_id == current.id)).all()
        base_ok, curr_ok, excl_base, excl_curr = partition_comparable(
            base_findings, curr_findings, runs
        )
        compared = diff_findings(base_ok, curr_ok)
        counts = {c: sum(1 for x in compared if x.change is c) for c in Change}
        base_incomplete = sorted(n for n, s in base_runs.items() if s != "completed")
        curr_incomplete = sorted(n for n, s in curr_runs.items() if s != "completed")
        engines_compared = (
            sorted(runs)
            if runs is not None
            else sorted({f.tool for f in [*base_findings, *curr_findings]})
        )
        summary = ComparisonSummary(
            new=counts[Change.NEW],
            fixed=counts[Change.FIXED],
            unchanged=counts[Change.UNCHANGED],
            moved=sum(1 for x in compared if x.moved),
            engines_compared=engines_compared,
            baseline_incomplete_engines=base_incomplete,
            current_incomplete_engines=curr_incomplete,
            excluded_baseline_findings=excl_base,
            excluded_current_findings=excl_curr,
            comparison_complete=not base_incomplete and not curr_incomplete,
        )

        items = compared
        if change is not None:
            items = [x for x in items if x.change.value == change.value]
        if severity is not None:
            items = [x for x in items if x.finding.severity == severity.value]
        if engine:
            items = [x for x in items if x.finding.engine == engine]
        if tool:
            items = [x for x in items if x.finding.tool == tool]
        order = {s.value: i for i, s in enumerate(Severity)}
        items.sort(
            key=lambda x: (
                order.get(x.finding.severity, len(order)),
                x.finding.file_path,
                x.finding.line_start or 0,
                x.finding.id,
            )
        )
        total = len(items)
        page = items[offset : offset + limit]
        return ScanComparisonOut(
            baseline_scan_id=baseline.id,
            current_scan_id=current.id,
            project_id=current.project_id,
            summary=summary,
            items=[
                ComparisonItemOut(
                    change=FindingChange(x.change.value),
                    moved=x.moved,
                    line_shift=x.line_shift,
                    baseline_line_start=x.baseline_line_start,
                    finding=FindingOut.model_validate(x.finding),
                )
                for x in page
            ],
            total=total,
            limit=limit,
            offset=offset,
        )

    return app


def app_factory() -> FastAPI:
    """Entry point for `uvicorn scan_api.main:app_factory --factory`."""
    return create_app()
