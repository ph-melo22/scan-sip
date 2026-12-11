"""FastAPI application factory."""

from contextlib import asynccontextmanager
from typing import Annotated
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from scan_schemas import Severity
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import VERSION, Settings, get_settings
from .db import Finding, Project, Scan, init_db, make_engine, make_session_factory
from .orchestrator import ACTIVE, Orchestrator, ScanAlreadyActive
from .schemas import (
    FindingOut,
    Health,
    Page,
    ProjectCreate,
    ProjectOut,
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

    return app


def app_factory() -> FastAPI:
    """Entry point for `uvicorn scan_api.main:app_factory --factory`."""
    return create_app()
