"""FastAPI application factory."""

from contextlib import asynccontextmanager
from typing import Annotated
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from scan_schemas import Severity
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import VERSION, Settings, get_settings
from .db import (
    Finding,
    Project,
    Scan,
    Triage,
    init_db,
    make_engine,
    make_session_factory,
)
from .export import build_json, build_sarif
from .orchestrator import ACTIVE, Orchestrator, ScanAlreadyActive
from .schemas import (
    FindingOut,
    Health,
    Page,
    ProjectCreate,
    ProjectOut,
    ScanDetail,
    ScanDiff,
    ScanOut,
    TriageIn,
    TriageOut,
)
from .workspace import WorkspaceError, resolve_project_path, to_relative

MAX_BODY_BYTES = 16 * 1024
DIFF_LIST_CAP = 200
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
        description="Scan-SIP - Software Intelligence Platform (local-first, v0.2.0).",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.orchestrator = orch
    app.state.session_factory = factory

    if settings.env == "development":
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origin_list,
            allow_methods=["GET", "POST", "PUT", "DELETE"],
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

    def triage_map(db: Session, project_id: str) -> dict[str, Triage]:
        rows = db.scalars(select(Triage).where(Triage.project_id == project_id)).all()
        return {t.fingerprint: t for t in rows}

    def finding_out(f: Finding, triage: dict[str, Triage]) -> FindingOut:
        out = FindingOut.model_validate(f)
        t = triage.get(f.fingerprint)
        out.triage = TriageOut.model_validate(t) if t else None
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

    @app.post("/api/v1/scans/{scan_id}/cancel", response_model=ScanOut, status_code=202,
              tags=["scans"])  # fmt: skip
    def cancel_scan(scan_id: UUID, db: Db):
        """Stop a queued or running scan. The scanner process group is killed; findings from a
        cancelled scan are discarded. 409 if the scan already finished."""
        scan = _scan_or_404(db, scan_id)
        if scan.status not in ACTIVE or not orch.cancel(scan.id):
            raise HTTPException(409, "Scan is not running.")
        return scan_out(scan)

    ExportFormat = Annotated[str, Query(pattern="^(json|sarif)$")]

    def _finished_scan(db: Session, scan_id: UUID) -> Scan:
        scan = _scan_or_404(db, scan_id)
        if scan.status in ACTIVE:
            raise HTTPException(409, "Scan is still running.")
        return scan

    @app.get("/api/v1/scans/{scan_id}/export", tags=["scans"])
    def export_scan(scan_id: UUID, db: Db, format: ExportFormat = "json"):  # noqa: A002
        """Download the scan as JSON or SARIF 2.1.0 (usable by GitHub code scanning)."""
        scan = _finished_scan(db, scan_id)
        rows = db.scalars(select(Finding).where(Finding.scan_id == scan.id)).all()
        order = {s.value: i for i, s in enumerate(Severity)}
        rows = sorted(
            rows,
            key=lambda f: (order.get(f.severity, 99), f.file_path, f.line_start or 0, f.id),
        )
        tri = triage_map(db, scan.project_id)
        doc = build_sarif(scan, rows, tri) if format == "sarif" else build_json(scan, rows, tri)
        ext = "sarif" if format == "sarif" else "json"
        return JSONResponse(
            doc,
            media_type="application/sarif+json" if format == "sarif" else "application/json",
            headers={"Content-Disposition": f'attachment; filename="scan-{scan.id[:8]}.{ext}"'},
        )

    @app.get("/api/v1/scans/{scan_id}/diff", response_model=ScanDiff, tags=["scans"])
    def diff_scan(scan_id: UUID, db: Db, base_id: UUID | None = None):
        """Compare a scan with an earlier one of the same project (default: the previous
        finished scan). Findings are matched by their stable fingerprint
        (tool, rule, file, line), so moving code shows up as one fixed + one new."""
        scan = _finished_scan(db, scan_id)
        if base_id is None:
            base = db.scalar(
                select(Scan)
                .where(
                    Scan.project_id == scan.project_id,
                    Scan.id != scan.id,
                    Scan.status.not_in(ACTIVE),
                    Scan.status != "cancelled",
                    Scan.created_at < scan.created_at,
                )
                .order_by(Scan.created_at.desc())
            )
            if base is None:
                raise HTTPException(404, "No earlier finished scan to compare with.")
        else:
            base = _finished_scan(db, base_id)
            if base.project_id != scan.project_id:
                raise HTTPException(422, "Scans belong to different projects.")
            if base.id == scan.id:
                raise HTTPException(422, "Cannot compare a scan with itself.")

        def load(sc: Scan) -> dict[str, Finding]:
            rows = db.scalars(select(Finding).where(Finding.scan_id == sc.id)).all()
            return {f.fingerprint: f for f in rows}

        cur, old = load(scan), load(base)
        tri = triage_map(db, scan.project_id)
        new_fp = [fp for fp in cur if fp not in old]
        fixed_fp = [fp for fp in old if fp not in cur]
        order = {s.value: i for i, s in enumerate(Severity)}

        def pick(src: dict[str, Finding], fps: list[str]) -> list[Finding]:
            rows = sorted(
                (src[fp] for fp in fps),
                key=lambda f: (order.get(f.severity, 99), f.file_path, f.line_start or 0),
            )
            return rows[:DIFF_LIST_CAP]

        return ScanDiff(
            scan_id=scan.id,
            base_scan_id=base.id,
            comparable=bool(
                scan.summary.get("analysis_complete") and base.summary.get("analysis_complete")
            ),
            counts={
                "new": len(new_fp),
                "fixed": len(fixed_fp),
                "unchanged": len(cur) - len(new_fp),
            },
            new=[finding_out(f, tri) for f in pick(cur, new_fp)],
            fixed=[finding_out(f, tri) for f in pick(old, fixed_fp)],
            truncated=max(len(new_fp), len(fixed_fp)) > DIFF_LIST_CAP,
        )

    def _finding_of_scan(db: Session, scan_id: UUID, finding_id: str) -> tuple[Scan, Finding]:
        scan = _scan_or_404(db, scan_id)
        f = db.get(Finding, finding_id)
        if f is None or f.scan_id != scan.id:
            raise HTTPException(404, "Finding not found.")
        return scan, f

    @app.put(
        "/api/v1/scans/{scan_id}/findings/{finding_id}/triage",
        response_model=TriageOut, tags=["triage"],
    )  # fmt: skip
    def set_triage(scan_id: UUID, finding_id: Annotated[str, Path(max_length=64)],
                   body: TriageIn, db: Db):  # fmt: skip
        """Mark a finding as a false positive or an accepted risk. The decision is stored for the
        project and applies to the same finding (tool, rule, file, line) in every scan."""
        scan, f = _finding_of_scan(db, scan_id, finding_id)
        t = db.scalar(
            select(Triage).where(
                Triage.project_id == scan.project_id, Triage.fingerprint == f.fingerprint
            )
        )
        if t is None:
            t = Triage(project_id=scan.project_id, fingerprint=f.fingerprint)
            db.add(t)
        t.status, t.note = body.status, body.note.strip()
        db.commit()
        db.refresh(t)
        return TriageOut.model_validate(t)

    @app.delete(
        "/api/v1/scans/{scan_id}/findings/{finding_id}/triage",
        status_code=204, tags=["triage"],
    )  # fmt: skip
    def clear_triage(scan_id: UUID, finding_id: Annotated[str, Path(max_length=64)], db: Db):
        scan, f = _finding_of_scan(db, scan_id, finding_id)
        t = db.scalar(
            select(Triage).where(
                Triage.project_id == scan.project_id, Triage.fingerprint == f.fingerprint
            )
        )
        if t is not None:
            db.delete(t)
            db.commit()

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
        triage: Annotated[str | None, Query(pattern="^(open|triaged)$")] = None,
        limit: Limit = 50,
        offset: Offset = 0,
    ):
        scan = _scan_or_404(db, scan_id)
        conds = [Finding.scan_id == str(scan_id)]
        triaged_fps = select(Triage.fingerprint).where(Triage.project_id == scan.project_id)
        if triage == "open":
            conds.append(Finding.fingerprint.not_in(triaged_fps))
        elif triage == "triaged":
            conds.append(Finding.fingerprint.in_(triaged_fps))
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
        tri = triage_map(db, scan.project_id)
        return Page(
            items=[finding_out(f, tri) for f in rows],
            total=total, limit=limit, offset=offset,
        )  # fmt: skip

    return app


def app_factory() -> FastAPI:
    """Entry point for `uvicorn scan_api.main:app_factory --factory`."""
    return create_app()
