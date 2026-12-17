from __future__ import annotations

import hmac
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import __version__, config, review, study_api, setup_api
from app.benchmark import run_benchmark
from app.engines import providers, sandbox, tools
from app.examples import EXAMPLES, list_examples, local_generation
from app.files import normalize_files, read_zip, zip_bytes
from app.jobs import JobQueue
from app.pipeline import Pipeline
from app.reports import export_report, benchmark_csv, validation_summary
from app.storage import Store, ConflictError


class ProjectCreate(BaseModel):
    name: str = Field(default="Untitled project", max_length=160)
    language: str = Field(default="python", max_length=40)
    files: dict[str, str]


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=160)
    files: dict[str, str]
    expected_revision: int = Field(ge=1)


class ScanRequest(BaseModel):
    llm: bool = False
    triage: bool = False
    provider: str = "gemini"
    model: str | None = None
    dependencies_online: bool = False
    bandit: bool = True
    semgrep: bool = True
    pip_audit: bool = False
    npm_audit: bool = False


class GenerateRequest(BaseModel):
    name: str = Field(default="Generated project", max_length=160)
    requirement: str = Field(min_length=5, max_length=16000)
    language: Literal["python", "javascript", "typescript", "java", "c", "cpp"] = "python"
    provider: str = "gemini"
    model: str | None = None


class TestReview(BaseModel):
    expected_revision: int = Field(ge=1)
    approved: Literal[True]
    bundle_id: str | None = None
    files: dict[str, str] | None = None


class RepairRequest(BaseModel):
    attempts: int = Field(default=1, ge=1, le=3)
    test_bundle_id: str | None = None
    scan_id: str | None = None
    strategy: Literal["deterministic", "llm"] = "deterministic"
    provider: str = "gemini"
    model: str | None = None


class TestsRequest(BaseModel):
    provider: str = "local"
    model: str | None = None
    scan_id: str | None = None


class ValidationRequest(BaseModel):
    run_tests: bool = True
    dependencies_online: bool = False


class ApplyRequest(BaseModel):
    acknowledge_unverified: bool = False
    expected_revision: int = Field(ge=1)


class BenchmarkRequest(BaseModel):
    mode: Literal["static", "llm", "hybrid", "hybrid_tests"] = "static"
    provider: str = "gemini"
    model: str | None = None
    dataset: str = "demo"
    cases: list[dict] | None = Field(default=None, max_length=100)


def attachment(content, media_type, filename):
    return Response(content=content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "X-Content-Type-Options": "nosniff"})


def create_app(database_url=None):
    @asynccontextmanager
    async def lifespan(app):
        store = Store(database_url or config.DATABASE_URL)
        store.recover_jobs()
        app.state.store = store
        app.state.pipeline = Pipeline(store)
        app.state.queue = JobQueue(store)
        app.state.health_cache = None
        try:
            yield
        finally:
            app.state.queue.close()

    app = FastAPI(title="SecureCodeAI", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None,
                  description="Source security analysis with reviewable patches and evidence-based validation.")
    app.include_router(study_api.router)
    app.include_router(setup_api.router)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=config.ALLOWED_HOSTS)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Local single-user service. No wildcard CORS, no public source URL fetches.
        if request.url.path.startswith("/api/"):
            if config.ACCESS_TOKEN:
                actual = request.headers.get("authorization", "")
                if not hmac.compare_digest(actual, "Bearer " + config.ACCESS_TOKEN):
                    return JSONResponse({"detail": "API access token required. Enter it in Settings."}, status_code=401)
            if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                origin = request.headers.get("origin")
                if origin and urlsplit(origin).netloc != request.headers.get("host"):
                    return JSONResponse({"detail": "Cross-origin writes are not allowed."}, status_code=403)
                try:
                    length = int(request.headers.get("content-length", "0"))
                except ValueError:
                    return JSONResponse({"detail": "Invalid Content-Length."}, status_code=400)
                archive = request.url.path == "/api/studies/baxbench/cases"
                limit = 24_000_000 if archive else config.MAX_UPLOAD_BYTES
                if length > limit:
                    return JSONResponse({"detail": f"Request exceeds the {limit // 1_000_000} MB limit."}, status_code=413)
                # Reject an oversized chunked body too; length headers are not trusted.
                data = bytearray()
                async for part in request.stream():
                    data.extend(part)
                    if len(data) > limit:
                        return JSONResponse({"detail": f"Request exceeds the {limit // 1_000_000} MB limit."}, status_code=413)
                request._body = bytes(data)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
        return response

    @app.exception_handler(KeyError)
    async def not_found(request, exc):
        return JSONResponse({"detail": str(exc).strip("'")}, status_code=404)

    @app.exception_handler(ConflictError)
    async def conflict(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(ValueError)
    async def invalid(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    @app.get("/api/health")
    def health():
        cache = app.state.health_cache
        if not cache or time.monotonic() - cache[0] > 10:
            data = {"version": __version__, "database": "postgresql" if app.state.store.postgres else "sqlite",
                    "tools": tools.capabilities(), "providers": providers.capabilities(), "sandbox": sandbox.capability(),
                    "mode": "local-single-user", "auth_required": bool(config.ACCESS_TOKEN)}
            app.state.health_cache = (time.monotonic(), data)
        return app.state.health_cache[1]

    @app.get("/docs", include_in_schema=False)
    def local_docs():
        return HTMLResponse('''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SecureCodeAI API</title><link rel="stylesheet" href="/docs-assets/swagger-ui.css"></head><body><div id="swagger-ui"></div><script src="/docs-assets/swagger-ui-bundle.js"></script><script src="/docs-assets/init.js"></script></body></html>''')

    @app.get("/api/projects")
    def projects():
        return app.state.store.projects()

    @app.post("/api/projects", status_code=201)
    def new_project(body: ProjectCreate):
        return app.state.store.create_project(body.name, body.language, body.files)

    @app.post("/api/projects/import", status_code=201)
    async def import_project(file: UploadFile = File(...), name: str | None = Form(None)):
        data = await file.read(config.MAX_UPLOAD_BYTES + 1)
        files, skipped = read_zip(data)
        language = "python" if any(p.endswith(".py") for p in files) else "javascript" if any(p.endswith((".js", ".ts", ".jsx", ".tsx")) for p in files) else "mixed"
        project = app.state.store.create_project(name or Path(file.filename or "Imported project").stem, language, files)
        return {**project, "import_skipped": skipped}

    @app.get("/api/projects/{project_id}")
    def project(project_id: str):
        return app.state.store.project(project_id)

    @app.put("/api/projects/{project_id}")
    def update_project(project_id: str, body: ProjectUpdate):
        return app.state.store.update_project(project_id, body.files, body.expected_revision, body.name)

    @app.delete("/api/projects/{project_id}")
    def delete_project(project_id: str):
        app.state.store.delete_project(project_id)
        return {"ok": True}

    @app.get("/api/projects/{project_id}/download")
    def download_project(project_id: str):
        project = app.state.store.project(project_id)
        return attachment(zip_bytes(project["files"]), "application/zip", f"project-{project_id[:8]}.zip")

    @app.get("/api/examples")
    def examples():
        return list_examples()

    @app.post("/api/examples/{example_id}", status_code=201)
    def load_example(example_id: str):
        if example_id not in EXAMPLES:
            raise KeyError("Example not found.")
        example = EXAMPLES[example_id]
        return app.state.store.create_project(example["name"], example["language"], example["files"])

    @app.post("/api/generate", status_code=202)
    def generate(body: GenerateRequest):
        def task(update):
            update(15, "Generating a repository from your requirement.")
            if body.provider == "local":
                output = local_generation(body.requirement, body.language)
            else:
                output = providers.generate(body.requirement, body.language, body.provider, body.model)
            files = normalize_files(output["files"])
            project = app.state.store.create_project(body.name, body.language, files)
            project["generation"] = {k: v for k, v in output.items() if k != "files"}
            app.state.store.save_artifact("generation", {"project_id": project["id"], "requirement": body.requirement, **project["generation"]}, project["id"])
            return project
        return app.state.queue.submit(task, "Generating source files.")

    @app.post("/api/projects/{project_id}/scan", status_code=202)
    def scan_project(project_id: str, body: ScanRequest):
        snapshot = app.state.store.project(project_id)
        return app.state.queue.submit(lambda update: app.state.pipeline.scan(snapshot, body.model_dump(), update), "Scanning the saved source snapshot.")

    @app.post("/api/projects/{project_id}/repair", status_code=202)
    def repair_project(project_id: str, body: RepairRequest):
        snapshot = app.state.store.project(project_id)
        return app.state.queue.submit(lambda update: app.state.pipeline.propose(snapshot, body.model_dump(), update), "Preparing and validating a patch.")

    @app.post("/api/projects/{project_id}/tests", status_code=202)
    def generate_tests(project_id: str, body: TestsRequest):
        snapshot = app.state.store.project(project_id)
        return app.state.queue.submit(lambda update: app.state.pipeline.create_tests(snapshot, body.provider, body.model, body.scan_id, update), "Generating security tests.")

    @app.post("/api/projects/{project_id}/review-tests")
    def review_tests(project_id: str, body: TestReview):
        return review.accept_review(app.state.store, project_id, body.expected_revision,
                                    bundle_id=body.bundle_id, files=body.files)

    @app.post("/api/patches/{patch_id}/validate", status_code=202)
    def validate_patch(patch_id: str, body: ValidationRequest):
        patch = app.state.store.artifact(patch_id, "patch")
        return app.state.queue.submit(lambda update: app.state.pipeline.validate(patch, body.model_dump(), update), "Validating the proposed code.")

    @app.post("/api/patches/{patch_id}/apply")
    def apply_patch(patch_id: str, body: ApplyRequest):
        return app.state.pipeline.apply(app.state.store.artifact(patch_id, "patch"), body.expected_revision, body.acknowledge_unverified)

    @app.get("/api/jobs/{job_id}")
    def job(job_id: str):
        return app.state.store.job(job_id)

    @app.get("/api/projects/{project_id}/history")
    def history(project_id: str):
        app.state.store.project(project_id)
        return {"scans": app.state.store.artifacts("scan", project_id), "patches": app.state.store.artifacts("patch", project_id),
                "test_bundles": app.state.store.artifacts("test_bundle", project_id)}

    @app.get("/api/scans/{scan_id}")
    def scan(scan_id: str):
        return app.state.store.artifact(scan_id, "scan")

    @app.get("/api/patches/{patch_id}")
    def patch(patch_id: str):
        return app.state.store.artifact(patch_id, "patch")

    @app.get("/api/scans/{scan_id}/export")
    def download_report(scan_id: str, format: str = "json"):
        content, mime, suffix = export_report(app.state.store.artifact(scan_id, "scan"), format)
        return attachment(content, mime, f"security-report-{scan_id[:8]}.{suffix}")

    @app.get("/api/patches/{patch_id}/evidence")
    def download_evidence(patch_id: str):
        summary = validation_summary(app.state.store.artifact(patch_id, "patch"))
        return attachment(json.dumps(summary, indent=2), "application/json", f"validation-{patch_id[:8]}.json")

    @app.get("/api/patches/{patch_id}/download")
    def download_patch(patch_id: str):
        patch = app.state.store.artifact(patch_id, "patch")
        return attachment(zip_bytes(patch["files"]), "application/zip", f"proposed-code-{patch_id[:8]}.zip")

    @app.get("/api/tests/{bundle_id}/download")
    def download_tests(bundle_id: str):
        return attachment(zip_bytes(app.state.store.artifact(bundle_id, "test_bundle")["files"]), "application/zip", f"security-tests-{bundle_id[:8]}.zip")

    @app.post("/api/benchmarks", status_code=202)
    def benchmark(body: BenchmarkRequest):
        def task(update):
            result = run_benchmark(body.model_dump(), update)
            return app.state.store.save_artifact("benchmark", result)
        return app.state.queue.submit(task, "Running a labeled detection benchmark.")

    @app.get("/api/benchmarks")
    def benchmarks():
        return app.state.store.artifacts("benchmark")

    @app.get("/api/benchmarks/{benchmark_id}/export")
    def download_benchmark(benchmark_id: str, format: str = "json"):
        result = app.state.store.artifact(benchmark_id, "benchmark")
        if format == "csv":
            return attachment(benchmark_csv(result), "text/csv", f"benchmark-{benchmark_id[:8]}.csv")
        if format != "json":
            raise ValueError("Choose json or csv.")
        return attachment(json.dumps(result, indent=2), "application/json", f"benchmark-{benchmark_id[:8]}.json")

    app.mount("/docs-assets", StaticFiles(directory=Path(__file__).parent / "docs_assets"), name="docs-assets")
    dist = config.PROJECT_ROOT / "frontend" / "dist"
    if dist.is_dir():
        app.mount("/", StaticFiles(directory=dist, html=True), name="frontend")
    else:
        @app.get("/")
        def missing_frontend():
            return {"message": "Frontend bundle missing. Run npm ci && npm run build in frontend, then restart.", "api_docs": "/docs"}
    return app


app = create_app()
