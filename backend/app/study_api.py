"""Live BaxBench evaluations, saved research and optional historical imports."""
from __future__ import annotations
import json
from typing import Literal
import zipfile
from fastapi import APIRouter, Request, UploadFile, File, Form
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app import study, baxbench, baxbench_data, baxbench_runtime

router = APIRouter(prefix="/api/studies", tags=["Research"])


class SelectedModel(BaseModel):
    provider: Literal["openai", "gemini", "claude", "ollama", "huggingface"]
    model: str = Field(min_length=1, max_length=240)


class StudyRequest(BaseModel):
    models: list[SelectedModel] = Field(default_factory=list, max_length=4)
    confirm_ai: bool = False
    mode: Literal["hybrid", "llm"] = "hybrid"
    cases: list[dict] | None = Field(default=None, min_length=1, max_length=100)


@router.post("", status_code=202)
def compare(request: Request, body: StudyRequest):
    if body.models and not body.confirm_ai:
        raise ValueError("Confirm sending these cases to your chosen AI providers before comparing models.")
    state = request.app.state

    def task(update):
        result = study.run_study(body.model_dump(), update)
        return state.store.save_artifact("study", result)
    return state.queue.submit(task, "Preparing a comparison on matching cases.")


@router.post("/baxbench/cases")
def read_cases(file: UploadFile = File(...), limit: int = Form(100, ge=1, le=100)):
    # Read data pairs directly from the upload. Never unpack, run, or retain the ZIP.
    try:
        cases, skipped = baxbench_data.convert(file.file, limit=limit)
        result = {"cases": cases, "skipped": skipped}
        if len(json.dumps(result, ensure_ascii=False).encode()) > baxbench_data.MAX_OUTPUT_BYTES:
            raise ValueError("Select a smaller number of cases.")
        return result
    except (OSError, zipfile.BadZipFile, NotImplementedError, UnicodeError, RecursionError, RuntimeError) as exc:
        raise ValueError("Choose a valid benchmark ZIP with paired source and ground-truth records.") from exc


@router.post("/baxbench", status_code=201)
def import_summary(request: Request, body: dict):
    result = study.import_baxbench(body)
    return request.app.state.store.save_artifact("study", result)


@router.get("/baxbench/catalog")
def benchmark_catalog(refresh: bool = False):
    return baxbench.catalog(refresh)


@router.post("/baxbench/prepare", status_code=202)
def prepare_benchmark(request: Request):
    return request.app.state.queue.submit(baxbench_runtime.prepare,
                                         "Preparing the packaged benchmark environment. This first setup downloads its dependencies.")


def _submit_live(request, record, environment):
    state = request.app.state
    cancel = baxbench.claim(record['id'])
    try:
        state.store.save_artifact('study', record)
        def task(update):
            return baxbench.execute(record, lambda data: state.store.save_artifact('study', data),
                                    update, cancel, environment)
        job = state.queue.submit(task, 'Starting the saved BaxBench evaluation.')
        return {**job, 'study_id': record['id']}
    except Exception:
        baxbench.release(record['id'])
        raise


@router.post("/baxbench/run", status_code=202)
def run_benchmark(request: Request, body: dict):
    record = baxbench.make_record(body)
    return _submit_live(request, record, record['environment'])


def _live_record(request, run_id):
    record = request.app.state.store.artifact(run_id, 'study')
    if record.get('kind') != 'baxbench_live':
        raise ValueError('Choose a live BaxBench run.')
    return record


@router.post("/baxbench/{run_id}/resume", status_code=202)
def resume_benchmark(request: Request, run_id: str, body: dict):
    record = _live_record(request, run_id)
    if not baxbench.resumable(record):
        raise ValueError('This run has no unfinished generation or checks. Start a new run for a new sample.')
    _, environment = baxbench.validate({**record['config'], 'confirm_ai': body.get('confirm_ai')},
                                       require_model=baxbench.needs_model(record))
    if environment['recipe'] != record['environment']['recipe']:
        raise ValueError('The benchmark environment changed. Start a new run to keep its results consistent.')
    record['status'] = 'queued'
    return _submit_live(request, record, environment)


@router.post("/baxbench/{run_id}/stop")
def stop_benchmark(request: Request, run_id: str):
    record = _live_record(request, run_id)
    requested = baxbench.stop(run_id)
    return {'requested': requested, 'study_id': record['id'],
            'message': 'Stopping after the current provider call or container check. Saved work is retained.'
                       if requested else 'This run is already stopped.'}


@router.get("")
def recent(request: Request):
    return [{key: record.get(key) for key in ("id", "kind", "dataset", "created_at", "total", "source", "status", "completed")}
            for record in (baxbench.present(row) if row.get('kind') == 'baxbench_live' else row
                           for row in request.app.state.store.artifacts("study"))]


@router.get("/{study_id}")
def get_study(request: Request, study_id: str):
    record = request.app.state.store.artifact(study_id, "study")
    return baxbench.present(record) if record.get('kind') == 'baxbench_live' else record


@router.get("/{study_id}/sources")
def source_download(request: Request, study_id: str):
    record = _live_record(request, study_id)
    return Response(baxbench.source_archive(record), media_type='application/zip',
                    headers={'Content-Disposition': f'attachment; filename="baxbench-{study_id[:8]}.zip"'})


@router.get("/{study_id}/export")
def export(request: Request, study_id: str, format: Literal["csv", "json"] = "json"):
    result = get_study(request, study_id)
    data = study.study_csv(result) if format == "csv" else json.dumps(result, indent=2)
    mime = "text/csv" if format == "csv" else "application/json"
    return Response(data, media_type=mime,
                    headers={"Content-Disposition": f'attachment; filename="study-{study_id[:8]}.{format}"'})
