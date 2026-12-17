"""Small local preferences shared by diagnostics and provider requests."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tempfile
import threading

from app import config

_LOCK = threading.Lock()
_MAX_BYTES = 16_000
DEFAULT_IMAGE = "securecodeai-sandbox:2-js"


def valid_model_name(value):
    return (isinstance(value, str) and len(value) <= 200
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]*", value) is not None)


def _path():
    return Path(config.DATA_DIR) / "local-settings.json"


def _load():
    try:
        with _path().open("rb") as incoming:
            raw = incoming.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            return {}, "Saved preferences were too large to read. Save your selections again."
        value = json.loads(raw)
        if not isinstance(value, dict) or value.get("version") != 1:
            return {}, "Saved preferences had an unknown format. Save your selections again."
        return value, ""
    except FileNotFoundError:
        return {}, ""
    except (OSError, ValueError, UnicodeError, RecursionError):
        return {}, "Saved preferences could not be read. Save your selections again."


def ollama_selection(endpoint):
    values, warning = _load()
    saved = values.get("ollama")
    if (isinstance(saved, dict) and saved.get("endpoint") == endpoint
            and valid_model_name(saved.get("model"))):
        return saved["model"], "saved", warning
    configured = os.getenv("OLLAMA_MODEL", "").strip()
    if configured:
        return configured, "environment", warning
    return "", "none", warning


def sandbox_image():
    values, _ = _load()
    if values.get("sandbox_image") == DEFAULT_IMAGE:
        return DEFAULT_IMAGE
    return os.getenv("SANDBOX_IMAGE", DEFAULT_IMAGE).strip()


def _save(change):
    # This file contains selections only. Cloud credentials remain in the user's
    # environment. Writes are atomic so a running request sees one complete version.
    with _LOCK:
        previous, _ = _load()
        values = {key: previous[key] for key in ("ollama", "sandbox_image") if key in previous}
        values.update(version=1, **change)
        target = _path()
        temporary = None
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent,
                                             prefix=".local-settings-", suffix=".tmp", delete=False) as output:
                temporary = Path(output.name)
                json.dump(values, output, indent=2)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, target)
        except OSError as exc:
            raise ValueError("Could not save the selection. Check that SecureCodeAI can write to its data folder.") from exc
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass


def save_ollama(model, endpoint):
    if not valid_model_name(model):
        raise ValueError("Choose an installed model from the list.")
    _save({"ollama": {"model": model, "endpoint": endpoint}})


def use_current_sandbox():
    _save({"sandbox_image": DEFAULT_IMAGE})
