from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ROOT = PROJECT_ROOT / "backend"
try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env", override=False)
except ImportError:
    pass

DATA_DIR = Path(os.getenv("SECURECODEAI_DATA_DIR", str(PROJECT_ROOT / "data"))).resolve()
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'securecodeai.db'}")
MAX_FILES = 300
MAX_FILE_BYTES = 1_000_000
MAX_PROJECT_BYTES = 8_000_000
MAX_UPLOAD_BYTES = 12_000_000
ACCESS_TOKEN = os.getenv("SECURECODEAI_ACCESS_TOKEN", "")
ALLOWED_HOSTS = [v.strip() for v in os.getenv("SECURECODEAI_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1],testserver").split(",") if v.strip()]
