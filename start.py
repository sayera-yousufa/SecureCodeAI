"""Start the prebuilt React app and FastAPI API using one local server."""
from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent


def main():
    if sys.version_info < (3, 11):
        raise SystemExit("SecureCodeAI requires Python 3.11 or newer. Python 3.12 is recommended.")
    parser = argparse.ArgumentParser(description="Start SecureCodeAI locally.")
    parser.add_argument("--open", action="store_true", help="Open the local app in the default browser when ready")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--reload", action="store_true", help="Development-only reload")
    args = parser.parse_args()
    missing = [m for m in ("fastapi", "uvicorn", "httpx", "dotenv", "multipart", "packaging") if importlib.util.find_spec(m) is None]
    if missing:
        raise SystemExit("Missing application dependencies: " + ", ".join(missing) + "\nRun: python -m pip install -r requirements.txt")
    if not (ROOT / "frontend" / "dist" / "index.html").is_file():
        raise SystemExit("Frontend bundle is missing. In frontend, run npm ci followed by npm run build.")
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT / "backend"))
    from app import config
    if args.host not in {"127.0.0.1", "localhost", "::1"} and not config.ACCESS_TOKEN:
        raise SystemExit("Set SECURECODEAI_ACCESS_TOKEN and SECURECODEAI_ALLOWED_HOSTS before binding beyond localhost.")
    import uvicorn
    print(f"\nSecureCodeAI is starting at http://{'127.0.0.1' if args.host == '0.0.0.0' else args.host}:{args.port}\n")
    if args.open and args.host in {"127.0.0.1", "localhost", "::1"}:
        import threading
        import time
        import webbrowser
        import httpx

        def open_local_app():
            host = "[::1]" if args.host == "::1" else args.host
            url = f"http://{host}:{args.port}/"
            with httpx.Client(timeout=1, trust_env=False) as client:
                for _ in range(40):
                    try:
                        page = client.get(url)
                        if page.status_code == 200 and "<title>SecureCodeAI" in page.text:
                            webbrowser.open(url)
                            return
                    except httpx.HTTPError:
                        pass
                    time.sleep(.25)

        threading.Thread(target=open_local_app, daemon=True).start()
    uvicorn.run("app.main:app", host=args.host, port=args.port, reload=args.reload,
                reload_dirs=[str(ROOT / "backend")] if args.reload else None)


if __name__ == "__main__":
    main()
