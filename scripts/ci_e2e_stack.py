#!/usr/bin/env python3
"""Start a disposable local PentrAI stack for Playwright browser tests.

The stack lives under .tmp/e2e-browser (ignored by git), runs the real Alembic
migrations and local bootstrap, publishes a local worker heartbeat so the
source-assessment UI is enabled, and serves the control plane on 127.0.0.1:8765.
No Docker container, model provider, or external network call is used.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".tmp" / "e2e-browser"
WORKER_ID = "22222222-2222-4222-8222-222222222222"


def main() -> int:
    os.chdir(ROOT)
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    shutil.rmtree(RUNTIME, ignore_errors=True)
    (RUNTIME / "artifacts").mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "PENTRAI_DATABASE_URL": "sqlite+pysqlite:///.tmp/e2e-browser/control-plane.db",
        "PENTRAI_GRANT_SIGNING_KEY": secrets.token_urlsafe(32),
        "PENTRAI_LOCAL_ARTIFACT_ROOT": ".tmp/e2e-browser/artifacts",
        "PENTRAI_LOCAL_DEV_AUTH": "true",
        "PENTRAI_LOCAL_HEXSTRIKE_ENABLED": "true",
        "PENTRAI_DYNAMIC_SCANS_ENABLED": "false",
    })
    os.environ.update(env)

    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                   cwd=ROOT, env=env, check=True)
    boot = subprocess.run([sys.executable, "-m", "control_plane.local_bootstrap"],
                          cwd=ROOT, env=env, check=True, capture_output=True, text=True)
    print(boot.stdout, end="", flush=True)
    lines = [line.strip() for line in boot.stdout.splitlines() if line.strip()]
    organization_id = next(line.split(": ", 1)[1] for line in lines if line.startswith("Organization ID: "))
    token = lines[-1]
    (RUNTIME / "state.json").write_text(json.dumps({
        "organization_id": organization_id, "token": token,
    }), encoding="utf-8")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from control_plane.local_hexstrike_readiness import publish_local_heartbeat

    engine = create_engine(env["PENTRAI_DATABASE_URL"])

    def heartbeat() -> None:
        while True:
            try:
                with Session(engine) as session:
                    publish_local_heartbeat(session, WORKER_ID)
                    session.commit()
            except Exception as exc:  # pragma: no cover - diagnostic only
                print(f"E2E heartbeat failed: {exc}", file=sys.stderr, flush=True)
            time.sleep(10)

    with Session(engine) as session:
        publish_local_heartbeat(session, WORKER_ID)
        session.commit()
    threading.Thread(target=heartbeat, daemon=True, name="e2e-worker-heartbeat").start()

    import uvicorn
    from control_plane.app import create_app
    from control_plane.settings import Settings

    port = int(os.getenv("PENTRAI_E2E_PORT", "8765"))
    app = create_app(Settings.from_env())
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
