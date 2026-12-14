"""The retired executor closes unfinished work and preserves history."""

from contextlib import closing
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch
from uuid import uuid4

from alembic import command
from alembic.config import Config


class RetireLocalStaticMigrationTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(".tmp")
        scratch.mkdir(exist_ok=True)
        self.database = scratch / f"retire-static-{uuid4().hex}.db"
        self.addCleanup(self.database.unlink, missing_ok=True)
        database_env = patch.dict(os.environ, {
            "PENTRAI_DATABASE_URL": f"sqlite:///./{self.database.as_posix()}",
        })
        database_env.start()
        self.addCleanup(database_env.stop)
        self.config = Config("alembic.ini")

    def test_fresh_database_upgrades_to_head(self):
        command.upgrade(self.config, "head")
        command.check(self.config)

    def test_backfill_preserves_reports_native_scans_and_cleanup_ownership(self):
        command.upgrade(self.config, "e1a7c28d95f4")
        scans = [
            ("retired-active", "local_static", "STATIC"),
            ("retired-completed", "local_static", "COMPLETED"),
            ("retired-failed", "local_static", "FAILED"),
            ("retired-cancelled", "local_static", "CANCELLED"),
            ("retired-cleaning", "local_static", "CLEANUP"),
            ("native-local", "hexstrike_local", "STATIC"),
            ("native-cluster", "hexstrike", "AUTHORIZED"),
        ]
        with closing(sqlite3.connect(self.database)) as db, db:
            db.executemany("""INSERT INTO scans
                (id, organization_id, project_id, source_digest, scope_digest, scope_note,
                 profile, dynamic_authorized, execution_backend, state, created_at, updated_at)
                VALUES (?, 'org', 'project', 'source', 'scope', 'owned', 'standard', 0, ?, ?,
                        '2026-10-31', '2026-10-31')""", scans)
            db.execute("""INSERT INTO scan_reports
                (id, organization_id, scan_id, markdown, sha256, created_at)
                VALUES ('report', 'org', 'retired-active', 'saved report', 'digest', '2026-10-31')""")
            db.executemany("""INSERT INTO scan_grants
                (id, organization_id, scan_id, token_digest, expires_at, revoked_at, created_at)
                VALUES (?, 'org', ?, ?, '2026-10-31', ?, '2026-10-31')""", [
                    ("retired-grant", "retired-active", "token-1", None),
                    ("revoked-grant", "retired-active", "token-2", "2026-10-31"),
                    ("lease-grant", "retired-cleaning", "token-3", None),
                    ("native-grant", "native-cluster", "token-4", None),
                ])
            db.execute("""INSERT INTO runner_leases
                (id, organization_id, scan_id, scan_grant_id, namespace, service_account,
                 expires_at, heartbeat_at, created_at)
                VALUES ('lease', 'org', 'retired-cleaning', 'lease-grant', 'runner', 'runner',
                        '2026-10-31', '2026-10-31', '2026-10-31')""")

        command.upgrade(self.config, "head")

        with closing(sqlite3.connect(self.database)) as db:
            states = {scan_id: (backend, state, updated_at) for scan_id, backend, state, updated_at
                      in db.execute("SELECT id, execution_backend, state, updated_at FROM scans")}
            backend, state, updated_at = states.pop("retired-active")
            self.assertEqual(("local_static", "FAILED"), (backend, state))
            self.assertNotEqual("2026-10-31", updated_at)
            self.assertEqual({scan_id: (backend, state, "2026-10-31") for scan_id, backend, state in scans[1:]},
                             states)
            self.assertEqual(("saved report",), db.execute("SELECT markdown FROM scan_reports").fetchone())
            self.assertEqual((None,), db.execute("SELECT cleaned_at FROM runner_leases").fetchone())
            grants = dict(db.execute("SELECT id, revoked_at FROM scan_grants"))
            self.assertIsNotNone(grants.pop("retired-grant"))
            self.assertEqual({"revoked-grant": "2026-10-31", "lease-grant": None, "native-grant": None}, grants)
