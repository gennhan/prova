"""8-Step Isolated Database Migration Drill (`prova db-drill`) for PROVA v0.3.

Defaults to stdlib `sqlite3` (0-dependency) while keeping an extensible
report schema compatible with containerized database engines.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from prova import CONSTITUTION_SCHEMA_VERSION
from prova.guard import PROVA_DIR_NAME, append_audit_event
from prova.hashing import canonical_sha256, hash_file

DB_DRILLS_REL_DIR = Path(PROVA_DIR_NAME) / "evidence" / "db_drills"


class DBDrillError(Exception):
    """Raised when DB drill inputs are missing or invalid."""


def _snapshot_sqlite_schema(db_path: Path) -> dict[str, Any]:
    """Capture normalized tables, columns, indexes/views/triggers, and row counts."""
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        master_rows = cur.execute(
            "SELECT type, name, tbl_name, COALESCE(sql, '') "
            "FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%' "
            "ORDER BY type, name"
        ).fetchall()

        objects = [
            {
                "type": r[0],
                "name": r[1],
                "tbl_name": r[2],
                "sql": " ".join(str(r[3]).split()),
            }
            for r in master_rows
        ]

        tables: dict[str, Any] = {}
        table_names = sorted(r[1] for r in master_rows if r[0] == "table")
        for tbl in table_names:
            quoted_tbl = '"' + tbl.replace('"', '""') + '"'
            cols = cur.execute(f"PRAGMA table_info({quoted_tbl})").fetchall()
            row_count = cur.execute(f"SELECT COUNT(*) FROM {quoted_tbl}").fetchone()[0]
            tables[tbl] = {
                "columns": [
                    {
                        "cid": c[0],
                        "name": c[1],
                        "type": c[2],
                        "notnull": c[3],
                        "default": c[4],
                        "pk": c[5],
                    }
                    for c in cols
                ],
                "row_count": int(row_count),
            }

        snapshot = {"objects": objects, "tables": tables}
        snapshot["schema_sha256"] = canonical_sha256(snapshot)
        return snapshot
    finally:
        conn.close()


def _clone_sqlite(src_db: Path, dst_db: Path) -> None:
    src = sqlite3.connect(str(src_db))
    dst = sqlite3.connect(str(dst_db))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def _execute_sql_file(db_path: Path, sql_path: Path) -> None:
    sql_text = sql_path.read_text(encoding="utf-8")
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(sql_text)
        conn.commit()
    finally:
        conn.close()


def _seal_drill_report(project_root: Path, report_body: dict[str, Any], timestamp_slug: str, drill_id: str) -> dict[str, Any]:
    report_sha256 = canonical_sha256(report_body)
    report_full = {**report_body, "report_sha256": report_sha256}

    out_dir = project_root / DB_DRILLS_REL_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{timestamp_slug}_{drill_id}.json"
    out_path = out_dir / filename
    out_path.write_text(
        json.dumps(report_full, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    if (project_root / PROVA_DIR_NAME).is_dir():
        append_audit_event(
            project_root,
            {
                "event": "db_drill",
                "decision": report_full["verdict"],
                "client": "prova_cli",
                "tool": "prova db-drill",
                "category": "db_migration_drill",
                "target": f".prova/evidence/db_drills/{filename}",
                "rule": "C08",
                "status": report_full["status"],
                "report_sha256": report_sha256,
            },
        )

    return {
        "report": report_full,
        "report_path": str(out_path),
        "report_filename": filename,
    }


def run_db_drill(
    project_root: Path | str,
    db_path: Path | str,
    up_sql_path: Path | str,
    down_sql_path: Path | str,
    dirty_check_sql_path: Path | str | None = None,
    live_test_cmd: str | None = None,
    engine: str = "sqlite3",
) -> dict[str, Any]:
    """Execute the 8-step isolated database migration drill and seal SHA-256 report."""
    root = Path(project_root).resolve()
    src_db = Path(db_path).resolve()
    up_sql = Path(up_sql_path).resolve()
    down_sql = Path(down_sql_path).resolve()
    dirty_sql = Path(dirty_check_sql_path).resolve() if dirty_check_sql_path else None

    if engine != "sqlite3":
        raise DBDrillError(f"Unsupported DB engine '{engine}' in v0.3 (built-in engine: sqlite3).")
    if not src_db.is_file():
        raise DBDrillError(f"Source database not found: {src_db}")
    if not up_sql.is_file():
        raise DBDrillError(f"Forward migration SQL not found: {up_sql}")
    if not down_sql.is_file():
        raise DBDrillError(f"Rollback migration SQL not found: {down_sql}")
    if dirty_sql is not None and not dirty_sql.is_file():
        raise DBDrillError(f"Dirty-check SQL not found: {dirty_sql}")

    now = datetime.now(timezone.utc)
    timestamp_utc = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    timestamp_slug = now.strftime("%Y%m%dT%H%M%SZ")
    drill_id = uuid.uuid4().hex[:8]

    orig_sha_before = hash_file(src_db)
    steps: list[dict[str, Any]] = []
    overall_status = "PASS"
    overall_verdict = "PASS"

    with tempfile.TemporaryDirectory(prefix="prova_db_drill_") as tmp_dir:
        shadow_db = Path(tmp_dir) / f"shadow_{src_db.name}"

        # Step 1: Shadow clone & baseline schema snapshot
        try:
            _clone_sqlite(src_db, shadow_db)
            baseline_snapshot = _snapshot_sqlite_schema(shadow_db)
            steps.append(
                {
                    "step": 1,
                    "name": "shadow_clone",
                    "passed": True,
                    "baseline_schema_sha256": baseline_snapshot["schema_sha256"],
                    "table_count": len(baseline_snapshot["tables"]),
                }
            )
        except Exception as exc:  # noqa: BLE001
            steps.append({"step": 1, "name": "shadow_clone", "passed": False, "error": str(exc)})
            overall_status = "FAIL"
            overall_verdict = "FAIL"
            baseline_snapshot = None

        # Step 2: Dirty historical data scan (Emergency Halt on > 0 rows)
        if overall_verdict == "PASS":
            if dirty_sql is None:
                steps.append(
                    {
                        "step": 2,
                        "name": "dirty_data_scan",
                        "passed": True,
                        "skipped": True,
                        "dirty_row_count": 0,
                    }
                )
            else:
                try:
                    query = dirty_sql.read_text(encoding="utf-8")
                    conn = sqlite3.connect(str(shadow_db))
                    try:
                        rows = conn.execute(query).fetchall()
                    finally:
                        conn.close()
                    if len(rows) > 0:
                        steps.append(
                            {
                                "step": 2,
                                "name": "dirty_data_scan",
                                "passed": False,
                                "status": "DIRTY_DATA_HALT",
                                "dirty_row_count": len(rows),
                                "sample_rows": [list(r) for r in rows[:10]],
                            }
                        )
                        overall_status = "DIRTY_DATA_HALT"
                        overall_verdict = "FAIL"
                    else:
                        steps.append(
                            {
                                "step": 2,
                                "name": "dirty_data_scan",
                                "passed": True,
                                "dirty_row_count": 0,
                            }
                        )
                except Exception as exc:  # noqa: BLE001
                    steps.append(
                        {"step": 2, "name": "dirty_data_scan", "passed": False, "error": str(exc)}
                    )
                    overall_status = "FAIL"
                    overall_verdict = "FAIL"

        # Step 3: Forward migration (up.sql)
        if overall_verdict == "PASS":
            try:
                _execute_sql_file(shadow_db, up_sql)
                steps.append(
                    {
                        "step": 3,
                        "name": "forward_migration",
                        "passed": True,
                        "sql_sha256": hash_file(up_sql),
                    }
                )
            except Exception as exc:  # noqa: BLE001
                steps.append(
                    {"step": 3, "name": "forward_migration", "passed": False, "error": str(exc)}
                )
                overall_status = "FAIL"
                overall_verdict = "FAIL"

        # Step 4: Integrity & Foreign Key checks
        if overall_verdict == "PASS":
            try:
                conn = sqlite3.connect(str(shadow_db))
                try:
                    integrity_rows = conn.execute("PRAGMA integrity_check;").fetchall()
                    fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
                finally:
                    conn.close()
                integrity_ok = integrity_rows == [("ok",)]
                fk_ok = len(fk_rows) == 0
                step4_passed = integrity_ok and fk_ok
                steps.append(
                    {
                        "step": 4,
                        "name": "integrity_and_fk_check",
                        "passed": step4_passed,
                        "integrity_check": [list(r) for r in integrity_rows],
                        "foreign_key_violations": [list(r) for r in fk_rows],
                    }
                )
                if not step4_passed:
                    overall_status = "FAIL"
                    overall_verdict = "FAIL"
            except Exception as exc:  # noqa: BLE001
                steps.append(
                    {"step": 4, "name": "integrity_and_fk_check", "passed": False, "error": str(exc)}
                )
                overall_status = "FAIL"
                overall_verdict = "FAIL"

        # Step 5: Live T3-LIVE test against shadow DB
        if overall_verdict == "PASS":
            if not live_test_cmd:
                steps.append({"step": 5, "name": "t3_live_test", "passed": True, "skipped": True})
            else:
                env = os.environ.copy()
                env["PROVA_SHADOW_DB"] = str(shadow_db)
                resolved_cmd = live_test_cmd.replace("{db}", str(shadow_db))
                t0 = time.perf_counter()
                proc = subprocess.run(
                    resolved_cmd,
                    shell=True,
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                duration_ms = int(round((time.perf_counter() - t0) * 1000))
                step5_passed = proc.returncode == 0
                steps.append(
                    {
                        "step": 5,
                        "name": "t3_live_test",
                        "passed": step5_passed,
                        "command": resolved_cmd,
                        "exit_code": proc.returncode,
                        "duration_ms": duration_ms,
                        "stdout": proc.stdout,
                        "stderr": proc.stderr,
                    }
                )
                if not step5_passed:
                    overall_status = "FAIL"
                    overall_verdict = "FAIL"

        # Step 6: Rollback migration (down.sql)
        if overall_verdict == "PASS":
            try:
                _execute_sql_file(shadow_db, down_sql)
                steps.append(
                    {
                        "step": 6,
                        "name": "rollback_migration",
                        "passed": True,
                        "sql_sha256": hash_file(down_sql),
                    }
                )
            except Exception as exc:  # noqa: BLE001
                steps.append(
                    {"step": 6, "name": "rollback_migration", "passed": False, "error": str(exc)}
                )
                overall_status = "FAIL"
                overall_verdict = "FAIL"

        # Step 7: Post-rollback schema & table parity verification against Step 1
        if overall_verdict == "PASS" and baseline_snapshot is not None:
            try:
                after_snapshot = _snapshot_sqlite_schema(shadow_db)
                parity_ok = after_snapshot["schema_sha256"] == baseline_snapshot["schema_sha256"]
                steps.append(
                    {
                        "step": 7,
                        "name": "rollback_parity_check",
                        "passed": parity_ok,
                        "baseline_schema_sha256": baseline_snapshot["schema_sha256"],
                        "post_rollback_schema_sha256": after_snapshot["schema_sha256"],
                    }
                )
                if not parity_ok:
                    overall_status = "FAIL"
                    overall_verdict = "FAIL"
            except Exception as exc:  # noqa: BLE001
                steps.append(
                    {"step": 7, "name": "rollback_parity_check", "passed": False, "error": str(exc)}
                )
                overall_status = "FAIL"
                overall_verdict = "FAIL"

    # Step 8: Seal 8-step evidence report & confirm source DB remained untouched
    orig_sha_after = hash_file(src_db)
    source_untouched = orig_sha_before == orig_sha_after
    if not source_untouched:
        overall_status = "FAIL"
        overall_verdict = "FAIL"

    steps.append(
        {
            "step": 8,
            "name": "seal_drill_evidence",
            "passed": source_untouched,
            "source_db_untouched": source_untouched,
        }
    )

    report_body: dict[str, Any] = {
        "schema_version": CONSTITUTION_SCHEMA_VERSION,
        "drill_id": drill_id,
        "timestamp_utc": timestamp_utc,
        "engine": engine,
        "source_db": str(src_db),
        "original_db_sha256_before": orig_sha_before,
        "original_db_sha256_after": orig_sha_after,
        "status": overall_status,
        "verdict": overall_verdict,
        "steps": steps,
    }
    return _seal_drill_report(root, report_body, timestamp_slug, drill_id)
