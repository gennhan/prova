"""End-to-end acceptance verification for PROVA Chặng 3 (v0.3).

Executes real `python -m prova ...`, `ssh-keygen`, and `sqlite3` operations
inside isolated temporary directories (zero mocks, never touches C:\\Tools\\prova).
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from prova.hashing import canonical_sha256, hash_file
from prova.sandbox import SandboxConfigError, build_docker_sandbox_cmd
from prova.schemas import CORE_SCHEMAS, validate_json_schema, verify_core_schemas


def run_cmd(
    args: list[str],
    cwd: Path,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=str(cwd),
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )


def run_prova(
    args: list[str],
    cwd: Path,
    stdin_payload: dict[str, Any] | None = None,
) -> subprocess.CompletedProcess[str]:
    stdin_text = json.dumps(stdin_payload) if stdin_payload is not None else None
    return run_cmd([sys.executable, "-m", "prova", *args], cwd=cwd, stdin_text=stdin_text)


def verify_criterion_1_schemas() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step3_schemas_") as tmp:
        repo = Path(tmp).resolve()
        init_proc = run_prova(["init"], cwd=repo)
        assert init_proc.returncode == 0, init_proc.stderr

        summary = verify_core_schemas(repo)
        assert summary["all_valid"] is True and summary["passed"] == 5 and summary["total"] == 5, summary

        # Verify pure-Python validator accepts valid docs and rejects invalid ones
        bad_audit = {"schema_version": "0.3", "auditor_id": "a1", "diff_sha256": "abc", "findings": [], "verdict": "MAYBE"}
        errs = validate_json_schema(bad_audit, CORE_SCHEMAS["audit_report.schema.json"])
        assert errs, "Expected enum validation failure for verdict='MAYBE'"

        good_audit = {"schema_version": "0.3", "auditor_id": "a1", "diff_sha256": "abc", "findings": [], "verdict": "PASS"}
        assert validate_json_schema(good_audit, CORE_SCHEMAS["audit_report.schema.json"]) == []

        print("[PASS] Criterion 1: 5/5 core JSON Schemas generated and validated via pure-Python validator")


def verify_criterion_2_constitution_ssh() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step3_const_") as tmp:
        root_tmp = Path(tmp).resolve()
        repo = root_tmp / "repo"
        repo.mkdir()
        key_dir = root_tmp / "keys"
        key_dir.mkdir()
        key_path = key_dir / "owner_ed25519"

        # Generate a real OpenSSH ed25519 keypair in temp dir
        keygen = run_cmd(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
            cwd=key_dir,
        )
        assert keygen.returncode == 0, f"ssh-keygen failed: {keygen.stderr}"
        assert key_path.is_file() and Path(f"{key_path}.pub").is_file()

        assert run_prova(["init"], cwd=repo).returncode == 0

        # Lock constitution with real SSH key
        lock_proc = run_prova(["lock-constitution", "--ssh-key", str(key_path), "--json"], cwd=repo)
        assert lock_proc.returncode == 0, f"lock-constitution failed: {lock_proc.stderr}\n{lock_proc.stdout}"
        lock_data = json.loads(lock_proc.stdout)
        assert lock_data["signed"] is True, lock_data
        assert (repo / ".prova" / "constitution_manifest.json.sig").is_file()
        assert (repo / ".prova" / "allowed_signers").is_file()

        # Verify constitution PASS
        ver_ok = run_prova(["verify-constitution", "--json"], cwd=repo)
        assert ver_ok.returncode == 0, f"verify-constitution failed: {ver_ok.stdout}\n{ver_ok.stderr}"
        ver_ok_data = json.loads(ver_ok.stdout)
        assert ver_ok_data["status"] == "VERIFIED" and ver_ok_data["signed"] is True, ver_ok_data

        # Guard ALLOWS valid file when constitution is intact
        guard_ok = run_prova(
            ["guard", "--client", "claude"],
            cwd=repo,
            stdin_payload={
                "cwd": str(repo),
                "tool_name": "Write",
                "tool_input": {"file_path": str(repo / "src" / "app.py"), "content": "x = 1\n"},
            },
        )
        assert guard_ok.returncode == 0
        assert json.loads(guard_ok.stdout)["hookSpecificOutput"]["permissionDecision"] == "allow"

        # Tamper 1 byte inside .prova/constitution.json
        const_path = repo / ".prova" / "constitution.json"
        original_const = const_path.read_text(encoding="utf-8")
        assert '"C01"' in original_const
        const_path.write_text(original_const.replace('"C01"', '"C99"', 1), encoding="utf-8")

        ver_tampered = run_prova(["verify-constitution", "--json"], cwd=repo)
        assert ver_tampered.returncode != 0, "Expected TAMPERED failure after 1-byte edit"
        tampered_data = json.loads(ver_tampered.stdout)
        assert tampered_data["status"] == "TAMPERED", tampered_data

        # Guard immediately fails closed (DENY) when constitution is TAMPERED
        guard_blocked = run_prova(
            ["guard", "--client", "claude"],
            cwd=repo,
            stdin_payload={
                "cwd": str(repo),
                "tool_name": "Write",
                "tool_input": {"file_path": str(repo / "src" / "app.py"), "content": "x = 2\n"},
            },
        )
        assert guard_blocked.returncode == 0
        guard_blocked_json = json.loads(guard_blocked.stdout)
        assert guard_blocked_json["hookSpecificOutput"]["permissionDecision"] == "deny", guard_blocked_json
        assert "TAMPERED" in guard_blocked_json["hookSpecificOutput"]["permissionDecisionReason"]

        # Restore constitution.json and tamper signature -> SIGNATURE_INVALID
        const_path.write_text(original_const, encoding="utf-8")
        sig_path = repo / ".prova" / "constitution_manifest.json.sig"
        sig_path.write_text("-----BEGIN SSH SIGNATURE-----\nCORRUPTED\n-----END SSH SIGNATURE-----\n", encoding="utf-8")
        ver_bad_sig = run_prova(["verify-constitution", "--json"], cwd=repo)
        assert ver_bad_sig.returncode != 0
        assert json.loads(ver_bad_sig.stdout)["status"] == "SIGNATURE_INVALID"

        print("[PASS] Criterion 2: OpenSSH ed25519 lock verified; 1-byte tamper detected (TAMPERED + guard DENY + SIGNATURE_INVALID)")


def verify_criterion_3_fsm() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step3_fsm_") as tmp:
        repo = Path(tmp).resolve()
        assert run_prova(["init"], cwd=repo).returncode == 0

        # Valid charter with 10/10 Pre-Flight passed
        charter = {
            "schema_version": "0.3",
            "project_name": "SamplePay",
            "business_goal": "Accurate billing ledger",
            "risk_level": "HIGH",
            "mode": "FULL",
            "baseline": {"defect_rate": 0.05},
            "stop_criteria": ["Exceeding budget cap", "Critical data corruption"],
            "preflight_checklist": [
                {"id": i, "criterion": f"Pre-Flight Criterion {i}", "passed": True}
                for i in range(1, 11)
            ],
        }
        (repo / ".prova" / "ssot" / "charter.json").write_text(
            json.dumps(charter, indent=2) + "\n", encoding="utf-8"
        )

        tr1 = run_prova(["fsm", "transition", "CHARTER_LOCKED", "--json"], cwd=repo)
        assert tr1.returncode == 0, f"INIT->CHARTER_LOCKED failed: {tr1.stdout}\n{tr1.stderr}"

        # Business rules containing 1 UNAPPROVED rule -> MUST BLOCK transition to SPEC_LOCKED
        rules_doc = {
            "schema_version": "0.3",
            "rules": [
                {
                    "rule_id": "BR-001",
                    "description": "Invoice total cannot be negative",
                    "truth_status": "FACT",
                    "formula_or_invariant": "total >= 0",
                    "approved_by_sig": "owner",
                },
                {
                    "rule_id": "BR-002",
                    "description": "Late fee rate pending finance confirmation",
                    "truth_status": "UNAPPROVED",
                    "formula_or_invariant": "late_fee = 0.02 * principal",
                    "approved_by_sig": None,
                },
            ],
        }
        rules_path = repo / ".prova" / "ssot" / "business_rules.json"
        rules_path.write_text(json.dumps(rules_doc, indent=2) + "\n", encoding="utf-8")

        tr_blocked = run_prova(["fsm", "transition", "SPEC_LOCKED", "--json"], cwd=repo)
        assert tr_blocked.returncode != 0, "Expected FSM to block when UNAPPROVED rule exists!"
        blocked_info = json.loads(tr_blocked.stdout)
        assert "BR-002" in blocked_info["error"] and "UNAPPROVED" in blocked_info["error"], blocked_info

        # Approve BR-002 as FACT -> transition succeeds
        rules_doc["rules"][1]["truth_status"] = "FACT"
        rules_doc["rules"][1]["approved_by_sig"] = "owner-sig"
        rules_path.write_text(json.dumps(rules_doc, indent=2) + "\n", encoding="utf-8")

        tr_ok = run_prova(["fsm", "transition", "SPEC_LOCKED", "--json"], cwd=repo)
        assert tr_ok.returncode == 0, f"CHARTER_LOCKED->SPEC_LOCKED failed: {tr_ok.stdout}\n{tr_ok.stderr}"

        fsm_st = json.loads(run_prova(["fsm", "status", "--json"], cwd=repo).stdout)
        assert fsm_st["fsm_state"] == "SPEC_LOCKED", fsm_st

        print("[PASS] Criterion 3: FSM blocked CHARTER_LOCKED->SPEC_LOCKED on UNAPPROVED (BR-002) and passed once changed to FACT")


def verify_criterion_4_dual_circuit_breaker() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step3_dual_cb_") as tmp:
        repo = Path(tmp).resolve()
        (repo / "src").mkdir()
        (repo / "tests").mkdir()
        (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
        (repo / "src" / "app.py").write_text("def val():\n    return 1\n", encoding="utf-8")
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        (repo / "tests" / "test_app.py").write_text(
            "import unittest\nfrom src.app import val\n"
            "class T(unittest.TestCase):\n"
            "    def test_fail(self):\n"
            "        self.assertEqual(val(), 999)\n",
            encoding="utf-8",
        )
        assert run_prova(["init"], cwd=repo).returncode == 0

        for attempt in range(1, 4):
            seal_proc = run_prova(["seal", "--pack", "python", "--json"], cwd=repo)
            assert seal_proc.returncode != 0, f"Seal #{attempt} should have failed"

        state = json.loads((repo / ".prova" / "state.json").read_text(encoding="utf-8"))
        assert state["test_failure_count"] == 3, state
        assert state["locked"] is True, state
        assert state["fsm_state"] == "ESCALATED", state

        # Guard blocks valid file due to Dual Circuit Breaker
        guard_proc = run_prova(
            ["guard", "--client", "antigravity"],
            cwd=repo,
            stdin_payload={
                "cwd": str(repo),
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": str(repo / "src" / "app.py"), "Content": "def val(): return 999\n"},
                },
            },
        )
        assert json.loads(guard_proc.stdout)["decision"] == "deny"

        print("[PASS] Criterion 4: Dual Circuit Breaker locked session (locked=true, fsm_state=ESCALATED) after 3 consecutive seal failures")


def verify_criterion_5_db_drill() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step3_db_") as tmp:
        repo = Path(tmp).resolve()
        assert run_prova(["init"], cwd=repo).returncode == 0

        db_path = repo / "app.sqlite"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.executescript(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);\n"
                "INSERT INTO users (id, email) VALUES (1, 'alice@example.com'), (2, 'bob@example.com');\n"
            )
            conn.commit()
        finally:
            conn.close()

        up_sql = repo / "up.sql"
        up_sql.write_text(
            "CREATE TABLE orders (\n"
            "  id INTEGER PRIMARY KEY,\n"
            "  user_id INTEGER NOT NULL REFERENCES users(id),\n"
            "  amount INTEGER NOT NULL\n"
            ");\n"
            "INSERT INTO orders (id, user_id, amount) VALUES (10, 1, 500);\n",
            encoding="utf-8",
        )
        down_sql = repo / "down.sql"
        down_sql.write_text("DROP TABLE orders;\n", encoding="utf-8")

        dirty_sql = repo / "dirty_check.sql"
        dirty_sql.write_text(
            "SELECT id, email FROM users WHERE email IS NULL OR TRIM(email) = '';\n",
            encoding="utf-8",
        )

        py_exe = Path(sys.executable).resolve().as_posix()
        live_test_cmd = (
            f'"{py_exe}" -c "import os, sqlite3; '
            "c = sqlite3.connect(os.environ['PROVA_SHADOW_DB']); "
            "assert c.execute('SELECT COUNT(*) FROM orders').fetchone()[0] == 1\""
        )

        db_sha_before = hash_file(db_path)

        # 5a: Full 8-step clean pass
        drill_ok = run_prova(
            [
                "db-drill",
                "--db",
                str(db_path),
                "--up",
                str(up_sql),
                "--down",
                str(down_sql),
                "--dirty-check",
                str(dirty_sql),
                "--live-test",
                live_test_cmd,
                "--json",
            ],
            cwd=repo,
        )
        assert drill_ok.returncode == 0, f"db-drill failed: {drill_ok.stdout}\n{drill_ok.stderr}"
        ok_data = json.loads(drill_ok.stdout)
        assert ok_data["status"] == "PASS" and ok_data["verdict"] == "PASS", ok_data
        assert len(ok_data["steps"]) == 8 and all(s["passed"] for s in ok_data["steps"]), ok_data
        assert hash_file(db_path) == db_sha_before, "Source DB was modified during drill!"

        report_file = repo / ".prova" / "evidence" / "db_drills" / ok_data["report_file"]
        assert report_file.is_file()
        report_json = json.loads(report_file.read_text(encoding="utf-8"))
        body = {k: v for k, v in report_json.items() if k != "report_sha256"}
        assert canonical_sha256(body) == report_json["report_sha256"]

        # 5b: Dirty historical data triggers emergency DIRTY_DATA_HALT at Step 2
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("INSERT INTO users (id, email) VALUES (3, '');")
            conn.commit()
        finally:
            conn.close()

        drill_dirty = run_prova(
            [
                "db-drill",
                "--db",
                str(db_path),
                "--up",
                str(up_sql),
                "--down",
                str(down_sql),
                "--dirty-check",
                str(dirty_sql),
                "--json",
            ],
            cwd=repo,
        )
        assert drill_dirty.returncode != 0, "Expected non-zero exit on dirty data!"
        dirty_data = json.loads(drill_dirty.stdout)
        assert dirty_data["status"] == "DIRTY_DATA_HALT" and dirty_data["verdict"] == "FAIL", dirty_data
        executed_steps = [s["step"] for s in dirty_data["steps"]]
        assert 3 not in executed_steps, f"Forward migration (Step 3) should NOT run after DIRTY_DATA_HALT: {executed_steps}"

        print("[PASS] Criterion 5: 8-step `prova db-drill` passed (forward + integrity + T3-LIVE + rollback parity + SHA-256 seal) and halted on dirty data (DIRTY_DATA_HALT)")


def verify_criterion_6_sandbox_and_egress() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step3_sandbox_") as tmp:
        repo = Path(tmp).resolve()

        # Reject floating `:latest` image tag
        rejected = False
        try:
            build_docker_sandbox_cmd(repo, "python:latest", "python -m unittest")
        except SandboxConfigError:
            rejected = True
        assert rejected, "Expected SandboxConfigError for floating ':latest' image tag"

        # Accept pinned @sha256 digest and verify Zero-Egress flags
        pinned = "python:3.13-slim@sha256:" + ("a" * 64)
        cmd = build_docker_sandbox_cmd(repo, pinned, "python -m unittest")
        for required_flag in (
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--tmpfs",
            pinned,
        ):
            assert required_flag in cmd, f"Missing Zero-Egress flag {required_flag!r} in {cmd}"

        # Run real `prova egress-probe --json` CLI command
        probe_proc = run_prova(["egress-probe", "--timeout", "1.0", "--json"], cwd=repo)
        assert probe_proc.returncode == 0, f"egress-probe failed: {probe_proc.stderr}"
        probe_data = json.loads(probe_proc.stdout)
        assert probe_data["status"] in ("BLOCKED_VERIFIED", "EGRESS_DETECTED"), probe_data
        assert len(probe_data["probes"]) >= 2, probe_data

        print(f"[PASS] Criterion 6: Sandbox rejected ':latest', built Zero-Egress docker cmd, and `prova egress-probe` returned {probe_data['status']}")


def main() -> int:
    print("=== PROVA v0.3 (Chặng 3) End-to-End Verification ===")
    verify_criterion_1_schemas()
    verify_criterion_2_constitution_ssh()
    verify_criterion_3_fsm()
    verify_criterion_4_dual_circuit_breaker()
    verify_criterion_5_db_drill()
    verify_criterion_6_sandbox_and_egress()
    print("=== ALL PROVA STEP 3 CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
