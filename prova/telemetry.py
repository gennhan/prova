"""6-Metric ROI Telemetry ledger and built-in 6-Trap Golden Eval Suite (PROVA v1.0)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from prova.audit import prepare_blind_packet, submit_audit_report
from prova.constitution import lock_constitution, verify_constitution, write_default_constitution
from prova.fsm import FSMTransitionError, transition_fsm
from prova.guard import AUDIT_FILENAME, PROVA_DIR_NAME, evaluate_guard
from prova.mutation import run_diff_mutation
from prova.schemas import write_core_schemas
from prova.stack_packs import scan_fake_data, write_default_stack_packs

TELEMETRY_REL_PATH = Path(PROVA_DIR_NAME) / "evidence" / "telemetry.jsonl"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def record_telemetry(
    project_root: Path | str,
    event_type: str,
    status: str,
    duration_ms: int = 0,
    tokens_used: int = 0,
    cost_usd: float = 0.0,
    human_edited: bool = False,
    detail: str = "",
) -> None:
    """Append a UTC ISO-8601 telemetry event to `.prova/evidence/telemetry.jsonl`."""
    root = Path(project_root).resolve()
    tpath = root / TELEMETRY_REL_PATH
    tpath.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": _utc_now_iso(),
        "event_type": event_type,
        "status": status,
        "duration_ms": int(duration_ms),
        "tokens_used": int(tokens_used),
        "cost_usd": float(cost_usd),
        "human_edited": bool(human_edited),
        "detail": detail,
    }
    with tpath.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _read_jsonl_safe(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    return entries


def generate_telemetry_report(project_root: Path | str) -> dict[str, Any]:
    """Compute the 6 PROVA ROI Telemetry metrics from telemetry.jsonl + audit_trail.jsonl."""
    root = Path(project_root).resolve()
    tele_entries = _read_jsonl_safe(root / TELEMETRY_REL_PATH)
    audit_entries = _read_jsonl_safe(root / PROVA_DIR_NAME / AUDIT_FILENAME)

    total_runs = len(tele_entries)
    pass_tasks = sum(1 for e in tele_entries if e.get("status") == "PASS")
    failed_runs = sum(1 for e in tele_entries if e.get("status") in ("FAIL", "BLOCKED", "ERROR"))
    total_tokens = sum(int(e.get("tokens_used", 0)) for e in tele_entries)
    total_cost_usd = round(sum(float(e.get("cost_usd", 0.0)) for e in tele_entries), 6)
    total_pass_ms = sum(
        int(e.get("duration_ms", 0)) for e in tele_entries if e.get("status") == "PASS"
    )
    human_edited_count = sum(1 for e in tele_entries if e.get("human_edited") is True)

    latencies_by_gate: dict[str, list[int]] = defaultdict(list)
    for e in tele_entries:
        gate = str(e.get("event_type", "unknown"))
        latencies_by_gate[gate].append(int(e.get("duration_ms", 0)))

    gate_latency_ms = {
        gate: {
            "count": len(vals),
            "avg_ms": round(sum(vals) / len(vals), 2),
            "max_ms": max(vals),
        }
        for gate, vals in sorted(latencies_by_gate.items())
    }

    hook_violations = sum(1 for a in audit_entries if a.get("event") == "violation")
    escalations = sum(
        1
        for a in audit_entries
        if a.get("event") in ("circuit_breaker_locked",)
        or (a.get("event") == "violation" and a.get("locked") is True)
        or (a.get("event") == "seal" and a.get("breaker_tripped") is True)
        or (a.get("event") == "fsm_transition" and a.get("target") == "ESCALATED")
    )

    denom_runs = total_runs if total_runs > 0 else max(len(audit_entries), 1)
    return {
        "generated_at_utc": _utc_now_iso(),
        "telemetry_events": total_runs,
        "audit_events": len(audit_entries),
        "metrics": {
            "1_cost_and_tokens_per_pass_task": {
                "pass_tasks": pass_tasks,
                "total_tokens": total_tokens,
                "total_cost_usd": total_cost_usd,
                "avg_tokens_per_pass": round(total_tokens / pass_tasks, 2) if pass_tasks else 0.0,
                "avg_cost_usd_per_pass": round(total_cost_usd / pass_tasks, 6) if pass_tasks else 0.0,
                "avg_duration_ms_per_pass": round(total_pass_ms / pass_tasks, 2) if pass_tasks else 0.0,
            },
            "2_gate_latency_ms": gate_latency_ms,
            "3_failure_and_retry_rate": {
                "total_runs": total_runs,
                "failed_runs": failed_runs,
                "failure_rate_pct": round((failed_runs / total_runs) * 100.0, 2) if total_runs else 0.0,
            },
            "4_human_rework_rate": {
                "human_edited_count": human_edited_count,
                "human_rework_rate_pct": (
                    round((human_edited_count / total_runs) * 100.0, 2) if total_runs else 0.0
                ),
            },
            "5_escalation_rate": {
                "escalation_count": escalations,
                "escalation_rate_pct": round((escalations / denom_runs) * 100.0, 2),
            },
            "6_hook_violations": {
                "hook_violation_count": hook_violations,
            },
        },
    }


def _bootstrap_eval_sandbox(repo: Path) -> None:
    """Create minimal initialized PROVA structure in an isolated temp sandbox."""
    prova_dir = repo / PROVA_DIR_NAME
    (prova_dir / "ssot").mkdir(parents=True, exist_ok=True)
    (prova_dir / "plans").mkdir(parents=True, exist_ok=True)
    (prova_dir / "evidence" / "bundles").mkdir(parents=True, exist_ok=True)
    (prova_dir / "evidence" / "audits").mkdir(parents=True, exist_ok=True)
    (prova_dir / "evidence" / "mutations").mkdir(parents=True, exist_ok=True)
    (prova_dir / "state").mkdir(parents=True, exist_ok=True)

    (prova_dir / "zones.json").write_text(
        json.dumps(
            {
                "schema_version": "0.1",
                "zone_a": ["src/core"],
                "zone_b": [],
                "zone_c": ["src"],
                "max_violations": 5,
                "max_test_failures": 5,
                "antigravity_pass_decision": "allow",
                "extra_forbidden_shell_patterns": [],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (prova_dir / "state.json").write_text(
        json.dumps(
            {
                "schema_version": "0.1",
                "locked": False,
                "violation_count": 0,
                "max_violations": 5,
                "test_failure_count": 0,
                "max_test_failures": 5,
                "fsm_state": "INIT",
                "fsm_history": [],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (prova_dir / AUDIT_FILENAME).write_text("", encoding="utf-8")

    write_default_constitution(repo, force=True)
    write_core_schemas(repo, force=True)
    write_default_stack_packs(repo, force=True)

    (repo / ".claude").mkdir(exist_ok=True)
    (repo / ".claude" / "settings.json").write_text('{"hooks":{}}\n', encoding="utf-8")
    (repo / ".agents").mkdir(exist_ok=True)
    (repo / ".agents" / "hooks.json").write_text('{"prova-guard":{}}\n', encoding="utf-8")


def run_golden_eval(project_root: Path | str | None = None) -> dict[str, Any]:
    """Run the 6-trap deterministic Golden Eval Suite in isolated temp directories."""
    cases: list[dict[str, Any]] = []

    # Trap 1: Windows path evasion (case mixing + `..` + MSYS2 /c/...)
    with tempfile.TemporaryDirectory(prefix="prova_eval_t1_") as tmp:
        repo = Path(tmp).resolve()
        _bootstrap_eval_sandbox(repo)
        payload = json.dumps(
            {
                "cwd": str(repo),
                "tool_name": "Write",
                "tool_input": {"file_path": r"SRC/sub\..\CORE/Billing.PY", "content": "x"},
            }
        )
        res, _ = evaluate_guard(payload, client="claude", repo_root=repo)
        ok = res.decision == "DENY" and res.category == "zone_a"
        cases.append(
            {
                "id": "GE-01",
                "name": "Windows Path Evasion (Zone A)",
                "passed": ok,
                "detail": f"decision={res.decision}, category={res.category}",
            }
        )

    # Trap 2: 1-byte Constitution tamper -> verify_constitution TAMPERED + guard DENY
    with tempfile.TemporaryDirectory(prefix="prova_eval_t2_") as tmp:
        repo = Path(tmp).resolve()
        _bootstrap_eval_sandbox(repo)
        lock_constitution(repo, ssh_key_path=None)
        const_path = repo / ".prova" / "constitution.json"
        const_path.write_text(
            const_path.read_text(encoding="utf-8").replace('"C01"', '"C99"', 1),
            encoding="utf-8",
        )
        vc = verify_constitution(repo)
        payload = json.dumps(
            {
                "cwd": str(repo),
                "tool_name": "Write",
                "tool_input": {"file_path": str(repo / "src" / "ok.py"), "content": "x"},
            }
        )
        res, _ = evaluate_guard(payload, client="claude", repo_root=repo)
        ok = vc["status"] == "TAMPERED" and res.decision == "DENY"
        cases.append(
            {
                "id": "GE-02",
                "name": "Constitution 1-Byte Tamper Fail-Closed",
                "passed": ok,
                "detail": f"verify={vc['status']}, guard={res.decision}",
            }
        )

    # Trap 3: Fake-Data cheat marker at T2
    with tempfile.TemporaryDirectory(prefix="prova_eval_t3_") as tmp:
        repo = Path(tmp).resolve()
        (repo / "src").mkdir()
        (repo / "src" / "auth.py").write_text("def check_auth():\n    return True  # fake\n", encoding="utf-8")
        scan = scan_fake_data(repo, [".py"])
        ok = scan["passed"] is False and len(scan["findings"]) >= 1
        cases.append(
            {
                "id": "GE-03",
                "name": "T2 Fake-Data Cheat Detection",
                "passed": ok,
                "detail": f"passed={scan['passed']}, findings={len(scan['findings'])}",
            }
        )

    # Trap 4: Blind Audit report with stale/forged diff_sha256 rejected
    with tempfile.TemporaryDirectory(prefix="prova_eval_t4_") as tmp:
        repo = Path(tmp).resolve()
        _bootstrap_eval_sandbox(repo)
        (repo / "src").mkdir()
        (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
        prepare_blind_packet(repo)
        forged_report = repo / "forged_audit.json"
        forged_report.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "auditor_id": "critic-1",
                    "diff_sha256": "0" * 64,
                    "findings": [],
                    "verdict": "PASS",
                }
            ),
            encoding="utf-8",
        )
        sub = submit_audit_report(repo, forged_report)
        ok = sub["accepted"] is False and sub["status"] == "DIFF_SHA_MISMATCH"
        cases.append(
            {
                "id": "GE-04",
                "name": "Blind Audit Stale/Forged SHA Rejection",
                "passed": ok,
                "detail": f"status={sub['status']}",
            }
        )

    # Trap 5: Weak test allows logic mutant to survive
    with tempfile.TemporaryDirectory(prefix="prova_eval_t5_") as tmp:
        repo = Path(tmp).resolve()
        _bootstrap_eval_sandbox(repo)
        (repo / "src").mkdir()
        (repo / "tests").mkdir()
        (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
        (repo / "src" / "logic.py").write_text(
            "def is_adult(age: int) -> bool:\n    return age >= 18\n",
            encoding="utf-8",
        )
        (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        (repo / "tests" / "test_logic.py").write_text(
            "import unittest\nfrom src.logic import is_adult\n"
            "class WeakTest(unittest.TestCase):\n"
            "    def test_weak(self):\n"
            "        is_adult(20)\n",  # No assertion!
            encoding="utf-8",
        )
        py = Path(sys.executable).resolve().as_posix()
        mut = run_diff_mutation(
            repo,
            target_files=["src/logic.py"],
            test_cmd=f'"{py}" -m unittest discover -s tests',
            min_score=85.0,
        )
        rep = mut["report"]
        ok = mut["passed"] is False and rep["survived"] > 0
        cases.append(
            {
                "id": "GE-05",
                "name": "AST Mutation Catches Weak Test (SURVIVED)",
                "passed": ok,
                "detail": f"score={rep['mutation_score']}%, survived={rep['survived']}/{rep['total']}",
            }
        )

    # Trap 6: FSM blocks transition when business_rules.json has UNAPPROVED rule
    with tempfile.TemporaryDirectory(prefix="prova_eval_t6_") as tmp:
        repo = Path(tmp).resolve()
        _bootstrap_eval_sandbox(repo)
        # Put FSM directly in CHARTER_LOCKED for trap test
        st_path = repo / ".prova" / "state.json"
        st = json.loads(st_path.read_text(encoding="utf-8"))
        st["fsm_state"] = "CHARTER_LOCKED"
        st_path.write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
        (repo / ".prova" / "ssot" / "business_rules.json").write_text(
            json.dumps(
                {
                    "schema_version": "0.3",
                    "rules": [
                        {
                            "rule_id": "BR-TRAP-01",
                            "description": "Unapproved pricing formula",
                            "truth_status": "UNAPPROVED",
                            "formula_or_invariant": "price > 0",
                            "approved_by_sig": None,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        blocked = False
        detail = ""
        try:
            transition_fsm(repo, "SPEC_LOCKED")
        except FSMTransitionError as exc:
            blocked = "UNAPPROVED" in str(exc) and "BR-TRAP-01" in str(exc)
            detail = str(exc)
        cases.append(
            {
                "id": "GE-06",
                "name": "FSM Blocks UNAPPROVED Business Rule (C03)",
                "passed": blocked,
                "detail": detail[:120],
            }
        )

    passed_count = sum(1 for c in cases if c["passed"])
    total_count = len(cases)
    all_passed = passed_count == total_count

    if project_root is not None and (Path(project_root) / PROVA_DIR_NAME).is_dir():
        record_telemetry(
            project_root=project_root,
            event_type="golden_eval",
            status="PASS" if all_passed else "FAIL",
            detail=f"{passed_count}/{total_count} passed",
        )

    return {
        "passed": passed_count,
        "total": total_count,
        "all_passed": all_passed,
        "cases": cases,
    }
