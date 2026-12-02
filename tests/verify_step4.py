"""End-to-end acceptance verification for PROVA Chặng 4 (v1.0.0).

Executes real `python -m prova ...` and real `git` subprocesses inside isolated
temporary directories (zero mocks, never touches C:\\Tools\\prova).
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from prova.modes import verify_fail_to_pass
from prova.stack_packs import validate_all_stack_packs


def run_cmd(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def run_prova(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return run_cmd([sys.executable, "-m", "prova", *args], cwd=cwd)


def git_commit_all(repo: Path, message: str) -> None:
    assert run_cmd(["git", "add", "."], cwd=repo).returncode == 0
    proc = run_cmd(["git", "commit", "-m", message], cwd=repo)
    assert proc.returncode == 0, f"git commit failed: {proc.stderr}\n{proc.stdout}"


def setup_full_v1_repo(repo: Path) -> None:
    """Create a real git-backed Python project with strong tests and PROVA SSOT artifacts."""
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(parents=True, exist_ok=True)

    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "pricing.py").write_text(
        "def calculate_total(price: int, discount: int, vip: bool) -> int:\n"
        "    if price >= 100 and vip == True:\n"
        "        return price - discount\n"
        "    return price + 10\n",
        encoding="utf-8",
    )
    (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "tests" / "test_pricing.py").write_text(
        "import unittest\n"
        "from src.pricing import calculate_total\n\n"
        "class TestPricing(unittest.TestCase):\n"
        "    def test_vip_at_boundary(self):\n"
        "        self.assertEqual(calculate_total(100, 15, True), 85)\n"
        "    def test_vip_below_boundary(self):\n"
        "        self.assertEqual(calculate_total(99, 15, True), 109)\n"
        "    def test_non_vip_above_boundary(self):\n"
        "        self.assertEqual(calculate_total(150, 15, False), 160)\n"
        "    def test_zero_discount_distinguishes_add_sub(self):\n"
        "        self.assertEqual(calculate_total(100, 5, True), 95)\n",
        encoding="utf-8",
    )

    assert run_cmd(["git", "init"], cwd=repo).returncode == 0
    assert run_cmd(["git", "config", "user.name", "PROVA Tester"], cwd=repo).returncode == 0
    assert run_cmd(["git", "config", "user.email", "prova@example.local"], cwd=repo).returncode == 0
    git_commit_all(repo, "Initial pricing implementation")

    init_proc = run_prova(["init", "--mode", "greenfield", "--risk", "HIGH"], cwd=repo)
    assert init_proc.returncode == 0, f"prova init failed: {init_proc.stderr}"

    # Write valid Charter (10/10 Pre-Flight), Business Rules (FACT), and Plan (file_ownership)
    charter = {
        "schema_version": "1.0",
        "project_name": "PricingCore",
        "business_goal": "Deterministic VIP pricing engine",
        "risk_level": "HIGH",
        "mode": "FULL",
        "baseline": {"defect_rate": 0.02},
        "stop_criteria": ["Critical logic failure"],
        "preflight_checklist": [
            {"id": i, "criterion": f"Pre-Flight {i}", "passed": True}
            for i in range(1, 11)
        ],
    }
    (repo / ".prova" / "ssot" / "charter.json").write_text(
        json.dumps(charter, indent=2) + "\n", encoding="utf-8"
    )

    rules = {
        "schema_version": "1.0",
        "rules": [
            {
                "rule_id": "BR-001",
                "description": "VIP orders >= 100 subtract discount; others add flat fee 10",
                "truth_status": "FACT",
                "formula_or_invariant": "total = price - discount if (price >= 100 and vip) else price + 10",
                "approved_by_sig": "owner",
            }
        ],
    }
    (repo / ".prova" / "ssot" / "business_rules.json").write_text(
        json.dumps(rules, indent=2) + "\n", encoding="utf-8"
    )

    plan = {
        "schema_version": "1.0",
        "plan_id": "PLAN-001",
        "tasks": [
            {
                "task_id": "T-01",
                "depends_on": [],
                "file_ownership": ["src/pricing.py", "tests/test_pricing.py"],
                "touched_zones": ["C"],
                "regression_targets": ["tests/test_pricing.py"],
                "acceptance_criteria": ["100% unit tests and mutation pass"],
            }
        ],
    }
    (repo / ".prova" / "plans" / "current_plan.json").write_text(
        json.dumps(plan, indent=2) + "\n", encoding="utf-8"
    )


def verify_criteria_1_2_3_5_6() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step4_main_") as tmp:
        tmp_root = Path(tmp).resolve()
        repo = tmp_root / "repo"
        repo.mkdir()
        setup_full_v1_repo(repo)

        # Criterion 1: 7/7 offline Stack Packs exist and validate
        packs_result = validate_all_stack_packs(repo)
        assert packs_result["all_valid"] is True and packs_result["passed"] == 7 and packs_result["total"] == 7, (
            packs_result
        )
        print("[PASS] Criterion 1: 7/7 offline Stack Packs generated and validated (python, web_ts, csharp, go, rust, java, sql_db)")

        # Walk FSM through INIT -> CHARTER_LOCKED -> SPEC_LOCKED -> PLAN_LOCKED -> BUILDING -> VERIFIED_LIVE
        for state in ("CHARTER_LOCKED", "SPEC_LOCKED", "PLAN_LOCKED", "BUILDING"):
            tr = run_prova(["fsm", "transition", state, "--json"], cwd=repo)
            assert tr.returncode == 0, f"Transition to {state} failed: {tr.stdout}\n{tr.stderr}"

        seal_proc = run_prova(["seal", "--pack", "python", "--json"], cwd=repo)
        assert seal_proc.returncode == 0, f"prova seal failed: {seal_proc.stdout}\n{seal_proc.stderr}"

        tr_live = run_prova(["fsm", "transition", "VERIFIED_LIVE", "--json"], cwd=repo)
        assert tr_live.returncode == 0, f"BUILDING->VERIFIED_LIVE failed: {tr_live.stdout}\n{tr_live.stderr}"

        # Criterion 2: Blind Audit isolation & gating
        # FSM must block BLIND_AUDITED before valid PASS audit submission
        tr_premature = run_prova(["fsm", "transition", "BLIND_AUDITED", "--json"], cwd=repo)
        assert tr_premature.returncode != 0, "Expected BLIND_AUDITED transition to fail before audit submission"

        prep_proc = run_prova(["audit", "prepare", "--json"], cwd=repo)
        assert prep_proc.returncode == 0, f"audit prepare failed: {prep_proc.stderr}"
        prep_data = json.loads(prep_proc.stdout)
        packet = json.loads(Path(prep_data["packet_path"]).read_text(encoding="utf-8"))
        assert packet["isolation_policy"] == "BLIND_NO_BUILDER_CHAT"
        assert "business_rules" in packet and "git_diff" in packet and "diff_sha256" in packet
        diff_sha = prep_data["diff_sha256"]

        # 2a: Reject BLOCK verdict
        bad_block = tmp_root / "audit_block.json"
        bad_block.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "auditor_id": "blind-critic-1",
                    "diff_sha256": diff_sha,
                    "findings": [
                        {
                            "severity": "CRITICAL",
                            "category": "LOGIC",
                            "description": "Simulated critical finding",
                        }
                    ],
                    "verdict": "BLOCK",
                }
            ),
            encoding="utf-8",
        )
        sub_block = run_prova(["audit", "submit", str(bad_block), "--json"], cwd=repo)
        assert sub_block.returncode != 0, "Expected BLOCK report to be rejected"
        assert json.loads(sub_block.stdout)["status"] == "BLOCKED"

        # 2b: Reject CRITICAL finding even if auditor marked verdict='PASS'
        sneaky_crit = tmp_root / "audit_sneaky_crit.json"
        sneaky_crit.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "auditor_id": "blind-critic-1",
                    "diff_sha256": diff_sha,
                    "findings": [
                        {
                            "severity": "HIGH",
                            "category": "SECURITY",
                            "description": "High severity issue",
                        }
                    ],
                    "verdict": "PASS",
                }
            ),
            encoding="utf-8",
        )
        sub_crit = run_prova(["audit", "submit", str(sneaky_crit), "--json"], cwd=repo)
        assert sub_crit.returncode != 0 and json.loads(sub_crit.stdout)["status"] == "BLOCKED"

        # 2c: Reject mismatched diff_sha256
        stale_rep = tmp_root / "audit_stale_sha.json"
        stale_rep.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "auditor_id": "blind-critic-1",
                    "diff_sha256": "f" * 64,
                    "findings": [],
                    "verdict": "PASS",
                }
            ),
            encoding="utf-8",
        )
        sub_stale = run_prova(["audit", "submit", str(stale_rep), "--json"], cwd=repo)
        assert sub_stale.returncode != 0 and json.loads(sub_stale.stdout)["status"] == "DIFF_SHA_MISMATCH"

        # 2d: Accept clean PASS report matching diff_sha256 -> unlocks FSM VERIFIED_LIVE -> BLIND_AUDITED
        pass_rep = tmp_root / "audit_pass.json"
        pass_rep.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "auditor_id": "blind-critic-1",
                    "diff_sha256": diff_sha,
                    "findings": [],
                    "verdict": "PASS",
                }
            ),
            encoding="utf-8",
        )
        sub_pass = run_prova(["audit", "submit", str(pass_rep), "--json"], cwd=repo)
        assert sub_pass.returncode == 0, f"Valid audit submit failed: {sub_pass.stdout}\n{sub_pass.stderr}"
        assert json.loads(sub_pass.stdout)["status"] == "PASS"

        tr_audited = run_prova(["fsm", "transition", "BLIND_AUDITED", "--json"], cwd=repo)
        assert tr_audited.returncode == 0, f"VERIFIED_LIVE->BLIND_AUDITED failed: {tr_audited.stdout}"
        print("[PASS] Criterion 2: Blind Audit prepared clean packet, rejected BLOCK/HIGH/wrong-SHA, accepted PASS & unlocked FSM BLIND_AUDITED")

        # Criterion 3 (Part A — Weak test surviving mutants on a separate repo; Part B — 100% kill unlocking MUTATION_PASSED)
        with tempfile.TemporaryDirectory(prefix="prova_step4_weak_mut_") as weak_tmp:
            weak_repo = Path(weak_tmp).resolve()
            (weak_repo / "src").mkdir()
            (weak_repo / "tests").mkdir()
            (weak_repo / "src" / "__init__.py").write_text("", encoding="utf-8")
            (weak_repo / "src" / "check.py").write_text(
                "def can_approve(amount: int, ok: bool) -> bool:\n"
                "    return amount < 100 and ok == True\n",
                encoding="utf-8",
            )
            (weak_repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
            (weak_repo / "tests" / "test_check.py").write_text(
                "import unittest\nfrom src.check import can_approve\n"
                "class Weak(unittest.TestCase):\n"
                "    def test_calls_only(self):\n"
                "        self.assertIsInstance(can_approve(50, True), bool)\n",
                encoding="utf-8",
            )
            assert run_prova(["init"], cwd=weak_repo).returncode == 0
            weak_mut = run_prova(
                ["mutate", "--files", "src/check.py", "--cmd", "python -m unittest discover -s tests", "--min-score", "85", "--json"],
                cwd=weak_repo,
            )
            assert weak_mut.returncode != 0, f"Expected weak test mutation to fail: {weak_mut.stdout}"
            weak_data = json.loads(weak_mut.stdout)
            assert weak_data["survived"] > 0 and weak_data["verdict"] == "FAIL", weak_data

        # Part B: Strong tests on main repo -> 100% kill score -> unlocks FSM BLIND_AUDITED -> MUTATION_PASSED
        tr_mut_blocked = run_prova(["fsm", "transition", "MUTATION_PASSED", "--json"], cwd=repo)
        assert tr_mut_blocked.returncode != 0, "Expected MUTATION_PASSED to block before mutation evidence exists"

        strong_mut = run_prova(
            ["mutate", "--files", "src/pricing.py", "--cmd", "python -m unittest discover -s tests", "--min-score", "85", "--json"],
            cwd=repo,
        )
        assert strong_mut.returncode == 0, f"Strong test mutation failed: {strong_mut.stdout}\n{strong_mut.stderr}"
        strong_data = json.loads(strong_mut.stdout)
        assert strong_data["total"] >= 5 and strong_data["survived"] == 0 and strong_data["mutation_score"] == 100.0, strong_data

        tr_mut_ok = run_prova(["fsm", "transition", "MUTATION_PASSED", "--json"], cwd=repo)
        assert tr_mut_ok.returncode == 0, f"BLIND_AUDITED->MUTATION_PASSED failed: {tr_mut_ok.stdout}"
        tr_merged = run_prova(["fsm", "transition", "MERGED", "--json"], cwd=repo)
        assert tr_merged.returncode == 0, f"MUTATION_PASSED->MERGED failed: {tr_merged.stdout}"
        print(
            f"[PASS] Criterion 3: AST Mutation caught SURVIVED mutants on weak test and killed 100% "
            f"({strong_data['killed']}/{strong_data['total']}) on strong test -> unlocked FSM MUTATION_PASSED & MERGED"
        )

        # Criterion 5: Telemetry report + Golden Eval 6/6 PASS
        tele_proc = run_prova(["telemetry", "report", "--json"], cwd=repo)
        assert tele_proc.returncode == 0, f"telemetry report failed: {tele_proc.stderr}"
        tele_data = json.loads(tele_proc.stdout)
        assert tele_data["telemetry_events"] >= 3, tele_data
        assert len(tele_data["metrics"]) == 6, tele_data["metrics"]

        eval_proc = run_prova(["eval", "--json"], cwd=repo)
        assert eval_proc.returncode == 0, f"prova eval failed: {eval_proc.stdout}\n{eval_proc.stderr}"
        eval_data = json.loads(eval_proc.stdout)
        assert eval_data["all_passed"] is True and eval_data["passed"] == 6 and eval_data["total"] == 6, eval_data
        print("[PASS] Criterion 5: `prova telemetry report` computed 6 ROI metrics & `prova eval` passed 6/6 Golden Eval traps")

        # Criterion 6: Vendor-Free Export Gate with standalone test verification
        export_dir = tmp_root / "clean_handover"
        exp_proc = run_prova(
            [
                "export",
                "--out",
                str(export_dir),
                "--verify-cmd",
                "python -m unittest discover -s tests",
                "--json",
            ],
            cwd=repo,
        )
        assert exp_proc.returncode == 0, f"prova export failed: {exp_proc.stdout}\n{exp_proc.stderr}"
        exp_data = json.loads(exp_proc.stdout)
        assert exp_data["passed"] is True and exp_data["vendor_free_verified"] is True, exp_data
        assert exp_data["verification"]["passed"] is True, exp_data
        for forbidden in (".prova", ".claude", ".agents", "CLAUDE.md", ".git"):
            assert not (export_dir / forbidden).exists(), f"Leaked {forbidden} into export dir!"
        assert (export_dir / "src" / "pricing.py").is_file()
        assert (export_dir / "tests" / "test_pricing.py").is_file()
        assert (export_dir / "docs" / "business_rules_export.json").is_file()
        print("[PASS] Criterion 6: `prova export` produced clean Vendor-Free deliverable (no .prova/.claude/.agents/.git) and standalone unittest PASSED")


def verify_criterion_4_drift_and_fail_to_pass() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step4_drift_") as tmp:
        repo = Path(tmp).resolve()
        setup_full_v1_repo(repo)

        # Clean baseline -> drift CLEAN
        drift_clean = run_prova(["drift", "--json"], cwd=repo)
        assert drift_clean.returncode == 0 and json.loads(drift_clean.stdout)["status"] == "CLEAN"

        # Touch file outside current_plan.json file_ownership -> SCOPE_DRIFT
        (repo / "src" / "unplanned_feature.py").write_text("x = 42\n", encoding="utf-8")
        drift_scope = run_prova(["drift", "--json"], cwd=repo)
        assert drift_scope.returncode != 0, f"Expected SCOPE_DRIFT failure: {drift_scope.stdout}"
        scope_data = json.loads(drift_scope.stdout)
        assert scope_data["status"] == "SCOPE_DRIFT", scope_data
        assert "src/unplanned_feature.py" in scope_data["scope_drift"], scope_data

        # Clean up unplanned file and test Audit & Remediation Fail-to-Pass
        (repo / "src" / "unplanned_feature.py").unlink()
        (repo / "src" / "buggy.py").write_text("def divide_safe(a: int, b: int) -> int:\n    return 0\n", encoding="utf-8")
        (repo / "tests" / "test_repro.py").write_text(
            "import unittest\nfrom src.buggy import divide_safe\n"
            "class Repro(unittest.TestCase):\n"
            "    def test_bug(self):\n"
            "        self.assertEqual(divide_safe(10, 2), 5)\n",
            encoding="utf-8",
        )
        git_commit_all(repo, "Introduce bug and repro test")
        # Fix bug in working tree
        (repo / "src" / "buggy.py").write_text(
            "def divide_safe(a: int, b: int) -> int:\n    return a // b if b != 0 else 0\n",
            encoding="utf-8",
        )
        f2p = verify_fail_to_pass(repo, "python -m unittest tests.test_repro", base_ref="HEAD")
        assert f2p["verified"] is True and f2p["status"] == "FAIL_TO_PASS_VERIFIED", f2p
        print("[PASS] Criterion 4: `prova drift` detected SCOPE_DRIFT (exit != 0) & Audit Fail-to-Pass verified")


def main() -> int:
    print("=== PROVA v1.0.0 (Chặng 4) End-to-End Verification ===")
    verify_criteria_1_2_3_5_6()
    verify_criterion_4_drift_and_fail_to_pass()
    print("=== ALL PROVA STEP 4 CHECKS PASSED (v1.0.0 READY) ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
