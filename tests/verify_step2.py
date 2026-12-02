"""End-to-end acceptance verification for PROVA Chặng 2 (v0.2).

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


def setup_git_sample_repo(repo: Path) -> None:
    """Create a minimal real Python project initialized with real Git & PROVA."""
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(parents=True, exist_ok=True)

    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "src" / "helper.py").write_text(
        "def multiply(a: int, b: int) -> int:\n    return a * b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "import unittest\n"
        "from src.calc import add\n"
        "from src.helper import multiply\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(add(2, 3), 5)\n"
        "    def test_multiply(self):\n"
        "        self.assertEqual(multiply(4, 5), 20)\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n",
        encoding="utf-8",
    )

    assert run_cmd(["git", "init"], cwd=repo).returncode == 0
    assert run_cmd(["git", "config", "user.name", "PROVA Tester"], cwd=repo).returncode == 0
    assert run_cmd(["git", "config", "user.email", "prova@example.local"], cwd=repo).returncode == 0
    assert run_cmd(["git", "add", "."], cwd=repo).returncode == 0
    commit_proc = run_cmd(["git", "commit", "-m", "Initial sample project"], cwd=repo)
    assert commit_proc.returncode == 0, f"git commit failed: {commit_proc.stderr}"

    init_proc = run_prova(["init"], cwd=repo)
    assert init_proc.returncode == 0, f"prova init failed: {init_proc.stderr}"
    assert (repo / ".prova" / "stack_packs" / "python.json").is_file()
    assert (repo / ".prova" / "stack_packs" / "web_ts.json").is_file()
    assert (repo / ".prova" / "evidence" / "bundles").is_dir()
    assert (repo / ".prova" / "state").is_dir()


def list_bundles(repo: Path) -> list[Path]:
    bdir = repo / ".prova" / "evidence" / "bundles"
    return sorted(p for p in bdir.iterdir() if p.is_file() and p.suffix == ".json")


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_criteria_1_to_4() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step2_chain_") as tmp:
        repo = Path(tmp).resolve()
        setup_git_sample_repo(repo)

        # Criterion 1: First `prova seal --pack python` -> PASS, GENESIS, sha_index.json, `prova verify` == 0
        seal1 = run_prova(["seal", "--pack", "python", "--json"], cwd=repo)
        assert seal1.returncode == 0, f"seal #1 failed: stdout={seal1.stdout}\nstderr={seal1.stderr}"
        seal1_summary = json.loads(seal1.stdout)
        assert seal1_summary["verdict"] == "PASS", seal1_summary
        assert seal1_summary["prev_bundle_sha256"] == "GENESIS", seal1_summary
        assert seal1_summary["sha_index_updated"] is True, seal1_summary

        bundles = list_bundles(repo)
        assert len(bundles) == 1, f"Expected 1 bundle, got {len(bundles)}"
        bundle1_path = bundles[0]
        bundle1 = load_json(bundle1_path)
        assert bundle1["schema_version"] == "0.2", bundle1
        assert bundle1["prev_bundle_sha256"] == "GENESIS", bundle1
        assert len(bundle1["git_snapshot"]["git_commit_sha"]) == 40, bundle1["git_snapshot"]
        assert len(bundle1["git_snapshot"]["git_tree_sha"]) == 40, bundle1["git_snapshot"]
        assert bundle1["verdict"] == "PASS"

        sha_index = load_json(repo / ".prova" / "state" / "sha_index.json")
        assert sha_index["schema_version"] == "0.2", sha_index
        assert sha_index["evidence_bundle_sha256"] == bundle1["bundle_sha256"]
        assert sha_index["files"]["src/calc.py"]["status"] == "PASS"
        assert sha_index["files"]["src/helper.py"]["status"] == "PASS"

        verify1 = run_prova(["verify"], cwd=repo)
        assert verify1.returncode == 0, f"verify #1 failed: {verify1.stdout}\n{verify1.stderr}"
        print("[PASS] Criterion 1: First `prova seal --pack python` PASS (GENESIS), sha_index.json created, `prova verify` exit 0")

        # Criterion 2: Edit 1 line in src/calc.py -> targeted STALE while src/helper.py stays PASS; `prova verify` fails
        (repo / "src" / "calc.py").write_text(
            "def add(a: int, b: int) -> int:\n    # updated line\n    return a + b\n",
            encoding="utf-8",
        )

        zt_proc = run_prova(["status", "--0token", "--json"], cwd=repo)
        assert zt_proc.returncode == 0, zt_proc.stderr
        zt = json.loads(zt_proc.stdout)
        assert "src/calc.py" in zt["files"]["STALE"], zt["files"]
        assert "src/helper.py" in zt["files"]["PASS"], zt["files"]
        assert "src/calc.py" not in zt["files"]["PASS"], zt["files"]

        verify_stale = run_prova(["verify", "--json"], cwd=repo)
        assert verify_stale.returncode != 0, f"Expected verify to fail on STALE file: {verify_stale.stdout}"
        verify_stale_data = json.loads(verify_stale.stdout)
        assert verify_stale_data["status"] == "STALE", verify_stale_data
        print("[PASS] Criterion 2: 1-line edit marked `src/calc.py` STALE while untouched files remained PASS; `prova verify` failed")

        # Criterion 3: Second `prova seal` links prev_bundle_sha256 == bundle1.bundle_sha256; `prova verify` == 0
        seal2 = run_prova(["seal", "--pack", "python", "--json"], cwd=repo)
        assert seal2.returncode == 0, f"seal #2 failed: {seal2.stdout}\n{seal2.stderr}"
        seal2_summary = json.loads(seal2.stdout)
        assert seal2_summary["verdict"] == "PASS", seal2_summary
        assert seal2_summary["prev_bundle_sha256"] == bundle1["bundle_sha256"], (
            seal2_summary["prev_bundle_sha256"],
            bundle1["bundle_sha256"],
        )

        bundles = list_bundles(repo)
        assert len(bundles) == 2, f"Expected 2 bundles, got {len(bundles)}"
        bundle2 = load_json(bundles[1])
        assert bundle2["prev_bundle_sha256"] == bundle1["bundle_sha256"]

        verify2 = run_prova(["verify"], cwd=repo)
        assert verify2.returncode == 0, f"verify #2 failed: {verify2.stdout}\n{verify2.stderr}"
        print("[PASS] Criterion 3: Second `prova seal` linked prev_bundle_sha256 == bundle1 SHA-256; `prova verify` exit 0")

        # Criterion 4: Tamper 1 character in bundle 1 -> `prova verify` detects TAMPERED and exits non-zero
        raw_b1 = bundle1_path.read_text(encoding="utf-8")
        assert '"pack": "python"' in raw_b1
        tampered_b1 = raw_b1.replace('"pack": "python"', '"pack": "pythoX"', 1)
        bundle1_path.write_text(tampered_b1, encoding="utf-8")

        verify_tampered = run_prova(["verify", "--json"], cwd=repo)
        assert verify_tampered.returncode != 0, "Expected verify to fail on tampered bundle!"
        tampered_data = json.loads(verify_tampered.stdout)
        assert tampered_data["status"] == "TAMPERED", tampered_data
        assert tampered_data["chain"]["status"] == "TAMPERED", tampered_data
        print("[PASS] Criterion 4: 1-byte tamper in bundle 1 detected as TAMPERED by `prova verify` (exit != 0)")


def verify_criterion_5_failures() -> None:
    # 5a: Failing T3-LIVE test -> bundle written with verdict=FAIL and sha_index NOT marked PASS
    with tempfile.TemporaryDirectory(prefix="prova_step2_fail_t3_") as tmp:
        repo = Path(tmp).resolve()
        setup_git_sample_repo(repo)

        (repo / "src" / "calc.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a - b\n",
            encoding="utf-8",
        )
        seal_fail = run_prova(["seal", "--pack", "python", "--json"], cwd=repo)
        assert seal_fail.returncode != 0, f"Expected failing test seal to return non-zero: {seal_fail.stdout}"
        fail_summary = json.loads(seal_fail.stdout)
        assert fail_summary["verdict"] == "FAIL", fail_summary
        assert fail_summary["t3_live_passed"] is False, fail_summary
        assert fail_summary["sha_index_updated"] is False, fail_summary

        bundles = list_bundles(repo)
        assert len(bundles) == 1
        assert load_json(bundles[0])["verdict"] == "FAIL"
        assert not (repo / ".prova" / "state" / "sha_index.json").exists()

        verify_fail = run_prova(["verify"], cwd=repo)
        assert verify_fail.returncode != 0
        print("[PASS] Criterion 5a: Failing T3-LIVE test sealed verdict=FAIL and did NOT mark sha_index PASS")

    # 5b: Fake-Data code at T2 (even when T3-LIVE passes) -> verdict=FAIL and sha_index NOT updated to PASS
    with tempfile.TemporaryDirectory(prefix="prova_step2_fail_t2_") as tmp:
        repo = Path(tmp).resolve()
        setup_git_sample_repo(repo)

        # First create a valid baseline PASS seal
        baseline = run_prova(["seal", "--pack", "python"], cwd=repo)
        assert baseline.returncode == 0, baseline.stdout
        old_index = load_json(repo / ".prova" / "state" / "sha_index.json")
        old_calc_sha = old_index["files"]["src/calc.py"]["sha256"]

        # Inject fake-data cheat marker while keeping test passing
        (repo / "src" / "calc.py").write_text(
            "DUMMY_DATA = [5]\n\n"
            "def add(a: int, b: int) -> int:\n"
            "    return a + b  # fake\n",
            encoding="utf-8",
        )
        seal_fake = run_prova(["seal", "--pack", "python", "--json"], cwd=repo)
        assert seal_fake.returncode != 0, f"Expected fake-data seal to fail: {seal_fake.stdout}"
        fake_summary = json.loads(seal_fake.stdout)
        assert fake_summary["verdict"] == "FAIL", fake_summary
        assert fake_summary["t2_passed"] is False, fake_summary
        assert fake_summary["sha_index_updated"] is False, fake_summary

        # Ensure sha_index was NOT updated to mark the cheated src/calc.py as PASS
        new_index = load_json(repo / ".prova" / "state" / "sha_index.json")
        assert new_index["files"]["src/calc.py"]["sha256"] == old_calc_sha
        zt = json.loads(run_prova(["status", "--0token", "--json"], cwd=repo).stdout)
        assert "src/calc.py" in zt["files"]["STALE"], zt["files"]
        print("[PASS] Criterion 5b: Fake-Data scanner caught cheat marker at T2 -> verdict=FAIL, sha_index unchanged (STALE)")


def main() -> int:
    print("=== PROVA v0.2 (Chặng 2) End-to-End Verification ===")
    verify_criteria_1_to_4()
    verify_criterion_5_failures()
    print("=== ALL PROVA STEP 2 CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
