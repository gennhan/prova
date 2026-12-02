"""Operating modes (greenfield / audit / rescue), Drift Detection & Fail-to-Pass (PROVA v1.0)."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from prova.evidence import compute_zero_token_status
from prova.guard import (
    IMMUTABLE_PATHS,
    PROVA_DIR_NAME,
    ZONES_FILENAME,
    ProvaConfigError,
    load_zones,
)
from prova.paths import find_matching_rule
from prova.stack_packs import resolve_pack_command

OPERATING_MODES: tuple[str, ...] = ("greenfield", "audit", "rescue")
RISK_LEVELS: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH")
RISK_TO_GOVERNANCE_PROFILE: dict[str, str] = {
    "LOW": "LITE",
    "MEDIUM": "FULL",
    "HIGH": "FULL",
}

_GOVERNANCE_IGNORED_PREFIXES = (".prova/", ".claude/", ".agents/", "__pycache__/")
_GOVERNANCE_IGNORED_FILES = frozenset({"CLAUDE.md", ".gitignore"})


class ModeError(Exception):
    """Raised when operating mode, drift detection, or fail-to-pass verification fails."""


def map_risk_to_profile(risk_level: str) -> str:
    level = risk_level.strip().upper()
    if level not in RISK_TO_GOVERNANCE_PROFILE:
        raise ModeError(f"Invalid risk level {risk_level!r}; expected one of {RISK_LEVELS}.")
    return RISK_TO_GOVERNANCE_PROFILE[level]


def configure_project_mode(
    project_root: Path | str,
    operating_mode: str = "greenfield",
    risk_level: str = "MEDIUM",
) -> dict[str, str]:
    """Persist project operating mode and risk profile (`LITE` / `FULL`) into `.prova/zones.json`."""
    mode = operating_mode.strip().lower()
    if mode not in OPERATING_MODES:
        raise ModeError(f"Invalid operating mode {operating_mode!r}; expected one of {OPERATING_MODES}.")
    risk = risk_level.strip().upper()
    profile = map_risk_to_profile(risk)

    root = Path(project_root).resolve()
    zones_path = root / PROVA_DIR_NAME / ZONES_FILENAME
    if not zones_path.is_file():
        raise ModeError(f"Missing {zones_path}; run `prova init` first.")

    data = json.loads(zones_path.read_text(encoding="utf-8"))
    data["operating_mode"] = mode
    data["risk_level"] = risk
    data["governance_profile"] = profile
    zones_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"operating_mode": mode, "risk_level": risk, "governance_profile": profile}


def _is_governance_metadata(rel_posix: str) -> bool:
    norm = rel_posix.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if norm in _GOVERNANCE_IGNORED_FILES:
        return True
    return any(norm.startswith(prefix) for prefix in _GOVERNANCE_IGNORED_PREFIXES)


def _collect_changed_files(project_root: Path) -> list[str]:
    changed: set[str] = set()

    # 1. Working tree modifications / untracked files via git status --porcelain
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if len(line) < 4:
                    continue
                path_part = line[3:].strip()
                if " -> " in path_part:
                    path_part = path_part.split(" -> ", 1)[1].strip()
                path_part = path_part.strip('"').replace("\\", "/")
                if path_part and not _is_governance_metadata(path_part):
                    changed.add(path_part)
    except FileNotFoundError:
        pass

    # 2. STALE / UNTRACKED files from 0-token sha_index.json (if present)
    try:
        zt = compute_zero_token_status(project_root)
        if zt["index_exists"]:
            for bucket in ("STALE", "UNTRACKED"):
                for rel in zt["files"][bucket]:
                    if not _is_governance_metadata(rel):
                        changed.add(rel)
    except Exception:  # noqa: BLE001
        pass

    return sorted(changed)


def check_drift(project_root: Path | str) -> dict[str, Any]:
    """Detect SCOPE_DRIFT (outside plan `file_ownership`) and ZONE_DRIFT (touching Zone A / immutable)."""
    root = Path(project_root).resolve()
    try:
        zones = load_zones(root)
    except ProvaConfigError as exc:
        raise ModeError(str(exc)) from exc

    zone_a: list[str] = zones["zone_a"]

    plan_path = root / PROVA_DIR_NAME / "plans" / "current_plan.json"
    plan_exists = plan_path.is_file()
    ownership_patterns: list[str] = []

    if plan_exists:
        try:
            plan_data = json.loads(plan_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ModeError(f"Corrupted .prova/plans/current_plan.json: {exc}") from exc
        if isinstance(plan_data, dict) and isinstance(plan_data.get("tasks"), list):
            for task in plan_data["tasks"]:
                if isinstance(task, dict) and isinstance(task.get("file_ownership"), list):
                    for pat in task["file_ownership"]:
                        if isinstance(pat, str) and pat.strip():
                            ownership_patterns.append(pat.strip())

    changed_files = _collect_changed_files(root)
    zone_drift: list[dict[str, str]] = []
    scope_drift: list[str] = []

    for rel_path in changed_files:
        imm_match = find_matching_rule(rel_path, IMMUTABLE_PATHS, root)
        if imm_match is not None:
            zone_drift.append({"file": rel_path, "rule": imm_match, "kind": "immutable_path"})
            continue

        za_match = find_matching_rule(rel_path, zone_a, root)
        if za_match is not None:
            zone_drift.append({"file": rel_path, "rule": za_match, "kind": "zone_a"})
            continue

        if plan_exists and ownership_patterns:
            owner_match = find_matching_rule(rel_path, ownership_patterns, root)
            if owner_match is None:
                scope_drift.append(rel_path)

    if zone_drift:
        status = "ZONE_DRIFT"
    elif scope_drift:
        status = "SCOPE_DRIFT"
    else:
        status = "CLEAN"

    return {
        "passed": status == "CLEAN",
        "status": status,
        "plan_loaded": plan_exists,
        "file_ownership": ownership_patterns,
        "changed_files": changed_files,
        "zone_drift": zone_drift,
        "scope_drift": scope_drift,
    }


def _resolve_repro_cmd(cmd: str) -> str:
    resolved = resolve_pack_command(cmd.strip())
    py_exe = Path(sys.executable).resolve().as_posix()
    if resolved.startswith("python "):
        return f'"{py_exe}" ' + resolved[len("python ") :]
    return resolved


def verify_fail_to_pass(
    project_root: Path | str,
    repro_cmd: str,
    base_ref: str = "HEAD~1",
) -> dict[str, Any]:
    """Prove a remediation test FAILS on `base_ref` and PASSES on current code (in isolated temp dirs)."""
    root = Path(project_root).resolve()
    if not repro_cmd or not repro_cmd.strip():
        raise ModeError("repro_cmd must be non-empty.")

    resolved_cmd = _resolve_repro_cmd(repro_cmd)

    with tempfile.TemporaryDirectory(prefix="prova_f2p_") as tmp_dir:
        tmp = Path(tmp_dir)
        base_dir = tmp / "base"
        curr_dir = tmp / "current"
        base_dir.mkdir()

        # Extract base_ref safely using `git archive` (never touches working tree)
        archive_proc = subprocess.run(
            ["git", "archive", "--format=tar", base_ref],
            cwd=str(root),
            capture_output=True,
            check=False,
        )
        if archive_proc.returncode != 0:
            err = archive_proc.stderr.decode("utf-8", errors="replace").strip()
            raise ModeError(f"git archive failed for base_ref '{base_ref}': {err}")

        with tarfile.open(fileobj=io.BytesIO(archive_proc.stdout), mode="r:") as tf:
            tf.extractall(path=base_dir)

        shutil.copytree(
            root,
            curr_dir,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".venv", "node_modules"),
        )

        base_run = subprocess.run(
            resolved_cmd,
            shell=True,
            cwd=str(base_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        curr_run = subprocess.run(
            resolved_cmd,
            shell=True,
            cwd=str(curr_dir),
            capture_output=True,
            text=True,
            check=False,
        )

    base_failed = base_run.returncode != 0
    curr_passed = curr_run.returncode == 0
    verified = base_failed and curr_passed

    return {
        "verified": verified,
        "status": "FAIL_TO_PASS_VERIFIED" if verified else "FAILED",
        "base_ref": base_ref,
        "repro_cmd": repro_cmd,
        "base_exit_code": base_run.returncode,
        "current_exit_code": curr_run.returncode,
        "base_failed": base_failed,
        "current_passed": curr_passed,
    }
