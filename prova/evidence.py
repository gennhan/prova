"""Evidence Chain SHA-256 sealing, verification, and 0-Token SHA index (PROVA v0.2)."""

from __future__ import annotations

import json
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from prova import EVIDENCE_SCHEMA_VERSION
from prova.guard import (
    DEFAULT_MAX_TEST_FAILURES,
    PROVA_DIR_NAME,
    STATE_FILENAME,
    ZONES_FILENAME,
    ProvaConfigError,
    append_audit_event,
    load_state,
    load_zones,
    save_state,
    utc_now_iso,
)
from prova.hashing import canonical_sha256, compute_module_hashes, get_git_snapshot
from prova.stack_packs import (
    StackPackError,
    load_stack_pack,
    resolve_pack_command,
    scan_fake_data,
)

EVIDENCE_DIR_NAME = "evidence"
BUNDLES_DIR_NAME = "bundles"
STATE_DIR_NAME = "state"
SHA_INDEX_FILENAME = "sha_index.json"
GENESIS_HASH = "GENESIS"


class EvidenceError(Exception):
    """Raised when evidence chain or SHA index operations encounter fail-closed errors."""


def bundles_dir(project_root: Path) -> Path:
    return project_root / PROVA_DIR_NAME / EVIDENCE_DIR_NAME / BUNDLES_DIR_NAME


def sha_index_path(project_root: Path) -> Path:
    return project_root / PROVA_DIR_NAME / STATE_DIR_NAME / SHA_INDEX_FILENAME


def list_bundle_files(project_root: Path) -> list[Path]:
    bdir = bundles_dir(project_root)
    if not bdir.is_dir():
        return []
    return sorted(p for p in bdir.iterdir() if p.is_file() and p.suffix == ".json")


def _run_shell_step(command: str, project_root: Path) -> dict[str, Any]:
    start = time.perf_counter()
    proc = subprocess.run(
        command,
        shell=True,
        cwd=str(project_root),
        capture_output=True,
        text=True,
        check=False,
    )
    duration_ms = int(round((time.perf_counter() - start) * 1000))
    return {
        "command": command,
        "exit_code": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "duration_ms": duration_ms,
        "passed": proc.returncode == 0,
    }


def _run_t1_check(project_root: Path, pack: dict[str, Any]) -> dict[str, Any]:
    """T1 — Basic SSOT / Governance & declared documentation presence check."""
    checks: list[dict[str, Any]] = []
    all_passed = True

    # 1. Required .prova/zones.json & .prova/state.json must exist and parse cleanly
    for label, loader in (
        (f"{PROVA_DIR_NAME}/{ZONES_FILENAME}", load_zones),
        (f"{PROVA_DIR_NAME}/{STATE_FILENAME}", load_state),
    ):
        try:
            loader(project_root)
            checks.append({"target": label, "passed": True, "detail": "valid"})
        except ProvaConfigError as exc:
            all_passed = False
            checks.append({"target": label, "passed": False, "detail": str(exc)})

    # 2. Check optional required_docs declared in zones.json or stack pack
    required_docs: list[str] = list(pack.get("required_docs", []))
    zones_file = project_root / PROVA_DIR_NAME / ZONES_FILENAME
    if zones_file.is_file():
        try:
            raw_zones = json.loads(zones_file.read_text(encoding="utf-8"))
            extra_docs = raw_zones.get("required_docs", [])
            if isinstance(extra_docs, list):
                for doc in extra_docs:
                    if isinstance(doc, str) and doc not in required_docs:
                        required_docs.append(doc)
        except (OSError, json.JSONDecodeError):
            pass

    for rel_doc in required_docs:
        doc_path = project_root / rel_doc
        exists = doc_path.is_file() and doc_path.stat().st_size > 0
        if not exists:
            all_passed = False
        checks.append(
            {
                "target": rel_doc,
                "passed": exists,
                "detail": "present" if exists else "missing or empty required doc",
            }
        )

    # 3. Informational README check (non-blocking unless explicitly listed in required_docs)
    readme_present = (project_root / "README.md").is_file()
    checks.append(
        {
            "target": "README.md",
            "passed": True,
            "detail": "present" if readme_present else "not present (optional)",
        }
    )

    return {"passed": all_passed, "checks": checks}


def _run_t2_check(project_root: Path, pack: dict[str, Any]) -> dict[str, Any]:
    """T2 — Source build/syntax commands + Fake-Data static scanner."""
    command_results: list[dict[str, Any]] = []
    for raw_cmd in pack.get("t2_commands", []):
        resolved_cmd = resolve_pack_command(raw_cmd)
        command_results.append(_run_shell_step(resolved_cmd, project_root))

    cmds_passed = all(r["passed"] for r in command_results)

    if pack.get("fake_data_scan", True):
        fake_data_result = scan_fake_data(
            project_root=project_root,
            source_extensions=pack.get("source_extensions", [".py"]),
            extra_patterns=pack.get("extra_fake_data_patterns", []),
        )
    else:
        fake_data_result = {"passed": True, "scanned_files": 0, "findings": [], "skipped": True}

    t2_passed = cmds_passed and bool(fake_data_result["passed"])
    return {
        "passed": t2_passed,
        "commands": command_results,
        "fake_data_scan": fake_data_result,
    }


def _run_t3_live_check(
    project_root: Path,
    pack: dict[str, Any],
    live_cmd_override: str | None = None,
) -> dict[str, Any]:
    """T3-LIVE — Live execution of real test suite."""
    raw_cmd = live_cmd_override if live_cmd_override else pack["t3_live_command"]
    resolved_cmd = resolve_pack_command(raw_cmd)
    return _run_shell_step(resolved_cmd, project_root)


def _get_previous_bundle_hash(project_root: Path) -> tuple[str, int]:
    """Return (prev_bundle_sha256, next_sequence_number), failing closed on corruption."""
    existing = list_bundle_files(project_root)
    if not existing:
        return GENESIS_HASH, 1

    last_file = existing[-1]
    try:
        last_data = json.loads(last_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise EvidenceError(
            f"Cannot link evidence chain: previous bundle {last_file.name} is corrupted ({exc})."
        ) from exc

    if not isinstance(last_data, dict):
        raise EvidenceError(f"Previous bundle {last_file.name} is not a JSON object.")

    prev_sha = last_data.get("bundle_sha256")
    if not isinstance(prev_sha, str) or len(prev_sha) != 64:
        raise EvidenceError(f"Previous bundle {last_file.name} is missing a valid 'bundle_sha256'.")

    return prev_sha, len(existing) + 1


def _write_sha_index(
    project_root: Path,
    module_hashes: dict[str, str],
    bundle_sha256: str,
    bundle_filename: str,
    sealed_at_utc: str,
) -> Path:
    idx_path = sha_index_path(project_root)
    idx_path.parent.mkdir(parents=True, exist_ok=True)

    files_map = {
        rel_path: {
            "sha256": file_sha,
            "evidence_bundle_sha256": bundle_sha256,
            "status": "PASS",
            "sealed_at_utc": sealed_at_utc,
        }
        for rel_path, file_sha in sorted(module_hashes.items())
    }
    payload = {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "sealed_at_utc": sealed_at_utc,
        "evidence_bundle_sha256": bundle_sha256,
        "evidence_bundle_file": bundle_filename,
        "files": files_map,
    }
    idx_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return idx_path


def run_seal(
    project_root: Path | str,
    pack_name: str = "python",
    live_cmd_override: str | None = None,
) -> dict[str, Any]:
    """Run T1 -> T2 -> T3-LIVE, seal a chained SHA-256 bundle, and update sha_index on PASS."""
    root = Path(project_root).resolve()

    try:
        pack = load_stack_pack(root, pack_name)
    except StackPackError as exc:
        raise EvidenceError(str(exc)) from exc

    prev_sha, seq = _get_previous_bundle_hash(root)

    t1_result = _run_t1_check(root, pack)
    t2_result = _run_t2_check(root, pack)
    t3_live_result = _run_t3_live_check(root, pack, live_cmd_override=live_cmd_override)

    # Capture deterministic source hashes & Git state at seal time
    git_snapshot = get_git_snapshot(root)
    module_hashes = compute_module_hashes(root)

    verdict = (
        "PASS"
        if (t1_result["passed"] and t2_result["passed"] and t3_live_result["passed"])
        else "FAIL"
    )

    now = datetime.now(timezone.utc)
    timestamp_utc = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    timestamp_slug = now.strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{seq:04d}_{uuid.uuid4().hex[:8]}"

    bundle_body: dict[str, Any] = {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "run_id": run_id,
        "timestamp_utc": timestamp_utc,
        "pack": pack_name,
        "prev_bundle_sha256": prev_sha,
        "git_snapshot": git_snapshot,
        "module_hashes": module_hashes,
        "t1_result": t1_result,
        "t2_result": t2_result,
        "t3_live_result": t3_live_result,
        "verdict": verdict,
    }
    bundle_sha256 = canonical_sha256(bundle_body)
    bundle_full = {**bundle_body, "bundle_sha256": bundle_sha256}

    bdir = bundles_dir(root)
    bdir.mkdir(parents=True, exist_ok=True)
    bundle_filename = f"{timestamp_slug}_{run_id}.json"
    bundle_path = bdir / bundle_filename
    bundle_path.write_text(
        json.dumps(bundle_full, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    sha_index_updated = False
    if verdict == "PASS":
        _write_sha_index(
            project_root=root,
            module_hashes=module_hashes,
            bundle_sha256=bundle_sha256,
            bundle_filename=bundle_filename,
            sealed_at_utc=timestamp_utc,
        )
        sha_index_updated = True

    # Dual Circuit Breaker (C10): track consecutive seal/test failures independently of Hook violations
    breaker_tripped = False
    test_failure_count = 0
    max_test_failures = DEFAULT_MAX_TEST_FAILURES
    try:
        zones_cfg = load_zones(root)
        state_cfg = load_state(root)
        max_test_failures = int(zones_cfg.get("max_test_failures", DEFAULT_MAX_TEST_FAILURES))
        if verdict == "PASS":
            state_cfg["test_failure_count"] = 0
            state_cfg["max_test_failures"] = max_test_failures
            test_failure_count = 0
        else:
            test_failure_count = int(state_cfg.get("test_failure_count", 0)) + 1
            state_cfg["test_failure_count"] = test_failure_count
            state_cfg["max_test_failures"] = max_test_failures
            state_cfg["last_test_failure_at"] = timestamp_utc
            if test_failure_count >= max_test_failures:
                state_cfg["locked"] = True
                state_cfg["fsm_state"] = "ESCALATED"
                breaker_tripped = True
        save_state(root, state_cfg)
    except ProvaConfigError:
        pass

    audit_path = root / PROVA_DIR_NAME / "audit_trail.jsonl"
    if audit_path.parent.is_dir():
        append_audit_event(
            root,
            {
                "event": "seal",
                "decision": verdict,
                "client": "prova_cli",
                "tool": "prova seal",
                "category": "evidence_seal",
                "target": f".prova/evidence/bundles/{bundle_filename}",
                "rule": f"pack:{pack_name}",
                "run_id": run_id,
                "bundle_sha256": bundle_sha256,
                "prev_bundle_sha256": prev_sha,
                "t1_passed": t1_result["passed"],
                "t2_passed": t2_result["passed"],
                "t3_live_passed": t3_live_result["passed"],
                "sha_index_updated": sha_index_updated,
                "test_failure_count": test_failure_count,
                "max_test_failures": max_test_failures,
                "breaker_tripped": breaker_tripped,
            },
        )

    return {
        "bundle": bundle_full,
        "bundle_path": bundle_path,
        "bundle_filename": bundle_filename,
        "sha_index_updated": sha_index_updated,
        "test_failure_count": test_failure_count,
        "max_test_failures": max_test_failures,
        "breaker_tripped": breaker_tripped,
    }


def verify_evidence_chain(project_root: Path | str) -> dict[str, Any]:
    """Verify SHA-256 integrity and reverse linkage of every bundle in chronological order."""
    root = Path(project_root).resolve()
    files = list_bundle_files(root)

    if not files:
        return {
            "valid": False,
            "status": "NO_BUNDLES",
            "bundle_count": 0,
            "latest_bundle_sha256": None,
            "latest_verdict": None,
            "errors": ["No evidence bundles found in .prova/evidence/bundles/."],
        }

    expected_prev = GENESIS_HASH
    errors: list[str] = []
    latest_sha: str | None = None
    latest_verdict: str | None = None

    for bundle_file in files:
        try:
            raw_text = bundle_file.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            errors.append(f"TAMPERED: {bundle_file.name} cannot be parsed as JSON ({exc}).")
            continue

        if not isinstance(data, dict):
            errors.append(f"TAMPERED: {bundle_file.name} JSON root is not an object.")
            continue

        stored_sha = data.get("bundle_sha256")
        if not isinstance(stored_sha, str) or len(stored_sha) != 64:
            errors.append(f"TAMPERED: {bundle_file.name} missing valid 'bundle_sha256'.")
            continue

        prev_sha = data.get("prev_bundle_sha256")
        if prev_sha != expected_prev:
            errors.append(
                f"TAMPERED: {bundle_file.name} prev_bundle_sha256={prev_sha!r} "
                f"does not match expected {expected_prev!r}."
            )

        body = {k: v for k, v in data.items() if k != "bundle_sha256"}
        recomputed_sha = canonical_sha256(body)
        if recomputed_sha != stored_sha:
            errors.append(
                f"TAMPERED: {bundle_file.name} SHA-256 mismatch "
                f"(stored={stored_sha}, recomputed={recomputed_sha})."
            )

        expected_prev = stored_sha
        latest_sha = stored_sha
        latest_verdict = data.get("verdict") if isinstance(data.get("verdict"), str) else None

    if errors:
        return {
            "valid": False,
            "status": "TAMPERED",
            "bundle_count": len(files),
            "latest_bundle_sha256": latest_sha,
            "latest_verdict": latest_verdict,
            "errors": errors,
        }

    return {
        "valid": True,
        "status": "VALID",
        "bundle_count": len(files),
        "latest_bundle_sha256": latest_sha,
        "latest_verdict": latest_verdict,
        "errors": [],
    }


def compute_zero_token_status(project_root: Path | str) -> dict[str, Any]:
    """Compare live file SHA-256 hashes against `.prova/state/sha_index.json`."""
    root = Path(project_root).resolve()
    current_hashes = compute_module_hashes(root)
    idx_path = sha_index_path(root)

    index_exists = idx_path.is_file()
    sealed_at_utc: str | None = None
    evidence_bundle_sha256: str | None = None
    indexed_files: dict[str, Any] = {}

    if index_exists:
        try:
            idx_data = json.loads(idx_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise EvidenceError(f"Corrupted .prova/state/sha_index.json: {exc}") from exc

        if not isinstance(idx_data, dict) or not isinstance(idx_data.get("files"), dict):
            raise EvidenceError("Invalid .prova/state/sha_index.json structure.")

        sealed_at_utc = idx_data.get("sealed_at_utc")
        evidence_bundle_sha256 = idx_data.get("evidence_bundle_sha256")
        indexed_files = idx_data["files"]

    pass_files: list[str] = []
    stale_files: list[str] = []
    untracked_files: list[str] = []
    deleted_files: list[str] = []
    details: dict[str, dict[str, Any]] = {}

    for rel_path, cur_sha in current_hashes.items():
        entry = indexed_files.get(rel_path)
        if not isinstance(entry, dict):
            untracked_files.append(rel_path)
            details[rel_path] = {
                "status": "UNTRACKED",
                "current_sha256": cur_sha,
                "sealed_sha256": None,
            }
            continue

        sealed_sha = entry.get("sha256")
        sealed_status = entry.get("status")
        if sealed_status == "PASS" and sealed_sha == cur_sha:
            pass_files.append(rel_path)
            details[rel_path] = {
                "status": "PASS",
                "current_sha256": cur_sha,
                "sealed_sha256": sealed_sha,
            }
        else:
            stale_files.append(rel_path)
            details[rel_path] = {
                "status": "STALE",
                "current_sha256": cur_sha,
                "sealed_sha256": sealed_sha,
            }

    for rel_path, entry in sorted(indexed_files.items()):
        if rel_path not in current_hashes:
            deleted_files.append(rel_path)
            details[rel_path] = {
                "status": "DELETED",
                "current_sha256": None,
                "sealed_sha256": entry.get("sha256") if isinstance(entry, dict) else None,
            }

    return {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "index_exists": index_exists,
        "sealed_at_utc": sealed_at_utc,
        "evidence_bundle_sha256": evidence_bundle_sha256,
        "counts": {
            "PASS": len(pass_files),
            "STALE": len(stale_files),
            "UNTRACKED": len(untracked_files),
            "DELETED": len(deleted_files),
        },
        "files": {
            "PASS": pass_files,
            "STALE": stale_files,
            "UNTRACKED": untracked_files,
            "DELETED": deleted_files,
        },
        "details": details,
        "checked_at_utc": utc_now_iso(),
    }
