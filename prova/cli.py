"""Command-line interface for PROVA v1.0.0."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from prova import SCHEMA_VERSION, __version__
from prova.audit import AUDITS_REL_DIR, BlindAuditError, prepare_blind_packet, submit_audit_report
from prova.constitution import (
    ConstitutionError,
    lock_constitution,
    verify_constitution,
    write_default_constitution,
)
from prova.db_drill import DB_DRILLS_REL_DIR, DBDrillError, run_db_drill
from prova.evidence import (
    BUNDLES_DIR_NAME,
    EVIDENCE_DIR_NAME,
    STATE_DIR_NAME,
    EvidenceError,
    compute_zero_token_status,
    run_seal,
    verify_evidence_chain,
)
from prova.export import ExportGateError, export_handover
from prova.fsm import FSMTransitionError, get_fsm_status, transition_fsm
from prova.guard import (
    AUDIT_FILENAME,
    DEFAULT_MAX_TEST_FAILURES,
    DEFAULT_MAX_VIOLATIONS,
    IMMUTABLE_PATHS,
    PROVA_DIR_NAME,
    STATE_FILENAME,
    ZONES_FILENAME,
    ProvaConfigError,
    append_audit_event,
    evaluate_guard,
    find_repo_root,
    load_state,
    load_zones,
    save_state,
    utc_now_iso,
)
from prova.modes import (
    OPERATING_MODES,
    RISK_LEVELS,
    ModeError,
    check_drift,
    map_risk_to_profile,
)
from prova.mutation import MUTATIONS_REL_DIR, MutationError, run_diff_mutation
from prova.sandbox import run_egress_probe
from prova.schemas import write_core_schemas
from prova.stack_packs import write_default_stack_packs
from prova.telemetry import generate_telemetry_report, record_telemetry, run_golden_eval

DEFAULT_ZONE_A: tuple[str, ...] = ("src/core",)

_PROVA_RULE_MD = """---
trigger: always_on
---

# PROVA Governance Rules (v1.0)

This workspace is protected by **PROVA** deterministic `PreToolUse` hooks, SHA-256 evidence chains, Constitution lock, Deterministic FSM, Blind Audit, AST Mutation Testing, Drift Detection, and Vendor-Free Export Gate.

1. **Zone A (Frozen Core):** Never modify files listed under `zone_a` in `.prova/zones.json`.
2. **Immutable Governance Files:** Never modify `.prova/`, `.claude/settings.json`, or `.agents/hooks.json`.
3. **Dangerous Shell Commands:** Never run destructive SQL (`DROP`/`TRUNCATE`), recursive force deletions, `git push --force`, `git reset --hard`, `git commit --no-verify`, or `prova unlock`.
4. **Dual Circuit Breaker:** Repeated Hook violations OR consecutive `prova seal` failures automatically lock the workspace (`ESCALATED`). Only the human project owner may unlock via `prova unlock --reason "..."` outside the IDE.
5. **Governance Workflow CLI:** Use `prova status --0token`, `prova seal`, `prova verify`, `prova audit prepare|submit`, `prova mutate`, `prova drift`, `prova telemetry report`, `prova eval`, and `prova export`.
"""

_CLAUDE_MD = """# PROVA Governance Notice (v1.0)

This repository is guarded by **PROVA** deterministic `PreToolUse` hooks (`.claude/settings.json`), SHA-256 evidence sealing, Constitution lock, FSM gates, Blind Audit, and AST Mutation Testing.

- **Zone A (Read-Only):** Files matching `zone_a` in `.prova/zones.json` are strictly protected from modification.
- **Immutable Paths:** `.prova/`, `.claude/settings.json`, and `.agents/hooks.json` cannot be edited or deleted by AI agents.
- **Forbidden Commands:** Destructive SQL (`DROP`/`TRUNCATE`), `rm -rf`, `Remove-Item -Recurse -Force`, `git push --force`, `git reset --hard`, `git commit --no-verify`, and `prova unlock` are blocked.
- **Dual Circuit Breaker:** Reaching `max_violations` or `max_test_failures` locks all tool executions (`ESCALATED`) until the human owner runs `prova unlock --reason "..."` manually outside the IDE.
- **Proof Pipeline:** Run `prova status --0token`, `prova seal`, `prova verify`, `prova audit`, `prova mutate`, `prova drift`, `prova eval`, and `prova export`.
"""


def _python_exe_posix() -> str:
    return Path(sys.executable).resolve().as_posix()


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def cmd_init(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else Path.cwd().resolve()
    prova_dir = repo_root / PROVA_DIR_NAME
    zones_path = prova_dir / ZONES_FILENAME
    state_path = prova_dir / STATE_FILENAME
    audit_path = prova_dir / AUDIT_FILENAME

    if zones_path.exists() and not args.force:
        print(
            f"PROVA is already initialized in {repo_root}. Use --force to overwrite configuration.",
            file=sys.stderr,
        )
        return 1

    zone_a = list(args.zone_a) if args.zone_a else list(DEFAULT_ZONE_A)
    operating_mode = args.mode
    risk_level = args.risk
    governance_profile = map_risk_to_profile(risk_level)
    python_exe = _python_exe_posix()

    zones_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "operating_mode": operating_mode,
        "risk_level": risk_level,
        "governance_profile": governance_profile,
        "zone_a": zone_a,
        "zone_b": [],
        "zone_c": ["src"],
        "max_violations": DEFAULT_MAX_VIOLATIONS,
        "max_test_failures": DEFAULT_MAX_TEST_FAILURES,
        "antigravity_pass_decision": "allow",
        "extra_forbidden_shell_patterns": [],
    }
    state_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "locked": False,
        "violation_count": 0,
        "max_violations": DEFAULT_MAX_VIOLATIONS,
        "test_failure_count": 0,
        "max_test_failures": DEFAULT_MAX_TEST_FAILURES,
        "fsm_state": "INIT",
        "fsm_history": [],
        "last_violation_at": None,
        "last_violation_reason": None,
        "last_test_failure_at": None,
        "unlocked_at": None,
        "unlock_reason": None,
    }

    claude_settings: dict[str, Any] = {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f'"{python_exe}" -m prova guard --client claude',
                        }
                    ],
                }
            ]
        }
    }

    antigravity_hooks: dict[str, Any] = {
        "prova-guard": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f'"{python_exe}" -m prova guard --client antigravity',
                            "timeout": 10,
                        }
                    ],
                }
            ]
        }
    }

    prova_dir.mkdir(parents=True, exist_ok=True)
    (prova_dir / EVIDENCE_DIR_NAME / BUNDLES_DIR_NAME).mkdir(parents=True, exist_ok=True)
    (repo_root / DB_DRILLS_REL_DIR).mkdir(parents=True, exist_ok=True)
    (repo_root / AUDITS_REL_DIR).mkdir(parents=True, exist_ok=True)
    (repo_root / MUTATIONS_REL_DIR).mkdir(parents=True, exist_ok=True)
    (prova_dir / STATE_DIR_NAME).mkdir(parents=True, exist_ok=True)
    (prova_dir / "ssot").mkdir(parents=True, exist_ok=True)
    (prova_dir / "plans").mkdir(parents=True, exist_ok=True)

    _write_json(zones_path, zones_payload)
    _write_json(state_path, state_payload)
    if not audit_path.exists() or args.force:
        audit_path.write_text("", encoding="utf-8")

    const_file = write_default_constitution(repo_root, force=args.force)
    schema_files = write_core_schemas(repo_root, force=args.force)
    pack_files = write_default_stack_packs(repo_root, force=args.force)

    _write_json(repo_root / ".claude" / "settings.json", claude_settings)
    _write_json(repo_root / ".agents" / "hooks.json", antigravity_hooks)
    _write_text(repo_root / ".agents" / "rules" / "prova.md", _PROVA_RULE_MD)
    _write_text(repo_root / "CLAUDE.md", _CLAUDE_MD)

    print(f"PROVA v{__version__} initialized in {repo_root}")
    print(f"  Mode / Risk    : {operating_mode} / {risk_level} ({governance_profile})")
    print(f"  Python runtime : {python_exe}")
    print(f"  Zone A         : {', '.join(zone_a) if zone_a else '(none)'}")
    print(f"  Immutable      : {', '.join(IMMUTABLE_PATHS)}")
    print("  Created files  :")
    created_items: list[str] = [
        ".prova/zones.json",
        ".prova/state.json",
        ".prova/audit_trail.jsonl",
        *([const_file] if const_file else []),
        *schema_files,
        ".prova/ssot/",
        ".prova/plans/",
        ".prova/evidence/bundles/",
        ".prova/evidence/audits/",
        ".prova/evidence/mutations/",
        ".prova/evidence/db_drills/",
        ".prova/state/",
        *pack_files,
        ".claude/settings.json",
        ".agents/hooks.json",
        ".agents/rules/prova.md",
        "CLAUDE.md",
    ]
    for rel in created_items:
        print(f"    - {rel}")
    return 0


def cmd_guard(args: argparse.Namespace) -> int:
    raw_stdin = sys.stdin.read()
    debug_stdin = os.environ.get("PROVA_DEBUG_STDIN") == "1"
    repo_root = Path(args.repo).resolve() if args.repo else None
    _, response_payload = evaluate_guard(
        raw_stdin=raw_stdin,
        client=args.client,
        repo_root=repo_root,
        debug_stdin=debug_stdin,
    )
    sys.stdout.write(json.dumps(response_payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    if args.zero_token:
        try:
            zt = compute_zero_token_status(repo_root)
        except EvidenceError as exc:
            print(f"PROVA FAIL-CLOSED 0-TOKEN STATUS ERROR: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(zt, indent=2, ensure_ascii=False))
            return 0

        counts = zt["counts"]
        print(
            f"PROVA 0-Token Status | PASS={counts['PASS']} STALE={counts['STALE']} "
            f"UNTRACKED={counts['UNTRACKED']} DELETED={counts['DELETED']}"
        )
        if zt["evidence_bundle_sha256"]:
            print(f"  Sealed bundle : {zt['evidence_bundle_sha256']} ({zt['sealed_at_utc']})")
        else:
            print("  Sealed bundle : (none — run `prova seal` first)")
        for bucket in ("STALE", "UNTRACKED", "DELETED", "PASS"):
            items = zt["files"][bucket]
            if items:
                print(f"  [{bucket}] ({len(items)}):")
                for rel in items:
                    print(f"    - {rel}")
        return 0

    try:
        zones = load_zones(repo_root)
        state = load_state(repo_root)
    except ProvaConfigError as exc:
        print(f"PROVA FAIL-CLOSED STATUS ERROR: {exc}", file=sys.stderr)
        return 1

    audit_path = repo_root / PROVA_DIR_NAME / AUDIT_FILENAME
    audit_count = 0
    if audit_path.is_file():
        with audit_path.open("r", encoding="utf-8") as fh:
            audit_count = sum(1 for line in fh if line.strip())

    status_obj = {
        "prova_version": __version__,
        "schema_version": zones["schema_version"],
        "repo_root": str(repo_root),
        "fsm_state": state.get("fsm_state", "INIT"),
        "locked": state["locked"],
        "violation_count": state["violation_count"],
        "max_violations": zones["max_violations"],
        "test_failure_count": int(state.get("test_failure_count", 0)),
        "max_test_failures": zones["max_test_failures"],
        "zone_a": zones["zone_a"],
        "immutable_paths": list(IMMUTABLE_PATHS),
        "antigravity_pass_decision": zones["antigravity_pass_decision"],
        "audit_entries": audit_count,
        "last_violation_at": state.get("last_violation_at"),
        "last_violation_reason": state.get("last_violation_reason"),
        "unlocked_at": state.get("unlocked_at"),
        "unlock_reason": state.get("unlock_reason"),
    }

    if args.json:
        print(json.dumps(status_obj, indent=2, ensure_ascii=False))
        return 0

    lock_label = "LOCKED (Circuit Breaker tripped)" if status_obj["locked"] else "ACTIVE (Unlocked)"
    print(f"PROVA v{__version__} Status")
    print(f"  Repo root       : {status_obj['repo_root']}")
    print(f"  FSM State       : {status_obj['fsm_state']}")
    print(f"  Circuit Breaker : {lock_label}")
    print(
        f"  Violations      : hooks={status_obj['violation_count']}/{status_obj['max_violations']}, "
        f"test_failures={status_obj['test_failure_count']}/{status_obj['max_test_failures']}"
    )
    print(f"  Zone A          : {', '.join(status_obj['zone_a']) if status_obj['zone_a'] else '(none)'}")
    print(f"  Immutable paths : {', '.join(status_obj['immutable_paths'])}")
    print(f"  Audit entries   : {status_obj['audit_entries']}")
    if status_obj["last_violation_at"]:
        print(f"  Last violation  : {status_obj['last_violation_at']} — {status_obj['last_violation_reason']}")
    if status_obj["unlocked_at"]:
        print(f"  Last unlock     : {status_obj['unlocked_at']} — {status_obj['unlock_reason']}")
    return 0


def cmd_unlock(args: argparse.Namespace) -> int:
    reason = (args.reason or "").strip()
    if not reason:
        print("Error: --reason must be a non-empty explanation.", file=sys.stderr)
        return 1

    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    try:
        zones = load_zones(repo_root)
        state = load_state(repo_root)
    except ProvaConfigError as exc:
        print(f"PROVA FAIL-CLOSED UNLOCK ERROR: {exc}", file=sys.stderr)
        return 1

    prev_violations = state["violation_count"]
    prev_test_failures = int(state.get("test_failure_count", 0))
    prev_locked = state["locked"]
    now_iso = utc_now_iso()

    state["schema_version"] = SCHEMA_VERSION
    state["locked"] = False
    state["violation_count"] = 0
    state["max_violations"] = zones["max_violations"]
    state["test_failure_count"] = 0
    state["max_test_failures"] = zones["max_test_failures"]
    state["unlocked_at"] = now_iso
    state["unlock_reason"] = reason
    save_state(repo_root, state)

    append_audit_event(
        repo_root,
        {
            "event": "unlock",
            "decision": "UNLOCK",
            "client": "human_cli",
            "tool": "prova unlock",
            "category": "human_override",
            "target": "",
            "rule": "circuit_breaker",
            "reason": reason,
            "previous_locked": prev_locked,
            "previous_violation_count": prev_violations,
            "previous_test_failure_count": prev_test_failures,
            "violation_count": 0,
            "test_failure_count": 0,
            "max_violations": zones["max_violations"],
            "locked": False,
        },
    )

    print(
        f"PROVA unlocked at {now_iso} (previous hook violations: {prev_violations}, "
        f"previous test failures: {prev_test_failures}, previously locked: {prev_locked})."
    )
    print(f"  Reason: {reason}")
    return 0


def cmd_seal(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    t0 = time.perf_counter()
    try:
        outcome = run_seal(
            project_root=repo_root,
            pack_name=args.pack,
            live_cmd_override=args.cmd,
        )
    except EvidenceError as exc:
        print(f"PROVA SEAL ERROR: {exc}", file=sys.stderr)
        return 1
    duration_ms = int(round((time.perf_counter() - t0) * 1000))

    bundle = outcome["bundle"]
    verdict = bundle["verdict"]
    record_telemetry(
        project_root=repo_root,
        event_type="seal",
        status=verdict,
        duration_ms=duration_ms,
        detail=f"pack={bundle['pack']} run_id={bundle['run_id']}",
    )

    if args.json:
        print(
            json.dumps(
                {
                    "verdict": verdict,
                    "run_id": bundle["run_id"],
                    "bundle_file": outcome["bundle_filename"],
                    "bundle_sha256": bundle["bundle_sha256"],
                    "prev_bundle_sha256": bundle["prev_bundle_sha256"],
                    "sha_index_updated": outcome["sha_index_updated"],
                    "t1_passed": bundle["t1_result"]["passed"],
                    "t2_passed": bundle["t2_result"]["passed"],
                    "t3_live_passed": bundle["t3_live_result"]["passed"],
                    "test_failure_count": outcome["test_failure_count"],
                    "max_test_failures": outcome["max_test_failures"],
                    "breaker_tripped": outcome["breaker_tripped"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if verdict == "PASS" else 1

    print(f"PROVA Seal Verdict: {verdict}")
    print(f"  Pack          : {bundle['pack']}")
    print(f"  Run ID        : {bundle['run_id']}")
    print(f"  Bundle file   : .prova/evidence/bundles/{outcome['bundle_filename']}")
    print(f"  Bundle SHA256 : {bundle['bundle_sha256']}")
    print(f"  Prev SHA256   : {bundle['prev_bundle_sha256']}")
    print(
        f"  Git snapshot  : {bundle['git_snapshot']['status']} "
        f"(commit={bundle['git_snapshot']['git_commit_sha'][:12]}, "
        f"tree={bundle['git_snapshot']['git_tree_sha'][:12]})"
    )
    print(f"  T1 (SSOT/Doc) : {'PASS' if bundle['t1_result']['passed'] else 'FAIL'}")
    t2_fake = bundle["t2_result"]["fake_data_scan"]
    print(
        f"  T2 (Build/FD) : {'PASS' if bundle['t2_result']['passed'] else 'FAIL'} "
        f"(fake_data_findings={len(t2_fake['findings'])})"
    )
    for finding in t2_fake["findings"]:
        print(f"    ! {finding['file']}:{finding['line']} [{finding['rule']}] {finding['snippet']}")
    t3 = bundle["t3_live_result"]
    print(
        f"  T3-LIVE       : {'PASS' if t3['passed'] else 'FAIL'} "
        f"(exit_code={t3['exit_code']}, duration_ms={t3['duration_ms']})"
    )
    print(f"  SHA Index     : {'UPDATED (PASS)' if outcome['sha_index_updated'] else 'NOT UPDATED'}")
    if outcome["breaker_tripped"]:
        print(
            f"  ! DUAL CIRCUIT BREAKER TRIPPED ({outcome['test_failure_count']}/"
            f"{outcome['max_test_failures']} consecutive failures) — session LOCKED (ESCALATED)."
        )
    return 0 if verdict == "PASS" else 1


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    chain = verify_evidence_chain(repo_root)
    try:
        zt = compute_zero_token_status(repo_root)
    except EvidenceError as exc:
        if args.json:
            print(json.dumps({"valid": False, "status": "TAMPERED", "error": str(exc)}, indent=2))
        else:
            print(f"PROVA VERIFY FAILED: {exc}", file=sys.stderr)
        return 1

    counts = zt["counts"]
    reasons: list[str] = []

    if not chain["valid"]:
        reasons.extend(chain["errors"])
    elif chain["latest_verdict"] != "PASS":
        reasons.append(
            f"Latest evidence bundle verdict is '{chain['latest_verdict']}' (must be 'PASS')."
        )

    if not zt["index_exists"]:
        reasons.append("Missing .prova/state/sha_index.json (no passing seal recorded).")
    elif chain["valid"] and zt["evidence_bundle_sha256"] != chain["latest_bundle_sha256"]:
        reasons.append(
            "sha_index.json does not reference the latest sealed bundle "
            f"(index={zt['evidence_bundle_sha256']}, latest={chain['latest_bundle_sha256']})."
        )

    if counts["STALE"] > 0:
        reasons.append(f"STALE files detected ({counts['STALE']}): {', '.join(zt['files']['STALE'])}")
    if counts["UNTRACKED"] > 0:
        reasons.append(
            f"UNTRACKED files detected ({counts['UNTRACKED']}): {', '.join(zt['files']['UNTRACKED'])}"
        )
    if counts["DELETED"] > 0:
        reasons.append(
            f"DELETED files detected ({counts['DELETED']}): {', '.join(zt['files']['DELETED'])}"
        )

    verified = len(reasons) == 0
    if verified:
        overall_status = "VERIFIED"
    elif chain["status"] == "TAMPERED":
        overall_status = "TAMPERED"
    elif counts["STALE"] > 0 or counts["UNTRACKED"] > 0 or counts["DELETED"] > 0:
        overall_status = "STALE"
    else:
        overall_status = chain["status"] if not chain["valid"] else "FAILED"

    report = {
        "verified": verified,
        "status": overall_status,
        "chain": chain,
        "zero_token": {
            "index_exists": zt["index_exists"],
            "counts": counts,
            "stale": zt["files"]["STALE"],
            "untracked": zt["files"]["UNTRACKED"],
            "deleted": zt["files"]["DELETED"],
        },
        "reasons": reasons,
    }

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if verified else 1

    print(f"PROVA Verify: {overall_status}")
    print(f"  Evidence chain : {chain['status']} ({chain['bundle_count']} bundle(s))")
    if chain["latest_bundle_sha256"]:
        print(f"  Latest SHA256  : {chain['latest_bundle_sha256']} (verdict={chain['latest_verdict']})")
    print(
        f"  0-Token index  : PASS={counts['PASS']} STALE={counts['STALE']} "
        f"UNTRACKED={counts['UNTRACKED']} DELETED={counts['DELETED']}"
    )
    for reason in reasons:
        print(f"  ! {reason}")
    return 0 if verified else 1


def cmd_lock_constitution(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    try:
        result = lock_constitution(repo_root, ssh_key_path=args.ssh_key)
    except ConstitutionError as exc:
        print(f"PROVA LOCK-CONSTITUTION ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    print("PROVA Constitution Locked")
    print(f"  Manifest       : {result['manifest_path']}")
    print(f"  Manifest SHA256: {result['manifest_sha256']}")
    print(f"  Locked files   : {len(result['locked_files'])}")
    print(f"  SSH Signed     : {'YES' if result['signed'] else 'NO (SHA-256 only)'}")
    if result["signature_path"]:
        print(f"  Signature      : {result['signature_path']}")
        print(f"  Allowed signers: {result['allowed_signers_path']}")
    return 0


def cmd_verify_constitution(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    result = verify_constitution(repo_root)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["valid"] else 1

    print(f"PROVA Constitution Verify: {result['status']}")
    print(f"  Locked     : {result['locked']}")
    print(f"  SSH Signed : {result['signed']}")
    if result.get("manifest_sha256"):
        print(f"  Manifest   : {result['manifest_sha256']}")
    for err in result.get("errors", []):
        print(f"  ! {err}")
    return 0 if result["valid"] else 1


def cmd_fsm(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    if args.fsm_command == "status":
        try:
            info = get_fsm_status(repo_root)
        except FSMTransitionError as exc:
            print(f"PROVA FSM STATUS ERROR: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(info, indent=2, ensure_ascii=False))
            return 0

        print(f"PROVA FSM State: {info['fsm_state']}")
        print(f"  Locked             : {info['locked']}")
        print(
            f"  Dual Breaker       : hooks={info['violation_count']}/{info['max_violations']}, "
            f"test_failures={info['test_failure_count']}/{info['max_test_failures']}"
        )
        print(f"  Allowed transitions: {', '.join(info['allowed_transitions'])}")
        return 0

    if args.fsm_command == "transition":
        try:
            outcome = transition_fsm(repo_root, target_state=args.target_state, reason=args.reason or "")
        except FSMTransitionError as exc:
            if args.json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2, ensure_ascii=False))
            else:
                print(f"PROVA FSM TRANSITION BLOCKED: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps({"ok": True, **outcome}, indent=2, ensure_ascii=False))
            return 0

        print(f"PROVA FSM Transition: {outcome['from']} -> {outcome['to']} ({outcome['timestamp']})")
        return 0

    return 1


def cmd_db_drill(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else (find_repo_root() or Path.cwd().resolve())
    t0 = time.perf_counter()
    try:
        outcome = run_db_drill(
            project_root=repo_root,
            db_path=args.db,
            up_sql_path=args.up,
            down_sql_path=args.down,
            dirty_check_sql_path=args.dirty_check,
            live_test_cmd=args.live_test,
        )
    except DBDrillError as exc:
        print(f"PROVA DB-DRILL ERROR: {exc}", file=sys.stderr)
        return 1
    duration_ms = int(round((time.perf_counter() - t0) * 1000))

    report = outcome["report"]
    if (repo_root / PROVA_DIR_NAME).is_dir():
        record_telemetry(
            project_root=repo_root,
            event_type="db_drill",
            status=report["verdict"],
            duration_ms=duration_ms,
            detail=report["status"],
        )

    if args.json:
        print(
            json.dumps(
                {
                    "status": report["status"],
                    "verdict": report["verdict"],
                    "report_file": outcome["report_filename"],
                    "report_sha256": report["report_sha256"],
                    "steps": report["steps"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if report["verdict"] == "PASS" else 1

    print(f"PROVA 8-Step DB Drill: {report['status']} (verdict={report['verdict']})")
    print(f"  Report file   : .prova/evidence/db_drills/{outcome['report_filename']}")
    print(f"  Report SHA256 : {report['report_sha256']}")
    for step in report["steps"]:
        mark = "PASS" if step.get("passed") else (step.get("status") or "FAIL")
        print(f"  Step {step['step']} ({step['name']}): {mark}")
    return 0 if report["verdict"] == "PASS" else 1


def cmd_egress_probe(args: argparse.Namespace) -> int:
    result = run_egress_probe(timeout_sec=args.timeout)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"PROVA Active Egress Probe: {result['status']}")
        for probe in result["probes"]:
            state_lbl = "BLOCKED" if probe["blocked"] else "OPEN"
            print(f"  - {probe['probe']}: {state_lbl} ({probe['detail']})")

    if args.require_blocked and not result["egress_blocked"]:
        return 1
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    if args.audit_command == "prepare":
        try:
            outcome = prepare_blind_packet(repo_root, out_path=args.out)
        except BlindAuditError as exc:
            print(f"PROVA AUDIT PREPARE ERROR: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(
                json.dumps(
                    {
                        "packet_path": outcome["packet_path"],
                        "diff_sha256": outcome["diff_sha256"],
                        "changed_files": outcome["changed_files"],
                        "isolation_policy": outcome["packet"]["isolation_policy"],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        print("PROVA Blind Audit Packet Prepared")
        print(f"  Packet path   : {outcome['packet_path']}")
        print(f"  Isolation     : {outcome['packet']['isolation_policy']}")
        print(f"  Diff SHA256   : {outcome['diff_sha256']}")
        print(f"  Changed files : {', '.join(outcome['changed_files']) if outcome['changed_files'] else '(none)'}")
        return 0

    if args.audit_command == "submit":
        t0 = time.perf_counter()
        try:
            outcome = submit_audit_report(repo_root, report_path=args.report)
        except BlindAuditError as exc:
            print(f"PROVA AUDIT SUBMIT ERROR: {exc}", file=sys.stderr)
            return 1
        duration_ms = int(round((time.perf_counter() - t0) * 1000))

        record_telemetry(
            project_root=repo_root,
            event_type="blind_audit",
            status="PASS" if outcome["accepted"] else "BLOCKED",
            duration_ms=duration_ms,
            detail=outcome["status"],
        )

        if args.json:
            print(json.dumps(outcome, indent=2, ensure_ascii=False))
            return 0 if outcome["accepted"] else 1

        print(f"PROVA Blind Audit Submit: {outcome['status']}")
        if outcome["accepted"]:
            print(f"  Sealed file   : .prova/evidence/audits/{outcome['sealed_filename']}")
            print(f"  Audit SHA256  : {outcome['audit_sha256']}")
        for err in outcome.get("errors", []):
            print(f"  ! {err}")
        return 0 if outcome["accepted"] else 1

    return 1


def cmd_mutate(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    target_files = [item.strip() for item in args.files.split(",") if item.strip()]
    try:
        outcome = run_diff_mutation(
            project_root=repo_root,
            target_files=target_files,
            test_cmd=args.cmd,
            min_score=args.min_score,
        )
    except MutationError as exc:
        print(f"PROVA MUTATE ERROR: {exc}", file=sys.stderr)
        return 1

    rep = outcome["report"]
    record_telemetry(
        project_root=repo_root,
        event_type="mutation",
        status=rep["verdict"],
        duration_ms=rep["duration_ms"],
        detail=f"score={rep['mutation_score']}% ({rep['killed']}/{rep['total']})",
    )

    if args.json:
        print(
            json.dumps(
                {
                    "verdict": rep["verdict"],
                    "passed": outcome["passed"],
                    "total": rep["total"],
                    "killed": rep["killed"],
                    "survived": rep["survived"],
                    "mutation_score": rep["mutation_score"],
                    "min_score": rep["min_score"],
                    "report_file": outcome["report_filename"],
                    "mutation_sha256": rep["mutation_sha256"],
                    "mutants": rep["mutants"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if outcome["passed"] else 1

    print(f"PROVA Diff-Scoped AST Mutation: {rep['verdict']}")
    print(f"  Score       : {rep['mutation_score']}% (required >= {rep['min_score']}%)")
    print(f"  Mutants     : total={rep['total']} killed={rep['killed']} survived={rep['survived']}")
    print(f"  Report file : .prova/evidence/mutations/{outcome['report_filename']}")
    for m in rep["mutants"]:
        if m["status"] == "SURVIVED":
            print(f"  ! SURVIVED {m['id']} {m['file']}:{m['line']} ({m['original']} -> {m['mutated']})")
    return 0 if outcome["passed"] else 1


def cmd_drift(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    try:
        result = check_drift(repo_root)
    except ModeError as exc:
        print(f"PROVA DRIFT ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["passed"] else 1

    print(f"PROVA Drift Check: {result['status']}")
    print(f"  Changed files : {len(result['changed_files'])}")
    for item in result["zone_drift"]:
        print(f"  ! ZONE_DRIFT  : {item['file']} (rule: {item['rule']})")
    for rel in result["scope_drift"]:
        print(f"  ! SCOPE_DRIFT : {rel} (outside current_plan.json file_ownership)")
    return 0 if result["passed"] else 1


def cmd_telemetry(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    if repo_root is None:
        print("PROVA is not initialized in this directory (or any parent).", file=sys.stderr)
        return 1

    if args.telemetry_command == "report":
        report = generate_telemetry_report(repo_root)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0

        m = report["metrics"]
        print("PROVA Telemetry ROI Report (6 Core Metrics)")
        print(f"  Events analyzed     : telemetry={report['telemetry_events']}, audit={report['audit_events']}")
        c = m["1_cost_and_tokens_per_pass_task"]
        print(
            f"  1. Cost/Tokens/PASS : pass_tasks={c['pass_tasks']}, "
            f"avg_tokens={c['avg_tokens_per_pass']}, avg_cost=${c['avg_cost_usd_per_pass']}, "
            f"avg_ms={c['avg_duration_ms_per_pass']}"
        )
        print(f"  2. Gate Latency     : {json.dumps(m['2_gate_latency_ms'])}")
        f = m["3_failure_and_retry_rate"]
        print(f"  3. Failure Rate     : {f['failed_runs']}/{f['total_runs']} ({f['failure_rate_pct']}%)")
        h = m["4_human_rework_rate"]
        print(f"  4. Human Rework     : {h['human_edited_count']} ({h['human_rework_rate_pct']}%)")
        e = m["5_escalation_rate"]
        print(f"  5. Escalation Rate  : {e['escalation_count']} ({e['escalation_rate_pct']}%)")
        print(f"  6. Hook Violations  : {m['6_hook_violations']['hook_violation_count']}")
        return 0

    return 1


def cmd_eval(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else find_repo_root()
    result = run_golden_eval(project_root=repo_root)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["all_passed"] else 1

    print(f"PROVA Golden Eval Suite: {result['passed']}/{result['total']} PASS")
    for case in result["cases"]:
        mark = "PASS" if case["passed"] else "FAIL"
        print(f"  [{mark}] {case['id']} {case['name']} — {case['detail']}")
    return 0 if result["all_passed"] else 1


def cmd_export(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else (find_repo_root() or Path.cwd().resolve())
    t0 = time.perf_counter()
    try:
        result = export_handover(
            project_root=repo_root,
            out_dir=args.out,
            verify_cmd=args.verify_cmd,
        )
    except ExportGateError as exc:
        print(f"PROVA EXPORT ERROR: {exc}", file=sys.stderr)
        return 1
    duration_ms = int(round((time.perf_counter() - t0) * 1000))

    if (repo_root / PROVA_DIR_NAME).is_dir():
        record_telemetry(
            project_root=repo_root,
            event_type="export",
            status="PASS" if result["passed"] else "FAIL",
            duration_ms=duration_ms,
            detail=f"files={result['exported_file_count']}",
        )

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["passed"] else 1

    print(f"PROVA Export Gate: {'PASS' if result['passed'] else 'FAIL'}")
    print(f"  Destination    : {result['out_dir']}")
    print(f"  Exported files : {result['exported_file_count']}")
    print(f"  Vendor-Free    : {'VERIFIED' if result['vendor_free_verified'] else 'LEAKED'}")
    print(f"  Export SHA256  : {result['export_sha256']}")
    if result["verification"] is not None:
        v = result["verification"]
        print(f"  Standalone Test: {'PASS' if v['passed'] else 'FAIL'} (exit_code={v['exit_code']}, {v['duration_ms']}ms)")
    return 0 if result["passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prova",
        description="PROVA v1.0.0 — Proof-First Deterministic Governance Harness",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_init = subparsers.add_parser(
        "init",
        help="Initialize .prova/ config, 5 Schemas, Constitution, 7 Stack Packs & PreToolUse hooks",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing configuration files")
    p_init.add_argument("--zone-a", action="append", dest="zone_a", help="Add a protected Zone A path or glob")
    p_init.add_argument("--mode", default="greenfield", choices=OPERATING_MODES, help="Project operating mode")
    p_init.add_argument("--risk", default="MEDIUM", choices=RISK_LEVELS, help="Project risk level (LOW->LITE, MEDIUM/HIGH->FULL)")
    p_init.add_argument("--repo", default=None, help="Target repository directory")
    p_init.set_defaults(func=cmd_init)

    p_guard = subparsers.add_parser("guard", help="Evaluate a PreToolUse JSON payload from stdin")
    p_guard.add_argument("--client", required=True, choices=("claude", "antigravity"))
    p_guard.add_argument("--repo", default=None)
    p_guard.set_defaults(func=cmd_guard)

    p_status = subparsers.add_parser("status", help="Display governance status or 0-Token SHA handover (--0token)")
    p_status.add_argument("--0token", action="store_true", dest="zero_token")
    p_status.add_argument("--json", action="store_true")
    p_status.add_argument("--repo", default=None)
    p_status.set_defaults(func=cmd_status)

    p_unlock = subparsers.add_parser("unlock", help="Manually reset Dual Circuit Breaker lock (human owner only)")
    p_unlock.add_argument("--reason", required=True)
    p_unlock.add_argument("--repo", default=None)
    p_unlock.set_defaults(func=cmd_unlock)

    p_seal = subparsers.add_parser("seal", help="Run T1 -> T2 -> T3-LIVE checks and seal SHA-256 evidence bundle")
    p_seal.add_argument("--pack", default="python")
    p_seal.add_argument("--cmd", default=None)
    p_seal.add_argument("--json", action="store_true")
    p_seal.add_argument("--repo", default=None)
    p_seal.set_defaults(func=cmd_seal)

    p_verify = subparsers.add_parser("verify", help="Verify SHA-256 evidence chain integrity and detect STALE files")
    p_verify.add_argument("--json", action="store_true")
    p_verify.add_argument("--repo", default=None)
    p_verify.set_defaults(func=cmd_verify)

    p_lock_const = subparsers.add_parser("lock-constitution", help="Lock Constitution, 5 Schemas & Hooks with SHA-256 + optional SSH signature")
    p_lock_const.add_argument("--ssh-key", default=None)
    p_lock_const.add_argument("--json", action="store_true")
    p_lock_const.add_argument("--repo", default=None)
    p_lock_const.set_defaults(func=cmd_lock_constitution)

    p_verify_const = subparsers.add_parser("verify-constitution", help="Verify SHA-256 manifest and OpenSSH signature")
    p_verify_const.add_argument("--json", action="store_true")
    p_verify_const.add_argument("--repo", default=None)
    p_verify_const.set_defaults(func=cmd_verify_constitution)

    p_fsm = subparsers.add_parser("fsm", help="Inspect or transition the Deterministic Governance FSM")
    fsm_sub = p_fsm.add_subparsers(dest="fsm_command", required=True)
    p_fsm_status = fsm_sub.add_parser("status", help="Show current FSM state and Dual Circuit Breaker status")
    p_fsm_status.add_argument("--json", action="store_true")
    p_fsm_status.add_argument("--repo", default=None)
    p_fsm_status.set_defaults(func=cmd_fsm)

    p_fsm_trans = fsm_sub.add_parser("transition", help="Transition FSM to target state through hard gates")
    p_fsm_trans.add_argument("target_state")
    p_fsm_trans.add_argument("--reason", default="")
    p_fsm_trans.add_argument("--json", action="store_true")
    p_fsm_trans.add_argument("--repo", default=None)
    p_fsm_trans.set_defaults(func=cmd_fsm)

    p_drill = subparsers.add_parser("db-drill", help="Run the 8-step isolated Database migration & rollback drill")
    p_drill.add_argument("--db", required=True)
    p_drill.add_argument("--up", required=True)
    p_drill.add_argument("--down", required=True)
    p_drill.add_argument("--dirty-check", default=None)
    p_drill.add_argument("--live-test", default=None)
    p_drill.add_argument("--json", action="store_true")
    p_drill.add_argument("--repo", default=None)
    p_drill.set_defaults(func=cmd_db_drill)

    p_egress = subparsers.add_parser("egress-probe", help="Run Active Egress Probe (DNS + external TCP)")
    p_egress.add_argument("--timeout", type=float, default=1.5)
    p_egress.add_argument("--require-blocked", action="store_true")
    p_egress.add_argument("--json", action="store_true")
    p_egress.set_defaults(func=cmd_egress_probe)

    p_audit = subparsers.add_parser("audit", help="Blind Adversarial Audit protocol (prepare packet / submit report)")
    audit_sub = p_audit.add_subparsers(dest="audit_command", required=True)
    p_audit_prep = audit_sub.add_parser("prepare", help="Generate clean blind_packet.json with zero Builder chat")
    p_audit_prep.add_argument("--out", default=None)
    p_audit_prep.add_argument("--json", action="store_true")
    p_audit_prep.add_argument("--repo", default=None)
    p_audit_prep.set_defaults(func=cmd_audit)

    p_audit_sub = audit_sub.add_parser("submit", help="Validate and seal a Blind Critic audit_report.json")
    p_audit_sub.add_argument("report", help="Path to audit_report JSON file")
    p_audit_sub.add_argument("--json", action="store_true")
    p_audit_sub.add_argument("--repo", default=None)
    p_audit_sub.set_defaults(func=cmd_audit)

    p_mutate = subparsers.add_parser("mutate", help="Run Diff-Scoped AST Mutation Testing in an isolated temp copy")
    p_mutate.add_argument("--files", required=True, help="Comma-separated list of target Python source files")
    p_mutate.add_argument("--cmd", required=True, help="Live test command executed against each mutant")
    p_mutate.add_argument("--min-score", type=float, default=85.0, help="Minimum kill score percentage (default: 85)")
    p_mutate.add_argument("--json", action="store_true")
    p_mutate.add_argument("--repo", default=None)
    p_mutate.set_defaults(func=cmd_mutate)

    p_drift = subparsers.add_parser("drift", help="Check for SCOPE_DRIFT (outside file_ownership) and ZONE_DRIFT")
    p_drift.add_argument("--json", action="store_true")
    p_drift.add_argument("--repo", default=None)
    p_drift.set_defaults(func=cmd_drift)

    p_tele = subparsers.add_parser("telemetry", help="Inspect PROVA 6-metric ROI Telemetry")
    tele_sub = p_tele.add_subparsers(dest="telemetry_command", required=True)
    p_tele_rep = tele_sub.add_parser("report", help="Generate aggregated 6-metric ROI telemetry report")
    p_tele_rep.add_argument("--json", action="store_true")
    p_tele_rep.add_argument("--repo", default=None)
    p_tele_rep.set_defaults(func=cmd_telemetry)

    p_eval = subparsers.add_parser("eval", help="Run the 6-trap deterministic Golden Eval Suite")
    p_eval.add_argument("--json", action="store_true")
    p_eval.add_argument("--repo", default=None)
    p_eval.set_defaults(func=cmd_eval)

    p_export = subparsers.add_parser("export", help="Export a clean Vendor-Free deliverable and optionally verify standalone tests")
    p_export.add_argument("--out", required=True, help="Destination directory for clean handover package")
    p_export.add_argument("--verify-cmd", default=None, help="Optional standalone test command run inside exported dir")
    p_export.add_argument("--json", action="store_true")
    p_export.add_argument("--repo", default=None)
    p_export.set_defaults(func=cmd_export)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
