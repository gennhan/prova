"""Deterministic Finite State Machine (FSM) and Dual Circuit Breaker gates (PROVA v0.3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from prova.audit import has_valid_blind_audit
from prova.evidence import compute_zero_token_status, verify_evidence_chain
from prova.guard import (
    PROVA_DIR_NAME,
    ProvaConfigError,
    append_audit_event,
    load_state,
    load_zones,
    save_state,
    utc_now_iso,
)
from prova.mutation import has_valid_mutation_pass
from prova.schemas import SchemaValidationError, load_schema, validate_json_schema

LINEAR_STATES: tuple[str, ...] = (
    "INIT",
    "CHARTER_LOCKED",
    "SPEC_LOCKED",
    "PLAN_LOCKED",
    "BUILDING",
    "VERIFIED_LIVE",
    "BLIND_AUDITED",
    "MUTATION_PASSED",
    "MERGED",
)
EXCEPTION_STATES: tuple[str, ...] = ("QUARANTINE", "ESCALATED")
ALL_STATES: tuple[str, ...] = (*LINEAR_STATES, *EXCEPTION_STATES)

DEFAULT_MAX_TEST_FAILURES = 3


class FSMTransitionError(Exception):
    """Raised when an FSM transition violates state rules or hard gate checks."""


def _load_json_artifact(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise FSMTransitionError(f"Missing required artifact {label}: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise FSMTransitionError(f"Corrupted JSON in {label}: {exc}") from exc
    if not isinstance(data, dict):
        raise FSMTransitionError(f"Invalid {label}: top-level JSON must be an object.")
    return data


def _check_charter_gate(project_root: Path) -> None:
    charter_path = project_root / PROVA_DIR_NAME / "ssot" / "charter.json"
    charter = _load_json_artifact(charter_path, ".prova/ssot/charter.json")
    try:
        schema = load_schema(project_root, "charter.schema.json")
    except SchemaValidationError as exc:
        raise FSMTransitionError(str(exc)) from exc

    errors = validate_json_schema(charter, schema)
    if errors:
        raise FSMTransitionError(
            "charter.json failed charter.schema.json validation: " + "; ".join(errors)
        )

    checklist = charter.get("preflight_checklist", [])
    if len(checklist) < 10:
        raise FSMTransitionError(
            f"Pre-Flight checklist requires at least 10 criteria, found {len(checklist)}."
        )
    failed_items = [
        f"#{item.get('id')} ({item.get('criterion', '')})"
        for item in checklist
        if not item.get("passed")
    ]
    if failed_items:
        raise FSMTransitionError(
            "Pre-Flight checklist incomplete (requires 10/10 passed). Unmet criteria: "
            + ", ".join(failed_items)
        )


def _check_spec_gate(project_root: Path) -> None:
    rules_path = project_root / PROVA_DIR_NAME / "ssot" / "business_rules.json"
    doc = _load_json_artifact(rules_path, ".prova/ssot/business_rules.json")
    try:
        schema = load_schema(project_root, "business_rules.schema.json")
    except SchemaValidationError as exc:
        raise FSMTransitionError(str(exc)) from exc

    errors = validate_json_schema(doc, schema)
    if errors:
        raise FSMTransitionError(
            "business_rules.json failed business_rules.schema.json validation: "
            + "; ".join(errors)
        )

    unapproved = [
        rule.get("rule_id", "<unknown>")
        for rule in doc.get("rules", [])
        if rule.get("truth_status") == "UNAPPROVED"
    ]
    if unapproved:
        raise FSMTransitionError(
            "C03 BLOCKED: business_rules.json still contains UNAPPROVED rule(s) awaiting "
            f"human owner approval: {', '.join(unapproved)}"
        )


def _check_plan_gate(project_root: Path) -> None:
    plan_path = project_root / PROVA_DIR_NAME / "plans" / "current_plan.json"
    plan = _load_json_artifact(plan_path, ".prova/plans/current_plan.json")
    try:
        schema = load_schema(project_root, "plan.schema.json")
    except SchemaValidationError as exc:
        raise FSMTransitionError(str(exc)) from exc

    errors = validate_json_schema(plan, schema)
    if errors:
        raise FSMTransitionError(
            "current_plan.json failed plan.schema.json validation: " + "; ".join(errors)
        )


def _check_verified_live_gate(project_root: Path) -> None:
    chain = verify_evidence_chain(project_root)
    if not chain["valid"]:
        raise FSMTransitionError(
            f"Evidence chain check failed ({chain['status']}): " + "; ".join(chain["errors"])
        )
    if chain["latest_verdict"] != "PASS":
        raise FSMTransitionError(
            f"Latest evidence bundle verdict is '{chain['latest_verdict']}' (must be 'PASS')."
        )

    zt = compute_zero_token_status(project_root)
    counts = zt["counts"]
    if not zt["index_exists"]:
        raise FSMTransitionError("Missing .prova/state/sha_index.json (no passing seal).")
    if zt["evidence_bundle_sha256"] != chain["latest_bundle_sha256"]:
        raise FSMTransitionError("sha_index.json does not match the latest evidence bundle.")
    if counts["STALE"] > 0 or counts["UNTRACKED"] > 0 or counts["DELETED"] > 0:
        raise FSMTransitionError(
            f"Workspace is not clean against sealed evidence: "
            f"STALE={counts['STALE']}, UNTRACKED={counts['UNTRACKED']}, DELETED={counts['DELETED']}"
        )


def _check_blind_audit_gate(project_root: Path) -> None:
    ok, detail = has_valid_blind_audit(project_root)
    if not ok:
        raise FSMTransitionError(f"C05 BLIND AUDIT GATE BLOCKED: {detail}")


def _check_mutation_gate(project_root: Path) -> None:
    ok, detail = has_valid_mutation_pass(project_root)
    if not ok:
        raise FSMTransitionError(f"MUTATION GATE BLOCKED: {detail}")


def get_fsm_status(project_root: Path | str) -> dict[str, Any]:
    root = Path(project_root).resolve()
    try:
        zones = load_zones(root)
        state = load_state(root)
    except ProvaConfigError as exc:
        raise FSMTransitionError(str(exc)) from exc

    current_state = state.get("fsm_state") or "INIT"
    allowed_next: list[str] = []
    if current_state in LINEAR_STATES:
        idx = LINEAR_STATES.index(current_state)
        if idx + 1 < len(LINEAR_STATES):
            allowed_next.append(LINEAR_STATES[idx + 1])
        allowed_next.extend(EXCEPTION_STATES)
    elif current_state in EXCEPTION_STATES:
        allowed_next.extend(["INIT", "BUILDING"])

    return {
        "fsm_state": current_state,
        "locked": state["locked"],
        "violation_count": state["violation_count"],
        "max_violations": zones["max_violations"],
        "test_failure_count": int(state.get("test_failure_count", 0)),
        "max_test_failures": int(
            zones.get("max_test_failures", state.get("max_test_failures", DEFAULT_MAX_TEST_FAILURES))
        ),
        "allowed_transitions": allowed_next,
        "history": state.get("fsm_history", []),
    }


def transition_fsm(
    project_root: Path | str,
    target_state: str,
    reason: str = "",
) -> dict[str, Any]:
    """Deterministically validate and execute an FSM state transition (Fail-Closed)."""
    root = Path(project_root).resolve()
    target = target_state.strip().upper()
    if target not in ALL_STATES:
        raise FSMTransitionError(f"Unknown target state '{target}'. Valid states: {', '.join(ALL_STATES)}")

    try:
        state = load_state(root)
    except ProvaConfigError as exc:
        raise FSMTransitionError(str(exc)) from exc

    current = str(state.get("fsm_state") or "INIT")

    if target == current:
        raise FSMTransitionError(f"FSM is already in state '{current}'.")

    # Moving to QUARANTINE or ESCALATED is always permitted from any non-identical state.
    if target in EXCEPTION_STATES:
        pass
    else:
        if state.get("locked"):
            raise FSMTransitionError(
                f"Circuit Breaker is LOCKED (state={current}). "
                'Run `prova unlock --reason "..."` manually before transitioning.'
            )

        if current in EXCEPTION_STATES:
            if target not in ("INIT", "BUILDING"):
                raise FSMTransitionError(
                    f"From '{current}', FSM may only recover to 'INIT' or 'BUILDING' (got '{target}')."
                )
        else:
            if current not in LINEAR_STATES:
                raise FSMTransitionError(f"Corrupted current fsm_state '{current}'.")
            cur_idx = LINEAR_STATES.index(current)
            expected_next = LINEAR_STATES[cur_idx + 1] if cur_idx + 1 < len(LINEAR_STATES) else None
            if target != expected_next:
                raise FSMTransitionError(
                    f"Illegal FSM transition '{current}' -> '{target}'. "
                    f"Expected next state: '{expected_next}' (or QUARANTINE / ESCALATED)."
                )

            # Enforce hard transition gates
            if (current, target) == ("INIT", "CHARTER_LOCKED"):
                _check_charter_gate(root)
            elif (current, target) == ("CHARTER_LOCKED", "SPEC_LOCKED"):
                _check_spec_gate(root)
            elif (current, target) == ("SPEC_LOCKED", "PLAN_LOCKED"):
                _check_plan_gate(root)
            elif (current, target) == ("BUILDING", "VERIFIED_LIVE"):
                _check_verified_live_gate(root)
            elif (current, target) == ("VERIFIED_LIVE", "BLIND_AUDITED"):
                _check_blind_audit_gate(root)
            elif (current, target) == ("BLIND_AUDITED", "MUTATION_PASSED"):
                _check_mutation_gate(root)

    now_iso = utc_now_iso()
    history = list(state.get("fsm_history") or [])
    history.append(
        {
            "timestamp": now_iso,
            "from": current,
            "to": target,
            "reason": reason or "gate_passed",
        }
    )

    state["fsm_state"] = target
    state["fsm_history"] = history
    save_state(root, state)

    append_audit_event(
        root,
        {
            "event": "fsm_transition",
            "decision": "TRANSITION",
            "client": "prova_cli",
            "tool": "prova fsm transition",
            "category": "fsm",
            "target": target,
            "rule": f"{current}->{target}",
            "reason": reason or "gate_passed",
            "violation_count": state["violation_count"],
            "test_failure_count": int(state.get("test_failure_count", 0)),
            "locked": state["locked"],
        },
    )

    return {
        "from": current,
        "to": target,
        "timestamp": now_iso,
        "reason": reason or "gate_passed",
    }
