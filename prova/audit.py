"""Blind Adversarial Audit isolation protocol (PROVA v1.0 — C05).

Prepares a sanitized `blind_packet.json` containing strictly SSOT rules,
git diff + `diff_sha256`, changed files, and latest T3-LIVE summary
(ZERO Builder chat history or explanations), and verifies submitted reports
against `audit_report.schema.json` and the live `diff_sha256`.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from prova import V1_SCHEMA_VERSION
from prova.evidence import list_bundle_files
from prova.guard import PROVA_DIR_NAME, append_audit_event
from prova.hashing import canonical_sha256, compute_module_hashes
from prova.schemas import SchemaValidationError, load_schema, validate_json_schema

AUDITS_REL_DIR = Path(PROVA_DIR_NAME) / "evidence" / "audits"
_GIT_EXCLUDES: tuple[str, ...] = (
    ":(exclude).prova",
    ":(exclude).claude",
    ":(exclude).agents",
    ":(exclude)CLAUDE.md",
)
_BLOCKING_SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH"})


class BlindAuditError(Exception):
    """Raised when blind audit preparation or submission encounters invalid input."""


def _run_git(project_root: Path, args: list[str]) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return None


def compute_current_diff_snapshot(project_root: Path | str) -> dict[str, Any]:
    """Deterministically compute current code diff text, changed files, and `diff_sha256`.

    Excludes governance metadata (`.prova/`, `.claude/`, `.agents/`, `CLAUDE.md`)
    so sealing audit/evidence files never alters the code `diff_sha256`.
    """
    root = Path(project_root).resolve()
    inside = _run_git(root, ["rev-parse", "--is-inside-work-tree"])

    if inside is not None and inside.returncode == 0 and inside.stdout.strip().lower() == "true":
        head_ok = _run_git(root, ["rev-parse", "--verify", "HEAD"])
        has_head = head_ok is not None and head_ok.returncode == 0

        diff_parts: list[str] = []
        changed_files: set[str] = set()
        diff_source = "working_tree"

        if has_head:
            wt_diff = _run_git(root, ["diff", "HEAD", "--", ".", *_GIT_EXCLUDES])
            wt_names = _run_git(root, ["diff", "--name-only", "HEAD", "--", ".", *_GIT_EXCLUDES])
            if wt_diff is not None and wt_diff.returncode == 0 and wt_diff.stdout:
                diff_parts.append(wt_diff.stdout)
            if wt_names is not None and wt_names.returncode == 0:
                for line in wt_names.stdout.splitlines():
                    if line.strip():
                        changed_files.add(line.strip())

        untracked = _run_git(
            root,
            ["ls-files", "--others", "--exclude-standard", "--", ".", *_GIT_EXCLUDES],
        )
        if untracked is not None and untracked.returncode == 0:
            for rel in sorted(line.strip() for line in untracked.stdout.splitlines() if line.strip()):
                full = root / rel
                if full.is_file():
                    changed_files.add(rel)
                    content = full.read_text(encoding="utf-8", errors="replace")
                    diff_parts.append(f"--- /dev/null\n+++ b/{rel}\n{content}\n")

        if not diff_parts and has_head:
            diff_source = "head_commit"
            head_diff = _run_git(
                root,
                ["show", "--format=", "--patch", "HEAD", "--", ".", *_GIT_EXCLUDES],
            )
            head_names = _run_git(
                root,
                ["show", "--format=", "--name-only", "HEAD", "--", ".", *_GIT_EXCLUDES],
            )
            if head_diff is not None and head_diff.returncode == 0:
                diff_parts.append(head_diff.stdout)
            if head_names is not None and head_names.returncode == 0:
                for line in head_names.stdout.splitlines():
                    if line.strip():
                        changed_files.add(line.strip())

        diff_text = "".join(diff_parts)
        diff_sha256 = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
        return {
            "diff_source": diff_source,
            "changed_files": sorted(changed_files),
            "git_diff": diff_text,
            "diff_sha256": diff_sha256,
        }

    # Non-git fallback: deterministic hash of current source modules
    mod_hashes = compute_module_hashes(root)
    filtered = {
        k: v
        for k, v in mod_hashes.items()
        if not (k.startswith(".claude/") or k.startswith(".agents/") or k == "CLAUDE.md")
    }
    diff_text = json.dumps(filtered, sort_keys=True, indent=2)
    return {
        "diff_source": "module_hashes_fallback",
        "changed_files": sorted(filtered.keys()),
        "git_diff": diff_text,
        "diff_sha256": canonical_sha256(filtered),
    }


def _latest_t3_live_summary(project_root: Path) -> dict[str, Any] | None:
    bundles = list_bundle_files(project_root)
    if not bundles:
        return None
    try:
        latest = json.loads(bundles[-1].read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(latest, dict):
        return None
    t3 = latest.get("t3_live_result", {})
    return {
        "bundle_file": bundles[-1].name,
        "bundle_sha256": latest.get("bundle_sha256"),
        "verdict": latest.get("verdict"),
        "t3_live_passed": t3.get("passed") if isinstance(t3, dict) else None,
        "t3_live_exit_code": t3.get("exit_code") if isinstance(t3, dict) else None,
        "t3_live_duration_ms": t3.get("duration_ms") if isinstance(t3, dict) else None,
    }


def prepare_blind_packet(
    project_root: Path | str,
    out_path: Path | str | None = None,
) -> dict[str, Any]:
    """Generate a blind context packet with zero Builder chat history."""
    root = Path(project_root).resolve()
    if not (root / PROVA_DIR_NAME).is_dir():
        raise BlindAuditError(f"PROVA is not initialized in {root}")

    diff_snap = compute_current_diff_snapshot(root)

    rules_path = root / PROVA_DIR_NAME / "ssot" / "business_rules.json"
    business_rules: dict[str, Any] | None = None
    if rules_path.is_file():
        try:
            business_rules = json.loads(rules_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise BlindAuditError(f"Corrupted business_rules.json: {exc}") from exc

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    packet: dict[str, Any] = {
        "schema_version": V1_SCHEMA_VERSION,
        "generated_at_utc": now_iso,
        "isolation_policy": "BLIND_NO_BUILDER_CHAT",
        "business_rules": business_rules,
        "diff_source": diff_snap["diff_source"],
        "diff_sha256": diff_snap["diff_sha256"],
        "changed_files": diff_snap["changed_files"],
        "git_diff": diff_snap["git_diff"],
        "latest_t3_live_summary": _latest_t3_live_summary(root),
    }

    target = Path(out_path).resolve() if out_path else (root / AUDITS_REL_DIR / "blind_packet.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(packet, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "packet": packet,
        "packet_path": str(target),
        "diff_sha256": diff_snap["diff_sha256"],
        "changed_files": diff_snap["changed_files"],
    }


def submit_audit_report(
    project_root: Path | str,
    report_path: Path | str,
) -> dict[str, Any]:
    """Validate and seal a Blind Critic's audit report (Fail-Closed on mismatch/BLOCK/CRITICAL/HIGH)."""
    root = Path(project_root).resolve()
    rep_file = Path(report_path).resolve()
    if not (root / PROVA_DIR_NAME).is_dir():
        raise BlindAuditError(f"PROVA is not initialized in {root}")
    if not rep_file.is_file():
        raise BlindAuditError(f"Audit report file not found: {rep_file}")

    try:
        report = json.loads(rep_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BlindAuditError(f"Cannot parse audit report JSON: {exc}") from exc

    try:
        schema = load_schema(root, "audit_report.schema.json")
    except SchemaValidationError as exc:
        raise BlindAuditError(str(exc)) from exc

    schema_errors = validate_json_schema(report, schema)
    if schema_errors:
        return {
            "accepted": False,
            "status": "SCHEMA_INVALID",
            "errors": schema_errors,
            "sealed_path": None,
        }

    current_diff = compute_current_diff_snapshot(root)
    if report["diff_sha256"] != current_diff["diff_sha256"]:
        return {
            "accepted": False,
            "status": "DIFF_SHA_MISMATCH",
            "expected_diff_sha256": current_diff["diff_sha256"],
            "report_diff_sha256": report["diff_sha256"],
            "errors": [
                "Audit report diff_sha256 does not match current git diff "
                f"(expected={current_diff['diff_sha256']}, got={report['diff_sha256']})."
            ],
            "sealed_path": None,
        }

    blocking_findings = [
        f for f in report.get("findings", []) if f.get("severity") in _BLOCKING_SEVERITIES
    ]
    is_blocked = report.get("verdict") == "BLOCK" or len(blocking_findings) > 0

    now = datetime.now(timezone.utc)
    timestamp_utc = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    timestamp_slug = now.strftime("%Y%m%dT%H%M%SZ")
    run_id = uuid.uuid4().hex[:8]

    if is_blocked:
        reasons: list[str] = []
        if report.get("verdict") == "BLOCK":
            reasons.append("Auditor issued verdict='BLOCK'.")
        if blocking_findings:
            reasons.append(
                f"Detected {len(blocking_findings)} blocking CRITICAL/HIGH finding(s)."
            )
        append_audit_event(
            root,
            {
                "event": "blind_audit",
                "decision": "BLOCKED",
                "client": "prova_cli",
                "tool": "prova audit submit",
                "category": "blind_audit",
                "target": str(rep_file),
                "rule": "C05",
                "diff_sha256": report["diff_sha256"],
                "blocking_findings": len(blocking_findings),
                "reason": " ".join(reasons),
            },
        )
        return {
            "accepted": False,
            "status": "BLOCKED",
            "errors": reasons,
            "blocking_findings": blocking_findings,
            "sealed_path": None,
        }

    # PASS -> seal cryptographically into .prova/evidence/audits/
    record_body: dict[str, Any] = {
        "schema_version": V1_SCHEMA_VERSION,
        "audit_run_id": run_id,
        "timestamp_utc": timestamp_utc,
        "diff_sha256": report["diff_sha256"],
        "verdict": "PASS",
        "report": report,
    }
    audit_sha256 = canonical_sha256(record_body)
    sealed_record = {**record_body, "audit_sha256": audit_sha256}

    out_dir = root / AUDITS_REL_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    sealed_filename = f"audit_{timestamp_slug}_{run_id}.json"
    sealed_path = out_dir / sealed_filename
    sealed_path.write_text(
        json.dumps(sealed_record, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    append_audit_event(
        root,
        {
            "event": "blind_audit",
            "decision": "PASS",
            "client": "prova_cli",
            "tool": "prova audit submit",
            "category": "blind_audit",
            "target": f".prova/evidence/audits/{sealed_filename}",
            "rule": "C05",
            "diff_sha256": report["diff_sha256"],
            "audit_sha256": audit_sha256,
        },
    )

    return {
        "accepted": True,
        "status": "PASS",
        "audit_sha256": audit_sha256,
        "diff_sha256": report["diff_sha256"],
        "sealed_filename": sealed_filename,
        "sealed_path": str(sealed_path),
        "errors": [],
    }


def has_valid_blind_audit(project_root: Path | str) -> tuple[bool, str]:
    """Check whether a valid, untampered PASS Blind Audit exists for the current diff SHA."""
    root = Path(project_root).resolve()
    adir = root / AUDITS_REL_DIR
    if not adir.is_dir():
        return False, "No sealed blind audit found under .prova/evidence/audits/."

    sealed_files = sorted(
        p for p in adir.iterdir() if p.is_file() and p.name.startswith("audit_") and p.suffix == ".json"
    )
    if not sealed_files:
        return False, "No submitted blind audit evidence found. Run `prova audit submit <report.json>`."

    current_sha = compute_current_diff_snapshot(root)["diff_sha256"]

    for candidate in reversed(sealed_files):
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        stored_sha = data.get("audit_sha256")
        body = {k: v for k, v in data.items() if k != "audit_sha256"}
        if not isinstance(stored_sha, str) or canonical_sha256(body) != stored_sha:
            return False, f"Sealed audit evidence {candidate.name} is TAMPERED."
        if data.get("verdict") == "PASS" and data.get("diff_sha256") == current_sha:
            return True, f"Verified blind audit {candidate.name} matches diff_sha256={current_sha[:12]}."

    return (
        False,
        f"No PASS blind audit evidence matches current diff_sha256={current_sha[:12]}. "
        "Run `prova audit prepare` and `prova audit submit`.",
    )
