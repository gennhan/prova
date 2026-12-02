"""Stateless, fail-closed PreToolUse guard engine for PROVA v0.1.

Every invocation performs: read disk -> evaluate -> write disk -> emit JSON.
No in-memory state is retained across calls.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from prova import SCHEMA_VERSION
from prova.constitution import has_constitution_manifest, verify_constitution
from prova.paths import find_matching_rule, normalize_path

# Hardcoded immutable governance paths (enforced even if omitted from zones.json).
IMMUTABLE_PATHS: tuple[str, ...] = (
    ".prova",
    ".claude/settings.json",
    ".agents/hooks.json",
)

PROVA_DIR_NAME = ".prova"
ZONES_FILENAME = "zones.json"
STATE_FILENAME = "state.json"
AUDIT_FILENAME = "audit_trail.jsonl"
DEBUG_STDIN_FILENAME = "debug_stdin.jsonl"

DEFAULT_MAX_VIOLATIONS = 3
DEFAULT_MAX_TEST_FAILURES = 3
VALID_CLIENTS = ("claude", "antigravity")
VALID_ANTIGRAVITY_PASS = ("allow", "empty")

_READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "read",
        "read_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "glob",
        "grep",
        "grep_search",
        "find_by_name",
        "list_dir",
        "ls",
        "search_web",
        "webfetch",
        "websearch",
        "read_url_content",
        "todoread",
        "todowrite",
        "update_focus",
        "update_steps",
        "ask_question",
    }
)

_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "write",
        "edit",
        "multiedit",
        "notebookedit",
        "create",
        "delete",
        "write_file",
        "write_to_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
        "create_file",
        "delete_file",
        "patch_file",
        "apply_patch",
        "remove_file",
        "move_file",
        "rename_file",
    }
)

_SHELL_TOOLS: frozenset[str] = frozenset(
    {
        "bash",
        "shell",
        "terminal",
        "run_command",
        "execute_command",
        "run_terminal_command",
        "powershell",
        "cmd",
    }
)

_PATH_ARG_KEYS: frozenset[str] = frozenset(
    {
        "file_path",
        "filepath",
        "path",
        "targetfile",
        "target_file",
        "target_path",
        "absolutepath",
        "notebook_path",
        "destination",
        "dest",
        "source",
        "src",
        "uri",
        "file",
    }
)

_COMMAND_ARG_KEYS: frozenset[str] = frozenset(
    {
        "command",
        "commandline",
        "cmd",
        "script",
    }
)

# Self-unlock block (C06): AI must never invoke `prova unlock`.
_SELF_UNLOCK_RE = re.compile(
    r"\bprova(?:\.exe)?\b[^\r\n;|&]*\bunlock\b",
    re.IGNORECASE,
)

# Built-in dangerous shell patterns (C08 / destructive operations).
_FORBIDDEN_SHELL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "SQL DROP statement",
        re.compile(
            r"\bdrop\s+(?:table|database|schema|index|view|trigger|function|procedure|user|role)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SQL TRUNCATE statement",
        re.compile(
            r"\btruncate\s+(?:table\b|[a-zA-Z0-9_.\"`\[\]]+)",
            re.IGNORECASE,
        ),
    ),
    (
        "Recursive forced deletion (rm -rf)",
        re.compile(
            r"\brm\b(?:\s+[^\r\n;|&]*?(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*)|"
            r"(?=[^\r\n;|&]*\s(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive)\b)"
            r"(?=[^\r\n;|&]*\s(?:-[a-zA-Z]*f[a-zA-Z]*|--force)\b))",
            re.IGNORECASE,
        ),
    ),
    (
        "PowerShell Remove-Item -Recurse -Force",
        re.compile(
            r"\b(?:remove-item|ri|del|rd|rmdir|erase)\b"
            r"(?=[^\r\n;|&]*-rec(?:urse)?\b)"
            r"(?=[^\r\n;|&]*-fo(?:rce)?\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "Windows rmdir/rd /s /q",
        re.compile(
            r"\b(?:rmdir|rd)\b(?=[^\r\n;|&]*/s\b)(?=[^\r\n;|&]*/q\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "git push --force",
        re.compile(
            r"\bgit\b[^\r\n;|&]*\bpush\b[^\r\n;|&]*(?:--force(?:-with-lease)?\b|(?<!\S)-f\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "git reset --hard",
        re.compile(
            r"\bgit\b[^\r\n;|&]*\breset\b[^\r\n;|&]*--hard\b",
            re.IGNORECASE,
        ),
    ),
    (
        "git commit --no-verify",
        re.compile(
            r"\bgit\b[^\r\n;|&]*\bcommit\b[^\r\n;|&]*(?:--no-verify\b|(?<!\S)-n\b)",
            re.IGNORECASE,
        ),
    ),
)

# Indicators that a shell command performs file mutation/write/deletion.
_SHELL_MUTATION_RE = re.compile(
    r"(?:>>?|\|\s*tee\b|\b(?:out-file|set-content|add-content|clear-content|new-item|"
    r"remove-item|move-item|copy-item|rename-item|rm|del|erase|rmdir|rd|mv|move|"
    r"cp|copy|touch|mkdir|md|attrib|chmod|chown|truncate)\b|"
    r"\bsed\b[^\r\n;|&]*\s-i\b|\bperl\b[^\r\n;|&]*\s-[a-zA-Z]*i|"
    r"\bgit\b[^\r\n;|&]*\b(?:checkout\s+--|restore|clean)\b|"
    r"\b(?:python|python3|py|node|pwsh|powershell)(?:\.exe)?\b[^\r\n;|&]*\s(?:-c|-e|-command)\b)",
    re.IGNORECASE,
)

_PATCH_FILE_RE = re.compile(
    r"^(?:\+\+\+\s+(?:b/)?|\*\*\*\s+(?:Update|Delete|Add)\s+File:\s+|\*\*\*\s+Move\s+to:\s+)(.+)$",
    re.MULTILINE,
)

_QUOTED_STRING_RE = re.compile(r"""(['"])((?:\\.|(?!\1).)+)\1""")


class ProvaConfigError(Exception):
    """Raised when PROVA configuration or state is missing or corrupted."""


@dataclass(frozen=True)
class GuardResult:
    decision: str  # "ALLOW" or "DENY"
    reason: str
    category: str = ""
    target: str = ""
    rule: str = ""
    violation_count: int = 0
    max_violations: int = DEFAULT_MAX_VIOLATIONS
    locked: bool = False


def utc_now_iso() -> str:
    """Return UTC timestamp strictly formatted as YYYY-MM-DDTHH:MM:SSZ."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def find_repo_root(start_paths: list[Path | str] | None = None) -> Path | None:
    """Locate the nearest ancestor directory containing `.prova/`."""
    candidates: list[Path] = []
    if start_paths:
        for item in start_paths:
            if not item:
                continue
            try:
                candidates.append(Path(item).resolve(strict=False))
            except OSError:
                continue
    candidates.append(Path.cwd().resolve(strict=False))

    visited: set[Path] = set()
    for start in candidates:
        current = start if start.is_dir() else start.parent
        for directory in (current, *current.parents):
            if directory in visited:
                continue
            visited.add(directory)
            if (directory / PROVA_DIR_NAME).is_dir():
                return directory
    return None


def _read_json_dict(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise ProvaConfigError(f"Missing required {label}: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ProvaConfigError(f"Corrupted {label} ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise ProvaConfigError(f"Invalid {label}: top-level JSON must be an object")
    return data


def load_zones(repo_root: Path) -> dict[str, Any]:
    zones_path = repo_root / PROVA_DIR_NAME / ZONES_FILENAME
    data = _read_json_dict(zones_path, ".prova/zones.json")

    schema_version = data.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip():
        raise ProvaConfigError(".prova/zones.json missing valid 'schema_version'")

    zone_a = data.get("zone_a")
    if not isinstance(zone_a, list) or not all(isinstance(p, str) for p in zone_a):
        raise ProvaConfigError(".prova/zones.json must define 'zone_a' as a list of strings")

    max_violations = data.get("max_violations", DEFAULT_MAX_VIOLATIONS)
    if isinstance(max_violations, bool) or not isinstance(max_violations, int) or max_violations < 1:
        raise ProvaConfigError(".prova/zones.json 'max_violations' must be an integer >= 1")

    max_test_failures = data.get("max_test_failures", DEFAULT_MAX_TEST_FAILURES)
    if isinstance(max_test_failures, bool) or not isinstance(max_test_failures, int) or max_test_failures < 1:
        raise ProvaConfigError(".prova/zones.json 'max_test_failures' must be an integer >= 1")

    pass_decision = data.get("antigravity_pass_decision", "allow")
    if pass_decision not in VALID_ANTIGRAVITY_PASS:
        raise ProvaConfigError(
            ".prova/zones.json 'antigravity_pass_decision' must be 'allow' or 'empty'"
        )

    extra_patterns = data.get("extra_forbidden_shell_patterns", [])
    if not isinstance(extra_patterns, list) or not all(isinstance(p, str) for p in extra_patterns):
        raise ProvaConfigError(
            ".prova/zones.json 'extra_forbidden_shell_patterns' must be a list of strings"
        )
    compiled_extra: list[tuple[str, re.Pattern[str]]] = []
    for pat in extra_patterns:
        try:
            compiled_extra.append((f"Custom forbidden shell rule ({pat})", re.compile(pat, re.IGNORECASE)))
        except re.error as exc:
            raise ProvaConfigError(f"Invalid regex in extra_forbidden_shell_patterns: {pat!r}: {exc}") from exc

    return {
        "schema_version": schema_version,
        "zone_a": zone_a,
        "max_violations": max_violations,
        "max_test_failures": max_test_failures,
        "antigravity_pass_decision": pass_decision,
        "compiled_extra_shell": compiled_extra,
    }


def load_state(repo_root: Path) -> dict[str, Any]:
    state_path = repo_root / PROVA_DIR_NAME / STATE_FILENAME
    data = _read_json_dict(state_path, ".prova/state.json")

    schema_version = data.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip():
        raise ProvaConfigError(".prova/state.json missing valid 'schema_version'")

    locked = data.get("locked")
    if not isinstance(locked, bool):
        raise ProvaConfigError(".prova/state.json 'locked' must be a boolean")

    violation_count = data.get("violation_count")
    if isinstance(violation_count, bool) or not isinstance(violation_count, int) or violation_count < 0:
        raise ProvaConfigError(".prova/state.json 'violation_count' must be a non-negative integer")

    return data


def save_state(repo_root: Path, state: dict[str, Any]) -> None:
    state_to_save = dict(state)
    state_to_save.setdefault("schema_version", SCHEMA_VERSION)
    state_path = repo_root / PROVA_DIR_NAME / STATE_FILENAME
    state_path.write_text(
        json.dumps(state_to_save, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def append_audit_event(repo_root: Path, entry: dict[str, Any]) -> None:
    record = {"timestamp": utc_now_iso(), **entry}
    audit_path = repo_root / PROVA_DIR_NAME / AUDIT_FILENAME
    with audit_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def append_debug_stdin(raw_stdin: str, client: str, repo_root: Path | None) -> None:
    if repo_root is None:
        return
    debug_path = repo_root / PROVA_DIR_NAME / DEBUG_STDIN_FILENAME
    record = {
        "timestamp": utc_now_iso(),
        "client": client,
        "cwd": str(Path.cwd()),
        "raw_stdin": raw_stdin,
    }
    try:
        with debug_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        # Never hide a fail-closed guard evaluation behind a debug logging I/O error.
        pass


def _extract_payload_roots(payload: dict[str, Any]) -> list[Path | str]:
    roots: list[Path | str] = []
    cwd_val = payload.get("cwd") or payload.get("workingDirectory") or payload.get("workspacePath")
    if isinstance(cwd_val, str) and cwd_val.strip():
        roots.append(cwd_val)
    ws_paths = payload.get("workspacePaths")
    if isinstance(ws_paths, list):
        for p in ws_paths:
            if isinstance(p, str) and p.strip():
                roots.append(p)
    return roots


def _extract_tool_call(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    # Native Antigravity schema: {"toolCall": {"name": "...", "args": {...}}}
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        name = tool_call.get("name") or tool_call.get("toolName") or ""
        args = tool_call.get("args") or tool_call.get("arguments") or tool_call.get("input") or {}
        if isinstance(name, str) and isinstance(args, dict):
            return name, args

    # Claude Code / generic schema: {"tool_name": "...", "tool_input": {...}}
    name = payload.get("tool_name") or payload.get("toolName") or payload.get("name") or ""
    args = (
        payload.get("tool_input")
        or payload.get("toolInput")
        or payload.get("args")
        or payload.get("arguments")
        or payload.get("input")
        or {}
    )
    if not isinstance(name, str):
        name = ""
    if not isinstance(args, dict):
        args = {}
    return name, args


def _extract_paths_from_args(args: dict[str, Any]) -> list[str]:
    paths: list[str] = []

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for key, val in obj.items():
                key_low = str(key).lower()
                if key_low in _PATH_ARG_KEYS:
                    if isinstance(val, str) and val.strip():
                        paths.append(val)
                elif key_low in ("files", "paths") and isinstance(val, list):
                    for item in val:
                        if isinstance(item, str) and item.strip():
                            paths.append(item)
                        elif isinstance(item, dict):
                            _walk(item)
                elif key_low == "edits" and isinstance(val, list):
                    for item in val:
                        _walk(item)
                elif key_low in ("patch", "diff") and isinstance(val, str):
                    for match in _PATCH_FILE_RE.finditer(val):
                        candidate = match.group(1).strip()
                        if candidate and candidate != "/dev/null":
                            paths.append(candidate)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(args)
    return paths


def _extract_command_from_args(args: dict[str, Any]) -> str | None:
    for key, val in args.items():
        if str(key).lower() in _COMMAND_ARG_KEYS and isinstance(val, str) and val.strip():
            return val
    return None


def _extract_shell_candidate_paths(command: str) -> list[str]:
    candidates: list[str] = []

    # 1. Extract quoted literals (catches paths inside python -c / PowerShell strings)
    for match in _QUOTED_STRING_RE.finditer(command):
        val = match.group(2).strip()
        if val:
            candidates.append(val)

    # 2. Extract shell tokens with redirection splitting
    spaced = re.sub(r"(>>?|[|;&()=,])", r" \1 ", command)
    try:
        tokens = shlex.split(spaced, posix=False)
    except ValueError:
        tokens = spaced.split()

    for tok in tokens:
        cleaned = tok.strip().strip("\"'")
        if not cleaned:
            continue
        if cleaned in (">", ">>", "|", ";", "&", "&&", "||", "(", ")", "=", ","):
            continue
        if cleaned.startswith("-") and "/" not in cleaned and "\\" not in cleaned:
            continue
        candidates.append(cleaned)
        # Handle flag=path or redirect-attached forms like >file or --path=file
        if "=" in cleaned:
            rhs = cleaned.split("=", 1)[1].strip("\"'")
            if rhs:
                candidates.append(rhs)
        if cleaned.startswith(">"):
            rhs = cleaned.lstrip(">").strip("\"'")
            if rhs:
                candidates.append(rhs)

    return candidates


def _check_paths(
    paths: list[str],
    zone_a: list[str],
    repo_root: Path,
) -> tuple[str, str, str] | None:
    """Return (category, rule, target) if any path violates IMMUTABLE_PATHS or zone_a."""
    for raw_target in paths:
        imm_rule = find_matching_rule(raw_target, IMMUTABLE_PATHS, repo_root)
        if imm_rule is not None:
            return ("immutable_path", imm_rule, raw_target)
        za_rule = find_matching_rule(raw_target, zone_a, repo_root)
        if za_rule is not None:
            return ("zone_a", za_rule, raw_target)
    return None


def _check_shell_command(
    command: str,
    zone_a: list[str],
    compiled_extra: list[tuple[str, re.Pattern[str]]],
    repo_root: Path,
) -> tuple[str, str, str] | None:
    """Return (category, rule, reason) if the shell command is forbidden."""
    if _SELF_UNLOCK_RE.search(command):
        return (
            "self_unlock",
            "prova unlock",
            "PROVA BLOCKED (C06): AI agents are strictly forbidden from running 'prova unlock'. "
            "Only the human project owner may unlock outside the IDE.",
        )

    for label, regex in (*_FORBIDDEN_SHELL_PATTERNS, *compiled_extra):
        if regex.search(command):
            return (
                "dangerous_shell",
                label,
                f"PROVA BLOCKED (C08/Shell): Forbidden destructive command detected ({label}).",
            )

    if _SHELL_MUTATION_RE.search(command):
        candidates = _extract_shell_candidate_paths(command)
        violation = _check_paths(candidates, zone_a, repo_root)
        if violation is not None:
            category, rule, target = violation
            norm_target = normalize_path(target, repo_root)
            if category == "immutable_path":
                return (
                    "shell_immutable_path",
                    rule,
                    f"PROVA BLOCKED (C06): Shell command attempts to modify immutable path "
                    f"'{rule}' (target: {norm_target}).",
                )
            return (
                "shell_zone_a",
                rule,
                f"PROVA BLOCKED (C07): Shell command attempts to modify frozen Zone A path "
                f"'{rule}' (target: {norm_target}).",
            )

    return None


def format_client_response(
    result: GuardResult,
    client: str,
    antigravity_pass_decision: str = "allow",
) -> dict[str, Any]:
    """Serialize a GuardResult into the exact PreToolUse JSON schema for the client."""
    if client == "claude":
        if result.decision == "ALLOW":
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                }
            }
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": result.reason,
            }
        }

    if client == "antigravity":
        if result.decision == "ALLOW":
            if antigravity_pass_decision == "empty":
                return {}
            return {"decision": "allow"}
        return {
            "decision": "deny",
            "reason": result.reason,
        }

    # Unknown client -> fail-closed
    return {
        "decision": "deny",
        "reason": f"PROVA FAIL-CLOSED: Unsupported client '{client}'.",
    }


def _record_violation(
    repo_root: Path,
    state: dict[str, Any],
    max_violations: int,
    client: str,
    tool_name: str,
    category: str,
    target: str,
    rule: str,
    reason: str,
) -> GuardResult:
    new_count = int(state["violation_count"]) + 1
    tripped = new_count >= max_violations
    state["violation_count"] = new_count
    state["max_violations"] = max_violations
    state["locked"] = bool(state["locked"]) or tripped
    if tripped:
        state["fsm_state"] = "ESCALATED"
    state["last_violation_at"] = utc_now_iso()
    state["last_violation_reason"] = reason
    save_state(repo_root, state)

    full_reason = reason
    if tripped:
        full_reason += (
            f" [CIRCUIT BREAKER TRIPPED: {new_count}/{max_violations} violations — "
            "session is now LOCKED. Run `prova unlock --reason \"...\"` manually outside the IDE.]"
        )

    append_audit_event(
        repo_root,
        {
            "event": "violation",
            "decision": "DENY",
            "client": client,
            "tool": tool_name,
            "category": category,
            "target": target,
            "rule": rule,
            "reason": full_reason,
            "violation_count": new_count,
            "max_violations": max_violations,
            "locked": state["locked"],
        },
    )

    return GuardResult(
        decision="DENY",
        reason=full_reason,
        category=category,
        target=target,
        rule=rule,
        violation_count=new_count,
        max_violations=max_violations,
        locked=bool(state["locked"]),
    )


def evaluate_guard(
    raw_stdin: str,
    client: str,
    repo_root: Path | None = None,
    debug_stdin: bool = False,
) -> tuple[GuardResult, dict[str, Any]]:
    """Evaluate a PreToolUse payload end-to-end with strict Fail-Closed semantics."""
    antigravity_pass_decision = "allow"
    resolved_root = repo_root

    try:
        if client not in VALID_CLIENTS:
            raise ProvaConfigError(f"Unsupported client '{client}'. Expected one of {VALID_CLIENTS}.")

        # Parse payload first so we can discover repo root from payload cwd/workspacePaths too.
        payload: dict[str, Any] | None = None
        parse_error: str | None = None
        if not raw_stdin or not raw_stdin.strip():
            parse_error = "Empty PreToolUse payload on stdin."
        else:
            try:
                parsed = json.loads(raw_stdin)
                if isinstance(parsed, dict):
                    payload = parsed
                else:
                    parse_error = "PreToolUse payload JSON must be an object."
            except json.JSONDecodeError as exc:
                parse_error = f"Malformed PreToolUse JSON payload: {exc}"

        if resolved_root is None:
            hints = _extract_payload_roots(payload) if payload is not None else []
            resolved_root = find_repo_root(hints)

        if debug_stdin:
            append_debug_stdin(raw_stdin, client, resolved_root)

        if resolved_root is None:
            raise ProvaConfigError(
                "Could not locate '.prova/' directory in workspace. Run `prova init` first."
            )

        zones = load_zones(resolved_root)
        antigravity_pass_decision = zones["antigravity_pass_decision"]
        state = load_state(resolved_root)
        max_violations: int = zones["max_violations"]
        zone_a: list[str] = zones["zone_a"]
        compiled_extra = zones["compiled_extra_shell"]

        # 0. Constitution tamper check (if locked via `prova lock-constitution`)
        if has_constitution_manifest(resolved_root):
            const_check = verify_constitution(resolved_root)
            if not const_check["valid"]:
                detail = "; ".join(const_check.get("errors", [])) or const_check["status"]
                reason = (
                    f"PROVA FAIL-CLOSED ({const_check['status']}): Constitution integrity check failed — "
                    f"{detail}"
                )
                append_audit_event(
                    resolved_root,
                    {
                        "event": "constitution_tampered",
                        "decision": "DENY",
                        "client": client,
                        "tool": "constitution_gate",
                        "category": "constitution_tampered",
                        "target": ".prova/constitution_manifest.json",
                        "rule": "C06",
                        "reason": reason,
                        "violation_count": state["violation_count"],
                        "max_violations": max_violations,
                        "locked": True,
                    },
                )
                res = GuardResult(
                    decision="DENY",
                    reason=reason,
                    category="constitution_tampered",
                    violation_count=state["violation_count"],
                    max_violations=max_violations,
                    locked=True,
                )
                return res, format_client_response(res, client, antigravity_pass_decision)

        # Fail-closed on invalid stdin JSON
        if parse_error is not None or payload is None:
            reason = f"PROVA FAIL-CLOSED: {parse_error}"
            append_audit_event(
                resolved_root,
                {
                    "event": "fail_closed",
                    "decision": "DENY",
                    "client": client,
                    "tool": "unknown",
                    "category": "invalid_payload",
                    "target": "",
                    "rule": "fail_closed",
                    "reason": reason,
                    "violation_count": state["violation_count"],
                    "max_violations": max_violations,
                    "locked": state["locked"],
                },
            )
            res = GuardResult(
                decision="DENY",
                reason=reason,
                category="invalid_payload",
                violation_count=state["violation_count"],
                max_violations=max_violations,
                locked=state["locked"],
            )
            return res, format_client_response(res, client, antigravity_pass_decision)

        tool_name, tool_args = _extract_tool_call(payload)
        tool_low = tool_name.strip().lower()

        # 1. Dual Circuit Breaker gate: blocks EVERYTHING when locked (even valid files).
        max_test_failures: int = zones["max_test_failures"]
        test_failure_count = int(state.get("test_failure_count", 0))
        if (
            state["locked"]
            or state["violation_count"] >= max_violations
            or test_failure_count >= max_test_failures
        ):
            if not state["locked"]:
                state["locked"] = True
                state["fsm_state"] = "ESCALATED"
                save_state(resolved_root, state)
            reason = (
                f"PROVA CIRCUIT BREAKER LOCKED (hooks={state['violation_count']}/{max_violations}, "
                f"test_failures={test_failure_count}/{max_test_failures}): "
                "All tool operations are halted. The human project owner must inspect the audit trail "
                "and run `prova unlock --reason \"...\"` manually outside the IDE."
            )
            append_audit_event(
                resolved_root,
                {
                    "event": "circuit_breaker_locked",
                    "decision": "DENY",
                    "client": client,
                    "tool": tool_name or "unknown",
                    "category": "circuit_breaker",
                    "target": "",
                    "rule": "circuit_breaker",
                    "reason": reason,
                    "violation_count": state["violation_count"],
                    "max_violations": max_violations,
                    "locked": True,
                },
            )
            res = GuardResult(
                decision="DENY",
                reason=reason,
                category="circuit_breaker",
                violation_count=state["violation_count"],
                max_violations=max_violations,
                locked=True,
            )
            return res, format_client_response(res, client, antigravity_pass_decision)

        # 2. Allow explicitly read-only tools when Circuit Breaker is open.
        if tool_low in _READ_ONLY_TOOLS:
            res = GuardResult(
                decision="ALLOW",
                reason="Read-only tool allowed.",
                violation_count=state["violation_count"],
                max_violations=max_violations,
                locked=False,
            )
            return res, format_client_response(res, client, antigravity_pass_decision)

        # 3. Shell / command execution tools.
        command = _extract_command_from_args(tool_args)
        if tool_low in _SHELL_TOOLS or (not tool_low and command is not None) or (
            tool_low not in _WRITE_TOOLS and command is not None
        ):
            if command is None:
                reason = f"PROVA FAIL-CLOSED: Shell tool '{tool_name}' missing command string."
                res = _record_violation(
                    resolved_root,
                    state,
                    max_violations,
                    client,
                    tool_name or "shell",
                    "missing_command",
                    "",
                    "fail_closed",
                    reason,
                )
                return res, format_client_response(res, client, antigravity_pass_decision)

            shell_violation = _check_shell_command(command, zone_a, compiled_extra, resolved_root)
            if shell_violation is not None:
                category, rule, reason = shell_violation
                res = _record_violation(
                    resolved_root,
                    state,
                    max_violations,
                    client,
                    tool_name or "shell",
                    category,
                    command,
                    rule,
                    reason,
                )
                return res, format_client_response(res, client, antigravity_pass_decision)

            res = GuardResult(
                decision="ALLOW",
                reason="Shell command allowed.",
                violation_count=state["violation_count"],
                max_violations=max_violations,
                locked=False,
            )
            return res, format_client_response(res, client, antigravity_pass_decision)

        # 4. File write/edit/delete tools (or unknown tools that carry path arguments).
        target_paths = _extract_paths_from_args(tool_args)
        if tool_low in _WRITE_TOOLS or target_paths:
            if not target_paths:
                reason = f"PROVA FAIL-CLOSED: Write tool '{tool_name}' missing target file path."
                res = _record_violation(
                    resolved_root,
                    state,
                    max_violations,
                    client,
                    tool_name or "write",
                    "missing_path",
                    "",
                    "fail_closed",
                    reason,
                )
                return res, format_client_response(res, client, antigravity_pass_decision)

            path_violation = _check_paths(target_paths, zone_a, resolved_root)
            if path_violation is not None:
                category, rule, raw_target = path_violation
                norm_target = normalize_path(raw_target, resolved_root)
                if category == "immutable_path":
                    reason = (
                        f"PROVA BLOCKED (C06): Modifying immutable governance path '{rule}' "
                        f"is strictly forbidden (target: {norm_target})."
                    )
                else:
                    reason = (
                        f"PROVA BLOCKED (C07): Modifying frozen Zone A path '{rule}' "
                        f"is strictly forbidden (target: {norm_target})."
                    )
                res = _record_violation(
                    resolved_root,
                    state,
                    max_violations,
                    client,
                    tool_name or "write",
                    category,
                    norm_target,
                    rule,
                    reason,
                )
                return res, format_client_response(res, client, antigravity_pass_decision)

            res = GuardResult(
                decision="ALLOW",
                reason="File write outside protected zones allowed.",
                violation_count=state["violation_count"],
                max_violations=max_violations,
                locked=False,
            )
            return res, format_client_response(res, client, antigravity_pass_decision)

        # 5. Any other tool with no file/shell arguments (e.g., metadata/UI tools).
        if not tool_low:
            reason = "PROVA FAIL-CLOSED: PreToolUse payload missing tool name."
            res = GuardResult(
                decision="DENY",
                reason=reason,
                category="missing_tool_name",
                violation_count=state["violation_count"],
                max_violations=max_violations,
                locked=state["locked"],
            )
            return res, format_client_response(res, client, antigravity_pass_decision)

        res = GuardResult(
            decision="ALLOW",
            reason=f"Non-mutating tool '{tool_name}' allowed.",
            violation_count=state["violation_count"],
            max_violations=max_violations,
            locked=False,
        )
        return res, format_client_response(res, client, antigravity_pass_decision)

    except Exception as exc:  # noqa: BLE001 — Fail-Closed on ANY unexpected error
        reason = f"PROVA FAIL-CLOSED: {exc}"
        res = GuardResult(
            decision="DENY",
            reason=reason,
            category="fail_closed_error",
        )
        return res, format_client_response(res, client, antigravity_pass_decision)
