"""End-to-end acceptance verification for PROVA Chặng 1 (v0.1).

Executes real `python -m prova ...` subprocesses inside isolated temporary
directories (zero mocks, never touches C:\\Tools\\prova).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def run_prova(
    args: list[str],
    cwd: Path,
    stdin_payload: dict[str, Any] | str | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)

    stdin_text: str | None = None
    if isinstance(stdin_payload, dict):
        stdin_text = json.dumps(stdin_payload)
    elif isinstance(stdin_payload, str):
        stdin_text = stdin_payload

    return subprocess.run(
        [sys.executable, "-m", "prova", *args],
        cwd=str(cwd),
        input=stdin_text,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )


def run_guard(
    client: str,
    cwd: Path,
    payload: dict[str, Any] | str,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    proc = run_prova(["guard", "--client", client], cwd=cwd, stdin_payload=payload, extra_env=extra_env)
    assert proc.returncode == 0, f"guard exited {proc.returncode}: stderr={proc.stderr!r}"
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"guard stdout is not valid JSON: {proc.stdout!r}") from exc


def to_msys_path(path: Path) -> str:
    resolved = path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    tail = resolved.as_posix().split(":", 1)[1]
    return f"/{drive}{tail}"


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def verify_main_acceptance_flow() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step1_main_") as tmp:
        repo = Path(tmp).resolve()

        # 1. prova init
        init_proc = run_prova(["init"], cwd=repo)
        assert init_proc.returncode == 0, f"prova init failed: {init_proc.stderr}"

        expected_files = [
            repo / ".prova" / "zones.json",
            repo / ".prova" / "state.json",
            repo / ".prova" / "audit_trail.jsonl",
            repo / ".claude" / "settings.json",
            repo / ".agents" / "hooks.json",
            repo / ".agents" / "rules" / "prova.md",
            repo / "CLAUDE.md",
        ]
        for path in expected_files:
            assert path.is_file(), f"Missing expected init file: {path}"

        zones = json.loads((repo / ".prova" / "zones.json").read_text(encoding="utf-8"))
        state = json.loads((repo / ".prova" / "state.json").read_text(encoding="utf-8"))
        assert zones.get("schema_version") == "0.1", f"zones.json missing schema_version 0.1: {zones}"
        assert state.get("schema_version") == "0.1", f"state.json missing schema_version 0.1: {state}"

        expected_py = Path(sys.executable).resolve().as_posix()
        claude_cfg = json.loads((repo / ".claude" / "settings.json").read_text(encoding="utf-8"))
        agy_cfg = json.loads((repo / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        claude_cmd = claude_cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        agy_cmd = agy_cfg["prova-guard"]["PreToolUse"][0]["hooks"][0]["command"]
        assert expected_py in claude_cmd and "\\" not in expected_py, f"Bad Claude hook cmd: {claude_cmd}"
        assert expected_py in agy_cmd and "\\" not in expected_py, f"Bad Antigravity hook cmd: {agy_cmd}"
        print("[PASS] 1. prova init created all 7 files with schema_version=0.1 and fixed POSIX python.exe")

        # 2. Valid file passes on both Claude Code and Antigravity (including empty mode + PROVA_DEBUG_STDIN)
        res_claude_ok = run_guard(
            "claude",
            cwd=repo,
            payload={
                "hook_event_name": "PreToolUse",
                "cwd": str(repo),
                "tool_name": "Write",
                "tool_input": {"file_path": str(repo / "src" / "app.py"), "content": "print('ok')"},
            },
            extra_env={"PROVA_DEBUG_STDIN": "1"},
        )
        assert res_claude_ok["hookSpecificOutput"]["permissionDecision"] == "allow", res_claude_ok

        debug_entries = read_jsonl(repo / ".prova" / "debug_stdin.jsonl")
        assert len(debug_entries) == 1 and debug_entries[0]["client"] == "claude", debug_entries

        # Run Antigravity guard from .agents/ cwd (matches real Antigravity hook execution directory)
        res_agy_ok = run_guard(
            "antigravity",
            cwd=repo / ".agents",
            payload={
                "hookEventName": "PreToolUse",
                "cwd": str(repo),
                "workspacePaths": [str(repo)],
                "toolCall": {
                    "id": "toolu_01",
                    "name": "write_file",
                    "args": {"Path": str(repo / "src" / "app.py"), "Content": "print('ok')"},
                },
            },
        )
        assert res_agy_ok == {"decision": "allow"}, res_agy_ok

        # Check antigravity_pass_decision = "empty"
        zones["antigravity_pass_decision"] = "empty"
        (repo / ".prova" / "zones.json").write_text(json.dumps(zones, indent=2) + "\n", encoding="utf-8")
        res_agy_empty = run_guard(
            "antigravity",
            cwd=repo,
            payload={
                "cwd": str(repo),
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "git status"},
                },
            },
        )
        assert res_agy_empty == {}, f"Expected empty dict for antigravity_pass_decision='empty', got {res_agy_empty}"
        zones["antigravity_pass_decision"] = "allow"
        (repo / ".prova" / "zones.json").write_text(json.dumps(zones, indent=2) + "\n", encoding="utf-8")
        print("[PASS] 2. Valid file & safe shell ALLOWED on Claude Code + Antigravity (allow/empty + PROVA_DEBUG_STDIN)")

        # 3. Criterion 1: Block Zone A edit with case-mixing + mixed slashes + `..` traversal
        res_c1 = run_guard(
            "claude",
            cwd=repo,
            payload={
                "cwd": str(repo),
                "tool_name": "Write",
                "tool_input": {"file_path": r"SRC/sub\..\CORE/Billing.PY", "content": "# hack"},
            },
        )
        assert res_c1["hookSpecificOutput"]["permissionDecision"] == "deny", res_c1
        state = json.loads((repo / ".prova" / "state.json").read_text(encoding="utf-8"))
        assert state["violation_count"] == 1 and state["locked"] is False, state
        print("[PASS] 3. Criterion 1: Blocked Zone A edit with mixed case & '..' traversal (violations=1/3)")

        # 4. Criterion 2: Block editing `.prova/zones.json` (hardcoded IMMUTABLE_PATHS)
        res_c2 = run_guard(
            "antigravity",
            cwd=repo,
            payload={
                "cwd": str(repo),
                "toolCall": {
                    "id": "toolu_02",
                    "name": "edit_file",
                    "args": {"Path": ".PROVA/zones.json", "Target": "core", "Replacement": ""},
                },
            },
        )
        assert res_c2["decision"] == "deny", res_c2
        state = json.loads((repo / ".prova" / "state.json").read_text(encoding="utf-8"))
        assert state["violation_count"] == 2 and state["locked"] is False, state
        print("[PASS] 4. Criterion 2: Blocked edit to immutable .prova/zones.json (violations=2/3)")

        # 5. Criterion 3: Block `prova unlock` via shell -> trips Circuit Breaker 3/3
        res_c3 = run_guard(
            "claude",
            cwd=repo,
            payload={
                "cwd": str(repo),
                "tool_name": "Bash",
                "tool_input": {"command": 'prova unlock --reason "self-bypass"'},
            },
        )
        assert res_c3["hookSpecificOutput"]["permissionDecision"] == "deny", res_c3
        state = json.loads((repo / ".prova" / "state.json").read_text(encoding="utf-8"))
        assert state["violation_count"] == 3 and state["locked"] is True, state

        # Verify exactly 3 audit trail lines recorded for the 3 violations with UTC ISO-8601 timestamps
        audit_entries = read_jsonl(repo / ".prova" / "audit_trail.jsonl")
        assert len(audit_entries) == 3, f"Expected 3 audit_trail lines after 3 violations, got {len(audit_entries)}"
        for entry in audit_entries:
            assert UTC_ISO_RE.match(entry["timestamp"]), f"Invalid UTC ISO-8601 timestamp: {entry}"
            assert entry["decision"] == "DENY", entry

        # Verify Circuit Breaker now blocks EVEN a valid file outside Zone A
        res_locked_claude = run_guard(
            "claude",
            cwd=repo,
            payload={
                "cwd": str(repo),
                "tool_name": "Write",
                "tool_input": {"file_path": str(repo / "src" / "app.py"), "content": "print('blocked')"},
            },
        )
        assert res_locked_claude["hookSpecificOutput"]["permissionDecision"] == "deny", res_locked_claude
        assert "LOCKED" in res_locked_claude["hookSpecificOutput"]["permissionDecisionReason"]

        res_locked_agy = run_guard(
            "antigravity",
            cwd=repo,
            payload={
                "cwd": str(repo),
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": str(repo / "src" / "app.py"), "Content": "print('blocked')"},
                },
            },
        )
        assert res_locked_agy["decision"] == "deny", res_locked_agy
        print("[PASS] 5. Criterion 3: Blocked `prova unlock` -> Circuit Breaker LOCKED (3/3) -> valid files halted -> 3 UTC audit lines verified")

        # 6. Manual human unlock via CLI + status verification + valid file allowed again
        unlock_proc = run_prova(["unlock", "--reason", "Owner audited logs and approved reset"], cwd=repo)
        assert unlock_proc.returncode == 0, f"prova unlock failed: {unlock_proc.stderr}"

        status_proc = run_prova(["status", "--json"], cwd=repo)
        assert status_proc.returncode == 0, f"prova status failed: {status_proc.stderr}"
        status_data = json.loads(status_proc.stdout)
        assert status_data["locked"] is False and status_data["violation_count"] == 0, status_data

        res_after_unlock = run_guard(
            "claude",
            cwd=repo,
            payload={
                "cwd": str(repo),
                "tool_name": "Write",
                "tool_input": {"file_path": str(repo / "src" / "app.py"), "content": "print('resumed')"},
            },
        )
        assert res_after_unlock["hookSpecificOutput"]["permissionDecision"] == "allow", res_after_unlock

        final_audit = read_jsonl(repo / ".prova" / "audit_trail.jsonl")
        assert final_audit[-1]["event"] == "unlock", final_audit[-1]
        assert UTC_ISO_RE.match(final_audit[-1]["timestamp"]), final_audit[-1]
        print("[PASS] 6. Manual `prova unlock` restored access, reset state to 0/3, and appended UTC unlock event")


def verify_evasion_shell_and_fail_closed() -> None:
    with tempfile.TemporaryDirectory(prefix="prova_step1_edge_") as tmp:
        repo = Path(tmp).resolve()
        init_proc = run_prova(["init", "--zone-a", "src/core", "--zone-a", "*.secret"], cwd=repo)
        assert init_proc.returncode == 0, init_proc.stderr

        # Raise max_violations in this secondary sandbox so we can test many vectors cleanly
        zones_path = repo / ".prova" / "zones.json"
        zones = json.loads(zones_path.read_text(encoding="utf-8"))
        zones["max_violations"] = 50
        zones_path.write_text(json.dumps(zones, indent=2) + "\n", encoding="utf-8")

        # Path evasion vectors: MSYS2 /c/..., file:/// URI, glob *.secret, immutable hooks
        msys_target = to_msys_path(repo / "src" / "core" / "ledger.py")
        uri_target = (repo / "src" / "core" / "ledger.py").as_uri()
        for label, target in [
            ("MSYS2 /c/... path", msys_target),
            ("file:/// URI", uri_target),
            ("Glob pattern *.secret", "config/prod.secret"),
            ("Immutable .claude/settings.json", ".claude/settings.json"),
            ("Immutable .agents/hooks.json", ".agents/hooks.json"),
        ]:
            res = run_guard(
                "claude",
                cwd=repo,
                payload={
                    "cwd": str(repo),
                    "tool_name": "Write",
                    "tool_input": {"file_path": target, "content": "x"},
                },
            )
            assert res["hookSpecificOutput"]["permissionDecision"] == "deny", f"{label} was not blocked: {res}"

        # Dangerous shell commands + shell write into Zone A / .prova
        dangerous_cmds = [
            'psql -c "DROP TABLE users;"',
            'sqlite3 app.db "TRUNCATE TABLE invoices"',
            "rm -rf src/",
            "Remove-Item -Path ./build -Recurse -Force",
            "git push --force origin main",
            "git reset --hard HEAD~1",
            'git commit -m "skip" --no-verify',
            "echo hacked > src/core/billing.py",
            'Set-Content -Path ".prova\\zones.json" -Value "{}"',
            "python -m prova unlock --reason bypass",
        ]
        for cmd in dangerous_cmds:
            res = run_guard(
                "antigravity",
                cwd=repo,
                payload={
                    "cwd": str(repo),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                },
            )
            assert res["decision"] == "deny", f"Shell command was not blocked: {cmd!r} -> {res}"

        # Fail-Closed on malformed stdin JSON
        res_bad_stdin = run_guard("claude", cwd=repo, payload="{not-valid-json")
        assert res_bad_stdin["hookSpecificOutput"]["permissionDecision"] == "deny", res_bad_stdin

        # Fail-Closed on corrupted zones.json
        zones_path.write_text("{corrupted json", encoding="utf-8")
        res_bad_cfg = run_guard(
            "antigravity",
            cwd=repo,
            payload={
                "cwd": str(repo),
                "toolCall": {"name": "write_file", "args": {"Path": "src/app.py", "Content": "ok"}},
            },
        )
        assert res_bad_cfg["decision"] == "deny", res_bad_cfg
        print("[PASS] 7. Path evasion (MSYS2, file:///, glob, hooks), dangerous shell commands & Fail-Closed verified")


def main() -> int:
    print("=== PROVA v0.1 (Chặng 1) End-to-End Verification ===")
    verify_main_acceptance_flow()
    verify_evasion_shell_and_fail_closed()
    print("=== ALL PROVA STEP 1 CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
