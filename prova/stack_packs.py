"""Offline JSON Stack Packs (7/7) and T2 Fake-Data Scanner for PROVA v1.0."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from prova import EVIDENCE_SCHEMA_VERSION
from prova.hashing import DEFAULT_IGNORE_DIRS

PROVA_DIR_NAME = ".prova"
STACK_PACKS_DIR_NAME = "stack_packs"


class StackPackError(Exception):
    """Raised when a Stack Pack configuration is missing or invalid."""


DEFAULT_STACK_PACKS: dict[str, dict[str, Any]] = {
    "python": {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "name": "python",
        "description": "Offline Python stack pack (compileall syntax gate + fake-data scan + unittest)",
        "source_extensions": [".py"],
        "t2_commands": [
            '{python} -m compileall -q -x "(\\.git|\\.prova|node_modules|\\.venv)" .'
        ],
        "t3_live_command": "{python} -m unittest discover -v",
        "fake_data_scan": True,
        "extra_fake_data_patterns": [],
        "required_docs": [],
    },
    "web_ts": {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "name": "web_ts",
        "description": "Offline Node/TypeScript stack pack (build/typecheck + fake-data scan + live test runner)",
        "source_extensions": [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"],
        "t2_commands": [
            "npm run build --if-present"
        ],
        "t3_live_command": "npm test",
        "fake_data_scan": True,
        "extra_fake_data_patterns": [],
        "required_docs": [],
    },
    "csharp": {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "name": "csharp",
        "description": "Offline C#/.NET stack pack (dotnet build --no-restore + fake-data scan + dotnet test)",
        "source_extensions": [".cs"],
        "t2_commands": [
            "dotnet build --no-restore"
        ],
        "t3_live_command": "dotnet test --no-build",
        "fake_data_scan": True,
        "extra_fake_data_patterns": [],
        "required_docs": [],
    },
    "go": {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "name": "go",
        "description": "Offline Go stack pack (go vet + fake-data scan + go test)",
        "source_extensions": [".go"],
        "t2_commands": [
            "go vet ./..."
        ],
        "t3_live_command": "go test ./...",
        "fake_data_scan": True,
        "extra_fake_data_patterns": [],
        "required_docs": [],
    },
    "rust": {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "name": "rust",
        "description": "Offline Rust stack pack (cargo check --offline + fake-data scan + cargo test --offline)",
        "source_extensions": [".rs"],
        "t2_commands": [
            "cargo check --offline"
        ],
        "t3_live_command": "cargo test --offline",
        "fake_data_scan": True,
        "extra_fake_data_patterns": [],
        "required_docs": [],
    },
    "java": {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "name": "java",
        "description": "Offline Java/Maven stack pack (mvn -o test-compile + fake-data scan + mvn -o test)",
        "source_extensions": [".java"],
        "t2_commands": [
            "mvn -o test-compile"
        ],
        "t3_live_command": "mvn -o test",
        "fake_data_scan": True,
        "extra_fake_data_patterns": [],
        "required_docs": [],
    },
    "sql_db": {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "name": "sql_db",
        "description": "Offline SQL/Database stack pack (SQL fake-data scan + live DB drill verification)",
        "source_extensions": [".sql"],
        "t2_commands": [],
        "t3_live_command": "{python} -m prova status",
        "fake_data_scan": True,
        "extra_fake_data_patterns": [],
        "required_docs": [],
    },
}

_BUILTIN_FAKE_DATA_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "TODO/FIXME mock marker",
        re.compile(r"\b(?:TODO|FIXME)\s*:\s*mock\b", re.IGNORECASE),
    ),
    (
        "Fake/mock/stub return comment (Python)",
        re.compile(r"\breturn\b[^\r\n]*#\s*(?:fake|mock|stub|dummy)\b", re.IGNORECASE),
    ),
    (
        "Fake/mock/stub return comment (C-style //)",
        re.compile(r"\breturn\b[^\r\n]*//\s*(?:fake|mock|stub|dummy)\b", re.IGNORECASE),
    ),
    (
        "Fake/mock/stub SQL comment (--)",
        re.compile(r"--\s*(?:fake|mock|stub|dummy)\b", re.IGNORECASE),
    ),
    (
        "Hardcoded DUMMY_DATA / FAKE_DATA identifier",
        re.compile(r"\b(?:DUMMY_DATA|FAKE_DATA)\b"),
    ),
    (
        "Empty stub implementation (pass / ... # stub)",
        re.compile(r"(?:\bpass\b|\.\.\.)\s*#\s*(?:stub|fake|mock|todo)\b", re.IGNORECASE),
    ),
)


def write_default_stack_packs(project_root: Path, force: bool = False) -> list[str]:
    """Create all 7 built-in offline Stack Pack JSON files under `.prova/stack_packs/`."""
    packs_dir = project_root / PROVA_DIR_NAME / STACK_PACKS_DIR_NAME
    packs_dir.mkdir(parents=True, exist_ok=True)
    created: list[str] = []

    for pack_name, payload in DEFAULT_STACK_PACKS.items():
        pack_path = packs_dir / f"{pack_name}.json"
        if force or not pack_path.exists():
            pack_path.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            created.append(f".prova/stack_packs/{pack_name}.json")
    return created


def load_stack_pack(project_root: Path, pack_name: str) -> dict[str, Any]:
    """Load and validate an offline Stack Pack from `.prova/stack_packs/<name>.json`."""
    if not pack_name or not re.fullmatch(r"[A-Za-z0-9_-]+", pack_name):
        raise StackPackError(f"Invalid stack pack name: {pack_name!r}")

    pack_path = project_root / PROVA_DIR_NAME / STACK_PACKS_DIR_NAME / f"{pack_name}.json"
    if not pack_path.is_file():
        raise StackPackError(
            f"Stack pack '{pack_name}' not found at {pack_path}. Run `prova init` or add the pack file."
        )

    try:
        data = json.loads(pack_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise StackPackError(f"Corrupted stack pack '{pack_name}' ({pack_path}): {exc}") from exc

    if not isinstance(data, dict):
        raise StackPackError(f"Invalid stack pack '{pack_name}': JSON root must be an object.")

    schema_version = data.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip():
        raise StackPackError(f"Stack pack '{pack_name}' missing valid 'schema_version'.")

    t2_commands = data.get("t2_commands", [])
    if not isinstance(t2_commands, list) or not all(isinstance(c, str) for c in t2_commands):
        raise StackPackError(f"Stack pack '{pack_name}' 't2_commands' must be a list of strings.")

    t3_cmd = data.get("t3_live_command", "")
    if not isinstance(t3_cmd, str) or not t3_cmd.strip():
        raise StackPackError(f"Stack pack '{pack_name}' missing valid 't3_live_command'.")

    source_extensions = data.get("source_extensions", [".py"])
    if not isinstance(source_extensions, list) or not all(isinstance(ext, str) for ext in source_extensions):
        raise StackPackError(
            f"Stack pack '{pack_name}' 'source_extensions' must be a list of strings."
        )

    fake_data_scan = data.get("fake_data_scan", True)
    if not isinstance(fake_data_scan, bool):
        raise StackPackError(f"Stack pack '{pack_name}' 'fake_data_scan' must be a boolean.")

    extra_patterns = data.get("extra_fake_data_patterns", [])
    if not isinstance(extra_patterns, list) or not all(isinstance(p, str) for p in extra_patterns):
        raise StackPackError(
            f"Stack pack '{pack_name}' 'extra_fake_data_patterns' must be a list of strings."
        )
    for pat in extra_patterns:
        try:
            re.compile(pat, re.IGNORECASE)
        except re.error as exc:
            raise StackPackError(f"Invalid regex in 'extra_fake_data_patterns': {pat!r}: {exc}") from exc

    required_docs = data.get("required_docs", [])
    if not isinstance(required_docs, list) or not all(isinstance(d, str) for d in required_docs):
        raise StackPackError(f"Stack pack '{pack_name}' 'required_docs' must be a list of strings.")

    return {
        "schema_version": schema_version,
        "name": data.get("name", pack_name),
        "description": data.get("description", ""),
        "source_extensions": [ext.lower() for ext in source_extensions],
        "t2_commands": t2_commands,
        "t3_live_command": t3_cmd,
        "fake_data_scan": fake_data_scan,
        "extra_fake_data_patterns": extra_patterns,
        "required_docs": required_docs,
    }


def validate_all_stack_packs(project_root: Path | str) -> dict[str, Any]:
    """Validate that all 7/7 built-in offline Stack Packs exist and conform to structure."""
    root = Path(project_root).resolve()
    details: dict[str, str] = {}
    passed = 0

    for pack_name in sorted(DEFAULT_STACK_PACKS.keys()):
        try:
            load_stack_pack(root, pack_name)
            details[pack_name] = "PASS"
            passed += 1
        except StackPackError as exc:
            details[pack_name] = f"FAIL: {exc}"

    total = len(DEFAULT_STACK_PACKS)
    return {
        "passed": passed,
        "total": total,
        "all_valid": passed == total,
        "details": details,
    }


def resolve_pack_command(cmd_template: str) -> str:
    """Substitute `{python}` with the current quoted POSIX Python executable path."""
    python_exe = Path(sys.executable).resolve().as_posix()
    return cmd_template.replace("{python}", f'"{python_exe}"')


def scan_fake_data(
    project_root: Path | str,
    source_extensions: list[str] | tuple[str, ...],
    extra_patterns: list[str] | None = None,
    ignore_dirs: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Scan source files for fake-data / stub-cheating markers (T2 static gate)."""
    root = Path(project_root).resolve()
    ext_set = {ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in source_extensions}
    ignored = set(DEFAULT_IGNORE_DIRS) if ignore_dirs is None else set(ignore_dirs)
    ignored_lower = {d.lower() for d in ignored}

    patterns: list[tuple[str, re.Pattern[str]]] = list(_BUILTIN_FAKE_DATA_PATTERNS)
    if extra_patterns:
        for pat in extra_patterns:
            patterns.append((f"Custom fake-data pattern ({pat})", re.compile(pat, re.IGNORECASE)))

    scanned_files = 0
    findings: list[dict[str, Any]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in ignored and d.lower() not in ignored_lower
        )
        for filename in sorted(filenames):
            full_path = Path(dirpath) / filename
            if not full_path.is_file():
                continue
            if ext_set and full_path.suffix.lower() not in ext_set:
                continue

            scanned_files += 1
            rel_posix = full_path.relative_to(root).as_posix()
            try:
                text = full_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            for lineno, line in enumerate(text.splitlines(), start=1):
                for rule_name, regex in patterns:
                    if regex.search(line):
                        findings.append(
                            {
                                "file": rel_posix,
                                "line": lineno,
                                "rule": rule_name,
                                "snippet": line.strip()[:160],
                            }
                        )

    return {
        "passed": len(findings) == 0,
        "scanned_files": scanned_files,
        "findings": findings,
    }
