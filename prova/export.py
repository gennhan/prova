"""Vendor-Free Handover Export Gate (`prova export`) for PROVA v1.0 (C11)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from prova.guard import PROVA_DIR_NAME
from prova.hashing import canonical_sha256, hash_file
from prova.stack_packs import resolve_pack_command

FORBIDDEN_EXPORT_DIRS: frozenset[str] = frozenset(
    {
        ".prova",
        ".claude",
        ".agents",
        ".git",
        "__pycache__",
        ".venv",
        "node_modules",
    }
)

FORBIDDEN_EXPORT_FILES: frozenset[str] = frozenset(
    {
        "CLAUDE.md",
        "GEMINI.md",
    }
)

_EXPORT_DIRS: tuple[str, ...] = ("src", "tests", "acceptance_tests")
_SAFE_TOP_LEVEL_FILES: tuple[str, ...] = (
    "README.md",
    "pyproject.toml",
    "requirements.txt",
    "package.json",
    "tsconfig.json",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "LICENSE",
)


class ExportGateError(Exception):
    """Raised when Vendor-Free export fails."""


def _copy_clean_tree(src_dir: Path, dst_dir: Path) -> list[str]:
    copied: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in FORBIDDEN_EXPORT_DIRS)
        rel_dir = Path(dirpath).relative_to(src_dir)
        target_dir = dst_dir / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for filename in sorted(filenames):
            if filename in FORBIDDEN_EXPORT_FILES or filename.endswith((".pyc", ".pyo")):
                continue
            src_file = Path(dirpath) / filename
            dst_file = target_dir / filename
            shutil.copy2(src_file, dst_file)
            copied.append((Path(dst_dir.name) / rel_dir / filename).as_posix())
    return copied


def _resolve_verify_cmd(cmd: str) -> str:
    resolved = resolve_pack_command(cmd.strip())
    py_exe = Path(sys.executable).resolve().as_posix()
    if resolved.startswith("python "):
        return f'"{py_exe}" ' + resolved[len("python ") :]
    return resolved


def export_handover(
    project_root: Path | str,
    out_dir: Path | str,
    verify_cmd: str | None = None,
) -> dict[str, Any]:
    """Export a clean, vendor-free deliverable without `.prova/`, `.claude/`, `.agents/`, `.git/`."""
    root = Path(project_root).resolve()
    dest = Path(out_dir).resolve()

    if dest == root or root in dest.parents and dest.name in FORBIDDEN_EXPORT_DIRS:
        raise ExportGateError(f"Unsafe export destination: {dest}")

    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)

    exported_files: list[str] = []

    # 1. Copy clean source & test directories
    for folder_name in _EXPORT_DIRS:
        src_folder = root / folder_name
        if src_folder.is_dir():
            exported_files.extend(_copy_clean_tree(src_folder, dest / folder_name))

    # 2. Copy safe top-level project files
    for fname in _SAFE_TOP_LEVEL_FILES:
        src_file = root / fname
        if src_file.is_file() and fname not in FORBIDDEN_EXPORT_FILES:
            shutil.copy2(src_file, dest / fname)
            exported_files.append(fname)

    # 3. Export SSOT business rules & charter as standalone vendor-free documentation
    ssot_dir = root / PROVA_DIR_NAME / "ssot"
    if ssot_dir.is_dir():
        docs_out = dest / "docs"
        for src_name, dst_name in (
            ("business_rules.json", "business_rules_export.json"),
            ("charter.json", "charter_export.json"),
        ):
            src_doc = ssot_dir / src_name
            if src_doc.is_file():
                docs_out.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_doc, docs_out / dst_name)
                exported_files.append(f"docs/{dst_name}")

    # 4. Assert zero PROVA / IDE / Git artifacts exist in exported directory
    leaked: list[str] = []
    for entry in dest.rglob("*"):
        if entry.name in FORBIDDEN_EXPORT_DIRS or entry.name in FORBIDDEN_EXPORT_FILES:
            leaked.append(entry.relative_to(dest).as_posix())
    vendor_free_verified = len(leaked) == 0

    # 5. Compute deterministic manifest SHA-256 of exported files
    file_hashes = {
        rel: hash_file(dest / rel)
        for rel in sorted(exported_files)
        if (dest / rel).is_file()
    }
    export_sha256 = canonical_sha256(file_hashes)

    # 6. Optionally run independent verification command inside clean exported directory
    verification: dict[str, Any] | None = None
    verify_passed = True
    if verify_cmd:
        resolved_cmd = _resolve_verify_cmd(verify_cmd)
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("PROVA_")}
        t0 = time.perf_counter()
        proc = subprocess.run(
            resolved_cmd,
            shell=True,
            cwd=str(dest),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        duration_ms = int(round((time.perf_counter() - t0) * 1000))
        verify_passed = proc.returncode == 0
        verification = {
            "command": verify_cmd,
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
            "passed": verify_passed,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }

    passed = vendor_free_verified and verify_passed and len(exported_files) > 0
    return {
        "passed": passed,
        "out_dir": str(dest),
        "exported_file_count": len(exported_files),
        "exported_files": sorted(exported_files),
        "vendor_free_verified": vendor_free_verified,
        "leaked_artifacts": leaked,
        "export_sha256": export_sha256,
        "verification": verification,
    }
