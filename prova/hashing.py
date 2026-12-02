"""Deterministic canonical JSON hashing, file/module SHA-256, and Git snapshots."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".prova",
        "__pycache__",
        "node_modules",
        ".venv",
    }
)


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to canonical UTF-8 JSON bytes (sorted keys, compact separators)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    """Return the hex SHA-256 digest of the canonical JSON representation of `obj`."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def hash_file(path: Path | str) -> str:
    """Compute the SHA-256 hex digest of a file's raw bytes."""
    file_path = Path(path)
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def compute_module_hashes(
    project_root: Path | str,
    ignore_dirs: set[str] | frozenset[str] | None = None,
) -> dict[str, str]:
    """Compute sorted `{posix_rel_path: sha256}` for all source files under `project_root`."""
    root = Path(project_root).resolve()
    ignored = set(DEFAULT_IGNORE_DIRS) if ignore_dirs is None else set(ignore_dirs)
    ignored_lower = {d.lower() for d in ignored}

    hashes: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in ignored and d.lower() not in ignored_lower
        )
        for filename in sorted(filenames):
            full_path = Path(dirpath) / filename
            if not full_path.is_file():
                continue
            rel_posix = full_path.relative_to(root).as_posix()
            hashes[rel_posix] = hash_file(full_path)

    return dict(sorted(hashes.items()))


def _run_git(project_root: Path, git_args: list[str]) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", *git_args],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return None


def get_git_snapshot(project_root: Path | str) -> dict[str, Any]:
    """Capture current Git HEAD commit SHA, tree SHA, and dirty file list."""
    root = Path(project_root).resolve()

    inside = _run_git(root, ["rev-parse", "--is-inside-work-tree"])
    if inside is None or inside.returncode != 0 or inside.stdout.strip().lower() != "true":
        return {
            "status": "NO_GIT",
            "git_commit_sha": "NO_GIT",
            "git_tree_sha": "NO_GIT",
            "dirty_files": [],
        }

    head_proc = _run_git(root, ["rev-parse", "HEAD"])
    tree_proc = _run_git(root, ["rev-parse", "HEAD^{tree}"])
    status_proc = _run_git(root, ["status", "--porcelain"])

    dirty_files: list[str] = []
    if status_proc is not None and status_proc.returncode == 0:
        for line in status_proc.stdout.splitlines():
            if line.strip():
                dirty_files.append(line.rstrip())
        dirty_files.sort()

    if head_proc is None or head_proc.returncode != 0:
        return {
            "status": "UNCOMMITTED",
            "git_commit_sha": "UNCOMMITTED",
            "git_tree_sha": "UNCOMMITTED",
            "dirty_files": dirty_files,
        }

    commit_sha = head_proc.stdout.strip()
    tree_sha = (
        tree_proc.stdout.strip()
        if tree_proc is not None and tree_proc.returncode == 0
        else "UNCOMMITTED"
    )
    repo_status = "DIRTY" if dirty_files else "CLEAN"

    return {
        "status": repo_status,
        "git_commit_sha": commit_sha,
        "git_tree_sha": tree_sha,
        "dirty_files": dirty_files,
    }
