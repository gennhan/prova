"""Diff-Scoped AST Mutation Testing Engine (100% Python stdlib `ast`) for PROVA v1.0."""

from __future__ import annotations

import ast
import copy
import json
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from prova import V1_SCHEMA_VERSION
from prova.guard import PROVA_DIR_NAME, append_audit_event
from prova.hashing import canonical_sha256, hash_file
from prova.stack_packs import resolve_pack_command

MUTATIONS_REL_DIR = Path(PROVA_DIR_NAME) / "evidence" / "mutations"

_CMP_SWAPS: dict[type[ast.cmpop], tuple[type[ast.cmpop], str, str]] = {
    ast.Eq: (ast.NotEq, "==", "!="),
    ast.NotEq: (ast.Eq, "!=", "=="),
    ast.Lt: (ast.GtE, "<", ">="),
    ast.GtE: (ast.Lt, ">=", "<"),
    ast.Gt: (ast.LtE, ">", "<="),
    ast.LtE: (ast.Gt, "<=", ">"),
}

_BINOP_SWAPS: dict[type[ast.operator], tuple[type[ast.operator], str, str]] = {
    ast.Add: (ast.Sub, "+", "-"),
    ast.Sub: (ast.Add, "-", "+"),
}

_BOOLOP_SWAPS: dict[type[ast.boolop], tuple[type[ast.boolop], str, str]] = {
    ast.And: (ast.Or, "and", "or"),
    ast.Or: (ast.And, "or", "and"),
}

_COPY_IGNORE_NAMES = shutil.ignore_patterns(
    ".git",
    "__pycache__",
    "*.pyc",
    ".venv",
    "node_modules",
)


class MutationError(Exception):
    """Raised when mutation testing inputs are invalid."""


@dataclass(frozen=True)
class MutationSite:
    index: int
    file_rel: str
    lineno: int
    kind: str  # "compare" | "binop" | "boolop" | "bool_const"
    sub_index: int
    original_op: str
    mutated_op: str


def _is_main_guard(node: ast.AST) -> bool:
    if not isinstance(node, ast.If):
        return False
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]
    return (
        isinstance(left, ast.Name)
        and left.id == "__name__"
        and isinstance(right, ast.Constant)
        and right.value == "__main__"
    )


def _iter_mutable_nodes(tree: ast.AST) -> list[ast.AST]:
    """Deterministic preorder traversal skipping `if __name__ == '__main__':` guards."""
    nodes: list[ast.AST] = []

    def _visit(node: ast.AST) -> None:
        if _is_main_guard(node):
            return
        nodes.append(node)
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(tree)
    return nodes


def _collect_sites(tree: ast.AST, file_rel: str) -> list[MutationSite]:
    sites: list[MutationSite] = []
    for node_idx, node in enumerate(_iter_mutable_nodes(tree)):
        lineno = int(getattr(node, "lineno", 0))
        if isinstance(node, ast.Compare):
            for op_idx, op in enumerate(node.ops):
                swap = _CMP_SWAPS.get(type(op))
                if swap is not None:
                    _, orig_sym, mut_sym = swap
                    sites.append(
                        MutationSite(
                            index=node_idx,
                            file_rel=file_rel,
                            lineno=lineno,
                            kind="compare",
                            sub_index=op_idx,
                            original_op=orig_sym,
                            mutated_op=mut_sym,
                        )
                    )
        elif isinstance(node, ast.BinOp):
            swap = _BINOP_SWAPS.get(type(node.op))
            if swap is not None:
                _, orig_sym, mut_sym = swap
                sites.append(
                    MutationSite(
                        index=node_idx,
                        file_rel=file_rel,
                        lineno=lineno,
                        kind="binop",
                        sub_index=0,
                        original_op=orig_sym,
                        mutated_op=mut_sym,
                    )
                )
        elif isinstance(node, ast.BoolOp):
            swap = _BOOLOP_SWAPS.get(type(node.op))
            if swap is not None:
                _, orig_sym, mut_sym = swap
                sites.append(
                    MutationSite(
                        index=node_idx,
                        file_rel=file_rel,
                        lineno=lineno,
                        kind="boolop",
                        sub_index=0,
                        original_op=orig_sym,
                        mutated_op=mut_sym,
                    )
                )
        elif isinstance(node, ast.Constant) and type(node.value) is bool:
            orig_sym = "True" if node.value else "False"
            mut_sym = "False" if node.value else "True"
            sites.append(
                MutationSite(
                    index=node_idx,
                    file_rel=file_rel,
                    lineno=lineno,
                    kind="bool_const",
                    sub_index=0,
                    original_op=orig_sym,
                    mutated_op=mut_sym,
                )
            )
    return sites


def _apply_mutation(tree: ast.AST, site: MutationSite) -> str:
    cloned = copy.deepcopy(tree)
    nodes = _iter_mutable_nodes(cloned)
    target = nodes[site.index]

    if site.kind == "compare" and isinstance(target, ast.Compare):
        op_cls = _CMP_SWAPS[type(target.ops[site.sub_index])][0]
        target.ops[site.sub_index] = op_cls()
    elif site.kind == "binop" and isinstance(target, ast.BinOp):
        op_cls = _BINOP_SWAPS[type(target.op)][0]
        target.op = op_cls()
    elif site.kind == "boolop" and isinstance(target, ast.BoolOp):
        op_cls = _BOOLOP_SWAPS[type(target.op)][0]
        target.op = op_cls()
    elif site.kind == "bool_const" and isinstance(target, ast.Constant) and type(target.value) is bool:
        target.value = not target.value
    else:
        raise MutationError(f"Failed to apply mutation at site {site}")

    ast.fix_missing_locations(cloned)
    return ast.unparse(cloned) + "\n"


def _resolve_test_command(test_cmd: str) -> str:
    cmd = resolve_pack_command(test_cmd.strip())
    py_exe = Path(sys.executable).resolve().as_posix()
    if cmd.startswith("python "):
        return f'"{py_exe}" ' + cmd[len("python ") :]
    return cmd


def run_diff_mutation(
    project_root: Path | str,
    target_files: list[str],
    test_cmd: str,
    min_score: float = 85.0,
) -> dict[str, Any]:
    """Run AST mutation testing on an isolated copy of `project_root` and seal SHA-256 report."""
    root = Path(project_root).resolve()
    if not target_files:
        raise MutationError("At least one target Python file is required for mutation testing.")
    if not test_cmd or not test_cmd.strip():
        raise MutationError("test_cmd must be non-empty.")

    normalized_targets: list[str] = []
    parsed_trees: dict[str, tuple[str, ast.AST]] = {}
    target_hashes: dict[str, str] = {}

    for raw in target_files:
        rel_path = Path(raw.strip()).as_posix()
        while rel_path.startswith("./"):
            rel_path = rel_path[2:]
        full = (root / rel_path).resolve()
        if not full.is_file():
            raise MutationError(f"Mutation target file not found: {rel_path}")
        source = full.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError as exc:
            raise MutationError(f"Cannot parse Python AST for {rel_path}: {exc}") from exc
        normalized_targets.append(rel_path)
        parsed_trees[rel_path] = (source, tree)
        target_hashes[rel_path] = hash_file(full)

    resolved_cmd = _resolve_test_command(test_cmd)
    t_start = time.perf_counter()

    mutant_results: list[dict[str, Any]] = []
    killed = 0
    survived = 0
    baseline_passed = True
    baseline_stderr = ""

    with tempfile.TemporaryDirectory(prefix="prova_mutate_") as tmp_dir:
        sandbox_repo = Path(tmp_dir) / "repo"
        shutil.copytree(root, sandbox_repo, ignore=_COPY_IGNORE_NAMES)

        # Baseline test run on unmutated copy
        base_proc = subprocess.run(
            resolved_cmd,
            shell=True,
            cwd=str(sandbox_repo),
            capture_output=True,
            text=True,
            check=False,
        )
        if base_proc.returncode != 0:
            baseline_passed = False
            baseline_stderr = (base_proc.stderr or base_proc.stdout)[-500:]
        else:
            mutant_num = 0
            for rel_path in normalized_targets:
                original_source, tree = parsed_trees[rel_path]
                sites = _collect_sites(tree, rel_path)
                sandbox_file = sandbox_repo / rel_path

                for site in sites:
                    mutant_num += 1
                    mutated_source = _apply_mutation(tree, site)
                    sandbox_file.write_text(mutated_source, encoding="utf-8")
                    try:
                        proc = subprocess.run(
                            resolved_cmd,
                            shell=True,
                            cwd=str(sandbox_repo),
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                    finally:
                        sandbox_file.write_text(original_source, encoding="utf-8")

                    if proc.returncode != 0:
                        status = "KILLED"
                        killed += 1
                    else:
                        status = "SURVIVED"
                        survived += 1

                    mutant_results.append(
                        {
                            "id": f"M{mutant_num:03d}",
                            "file": site.file_rel,
                            "line": site.lineno,
                            "kind": site.kind,
                            "original": site.original_op,
                            "mutated": site.mutated_op,
                            "status": status,
                            "test_exit_code": proc.returncode,
                        }
                    )

    duration_ms = int(round((time.perf_counter() - t_start) * 1000))
    total = killed + survived
    mutation_score = round((killed / total) * 100.0, 2) if total > 0 else 0.0
    passed = baseline_passed and total > 0 and mutation_score >= float(min_score)
    verdict = "PASS" if passed else "FAIL"

    now = datetime.now(timezone.utc)
    timestamp_utc = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    timestamp_slug = now.strftime("%Y%m%dT%H%M%SZ")
    run_id = uuid.uuid4().hex[:8]

    report_body: dict[str, Any] = {
        "schema_version": V1_SCHEMA_VERSION,
        "run_id": run_id,
        "timestamp_utc": timestamp_utc,
        "target_files": normalized_targets,
        "target_hashes": target_hashes,
        "test_cmd": test_cmd,
        "min_score": float(min_score),
        "baseline_passed": baseline_passed,
        "baseline_error": baseline_stderr,
        "total": total,
        "killed": killed,
        "survived": survived,
        "mutation_score": mutation_score,
        "duration_ms": duration_ms,
        "verdict": verdict,
        "mutants": mutant_results,
    }
    mutation_sha256 = canonical_sha256(report_body)
    report_full = {**report_body, "mutation_sha256": mutation_sha256}

    out_dir = root / MUTATIONS_REL_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    report_filename = f"mutation_{timestamp_slug}_{run_id}.json"
    report_path = out_dir / report_filename
    report_path.write_text(
        json.dumps(report_full, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    if (root / PROVA_DIR_NAME).is_dir():
        append_audit_event(
            root,
            {
                "event": "mutation",
                "decision": verdict,
                "client": "prova_cli",
                "tool": "prova mutate",
                "category": "diff_mutation",
                "target": f".prova/evidence/mutations/{report_filename}",
                "rule": f"min_score>={min_score}",
                "total": total,
                "killed": killed,
                "survived": survived,
                "mutation_score": mutation_score,
                "mutation_sha256": mutation_sha256,
            },
        )

    return {
        "report": report_full,
        "report_filename": report_filename,
        "report_path": str(report_path),
        "passed": passed,
    }


def has_valid_mutation_pass(project_root: Path | str) -> tuple[bool, str]:
    """Verify a fresh, untampered PASS mutation report matching current target file hashes."""
    root = Path(project_root).resolve()
    mdir = root / MUTATIONS_REL_DIR
    if not mdir.is_dir():
        return False, "No sealed mutation report found under .prova/evidence/mutations/."

    files = sorted(
        p for p in mdir.iterdir() if p.is_file() and p.name.startswith("mutation_") and p.suffix == ".json"
    )
    if not files:
        return False, "No mutation test evidence found. Run `prova mutate --files ... --cmd ...`."

    latest_file = files[-1]
    try:
        data = json.loads(latest_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return False, f"Corrupted mutation report {latest_file.name}: {exc}"

    if not isinstance(data, dict):
        return False, f"Invalid mutation report {latest_file.name}."

    stored_sha = data.get("mutation_sha256")
    body = {k: v for k, v in data.items() if k != "mutation_sha256"}
    if not isinstance(stored_sha, str) or canonical_sha256(body) != stored_sha:
        return False, f"Mutation report {latest_file.name} is TAMPERED."

    if data.get("verdict") != "PASS":
        return (
            False,
            f"Latest mutation report {latest_file.name} failed "
            f"(score={data.get('mutation_score')}%, required>={data.get('min_score')}%).",
        )

    target_hashes = data.get("target_hashes", {})
    if not isinstance(target_hashes, dict) or not target_hashes:
        return False, f"Mutation report {latest_file.name} missing target_hashes."

    for rel_path, sealed_hash in target_hashes.items():
        full = root / rel_path
        if not full.is_file() or hash_file(full) != sealed_hash:
            return (
                False,
                f"Mutation target '{rel_path}' changed since {latest_file.name} was sealed (STALE).",
            )

    return (
        True,
        f"Verified mutation report {latest_file.name} "
        f"(score={data.get('mutation_score')}%, killed={data.get('killed')}/{data.get('total')}).",
    )
