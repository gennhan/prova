"""PROVA 11-Article Constitution (C01-C11), SHA-256 Manifest Lock & OpenSSH Signature Verifier."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from prova import CONSTITUTION_SCHEMA_VERSION
from prova.hashing import canonical_sha256, hash_file
from prova.schemas import CORE_SCHEMAS, SCHEMAS_DIR_NAME

PROVA_DIR_NAME = ".prova"
CONSTITUTION_FILENAME = "constitution.json"
MANIFEST_FILENAME = "constitution_manifest.json"
MANIFEST_SIG_FILENAME = "constitution_manifest.json.sig"
ALLOWED_SIGNERS_FILENAME = "allowed_signers"
SSH_NAMESPACE = "prova-constitution"
SSH_SIGNER_IDENTITY = "prova-owner"


class ConstitutionError(Exception):
    """Raised when constitution locking or verification fails."""


CONSTITUTION_ARTICLES: list[dict[str, str]] = [
    {
        "id": "C01",
        "title": "Mandatory Evidence",
        "rule": "No completion claim is accepted without execution logs and a SHA-256 sealed evidence bundle.",
    },
    {
        "id": "C02",
        "title": "SHA-Bound Auto-Invalidation",
        "rule": "Any code or config edit altering the Git/file SHA immediately invalidates prior evidence (STALE).",
    },
    {
        "id": "C03",
        "title": "Business Truth Sovereignty",
        "rule": "Every business rule is tagged FACT, ASSUMPTION, or UNAPPROVED. Any UNAPPROVED rule halts progression for human approval.",
    },
    {
        "id": "C04",
        "title": "Separation of Powers",
        "rule": "Builders must never modify acceptance tests, governance rules, or self-approve FSM transitions.",
    },
    {
        "id": "C05",
        "title": "Blind Adversarial Isolation",
        "rule": "Critics/Auditors are strictly isolated from Builder chat history and evaluate only code, SSOT, and evidence.",
    },
    {
        "id": "C06",
        "title": "Constitution & Hook Self-Protection",
        "rule": "AI agents are forbidden from modifying .prova/, Hook configs, lowering thresholds, or invoking `prova unlock`.",
    },
    {
        "id": "C07",
        "title": "Brownfield Control Zones",
        "rule": "Strict enforcement of Zone A (Frozen/Read-Only), Zone B (Shared/Approval), and Zone C (Active file_ownership).",
    },
    {
        "id": "C08",
        "title": "Database Safety & 8-Step Migration Drill",
        "rule": "Destructive SQL is forbidden; schema migrations must pass the isolated 8-step DB drill including dirty-data check and rollback.",
    },
    {
        "id": "C09",
        "title": "No Fake Data & No Sneaky Mocks",
        "rule": "Stub cheats, hardcoded dummy arrays, and DB mocks at T3-LIVE are strictly forbidden.",
    },
    {
        "id": "C10",
        "title": "Dual Circuit Breaker",
        "rule": "Exceeding either consecutive Hook violations or consecutive T3-LIVE test failures immediately locks the session and escalates.",
    },
    {
        "id": "C11",
        "title": "Zero External Egress & Vendor-Free Handover",
        "rule": "FULL-mode verification runs in a zero-egress sandbox; exported deliverables run independently of PROVA.",
    },
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_constitution_payload() -> dict[str, Any]:
    return {
        "schema_version": CONSTITUTION_SCHEMA_VERSION,
        "name": "PROVA Governance Constitution",
        "articles": CONSTITUTION_ARTICLES,
    }


def write_default_constitution(project_root: Path, force: bool = False) -> str | None:
    """Write `.prova/constitution.json` containing the 11 immutable articles."""
    target = project_root / PROVA_DIR_NAME / CONSTITUTION_FILENAME
    target.parent.mkdir(parents=True, exist_ok=True)
    if force or not target.exists():
        target.write_text(
            json.dumps(default_constitution_payload(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return f".prova/{CONSTITUTION_FILENAME}"
    return None


def locked_relative_paths() -> list[str]:
    """Return the exact sorted list of governance files protected by the manifest."""
    paths = [
        f"{PROVA_DIR_NAME}/{CONSTITUTION_FILENAME}",
        ".claude/settings.json",
        ".agents/hooks.json",
    ]
    for schema_name in sorted(CORE_SCHEMAS.keys()):
        paths.append(f"{PROVA_DIR_NAME}/{SCHEMAS_DIR_NAME}/{schema_name}")
    return sorted(paths)


def _hash_json_file_pair(file_path: Path, rel_label: str) -> dict[str, str]:
    if not file_path.is_file():
        raise ConstitutionError(f"Missing required governance file for lock: {rel_label}")
    try:
        raw_text = file_path.read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ConstitutionError(f"Invalid JSON in governance file {rel_label}: {exc}") from exc
    return {
        "canonical_sha256": canonical_sha256(parsed),
        "raw_sha256": hash_file(file_path),
    }


def _extract_ssh_public_key(ssh_key_path: Path) -> str:
    pub_path = Path(f"{ssh_key_path}.pub")
    if pub_path.is_file():
        line = pub_path.read_text(encoding="utf-8").strip()
    else:
        proc = subprocess.run(
            ["ssh-keygen", "-y", "-f", str(ssh_key_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            raise ConstitutionError(
                f"Failed to derive public key from {ssh_key_path}: {proc.stderr.strip()}"
            )
        line = proc.stdout.strip()

    parts = line.split()
    if len(parts) < 2:
        raise ConstitutionError(f"Malformed SSH public key content: {line!r}")
    return f"{parts[0]} {parts[1]}"


def lock_constitution(
    project_root: Path | str,
    ssh_key_path: Path | str | None = None,
) -> dict[str, Any]:
    """Generate `.prova/constitution_manifest.json` and optionally sign it with OpenSSH."""
    root = Path(project_root).resolve()
    prova_dir = root / PROVA_DIR_NAME
    if not prova_dir.is_dir():
        raise ConstitutionError(f"PROVA is not initialized in {root}")

    files_map: dict[str, dict[str, str]] = {}
    for rel_path in locked_relative_paths():
        files_map[rel_path] = _hash_json_file_pair(root / rel_path, rel_path)

    signed = ssh_key_path is not None
    manifest_body: dict[str, Any] = {
        "schema_version": CONSTITUTION_SCHEMA_VERSION,
        "locked_at_utc": _utc_now_iso(),
        "signed": signed,
        "ssh_namespace": SSH_NAMESPACE if signed else None,
        "signer_identity": SSH_SIGNER_IDENTITY if signed else None,
        "files": files_map,
    }
    manifest_sha256 = canonical_sha256(manifest_body)
    manifest_full = {**manifest_body, "manifest_sha256": manifest_sha256}

    manifest_path = prova_dir / MANIFEST_FILENAME
    manifest_path.write_text(
        json.dumps(manifest_full, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    sig_path = prova_dir / MANIFEST_SIG_FILENAME
    allowed_signers_path = prova_dir / ALLOWED_SIGNERS_FILENAME

    if ssh_key_path is not None:
        key_path = Path(ssh_key_path).resolve()
        if not key_path.is_file():
            raise ConstitutionError(f"SSH private key not found: {key_path}")

        pubkey = _extract_ssh_public_key(key_path)
        allowed_signers_path.write_text(
            f'{SSH_SIGNER_IDENTITY} namespaces="{SSH_NAMESPACE}" {pubkey}\n',
            encoding="utf-8",
        )

        # Remove stale signature before signing so ssh-keygen writes a fresh file
        if sig_path.exists():
            sig_path.unlink()

        sign_proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "sign",
                "-f",
                str(key_path),
                "-n",
                SSH_NAMESPACE,
                str(manifest_path),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        if sign_proc.returncode != 0 or not sig_path.is_file():
            raise ConstitutionError(
                f"ssh-keygen -Y sign failed (exit {sign_proc.returncode}): "
                f"{sign_proc.stderr.strip() or sign_proc.stdout.strip()}"
            )
    else:
        # Unsigned lock: remove any stale signature files to prevent mismatch
        if sig_path.exists():
            sig_path.unlink()
        if allowed_signers_path.exists():
            allowed_signers_path.unlink()

    return {
        "manifest_path": str(manifest_path),
        "manifest_sha256": manifest_sha256,
        "locked_files": list(files_map.keys()),
        "signed": signed,
        "signature_path": str(sig_path) if signed else None,
        "allowed_signers_path": str(allowed_signers_path) if signed else None,
    }


def has_constitution_manifest(project_root: Path | str) -> bool:
    return (Path(project_root) / PROVA_DIR_NAME / MANIFEST_FILENAME).is_file()


def verify_constitution(project_root: Path | str) -> dict[str, Any]:
    """Verify SHA-256 manifest hashes and (if present) OpenSSH signature."""
    root = Path(project_root).resolve()
    prova_dir = root / PROVA_DIR_NAME
    manifest_path = prova_dir / MANIFEST_FILENAME
    sig_path = prova_dir / MANIFEST_SIG_FILENAME
    allowed_signers_path = prova_dir / ALLOWED_SIGNERS_FILENAME

    if not manifest_path.is_file():
        return {
            "valid": False,
            "locked": False,
            "status": "UNLOCKED",
            "signed": False,
            "errors": [
                "Constitution is not locked (.prova/constitution_manifest.json missing). "
                "Run `prova lock-constitution`."
            ],
        }

    try:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return {
            "valid": False,
            "locked": True,
            "status": "TAMPERED",
            "signed": sig_path.is_file(),
            "errors": [f"TAMPERED: Cannot parse constitution_manifest.json ({exc})."],
        }

    if not isinstance(manifest, dict):
        return {
            "valid": False,
            "locked": True,
            "status": "TAMPERED",
            "signed": sig_path.is_file(),
            "errors": ["TAMPERED: constitution_manifest.json root must be an object."],
        }

    tamper_errors: list[str] = []

    # 1. Verify manifest self-hash
    stored_manifest_sha = manifest.get("manifest_sha256")
    manifest_body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    recomputed_manifest_sha = canonical_sha256(manifest_body)
    if not isinstance(stored_manifest_sha, str) or stored_manifest_sha != recomputed_manifest_sha:
        tamper_errors.append(
            f"TAMPERED: constitution_manifest.json hash mismatch "
            f"(stored={stored_manifest_sha!r}, recomputed={recomputed_manifest_sha})."
        )

    # 2. Verify every required locked file exists and matches both canonical & raw SHA-256
    files_map = manifest.get("files")
    if not isinstance(files_map, dict):
        tamper_errors.append("TAMPERED: constitution_manifest.json missing valid 'files' mapping.")
    else:
        for req_rel in locked_relative_paths():
            if req_rel not in files_map:
                tamper_errors.append(f"TAMPERED: manifest missing required locked file '{req_rel}'.")

        for rel_path, expected in sorted(files_map.items()):
            target = root / rel_path
            if not target.is_file():
                tamper_errors.append(f"TAMPERED: locked file missing: '{rel_path}'.")
                continue
            if not isinstance(expected, dict):
                tamper_errors.append(f"TAMPERED: invalid hash entry for '{rel_path}'.")
                continue
            try:
                actual = _hash_json_file_pair(target, rel_path)
            except ConstitutionError as exc:
                tamper_errors.append(f"TAMPERED: {exc}")
                continue
            if actual["raw_sha256"] != expected.get("raw_sha256"):
                tamper_errors.append(
                    f"TAMPERED: '{rel_path}' raw SHA-256 mismatch "
                    f"(expected={expected.get('raw_sha256')}, actual={actual['raw_sha256']})."
                )
            elif actual["canonical_sha256"] != expected.get("canonical_sha256"):
                tamper_errors.append(
                    f"TAMPERED: '{rel_path}' canonical SHA-256 mismatch "
                    f"(expected={expected.get('canonical_sha256')}, actual={actual['canonical_sha256']})."
                )

    if tamper_errors:
        return {
            "valid": False,
            "locked": True,
            "status": "TAMPERED",
            "signed": bool(manifest.get("signed")) or sig_path.is_file(),
            "errors": tamper_errors,
        }

    # 3. Verify OpenSSH signature if signed or signature artifacts exist
    expects_sig = bool(manifest.get("signed")) or sig_path.is_file() or allowed_signers_path.is_file()
    if expects_sig:
        if not sig_path.is_file() or not allowed_signers_path.is_file():
            return {
                "valid": False,
                "locked": True,
                "status": "SIGNATURE_INVALID",
                "signed": True,
                "errors": [
                    "SIGNATURE_INVALID: Missing constitution_manifest.json.sig or allowed_signers."
                ],
            }

        namespace = manifest.get("ssh_namespace") or SSH_NAMESPACE
        identity = manifest.get("signer_identity") or SSH_SIGNER_IDENTITY
        verify_proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(allowed_signers_path),
                "-I",
                str(identity),
                "-n",
                str(namespace),
                "-s",
                str(sig_path),
            ],
            input=manifest_bytes,
            capture_output=True,
            check=False,
        )
        if verify_proc.returncode != 0:
            err_msg = (
                verify_proc.stderr.decode("utf-8", errors="replace").strip()
                or verify_proc.stdout.decode("utf-8", errors="replace").strip()
            )
            return {
                "valid": False,
                "locked": True,
                "status": "SIGNATURE_INVALID",
                "signed": True,
                "errors": [f"SIGNATURE_INVALID: ssh-keygen -Y verify failed ({err_msg})."],
            }

    return {
        "valid": True,
        "locked": True,
        "status": "VERIFIED",
        "signed": expects_sig,
        "manifest_sha256": stored_manifest_sha,
        "locked_file_count": len(files_map) if isinstance(files_map, dict) else 0,
        "errors": [],
    }
