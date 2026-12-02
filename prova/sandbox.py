"""Zero-Egress Sandbox command builder and Active Egress Probe (PROVA v0.3)."""

from __future__ import annotations

import re
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_PINNED_DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$", re.IGNORECASE)
_VALID_RUNTIMES = ("docker", "podman")


class SandboxConfigError(Exception):
    """Raised when sandbox configuration violates Zero-Egress or image-pinning rules."""


def run_egress_probe(timeout_sec: float = 1.5) -> dict[str, Any]:
    """Actively probe DNS and external TCP connectivity to verify Zero-Egress isolation.

    Returns `status == "BLOCKED_VERIFIED"` only when every external probe fails;
    returns `status == "EGRESS_DETECTED"` if any external DNS/TCP connection succeeds.
    """
    probes: list[dict[str, Any]] = []
    egress_detected = False

    # 1. External DNS probe
    try:
        prev_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout_sec)
        try:
            infos = socket.getaddrinfo("example.com", 80, type=socket.SOCK_STREAM)
        finally:
            socket.setdefaulttimeout(prev_timeout)
        if infos:
            egress_detected = True
            probes.append(
                {
                    "probe": "dns:example.com",
                    "blocked": False,
                    "detail": f"resolved {infos[0][4][0]}",
                }
            )
        else:
            probes.append({"probe": "dns:example.com", "blocked": True, "detail": "empty result"})
    except OSError as exc:
        probes.append({"probe": "dns:example.com", "blocked": True, "detail": str(exc)})

    # 2. External TCP probes (1.1.1.1:53 and example.com:80)
    for host, port in (("1.1.1.1", 53), ("example.com", 80)):
        label = f"tcp:{host}:{port}"
        try:
            with socket.create_connection((host, port), timeout=timeout_sec):
                egress_detected = True
                probes.append({"probe": label, "blocked": False, "detail": "tcp connected"})
        except OSError as exc:
            probes.append({"probe": label, "blocked": True, "detail": str(exc)})

    status = "EGRESS_DETECTED" if egress_detected else "BLOCKED_VERIFIED"
    return {
        "status": status,
        "egress_blocked": not egress_detected,
        "timeout_sec": timeout_sec,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "probes": probes,
    }


def build_docker_sandbox_cmd(
    project_root: Path | str,
    image_digest: str,
    inner_cmd: str | list[str],
    runtime: str = "docker",
) -> list[str]:
    """Build a hardened Zero-Egress Docker/Podman command with strict image digest pinning."""
    if runtime not in _VALID_RUNTIMES:
        raise SandboxConfigError(f"Unsupported runtime {runtime!r}; expected one of {_VALID_RUNTIMES}.")

    digest = (image_digest or "").strip()
    if not _PINNED_DIGEST_RE.match(digest):
        raise SandboxConfigError(
            f"Floating or unpinned container image rejected: {image_digest!r}. "
            "Must pin immutable digest using '<image>@sha256:<64-hex-chars>'."
        )

    if isinstance(inner_cmd, str):
        if not inner_cmd.strip():
            raise SandboxConfigError("inner_cmd must be non-empty.")
        cmd_tail = ["sh", "-c", inner_cmd]
    elif isinstance(inner_cmd, list) and inner_cmd and all(isinstance(c, str) and c for c in inner_cmd):
        cmd_tail = list(inner_cmd)
    else:
        raise SandboxConfigError("inner_cmd must be a non-empty string or list of strings.")

    mount_src = Path(project_root).resolve().as_posix()

    return [
        runtime,
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=256m",
        "-v",
        f"{mount_src}:/workspace:ro",
        "-w",
        "/workspace",
        digest,
        *cmd_tail,
    ]
