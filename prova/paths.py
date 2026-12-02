"""Windows-hardened path normalization and pattern matching for PROVA.

Handles case-insensitivity, mixed separators, relative `..` traversal,
Git Bash / MSYS2 drive paths (`/c/...` -> `C:\\...`), `file:///` URIs,
sub-directory prefix matching, and glob (`fnmatch`) rules.
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from urllib.parse import unquote, urlparse

_MSYS_DRIVE_RE = re.compile(r"^/([a-zA-Z])(?:/(.*)|$)")
_CYGDRIVE_RE = re.compile(r"^/cygdrive/([a-zA-Z])(?:/(.*)|$)", re.IGNORECASE)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:[\\/]")
_EXTENDED_PREFIX_RE = re.compile(r"^\\\\\?\\")
_GLOB_CHARS = ("*", "?", "[")


def _strip_outer_quotes(raw: str) -> str:
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1].strip()
    return text


def _decode_file_uri(raw: str) -> str:
    if not raw.lower().startswith("file://"):
        return raw

    parsed = urlparse(raw)
    netloc = unquote(parsed.netloc or "")
    path_part = unquote(parsed.path or "")

    # UNC URI: file://server/share/file -> \\server\share\file
    if netloc and netloc.lower() != "localhost":
        unc_tail = path_part.replace("/", "\\")
        return f"\\\\{netloc}{unc_tail}"

    # Local Windows drive URI: file:///C:/foo -> C:/foo
    if re.match(r"^/[a-zA-Z]:", path_part):
        return path_part[1:]

    # Local MSYS2 style inside URI: file:///c/foo -> /c/foo (handled next)
    return path_part


def _convert_msys_path(raw: str) -> str:
    match = _CYGDRIVE_RE.match(raw) or _MSYS_DRIVE_RE.match(raw)
    if not match:
        return raw
    drive = match.group(1).upper()
    rest = match.group(2) or ""
    rest = rest.replace("/", "\\")
    return f"{drive}:\\{rest}"


def preprocess_raw_path(raw: str) -> str:
    """Decode URIs, strip extended prefixes, and translate MSYS2/Git Bash paths."""
    cleaned = _strip_outer_quotes(raw)
    if not cleaned:
        return ""
    cleaned = _decode_file_uri(cleaned)
    cleaned = _EXTENDED_PREFIX_RE.sub("", cleaned)
    cleaned = _convert_msys_path(cleaned)
    return cleaned


def is_glob_pattern(pattern: str) -> bool:
    return any(ch in pattern for ch in _GLOB_CHARS)


def normalize_path(raw_path: str, repo_root: Path | str | None = None) -> str:
    """Normalize any path into a canonical case-normalized filesystem path.

    Uses `Path.resolve(strict=False)` followed by `os.path.normcase` so
    case variations, mixed slashes, `..` traversal, MSYS2 `/c/...` paths,
    and `file:///` URIs resolve to identical strings on Windows.
    """
    cleaned = preprocess_raw_path(raw_path)
    if not cleaned:
        return ""

    base = Path(repo_root).resolve(strict=False) if repo_root is not None else Path.cwd().resolve(strict=False)

    # Detect explicit absolute paths (Windows drive, UNC, or POSIX root)
    is_win_abs = bool(_WINDOWS_DRIVE_RE.match(cleaned)) or cleaned.startswith("\\\\")
    candidate = Path(cleaned)

    if is_win_abs or candidate.is_absolute():
        resolved = candidate.resolve(strict=False)
    else:
        resolved = (base / candidate).resolve(strict=False)

    return os.path.normcase(str(resolved))


def _to_posix_norm(norm_path: str) -> str:
    return norm_path.replace("\\", "/").lower()


def _relative_posix(norm_target: str, norm_root: str) -> str | None:
    root_prefix = norm_root.rstrip("\\/")
    if norm_target == root_prefix:
        return "."
    sep = os.sep
    if norm_target.startswith(root_prefix + sep):
        rel = norm_target[len(root_prefix) + 1 :]
        return rel.replace("\\", "/").lower()
    return None


def _match_glob(norm_target: str, pattern: str, norm_root: str) -> bool:
    target_posix = _to_posix_norm(norm_target)
    rel_posix = _relative_posix(norm_target, norm_root)
    cleaned = preprocess_raw_path(pattern)
    pat_posix = cleaned.replace("\\", "/").lower()

    while pat_posix.startswith("./"):
        pat_posix = pat_posix[2:]

    # Absolute glob pattern
    if _WINDOWS_DRIVE_RE.match(cleaned) or cleaned.startswith("\\\\") or pat_posix.startswith("/"):
        return fnmatch.fnmatchcase(target_posix, pat_posix)

    candidates = [pat_posix]
    # Support `**/*.ext` matching root-level files like `.env`
    if pat_posix.startswith("**/"):
        candidates.append(pat_posix[3:])
    # Support `dir/**` matching `dir` itself as well as descendants
    if pat_posix.endswith("/**"):
        base_prefix = pat_posix[:-3].rstrip("/")
        if base_prefix and rel_posix == base_prefix:
            return True
        if base_prefix:
            candidates.append(f"{base_prefix}/*")

    root_posix = _to_posix_norm(norm_root).rstrip("/")
    basename = target_posix.rsplit("/", 1)[-1]

    for pat in candidates:
        if rel_posix is not None and fnmatch.fnmatchcase(rel_posix, pat):
            return True
        full_pat = f"{root_posix}/{pat}"
        if fnmatch.fnmatchcase(target_posix, full_pat):
            return True
        # Bare filename glob like `*.key` or `.env*`
        if "/" not in pat and fnmatch.fnmatchcase(basename, pat):
            return True

    return False


def matches_protected_path(
    target_path: str,
    pattern: str,
    repo_root: Path | str,
) -> bool:
    """Return True if `target_path` matches `pattern` (exact, subpath, or glob)."""
    cleaned_target = preprocess_raw_path(target_path)
    cleaned_pattern = preprocess_raw_path(pattern)
    if not cleaned_target or not cleaned_pattern:
        return False

    norm_root = normalize_path(str(repo_root), repo_root)
    norm_target = normalize_path(cleaned_target, repo_root)

    if is_glob_pattern(cleaned_pattern):
        return _match_glob(norm_target, cleaned_pattern, norm_root)

    norm_pattern = normalize_path(cleaned_pattern, repo_root)
    if not norm_pattern:
        return False

    if norm_target == norm_pattern:
        return True

    prefix = norm_pattern.rstrip("\\/") + os.sep
    return norm_target.startswith(prefix)


def find_matching_rule(
    target_path: str,
    patterns: list[str] | tuple[str, ...],
    repo_root: Path | str,
) -> str | None:
    """Return the first matching pattern for `target_path`, or None."""
    for pattern in patterns:
        if isinstance(pattern, str) and matches_protected_path(target_path, pattern, repo_root):
            return pattern
    return None
