from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from pathlib import Path


def format_bytes(num_bytes: int | float) -> str:
    """Format byte count into a human-readable string."""
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(value) < 1024.0 or unit == "PB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} PB"


def format_timestamp(ts: float | None) -> str | None:
    """Format a POSIX timestamp as an ISO-8601 UTC string."""
    if ts is None or ts <= 0:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def expand_path(raw_path: str) -> str:
    """Expand environment variables and user home tilde, normalizing the path."""
    expanded = os.path.expandvars(os.path.expanduser(raw_path.strip()))
    return os.path.normpath(os.path.abspath(expanded))


def is_link_or_junction(entry: os.DirEntry[str]) -> bool:
    """Return True if a DirEntry is a symlink or NTFS junction (without following it)."""
    try:
        if entry.is_symlink():
            return True
        is_junc = getattr(entry, "is_junction", None)
        if is_junc is not None and is_junc():
            return True
    except OSError:
        return True
    return False


def _build_protected_paths() -> set[str]:
    """Build normalized lowercase set of critical OS and user root directories."""
    candidates = [
        "C:\\",
        "C:\\Windows",
        "C:\\Windows\\System32",
        "C:\\Windows\\SysWOW64",
        "C:\\Windows\\WinSxS",
        "C:\\Program Files",
        "C:\\Program Files (x86)",
        "C:\\ProgramData",
        "C:\\Users",
        os.environ.get("SystemRoot", ""),
        os.environ.get("ProgramFiles", ""),
        os.environ.get("ProgramFiles(x86)", ""),
        os.environ.get("ProgramData", ""),
        os.environ.get("USERPROFILE", ""),
        os.environ.get("APPDATA", ""),
        os.environ.get("LOCALAPPDATA", ""),
    ]
    user_profile = os.environ.get("USERPROFILE", "")
    if user_profile:
        for sub in (
            "Desktop",
            "Documents",
            "Downloads",
            "Pictures",
            "Videos",
            "Music",
            "OneDrive",
            ".ssh",
            ".gnupg",
            ".aws",
            ".kube",
            ".gemini",
        ):
            candidates.append(os.path.join(user_profile, sub))

    protected: set[str] = set()
    for p in candidates:
        if p:
            try:
                protected.add(os.path.normcase(os.path.normpath(os.path.abspath(p))))
            except OSError:
                pass
    return protected


PROTECTED_PATHS: set[str] = _build_protected_paths()


def is_protected_path(path: str) -> tuple[bool, str | None]:
    """Check whether `path` is a protected system/user root that must not be deleted."""
    try:
        resolved = os.path.normcase(os.path.normpath(os.path.abspath(expand_path(path))))
    except OSError as exc:
        return True, f"Invalid path: {exc}"

    # Any drive root like D:\ or C:\
    drive, tail = os.path.splitdrive(resolved)
    if tail in ("", "\\", "/"):
        return True, f"Cannot delete drive root '{drive}\\'"

    if resolved in PROTECTED_PATHS:
        return True, f"Path '{path}' is a protected Windows or user directory"

    # Prevent deleting direct parents of Windows system dirs or user profile
    for prot in ("c:\\windows", os.path.normcase(os.environ.get("USERPROFILE", ""))):
        if prot and resolved == os.path.dirname(prot):
            return True, f"Path '{path}' is a protected parent directory"

    # Never touch Windows core files or System32 descendants directly
    win_sys = os.path.normcase(os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32"))
    if resolved == win_sys or resolved.startswith(win_sys + os.sep):
        return True, f"Path '{path}' is inside Windows\\System32"

    return False, None


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges on Windows."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def fast_dir_size(
    path: str,
    *,
    deadline: float | None = None,
) -> tuple[int, int, int, int, bool]:
    """
    Iteratively calculate total bytes, file count, dir count, and errors for `path`
    using os.scandir without following symlinks or NTFS junctions.

    Returns (total_bytes, file_count, dir_count, error_count, timed_out).
    """
    total_bytes = 0
    file_count = 0
    dir_count = 0
    error_count = 0
    timed_out = False

    stack: list[str] = [path]
    steps = 0

    while stack:
        current = stack.pop()
        steps += 1
        if deadline is not None and (steps & 63) == 0 and time.monotonic() > deadline:
            timed_out = True
            break

        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if is_link_or_junction(entry):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            dir_count += 1
                            stack.append(entry.path)
                        else:
                            st = entry.stat(follow_symlinks=False)
                            total_bytes += st.st_size
                            file_count += 1
                    except OSError:
                        error_count += 1
        except OSError:
            error_count += 1

    return total_bytes, file_count, dir_count, error_count, timed_out


def safe_path_within(root: str, target: str) -> bool:
    """Return True if `target` resolves inside `root` (or equals `root`)."""
    r = Path(expand_path(root)).resolve()
    t = Path(expand_path(target)).resolve()
    return t == r or r in t.parents
