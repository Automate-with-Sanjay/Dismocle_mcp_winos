from __future__ import annotations

import os
import re
import time
from datetime import UTC, datetime
from pathlib import Path

_WIN_LOCAL_EXTENDED_RE = re.compile(r"^\\\\\?\\([A-Za-z]:\\.*)$")
_WIN_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_ROOT_SYSTEM_FILES = frozenset(
    {
        "hiberfil.sys",
        "pagefile.sys",
        "swapfile.sys",
        "bootmgr",
        "bootnxt",
        "ntldr",
        "boot.ini",
        "dumpstack.log.tmp",
    }
)
_ROOT_SYSTEM_DIRS = frozenset(
    {
        "$recycle.bin",
        "$winreagent",
        "system volume information",
        "recovery",
        "boot",
        "efi",
        "config.msi",
        "msocache",
        "progra~1",
        "progra~2",
        "progra~3",
        "window~1",
    }
)
_USER_CREDENTIAL_FILES = frozenset(
    {
        "ntuser.dat",
        "ntuser.dat.log",
        "ntuser.dat.log1",
        "ntuser.dat.log2",
        "ntuser.ini",
        ".git-credentials",
        ".netrc",
        ".npmrc",
        ".pypirc",
    }
)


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
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip_win_extended_prefix(path: str) -> str:
    """Strip \\\\?\\ prefix from a standard local drive path (\\\\?\\C:\\... -> C:\\...)."""
    m = _WIN_LOCAL_EXTENDED_RE.match(path)
    return m.group(1) if m else path


def is_unc_or_device_path(raw_path: str) -> bool:
    """Return True if `raw_path` is a UNC network path or Windows device namespace path."""
    s = raw_path.strip().replace("/", "\\")
    if s.startswith("\\\\"):
        return _WIN_LOCAL_EXTENDED_RE.match(s) is None
    return False


def _has_reserved_win_name(path: str) -> bool:
    """Return True if any path segment uses a Windows reserved device name."""
    _, tail = os.path.splitdrive(path)
    for part in tail.split(os.sep):
        cleaned = part.rstrip(" .")
        if not cleaned:
            continue
        stem = cleaned.split(".", 1)[0].upper()
        if stem in _WIN_RESERVED_NAMES:
            return True
    return False


def expand_path(raw_path: str) -> str:
    """Expand environment variables and user home tilde, normalizing the path."""
    stripped = raw_path.strip()
    if is_unc_or_device_path(stripped):
        return os.path.normpath(stripped.replace("/", "\\"))
    cleaned = _strip_win_extended_prefix(stripped.replace("/", "\\"))
    expanded = os.path.expandvars(os.path.expanduser(cleaned))
    if is_unc_or_device_path(expanded):
        return os.path.normpath(expanded.replace("/", "\\"))
    expanded = _strip_win_extended_prefix(expanded.replace("/", "\\"))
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


def is_path_or_ancestor_link(path: str) -> bool:
    """Return True if `path` or any of its existing ancestors is a symlink or NTFS junction."""
    cur = os.path.normpath(os.path.abspath(path))
    while cur:
        try:
            if os.path.islink(cur):
                return True
            is_junc = getattr(os.path, "isjunction", None)
            if is_junc is not None and is_junc(cur):
                return True
        except OSError:
            return True
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        cur = parent
    return False


def _norm_case_path(p: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(_strip_win_extended_prefix(p))))


def _build_protected_sets() -> tuple[set[str], set[str], set[str]]:
    """
    Build normalized lowercase sets:
      - protected_roots: exact directory paths that must not be deleted
      - protected_subtrees: directories whose entire descendants are also protected
      - system_cache_exceptions: curated Windows cache paths allowed only for clean_caches
    """
    sys_root = os.environ.get("SystemRoot", "C:\\Windows")
    prog_files = os.environ.get("ProgramFiles", "C:\\Program Files")
    prog_files_x86 = os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")
    prog_data = os.environ.get("ProgramData", "C:\\ProgramData")
    user_profile = os.environ.get("USERPROFILE", "")
    app_data = os.environ.get("APPDATA", "")
    local_app = os.environ.get("LOCALAPPDATA", "")

    root_candidates = [
        "C:\\",
        "C:\\Windows",
        "C:\\Program Files",
        "C:\\Program Files (x86)",
        "C:\\ProgramData",
        "C:\\Users",
        sys_root,
        prog_files,
        prog_files_x86,
        prog_data,
        user_profile,
        app_data,
        local_app,
    ]
    if user_profile:
        root_candidates.append(os.path.dirname(os.path.normpath(user_profile)))
        for sub in (
            "Desktop",
            "Documents",
            "Downloads",
            "Pictures",
            "Videos",
            "Music",
            "OneDrive",
            "Dropbox",
            "Google Drive",
            "iCloudDrive",
            "AppData",
            "AppData\\Local",
            "AppData\\LocalLow",
            "AppData\\Roaming",
            "Contacts",
            "Favorites",
            "Links",
            "Saved Games",
            "Searches",
            "3D Objects",
        ):
            root_candidates.append(os.path.join(user_profile, sub))

    if local_app:
        root_candidates.extend(
            [
                os.path.join(local_app, "Google", "Chrome", "User Data"),
                os.path.join(local_app, "Microsoft", "Edge", "User Data"),
                os.path.join(local_app, "BraveSoftware", "Brave-Browser", "User Data"),
            ]
        )
    if app_data:
        root_candidates.append(os.path.join(app_data, "Mozilla", "Firefox", "Profiles"))

    subtree_candidates = [
        "C:\\Windows",
        sys_root,
        os.path.join(prog_files, "WindowsApps"),
        os.path.join(prog_files, "Common Files"),
        os.path.join(prog_files, "Windows Defender"),
        os.path.join(prog_files_x86, "Common Files"),
        os.path.join(prog_files_x86, "Windows Defender"),
        os.path.join(prog_data, "Microsoft", "Crypto"),
        os.path.join(prog_data, "Microsoft", "Vault"),
        os.path.join(prog_data, "Microsoft", "Windows Defender"),
        os.path.join(prog_data, "Package Cache"),
    ]
    if user_profile:
        for sub in (".ssh", ".gnupg", ".aws", ".kube", ".azure", ".docker", ".gemini"):
            subtree_candidates.append(os.path.join(user_profile, sub))
        subtree_candidates.append(os.path.join(user_profile, ".config", "gcloud"))
    if app_data:
        for sub in ("Credentials", "Protect", "Crypto"):
            subtree_candidates.append(os.path.join(app_data, "Microsoft", sub))
    if local_app:
        for sub in ("Credentials", "Vault"):
            subtree_candidates.append(os.path.join(local_app, "Microsoft", sub))

    cache_exceptions = {
        _norm_case_path(os.path.join(sys_root, "Temp")),
        _norm_case_path(os.path.join(sys_root, "SoftwareDistribution", "Download")),
        _norm_case_path(os.path.join(sys_root, "Minidump")),
        _norm_case_path(os.path.join(sys_root, "Prefetch")),
        _norm_case_path(
            os.path.join(
                sys_root,
                "ServiceProfiles",
                "NetworkService",
                "AppData",
                "Local",
                "Microsoft",
                "Windows",
                "DeliveryOptimization",
                "Cache",
            )
        ),
    }

    roots = {_norm_case_path(p) for p in root_candidates if p}
    subtrees = {_norm_case_path(p) for p in subtree_candidates if p}
    return roots, subtrees, cache_exceptions


def _build_protected_paths() -> set[str]:
    roots, subtrees, _ = _build_protected_sets()
    return roots | subtrees


PROTECTED_PATHS: set[str] = _build_protected_paths()


def _is_under_any(path: str, prefixes: set[str]) -> str | None:
    for prefix in prefixes:
        if path == prefix or path.startswith(prefix + os.sep):
            return prefix
    return None


def is_protected_path(
    path: str,
    *,
    allow_system_cache_paths: bool = False,
) -> tuple[bool, str | None]:
    """
    Check whether `path` is a protected system, credential, or user root directory/file
    that must not be deleted. Enforces lexical and realpath checks to block 8.3 aliases,
    UNC/device paths, and symlink/junction traversal.
    """
    if not path or not path.strip():
        return True, "Empty path is not allowed"
    if "\x00" in path or any(ch in path for ch in "*?"):
        return True, "Path contains invalid or wildcard characters"

    stripped = path.strip()
    if is_unc_or_device_path(stripped):
        return True, f"UNC or Windows device path '{path}' is blocked for safety"

    raw_expanded = os.path.expandvars(os.path.expanduser(stripped.replace("/", "\\")))
    if is_unc_or_device_path(raw_expanded):
        return True, f"UNC or Windows device path '{path}' is blocked for safety"

    try:
        cleaned = _strip_win_extended_prefix(raw_expanded)
        lexical = os.path.normcase(os.path.normpath(os.path.abspath(cleaned)))
        real = os.path.normcase(os.path.normpath(_strip_win_extended_prefix(os.path.realpath(cleaned))))
        parent = os.path.dirname(cleaned)
        parent_real = (
            os.path.normcase(os.path.normpath(_strip_win_extended_prefix(os.path.realpath(parent))))
            if parent
            else real
        )
    except OSError as exc:
        return True, f"Invalid path: {exc}"

    if _has_reserved_win_name(lexical) or _has_reserved_win_name(real):
        return True, f"Path '{path}' uses a reserved Windows device name"

    roots, subtrees, cache_exceptions = _build_protected_sets()
    user_profile = os.environ.get("USERPROFILE", "")
    norm_user_profile = _norm_case_path(user_profile) if user_profile else ""
    real_user_profile = (
        _norm_case_path(os.path.realpath(user_profile)) if user_profile else ""
    )
    users_parent = os.path.dirname(norm_user_profile) if norm_user_profile else "c:\\users"
    current_user_names = {
        name
        for name in (
            os.path.basename(norm_user_profile) if norm_user_profile else "",
            os.path.basename(real_user_profile) if real_user_profile else "",
        )
        if name
    }
    local_app = os.environ.get("LOCALAPPDATA", "")
    norm_local_win = _norm_case_path(os.path.join(local_app, "Microsoft", "Windows")) if local_app else ""

    for candidate, is_parent_only in ((lexical, False), (real, False), (parent_real, True)):
        drive, tail = os.path.splitdrive(candidate)
        if not is_parent_only and tail in ("", "\\", "/"):
            return True, f"Cannot delete drive root '{drive}\\'"

        # Root system files & critical hidden/boot directories on any drive
        rel_parts = [p for p in tail.split(os.sep) if p]
        if rel_parts:
            top = rel_parts[0]
            if top in _ROOT_SYSTEM_DIRS:
                return True, f"Path '{path}' is a protected Windows system directory"
            if not is_parent_only and len(rel_parts) == 1 and top in _ROOT_SYSTEM_FILES:
                return True, f"Path '{path}' is a protected Windows system file"

        # Protect all other Windows user profiles and immediate profile roots under C:\Users
        if users_parent and candidate.startswith(users_parent + os.sep):
            sub_parts = candidate[len(users_parent) + 1 :].split(os.sep)
            if sub_parts and sub_parts[0]:
                acct = sub_parts[0]
                if not is_parent_only and len(sub_parts) == 1:
                    return True, f"Path '{path}' is a Windows user profile directory"
                if current_user_names and acct not in current_user_names:
                    acct_real = os.path.basename(
                        _norm_case_path(os.path.realpath(os.path.join(users_parent, acct)))
                    )
                    if acct_real not in current_user_names:
                        return True, f"Path '{path}' belongs to another Windows user profile ('{acct}')"

        # Protect OneDrive for Business roots ("OneDrive - ...") & sensitive profile root files
        if norm_user_profile and candidate.startswith(norm_user_profile + os.sep):
            u_parts = candidate[len(norm_user_profile) + 1 :].split(os.sep)
            if not is_parent_only and len(u_parts) == 1:
                if u_parts[0].startswith("onedrive - "):
                    return True, f"Path '{path}' is a protected OneDrive root directory"
                if u_parts[0] in _USER_CREDENTIAL_FILES:
                    return True, f"Path '{path}' is a protected user registry or credential file"

        if not is_parent_only and norm_local_win and os.path.dirname(candidate) == norm_local_win:
            if os.path.basename(candidate).startswith("usrclass.dat"):
                return True, f"Path '{path}' is a protected Windows user registry file"

        if not is_parent_only and candidate in roots:
            return True, f"Path '{path}' is a protected Windows or user directory"

        # Prevent deleting direct parents of Windows system dirs or user profile
        if not is_parent_only:
            for prot in ("c:\\windows", _norm_case_path(os.environ.get("SystemRoot", "C:\\Windows")), norm_user_profile):
                if prot and candidate == os.path.dirname(prot):
                    return True, f"Path '{path}' is a protected parent directory"

        # Protected subtrees (system directories, credentials, keys)
        matched_subtree = _is_under_any(candidate, subtrees)
        if matched_subtree is not None:
            if allow_system_cache_paths and _is_under_any(candidate, cache_exceptions) is not None:
                continue
            return True, f"Path '{path}' is inside protected directory '{matched_subtree}'"

    return False, None


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges on Windows."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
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
