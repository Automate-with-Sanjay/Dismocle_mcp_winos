from __future__ import annotations

import ctypes
import json
import os
import re
import shlex
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from .utils import fast_dir_size, format_bytes, format_timestamp

if os.name == "nt":
    import winreg

_APPX_PKG_RE = re.compile(r"^[A-Za-z0-9._\-~+]+$")


_WINDOWS_EPOCH_DIFF_100NS = 116444736000000000


def _filetime_to_unix(filetime: int) -> float | None:
    if filetime <= _WINDOWS_EPOCH_DIFF_100NS:
        return None
    return (filetime - _WINDOWS_EPOCH_DIFF_100NS) / 10_000_000.0


def _parse_install_date(raw: str | None) -> str | None:
    if not raw:
        return None
    s = str(raw).strip()
    if len(s) == 8 and s.isdigit():
        return f"{s[0:4]}-{s[4:6]}-{s[6:8]}"
    return s


def _read_reg_str(key: Any, value_name: str) -> str | None:
    try:
        val, _ = winreg.QueryValueEx(key, value_name)
        if val is None:
            return None
        s = str(val).strip()
        return s or None
    except OSError:
        return None


def _read_reg_int(key: Any, value_name: str) -> int | None:
    try:
        val, _ = winreg.QueryValueEx(key, value_name)
        return int(val)
    except (OSError, ValueError, TypeError):
        return None


def _is_shared_root(path: str) -> bool:
    norm = os.path.normcase(os.path.normpath(os.path.abspath(path)))
    shared = {
        "c:\\",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\windows",
        "c:\\programdata",
        "c:\\users",
    }
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "SystemRoot", "USERPROFILE", "LOCALAPPDATA", "APPDATA"):
        val = os.environ.get(env_key)
        if val:
            shared.add(os.path.normcase(os.path.normpath(os.path.abspath(val))))
    return norm in shared


def _scan_registry_uninstall(include_system_components: bool) -> list[dict[str, Any]]:
    if os.name != "nt":
        return []

    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_64KEY, "HKLM64"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_32KEY, "HKLM32"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ, "HKCU"),
    ]

    apps: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for hive, subkey_path, access, hive_label in roots:
        try:
            root_key = winreg.OpenKey(hive, subkey_path, 0, access)
        except OSError:
            continue

        try:
            subkey_count, _, _ = winreg.QueryInfoKey(root_key)
            for idx in range(subkey_count):
                try:
                    sub_name = winreg.EnumKey(root_key, idx)
                    with winreg.OpenKey(root_key, sub_name, 0, access) as sub_key:
                        display_name = _read_reg_str(sub_key, "DisplayName")
                        if not display_name:
                            continue

                        sys_comp = _read_reg_int(sub_key, "SystemComponent")
                        if not include_system_components and sys_comp == 1:
                            continue

                        release_type = (_read_reg_str(sub_key, "ReleaseType") or "").lower()
                        parent_key = _read_reg_str(sub_key, "ParentKeyName")
                        if not include_system_components and (
                            parent_key or release_type in ("update", "hotfix", "security update")
                        ):
                            continue

                        version = _read_reg_str(sub_key, "DisplayVersion") or ""
                        dedup_key = (display_name.lower(), version.lower())
                        if dedup_key in seen:
                            continue
                        seen.add(dedup_key)

                        est_kb = _read_reg_int(sub_key, "EstimatedSize")
                        size_bytes = est_kb * 1024 if est_kb and est_kb > 0 else 0

                        _, _, mod_filetime = winreg.QueryInfoKey(sub_key)
                        reg_mtime = _filetime_to_unix(mod_filetime)

                        install_loc = _read_reg_str(sub_key, "InstallLocation")
                        if install_loc:
                            install_loc = install_loc.strip('"')

                        apps.append(
                            {
                                "id": sub_name,
                                "name": display_name,
                                "version": version or None,
                                "publisher": _read_reg_str(sub_key, "Publisher"),
                                "source": "registry",
                                "hive": hive_label,
                                "install_date": _parse_install_date(_read_reg_str(sub_key, "InstallDate")),
                                "registry_updated_at": format_timestamp(reg_mtime),
                                "install_location": install_loc,
                                "size_bytes": size_bytes,
                                "size_human": format_bytes(size_bytes) if size_bytes > 0 else None,
                                "size_source": "registry" if size_bytes > 0 else "unknown",
                                "uninstall_string": _read_reg_str(sub_key, "UninstallString"),
                                "quiet_uninstall_string": _read_reg_str(sub_key, "QuietUninstallString"),
                                "has_quiet_uninstaller": bool(_read_reg_str(sub_key, "QuietUninstallString")),
                                "_reg_mtime": reg_mtime,
                            }
                        )
                except OSError:
                    continue
        finally:
            winreg.CloseKey(root_key)

    return apps


def _scan_store_apps() -> list[dict[str, Any]]:
    if os.name != "nt":
        return []
    ps_cmd = (
        "Get-AppxPackage | Where-Object { -not $_.IsFramework -and $_.SignatureKind -eq 'Store' } "
        "| Select-Object Name, PackageFullName, Version, Publisher, InstallLocation "
        "| ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        raw = json.loads(proc.stdout)
        if isinstance(raw, dict):
            raw = [raw]
        results: list[dict[str, Any]] = []
        for item in raw:
            loc = item.get("InstallLocation")
            results.append(
                {
                    "id": item.get("PackageFullName") or item.get("Name"),
                    "name": item.get("Name"),
                    "version": item.get("Version"),
                    "publisher": item.get("Publisher"),
                    "source": "msstore",
                    "hive": "AppX",
                    "install_date": None,
                    "registry_updated_at": None,
                    "install_location": loc,
                    "size_bytes": 0,
                    "size_human": None,
                    "size_source": "unknown",
                    "uninstall_string": None,
                    "quiet_uninstall_string": None,
                    "has_quiet_uninstaller": True,
                    "_reg_mtime": None,
                }
            )
        return results
    except Exception:
        return []


def _measure_app_location(app: dict[str, Any]) -> None:
    loc = app.get("install_location")
    if not loc or not os.path.isdir(loc) or _is_shared_root(loc):
        return
    b, _, _, _, _ = fast_dir_size(loc, deadline=time.monotonic() + 0.5)
    if b > 0:
        app["size_bytes"] = b
        app["size_human"] = format_bytes(b)
        app["size_source"] = "disk_measured"


def list_installed_apps(
    *,
    search: str | None = None,
    sort_by: str = "size",  # "size" | "name" | "oldest"
    limit: int = 50,
    min_size_mb: float = 0.0,
    include_system_components: bool = False,
    include_store_apps: bool = False,
    measure_missing_sizes: bool = False,
) -> dict[str, Any]:
    """
    List installed Windows desktop apps (from Registry in <50ms) and optionally Store apps.
    """
    start = time.monotonic()
    apps = _scan_registry_uninstall(include_system_components=include_system_components)
    if include_store_apps:
        apps.extend(_scan_store_apps())

    if search and search.strip():
        q = search.strip().lower()
        apps = [
            a
            for a in apps
            if q in (a["name"] or "").lower()
            or q in (a.get("publisher") or "").lower()
            or q in (a.get("id") or "").lower()
        ]

    if measure_missing_sizes:
        to_measure = [
            a
            for a in apps
            if a["size_bytes"] == 0
            and a.get("install_location")
            and os.path.isdir(a["install_location"])
            and not _is_shared_root(a["install_location"])
        ]
        if to_measure:
            with ThreadPoolExecutor(max_workers=min(8, len(to_measure))) as pool:
                futures = [pool.submit(_measure_app_location, a) for a in to_measure[:60]]
                for fut in as_completed(futures):
                    fut.result()

    min_bytes = int(max(0.0, min_size_mb) * 1024 * 1024)
    if min_bytes > 0:
        apps = [a for a in apps if a["size_bytes"] >= min_bytes]

    now = time.time()
    for a in apps:
        mtime = a.pop("_reg_mtime", None)
        a["age_days_since_update"] = round((now - mtime) / 86400.0, 1) if mtime else None

    sort_key = (sort_by or "size").lower().strip()
    if sort_key == "name":
        apps.sort(key=lambda a: (a["name"] or "").lower())
    elif sort_key == "oldest":
        apps.sort(key=lambda a: a.get("age_days_since_update") or 0.0, reverse=True)
    else:
        apps.sort(key=lambda a: a["size_bytes"], reverse=True)

    total_known_bytes = sum(a["size_bytes"] for a in apps)
    returned = apps[: max(1, min(limit, 500))]

    return {
        "total_matched": len(apps),
        "returned_count": len(returned),
        "total_known_size_bytes": total_known_bytes,
        "total_known_size_human": format_bytes(total_known_bytes),
        "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1),
        "apps": returned,
    }


def _split_windows_cmdline(cmd: str) -> list[str]:
    """Split a Windows command string into argv using Win32 CommandLineToArgvW."""
    if os.name != "nt":
        return shlex.split(cmd)
    argc = ctypes.c_int()
    command_line_to_argv = ctypes.windll.shell32.CommandLineToArgvW
    command_line_to_argv.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
    command_line_to_argv.restype = ctypes.POINTER(ctypes.c_wchar_p)
    local_free = ctypes.windll.kernel32.LocalFree
    local_free.argtypes = [ctypes.c_void_p]

    argv = command_line_to_argv(cmd, ctypes.byref(argc))
    if not argv:
        return []
    try:
        return [argv[i] for i in range(argc.value)]
    finally:
        local_free(argv)


def _prepare_uninstall_command(app: dict[str, Any], silent: bool) -> list[str] | str | None:
    if app["source"] == "msstore":
        pkg_id = str(app.get("id") or "").strip()
        if not pkg_id or not _APPX_PKG_RE.fullmatch(pkg_id):
            return None
        return [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Remove-AppxPackage -Package $env:DISMOCLE_APPX_PKG",
        ]

    cmd = app.get("quiet_uninstall_string") if silent else None
    if not cmd:
        cmd = app.get("uninstall_string")
    if not cmd:
        return None

    # Normalize MsiExec.exe /I{GUID} -> /X{GUID} for uninstall
    if "msiexec" in cmd.lower():
        cmd = re.sub(r"(?i)(/|\-)i(\s*\{)", r"\1X\2", cmd)
        if silent and "/qn" not in cmd.lower() and "/quiet" not in cmd.lower():
            cmd = f"{cmd} /qn /norestart"
    return cmd


def uninstall_app(
    name_or_id: str,
    *,
    silent: bool = False,
    dry_run: bool = True,
    include_store_apps: bool = True,
) -> dict[str, Any]:
    """
    Preview or execute uninstallation of a Windows application.
    Defaults to `dry_run=True` to avoid accidental uninstallation.
    """
    query = name_or_id.strip()
    if not query:
        return {"error": "name_or_id cannot be empty."}

    apps = _scan_registry_uninstall(include_system_components=False)
    if include_store_apps:
        apps.extend(_scan_store_apps())

    q_lower = query.lower()
    exact = [
        a
        for a in apps
        if (a["name"] or "").lower() == q_lower or (a["id"] or "").lower() == q_lower
    ]
    matches = exact if exact else [
        a
        for a in apps
        if q_lower in (a["name"] or "").lower() or q_lower in (a["id"] or "").lower()
    ]

    if not matches:
        return {"error": f"No installed application matched '{query}'."}

    if len(matches) > 1:
        return {
            "status": "ambiguous",
            "message": f"Multiple applications matched '{query}'. Specify the exact name or id.",
            "matches": [
                {
                    "id": m["id"],
                    "name": m["name"],
                    "version": m["version"],
                    "publisher": m["publisher"],
                    "source": m["source"],
                    "size_human": m["size_human"],
                }
                for m in matches[:15]
            ],
        }

    app = matches[0]
    app.pop("_reg_mtime", None)
    cmd = _prepare_uninstall_command(app, silent=silent)
    if not cmd:
        return {
            "error": f"No uninstall command found in registry for '{app['name']}'.",
            "app": app,
        }

    if dry_run:
        return {
            "dry_run": True,
            "status": "preview",
            "app": {
                "id": app["id"],
                "name": app["name"],
                "version": app["version"],
                "publisher": app["publisher"],
                "source": app["source"],
                "size_human": app["size_human"],
                "has_quiet_uninstaller": app["has_quiet_uninstaller"],
            },
            "command_to_run": cmd,
            "message": "Dry-run only. Re-run with dry_run=False after user confirmation to launch uninstaller.",
        }

    try:
        if isinstance(cmd, list):
            env = {**os.environ, "DISMOCLE_APPX_PKG": str(app["id"])}
            proc = subprocess.run(cmd, check=False, env=env, capture_output=True, text=True, timeout=120)
            return {
                "dry_run": False,
                "status": "completed" if proc.returncode == 0 else "failed",
                "returncode": proc.returncode,
                "app_name": app["name"],
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }

        args = _split_windows_cmdline(cmd)
        if not args:
            return {
                "dry_run": False,
                "status": "error",
                "app_name": app["name"],
                "command": cmd,
                "error": "Failed to parse uninstall command.",
            }

        # Desktop uninstaller string
        if silent and (app.get("quiet_uninstall_string") or "msiexec" in cmd.lower()):
            proc = subprocess.run(args, check=False, capture_output=True, text=True, timeout=180)
            return {
                "dry_run": False,
                "status": "completed" if proc.returncode == 0 else "failed",
                "returncode": proc.returncode,
                "app_name": app["name"],
                "command": cmd,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }

        # Interactive GUI uninstaller: launch detached so it doesn't block MCP stdio
        proc = subprocess.Popen(args)
        return {
            "dry_run": False,
            "status": "launched_interactive",
            "pid": proc.pid,
            "app_name": app["name"],
            "command": cmd,
            "message": "Launched interactive Windows uninstaller. Complete any on-screen prompts if shown.",
        }
    except Exception as exc:
        return {
            "dry_run": False,
            "status": "error",
            "app_name": app["name"],
            "command": cmd,
            "error": str(exc),
        }
