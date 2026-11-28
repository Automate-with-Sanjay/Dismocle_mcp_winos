from __future__ import annotations

import glob
import os
import time
from typing import Any

from .utils import fast_dir_size, format_bytes, is_admin


def get_system_storage_insights() -> dict[str, Any]:
    """
    Inspect large Windows system storage consumers (hiberfil.sys, pagefile.sys,
    Windows.old, Package Cache, WSL2 & Docker virtual disks) and return actionable tips.
    """
    start = time.monotonic()
    sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
    sys_root = os.environ.get("SystemRoot", "C:\\Windows")
    local_app = os.environ.get("LOCALAPPDATA", "")
    prog_data = os.environ.get("ProgramData", "C:\\ProgramData")

    items: list[dict[str, Any]] = []

    single_files = [
        (
            "hiberfil",
            "Hibernation File (hiberfil.sys)",
            os.path.join(sys_drive, "hiberfil.sys"),
            "Run 'powercfg /hibernate off' in elevated terminal if you don't use Hibernate/Fast Startup.",
        ),
        (
            "pagefile",
            "Virtual Memory Pagefile (pagefile.sys)",
            os.path.join(sys_drive, "pagefile.sys"),
            "System-managed virtual memory. Do not delete manually; resize via System Properties if needed.",
        ),
        (
            "swapfile",
            "Windows Swapfile (swapfile.sys)",
            os.path.join(sys_drive, "swapfile.sys"),
            "Managed by Windows for UWP/modern apps.",
        ),
        (
            "memory_dmp",
            "Kernel Memory Dump (MEMORY.DMP)",
            os.path.join(sys_root, "MEMORY.DMP"),
            "Safe to delete if you don't need full kernel crash debugging.",
        ),
    ]

    for item_id, label, fpath, advice in single_files:
        if os.path.exists(fpath):
            try:
                sz = os.stat(fpath).st_size
                if sz > 0:
                    items.append(
                        {
                            "id": item_id,
                            "name": label,
                            "path": fpath,
                            "size_bytes": sz,
                            "size_human": format_bytes(sz),
                            "advice": advice,
                        }
                    )
            except OSError:
                pass

    # Windows.old (previous Windows upgrade backup)
    win_old = os.path.join(sys_drive, "Windows.old")
    if os.path.isdir(win_old):
        b, f, _, _, to = fast_dir_size(win_old, deadline=time.monotonic() + 4.0)
        items.append(
            {
                "id": "windows_old",
                "name": "Previous Windows Installation (Windows.old)",
                "path": win_old,
                "size_bytes": b,
                "size_human": format_bytes(b),
                "partial": to,
                "advice": "Clear via Windows Storage Sense / Disk Cleanup ('Previous Windows installation(s)').",
            }
        )

    # ProgramData\Package Cache (MSI/Visual Studio installer cache)
    pkg_cache = os.path.join(prog_data, "Package Cache")
    if os.path.isdir(pkg_cache):
        b, f, _, _, to = fast_dir_size(pkg_cache, deadline=time.monotonic() + 3.0)
        if b > 50 * 1024 * 1024:
            items.append(
                {
                    "id": "package_cache",
                    "name": "Windows / Visual Studio Package Cache",
                    "path": pkg_cache,
                    "size_bytes": b,
                    "size_human": format_bytes(b),
                    "partial": to,
                    "advice": "Used to repair/uninstall MSI & Visual Studio packages; clean cautiously.",
                }
            )

    # WSL2 & Docker VHDX virtual disks
    vhdx_patterns = []
    if local_app:
        vhdx_patterns.extend(
            [
                os.path.join(local_app, "Packages", "*", "LocalState", "*.vhdx"),
                os.path.join(local_app, "Docker", "wsl", "**", "*.vhdx"),
            ]
        )

    seen_vhdx: set[str] = set()
    for pat in vhdx_patterns:
        for vpath in glob.glob(pat, recursive=True):
            norm = os.path.normcase(os.path.abspath(vpath))
            if norm in seen_vhdx:
                continue
            seen_vhdx.add(norm)
            try:
                sz = os.stat(vpath).st_size
                items.append(
                    {
                        "id": "wsl_docker_vhdx",
                        "name": f"Virtual Disk ({os.path.basename(vpath)})",
                        "path": vpath,
                        "size_bytes": sz,
                        "size_human": format_bytes(sz),
                        "advice": "WSL2/Docker virtual disks don't auto-shrink. Run 'wsl --shutdown' then compact via 'Optimize-VHD' or diskpart, or 'docker system prune'.",
                    }
                )
            except OSError:
                pass

    items.sort(key=lambda x: x["size_bytes"], reverse=True)
    return {
        "is_admin": is_admin(),
        "items_found": len(items),
        "total_bytes": sum(x["size_bytes"] for x in items),
        "total_human": format_bytes(sum(x["size_bytes"] for x in items)),
        "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1),
        "items": items,
    }
