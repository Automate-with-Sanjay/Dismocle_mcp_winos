from __future__ import annotations

import ctypes
import os
import re
import shutil
import stat
import time
from typing import Any

from send2trash import send2trash

from .caches import CACHE_SPEC_MAP, query_recycle_bin, resolve_spec_paths
from .utils import (
    expand_path,
    fast_dir_size,
    format_bytes,
    is_link_or_junction,
    is_path_or_ancestor_link,
    is_protected_path,
)

_DRIVE_RE = re.compile(r"^\s*([A-Za-z])(?::(?:\\|/)?)?\s*$")


def empty_recycle_bin(*, drive: str | None = None, dry_run: bool = True) -> dict[str, Any]:
    """Preview or empty the Windows Recycle Bin."""
    root_path: str | None = None
    if drive is not None:
        m = _DRIVE_RE.match(drive)
        if not m:
            return {
                "error": f"Invalid drive specification '{drive}'. Provide a drive letter such as 'C:' or 'C:\\'."
            }
        root_path = f"{m.group(1).upper()}:\\"

    rb = query_recycle_bin()
    if dry_run:
        return {
            "dry_run": True,
            "status": "preview",
            "drive": root_path or "all",
            "reclaimable_bytes": rb["size_bytes"],
            "reclaimable_human": format_bytes(rb["size_bytes"]),
            "item_count": rb["item_count"],
            "message": "Dry-run only. Re-run with dry_run=False to permanently empty the Recycle Bin.",
        }

    if os.name != "nt":
        return {"error": "Recycle Bin cleanup is only supported on Windows."}

    if rb["size_bytes"] == 0 and rb["item_count"] == 0:
        return {
            "dry_run": False,
            "status": "already_empty",
            "freed_bytes": 0,
            "freed_human": "0 B",
        }

    # SHERB_NOCONFIRMATION (0x1) | SHERB_NOPROGRESSUI (0x2) | SHERB_NOSOUND (0x4)
    flags = 0x1 | 0x2 | 0x4
    try:
        hr = ctypes.windll.shell32.SHEmptyRecycleBinW(None, root_path, flags)
        if hr == 0:
            return {
                "dry_run": False,
                "status": "emptied",
                "freed_bytes": rb["size_bytes"],
                "freed_human": format_bytes(rb["size_bytes"]),
                "items_removed": rb["item_count"],
            }
        return {
            "dry_run": False,
            "status": "failed",
            "hresult": hr,
            "error": f"SHEmptyRecycleBinW returned HRESULT {hr}",
        }
    except OSError as exc:
        return {"dry_run": False, "status": "error", "error": str(exc)}


def _delete_directory_contents(
    dir_path: str,
    *,
    move_to_trash: bool,
) -> tuple[int, int, int]:
    """
    Delete all files and subdirectories *inside* `dir_path` while preserving `dir_path` itself.
    Returns (freed_bytes, deleted_items, skipped_locked_or_error).
    """
    freed = 0
    deleted = 0
    skipped = 0

    try:
        entries = list(os.scandir(dir_path))
    except OSError:
        return 0, 0, 1

    for entry in entries:
        try:
            if is_link_or_junction(entry):
                # Remove junction/symlink itself without touching its target
                if move_to_trash:
                    send2trash(entry.path)
                else:
                    os.rmdir(entry.path) if entry.is_dir(follow_symlinks=False) else os.unlink(entry.path)
                deleted += 1
                continue

            if entry.is_dir(follow_symlinks=False):
                b, f, _, _, _ = fast_dir_size(entry.path)
                if move_to_trash:
                    send2trash(entry.path)
                    freed += b
                    deleted += max(1, f)
                else:
                    sub_freed, sub_del, sub_skip = _delete_directory_contents(
                        entry.path, move_to_trash=False
                    )
                    freed += sub_freed
                    deleted += sub_del
                    skipped += sub_skip
                    try:
                        os.rmdir(entry.path)
                    except OSError:
                        skipped += 1
            else:
                sz = entry.stat(follow_symlinks=False).st_size
                if move_to_trash:
                    send2trash(entry.path)
                else:
                    os.unlink(entry.path)
                freed += sz
                deleted += 1
        except OSError:
            skipped += 1

    return freed, deleted, skipped


def clean_caches(
    target_ids: list[str],
    *,
    dry_run: bool = True,
    move_to_trash: bool = False,
    allow_caution: bool = False,
) -> dict[str, Any]:
    """
    Clean one or more known cache targets by ID (from `scan_caches`).
    Defaults to `dry_run=True` for safety.
    """
    start = time.monotonic()
    if not target_ids:
        return {"error": "Provide at least one target_id from scan_caches."}

    unknown = [tid for tid in target_ids if tid not in CACHE_SPEC_MAP]
    if unknown:
        return {
            "error": f"Unknown cache target_ids: {unknown}",
            "valid_ids": sorted(CACHE_SPEC_MAP.keys()),
        }

    results: list[dict[str, Any]] = []
    total_freed = 0
    total_deleted = 0
    total_skipped = 0

    for tid in dict.fromkeys(target_ids):
        spec = CACHE_SPEC_MAP[tid]
        if spec.safety == "caution" and not allow_caution:
            results.append(
                {
                    "id": tid,
                    "name": spec.name,
                    "safety": spec.safety,
                    "status": "blocked_caution",
                    "message": "Target is marked 'caution' (e.g. downloaded ML models). Pass allow_caution=True after user confirmation.",
                }
            )
            continue

        if spec.mode == "recycle_bin":
            rb_res = empty_recycle_bin(dry_run=dry_run)
            amt = rb_res.get("reclaimable_bytes", 0) if dry_run else rb_res.get("freed_bytes", 0)
            total_freed += amt
            results.append({"id": tid, "name": spec.name, "safety": spec.safety, **rb_res})
            continue

        paths = resolve_spec_paths(spec)
        if dry_run:
            would_free = 0
            would_count = 0
            for p in paths:
                if os.path.isfile(p):
                    try:
                        would_free += os.stat(p).st_size
                        would_count += 1
                    except OSError:
                        pass
                elif os.path.isdir(p):
                    b, f, _, _, _ = fast_dir_size(p, deadline=time.monotonic() + 5.0)
                    would_free += b
                    would_count += f
            total_freed += would_free
            total_deleted += would_count
            results.append(
                {
                    "id": tid,
                    "name": spec.name,
                    "safety": spec.safety,
                    "status": "preview",
                    "paths": paths,
                    "would_free_bytes": would_free,
                    "would_free_human": format_bytes(would_free),
                    "file_count": would_count,
                }
            )
            continue

        target_freed = 0
        target_deleted = 0
        target_skipped = 0
        for p in paths:
            blocked, _ = is_protected_path(p, allow_system_cache_paths=True)
            if blocked or is_path_or_ancestor_link(p):
                target_skipped += 1
                continue
            if spec.mode == "files" or os.path.isfile(p):
                try:
                    sz = os.stat(p).st_size
                    if move_to_trash:
                        send2trash(p)
                    else:
                        os.unlink(p)
                    target_freed += sz
                    target_deleted += 1
                except OSError:
                    target_skipped += 1
            elif os.path.isdir(p):
                f_bytes, f_del, f_skip = _delete_directory_contents(p, move_to_trash=move_to_trash)
                target_freed += f_bytes
                target_deleted += f_del
                target_skipped += f_skip

        total_freed += target_freed
        total_deleted += target_deleted
        total_skipped += target_skipped
        results.append(
            {
                "id": tid,
                "name": spec.name,
                "safety": spec.safety,
                "status": "cleaned",
                "paths": paths,
                "freed_bytes": target_freed,
                "freed_human": format_bytes(target_freed),
                "files_deleted": target_deleted,
                "files_skipped_in_use": target_skipped,
            }
        )

    return {
        "dry_run": dry_run,
        "move_to_trash": move_to_trash,
        "total_bytes": total_freed,
        "total_human": format_bytes(total_freed),
        "total_files": total_deleted,
        "total_skipped": total_skipped,
        "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1),
        "results": results,
    }


def delete_paths(
    paths: list[str],
    *,
    dry_run: bool = True,
    move_to_trash: bool = True,
) -> dict[str, Any]:
    """
    Safely delete or move to Recycle Bin specific user-approved files or directories.
    Blocks protected OS/user directories. Defaults to `dry_run=True` and `move_to_trash=True`.
    """
    start = time.monotonic()
    if not paths:
        return {"error": "Provide at least one path to delete."}

    items: list[dict[str, Any]] = []
    total_bytes = 0

    for raw in paths:
        blocked, reason = is_protected_path(raw)
        target = expand_path(raw)
        if blocked:
            items.append({"path": target, "status": "blocked_protected", "error": reason})
            continue

        # Also block deleting files/dirs reached through a symlink/junction ancestor
        parent_dir = os.path.dirname(target)
        if parent_dir and is_path_or_ancestor_link(parent_dir):
            items.append(
                {
                    "path": target,
                    "status": "blocked_protected",
                    "error": "Target resides under a symlink or NTFS junction ancestor.",
                }
            )
            continue

        if not os.path.exists(target) and not os.path.islink(target):
            items.append({"path": target, "status": "not_found"})
            continue

        if os.path.islink(target) or (
            hasattr(os.path, "isjunction") and os.path.isjunction(target)
        ):
            size_bytes = 0
            kind = "link"
        elif os.path.isfile(target):
            size_bytes = os.stat(target).st_size
            kind = "file"
        else:
            size_bytes, _, _, _, _ = fast_dir_size(target, deadline=time.monotonic() + 8.0)
            kind = "directory"

        if dry_run:
            total_bytes += size_bytes
            items.append(
                {
                    "path": target,
                    "type": kind,
                    "status": "preview",
                    "action": "recycle_bin" if move_to_trash else "permanent_delete",
                    "size_bytes": size_bytes,
                    "size_human": format_bytes(size_bytes),
                }
            )
            continue

        try:
            if move_to_trash:
                send2trash(target)
            else:
                if kind == "file" or kind == "link":
                    if kind == "link" and os.path.isdir(target):
                        os.rmdir(target)
                    else:
                        os.unlink(target)
                else:
                    def _handle_readonly(func: Any, p: str, exc: BaseException) -> None:
                        if isinstance(exc, PermissionError):
                            try:
                                os.chmod(p, stat.S_IWRITE)
                                func(p)
                                return
                            except OSError:
                                pass
                        raise exc

                    shutil.rmtree(target, onexc=_handle_readonly)
            total_bytes += size_bytes
            items.append(
                {
                    "path": target,
                    "type": kind,
                    "status": "trashed" if move_to_trash else "deleted",
                    "freed_bytes": size_bytes,
                    "freed_human": format_bytes(size_bytes),
                }
            )
        except Exception as exc:
            items.append(
                {
                    "path": target,
                    "type": kind,
                    "status": "error",
                    "error": str(exc),
                }
            )

    return {
        "dry_run": dry_run,
        "move_to_trash": move_to_trash,
        "total_bytes": total_bytes,
        "total_human": format_bytes(total_bytes),
        "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1),
        "items": items,
    }
