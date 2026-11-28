from __future__ import annotations

import heapq
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import psutil

from .utils import (
    expand_path,
    fast_dir_size,
    format_bytes,
    format_timestamp,
    is_admin,
    is_link_or_junction,
)


def get_drives_overview() -> dict[str, Any]:
    """Return instant disk usage statistics for all mounted drives/partitions."""
    drives: list[dict[str, Any]] = []
    total_all = 0
    used_all = 0
    free_all = 0
    seen_mounts: set[str] = set()

    for part in psutil.disk_partitions(all=False):
        mount = part.mountpoint
        norm_mount = os.path.normcase(mount)
        if norm_mount in seen_mounts:
            continue
        seen_mounts.add(norm_mount)

        try:
            usage = psutil.disk_usage(mount)
        except OSError:
            continue

        total_all += usage.total
        used_all += usage.used
        free_all += usage.free

        drives.append(
            {
                "drive": mount,
                "device": part.device,
                "fstype": part.fstype,
                "opts": part.opts,
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "total_human": format_bytes(usage.total),
                "used_human": format_bytes(usage.used),
                "free_human": format_bytes(usage.free),
                "percent_used": round(usage.percent, 1),
            }
        )

    drives.sort(key=lambda d: d["drive"])
    return {
        "is_admin": is_admin(),
        "drive_count": len(drives),
        "total_bytes": total_all,
        "used_bytes": used_all,
        "free_bytes": free_all,
        "total_human": format_bytes(total_all),
        "used_human": format_bytes(used_all),
        "free_human": format_bytes(free_all),
        "drives": drives,
    }


def _scan_subtree(
    root_path: str,
    *,
    collect_top_files: int,
    deadline: float,
) -> dict[str, Any]:
    """Scan one subtree iteratively, returning size stats and its largest files."""
    total_bytes = 0
    file_count = 0
    dir_count = 0
    error_count = 0
    timed_out = False
    top_heap: list[tuple[int, str, float]] = []

    stack: list[str] = [root_path]
    steps = 0

    while stack:
        current = stack.pop()
        steps += 1
        if (steps & 63) == 0 and time.monotonic() > deadline:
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
                            size = st.st_size
                            total_bytes += size
                            file_count += 1
                            if collect_top_files > 0:
                                if len(top_heap) < collect_top_files:
                                    heapq.heappush(top_heap, (size, entry.path, st.st_mtime))
                                elif size > top_heap[0][0]:
                                    heapq.heapreplace(top_heap, (size, entry.path, st.st_mtime))
                    except OSError:
                        error_count += 1
        except OSError:
            error_count += 1

    return {
        "path": root_path,
        "name": os.path.basename(root_path) or root_path,
        "size_bytes": total_bytes,
        "file_count": file_count,
        "dir_count": dir_count,
        "error_count": error_count,
        "timed_out": timed_out,
        "top_files": top_heap,
    }


def analyze_directory(
    path: str,
    *,
    top_n: int = 25,
    min_size_mb: float = 1.0,
    include_top_files: int = 15,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    """
    Analyze disk usage of `path` using parallel os.scandir workers.
    Skips NTFS junctions and symlinks to avoid double-counting.
    """
    start = time.monotonic()
    target = expand_path(path)
    if not os.path.exists(target):
        return {"error": f"Path does not exist: {target}"}
    if not os.path.isdir(target):
        st = os.stat(target)
        return {
            "path": target,
            "is_file": True,
            "size_bytes": st.st_size,
            "size_human": format_bytes(st.st_size),
        }

    deadline = start + min(max(1.0, timeout_sec), 120.0)
    top_n = max(1, min(top_n, 500))
    include_top_files = max(0, min(include_top_files, 500))
    min_bytes = int(max(0.0, min_size_mb) * 1024 * 1024)

    immediate_dirs: list[str] = []
    immediate_files_bytes = 0
    immediate_files_count = 0
    errors_skipped = 0
    global_top_files: list[tuple[int, str, float]] = []

    try:
        with os.scandir(target) as it:
            for entry in it:
                try:
                    if is_link_or_junction(entry):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        immediate_dirs.append(entry.path)
                    else:
                        st = entry.stat(follow_symlinks=False)
                        immediate_files_bytes += st.st_size
                        immediate_files_count += 1
                        if include_top_files > 0:
                            if len(global_top_files) < include_top_files:
                                heapq.heappush(
                                    global_top_files, (st.st_size, entry.path, st.st_mtime)
                                )
                            elif st.st_size > global_top_files[0][0]:
                                heapq.heapreplace(
                                    global_top_files, (st.st_size, entry.path, st.st_mtime)
                                )
                except OSError:
                    errors_skipped += 1
    except OSError as exc:
        return {"error": f"Cannot scan directory '{target}': {exc}"}

    subdirs: list[dict[str, Any]] = []
    total_bytes = immediate_files_bytes
    total_files = immediate_files_count
    total_dirs = len(immediate_dirs)
    any_timed_out = False

    if immediate_dirs:
        max_workers = min(8, max(2, os.cpu_count() or 4), len(immediate_dirs))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                pool.submit(
                    _scan_subtree,
                    d,
                    collect_top_files=include_top_files,
                    deadline=deadline,
                )
                for d in immediate_dirs
            ]
            for fut in as_completed(futures):
                res = fut.result()
                total_bytes += res["size_bytes"]
                total_files += res["file_count"]
                total_dirs += res["dir_count"]
                errors_skipped += res["error_count"]
                if res["timed_out"]:
                    any_timed_out = True
                for item in res["top_files"]:
                    if include_top_files > 0:
                        if len(global_top_files) < include_top_files:
                            heapq.heappush(global_top_files, item)
                        elif item[0] > global_top_files[0][0]:
                            heapq.heapreplace(global_top_files, item)

                if res["size_bytes"] >= min_bytes:
                    subdirs.append(
                        {
                            "name": res["name"],
                            "path": res["path"],
                            "size_bytes": res["size_bytes"],
                            "size_human": format_bytes(res["size_bytes"]),
                            "file_count": res["file_count"],
                            "dir_count": res["dir_count"],
                            "partial": res["timed_out"],
                        }
                    )

    subdirs.sort(key=lambda x: x["size_bytes"], reverse=True)
    for item in subdirs:
        pct = (item["size_bytes"] / total_bytes * 100.0) if total_bytes > 0 else 0.0
        item["percent_of_parent"] = round(pct, 1)

    largest_files = [
        {
            "path": fpath,
            "name": os.path.basename(fpath),
            "size_bytes": fsize,
            "size_human": format_bytes(fsize),
            "modified_at": format_timestamp(mtime),
        }
        for fsize, fpath, mtime in sorted(global_top_files, reverse=True)
    ]

    elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
    return {
        "path": target,
        "total_bytes": total_bytes,
        "total_human": format_bytes(total_bytes),
        "immediate_files_bytes": immediate_files_bytes,
        "immediate_files_human": format_bytes(immediate_files_bytes),
        "immediate_files_count": immediate_files_count,
        "files_scanned": total_files,
        "dirs_scanned": total_dirs,
        "errors_skipped": errors_skipped,
        "timed_out": any_timed_out,
        "elapsed_ms": elapsed_ms,
        "subdirectories": subdirs[: max(1, top_n)],
        "largest_files": largest_files,
    }


def _find_files_worker(
    root_path: str,
    *,
    min_bytes: int,
    max_mtime: float | None,
    ext_filter: set[str] | None,
    limit: int,
    deadline: float,
) -> tuple[list[tuple[int, str, float]], int, bool]:
    """Worker to find files matching size/age/extension criteria."""
    heap: list[tuple[int, str, float]] = []
    scanned = 0
    timed_out = False
    stack = [root_path]
    steps = 0

    while stack:
        current = stack.pop()
        steps += 1
        if (steps & 63) == 0 and time.monotonic() > deadline:
            timed_out = True
            break

        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if is_link_or_junction(entry):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            scanned += 1
                            if ext_filter is not None:
                                _, ext = os.path.splitext(entry.name)
                                if ext.lower() not in ext_filter:
                                    continue
                            st = entry.stat(follow_symlinks=False)
                            if st.st_size < min_bytes:
                                continue
                            if max_mtime is not None and st.st_mtime > max_mtime:
                                continue
                            item = (st.st_size, entry.path, st.st_mtime)
                            if len(heap) < limit:
                                heapq.heappush(heap, item)
                            elif st.st_size > heap[0][0]:
                                heapq.heapreplace(heap, item)
                    except OSError:
                        pass
        except OSError:
            pass

    return heap, scanned, timed_out


def find_large_files(
    root_path: str,
    *,
    min_size_mb: float = 100.0,
    limit: int = 50,
    extensions: list[str] | None = None,
    older_than_days: int | None = None,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """
    Find the largest files under `root_path` matching optional extension and age filters.
    """
    start = time.monotonic()
    target = expand_path(root_path)
    if not os.path.isdir(target):
        return {"error": f"Directory does not exist: {target}"}

    deadline = start + min(max(1.0, timeout_sec), 120.0)
    min_bytes = int(max(0.0, min_size_mb) * 1024 * 1024)
    limit = max(1, min(limit, 500))
    max_mtime = (
        (time.time() - older_than_days * 86400.0)
        if older_than_days is not None and older_than_days > 0
        else None
    )

    ext_filter: set[str] | None = None
    if extensions:
        ext_filter = {
            e.lower() if e.startswith(".") else f".{e.lower()}"
            for e in extensions
            if e.strip()
        }

    top_dirs: list[str] = []
    global_heap: list[tuple[int, str, float]] = []
    files_scanned = 0
    any_timed_out = False

    try:
        with os.scandir(target) as it:
            for entry in it:
                try:
                    if is_link_or_junction(entry):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        top_dirs.append(entry.path)
                    else:
                        files_scanned += 1
                        if ext_filter is not None:
                            _, ext = os.path.splitext(entry.name)
                            if ext.lower() not in ext_filter:
                                continue
                        st = entry.stat(follow_symlinks=False)
                        if st.st_size < min_bytes:
                            continue
                        if max_mtime is not None and st.st_mtime > max_mtime:
                            continue
                        item = (st.st_size, entry.path, st.st_mtime)
                        if len(global_heap) < limit:
                            heapq.heappush(global_heap, item)
                        elif st.st_size > global_heap[0][0]:
                            heapq.heapreplace(global_heap, item)
                except OSError:
                    pass
    except OSError as exc:
        return {"error": f"Cannot scan directory '{target}': {exc}"}

    if top_dirs:
        max_workers = min(8, max(2, os.cpu_count() or 4), len(top_dirs))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                pool.submit(
                    _find_files_worker,
                    d,
                    min_bytes=min_bytes,
                    max_mtime=max_mtime,
                    ext_filter=ext_filter,
                    limit=limit,
                    deadline=deadline,
                )
                for d in top_dirs
            ]
            for fut in as_completed(futures):
                heap, scanned, timed_out = fut.result()
                files_scanned += scanned
                if timed_out:
                    any_timed_out = True
                for item in heap:
                    if len(global_heap) < limit:
                        heapq.heappush(global_heap, item)
                    elif item[0] > global_heap[0][0]:
                        heapq.heapreplace(global_heap, item)

    results = []
    total_matched_bytes = 0
    now = time.time()
    for fsize, fpath, mtime in sorted(global_heap, reverse=True):
        total_matched_bytes += fsize
        _, ext = os.path.splitext(fpath)
        results.append(
            {
                "path": fpath,
                "name": os.path.basename(fpath),
                "extension": ext.lower(),
                "size_bytes": fsize,
                "size_human": format_bytes(fsize),
                "modified_at": format_timestamp(mtime),
                "age_days": round((now - mtime) / 86400.0, 1),
            }
        )

    return {
        "root_path": target,
        "min_size_mb": min_size_mb,
        "older_than_days": older_than_days,
        "extensions": sorted(ext_filter) if ext_filter else None,
        "files_scanned": files_scanned,
        "matches_returned": len(results),
        "total_matched_bytes": total_matched_bytes,
        "total_matched_human": format_bytes(total_matched_bytes),
        "timed_out": any_timed_out,
        "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1),
        "files": results,
    }


def measure_path_size(path: str, timeout_sec: float = 10.0) -> dict[str, Any]:
    """Quickly measure the exact size of a single file or directory."""
    target = expand_path(path)
    if not os.path.exists(target):
        return {"error": f"Path does not exist: {target}"}
    if os.path.isfile(target):
        st = os.stat(target)
        return {
            "path": target,
            "type": "file",
            "size_bytes": st.st_size,
            "size_human": format_bytes(st.st_size),
        }
    deadline = time.monotonic() + max(1.0, timeout_sec)
    total_bytes, files, dirs, errors, timed_out = fast_dir_size(target, deadline=deadline)
    return {
        "path": target,
        "type": "directory",
        "size_bytes": total_bytes,
        "size_human": format_bytes(total_bytes),
        "file_count": files,
        "dir_count": dirs,
        "errors_skipped": errors,
        "timed_out": timed_out,
    }
