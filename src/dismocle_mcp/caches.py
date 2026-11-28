from __future__ import annotations

import ctypes
import glob
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

from .utils import (
    expand_path,
    fast_dir_size,
    format_bytes,
    format_timestamp,
    is_link_or_junction,
    is_path_or_ancestor_link,
    is_protected_path,
)


@dataclass(frozen=True)
class CacheSpec:
    id: str
    name: str
    category: str
    safety: str  # "safe" | "moderate" | "caution"
    description: str
    patterns: tuple[str, ...]
    mode: str = "contents"  # "contents" | "files" | "recycle_bin"


CACHE_SPECS: tuple[CacheSpec, ...] = (
    CacheSpec(
        id="user_temp",
        name="User Temp Folder",
        category="windows_temp",
        safety="safe",
        description="Temporary files created by user applications (%TEMP%). Locked active files are skipped.",
        patterns=("%TEMP%", "%LOCALAPPDATA%\\Temp"),
    ),
    CacheSpec(
        id="windows_temp",
        name="Windows Temp Folder",
        category="windows_temp",
        safety="safe",
        description="System-wide Windows temporary files (C:\\Windows\\Temp).",
        patterns=("%SystemRoot%\\Temp",),
    ),
    CacheSpec(
        id="windows_update_cache",
        name="Windows Update Download Cache",
        category="windows_temp",
        safety="safe",
        description="Cached Windows Update installer payloads already downloaded.",
        patterns=("%SystemRoot%\\SoftwareDistribution\\Download",),
    ),
    CacheSpec(
        id="delivery_optimization",
        name="Delivery Optimization Cache",
        category="windows_temp",
        safety="safe",
        description="Peer-to-peer Windows Update / Store delivery cache.",
        patterns=(
            "%SystemRoot%\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache",
        ),
    ),
    CacheSpec(
        id="crash_dumps",
        name="Crash Dumps & Error Reports",
        category="windows_temp",
        safety="safe",
        description="Application crash dumps and Windows Error Reporting logs.",
        patterns=(
            "%LOCALAPPDATA%\\CrashDumps",
            "%LOCALAPPDATA%\\Microsoft\\Windows\\WER",
            "%ProgramData%\\Microsoft\\Windows\\WER",
            "%SystemRoot%\\Minidump",
        ),
    ),
    CacheSpec(
        id="gpu_shader_cache",
        name="DirectX & GPU Shader Caches",
        category="windows_temp",
        safety="safe",
        description="Compiled GPU/DirectX shader caches (NVIDIA, AMD, D3D). Rebuilt automatically when games/apps run.",
        patterns=(
            "%LOCALAPPDATA%\\D3DSCache",
            "%LOCALAPPDATA%\\NVIDIA\\DXCache",
            "%LOCALAPPDATA%\\NVIDIA\\GLCache",
            "%LOCALAPPDATA%\\AMD\\DxCache",
            "%LOCALAPPDATA%\\AMD\\DxcCache",
        ),
    ),
    CacheSpec(
        id="thumbnail_cache",
        name="Windows Explorer Thumbnail Cache",
        category="windows_temp",
        safety="safe",
        description="Cached Explorer thumbnail databases (thumbcache_*.db). Automatically regenerated.",
        patterns=("%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db",),
        mode="files",
    ),
    CacheSpec(
        id="windows_prefetch",
        name="Windows Prefetch",
        category="windows_temp",
        safety="moderate",
        description="Windows launch prefetch traces. Safe to clear but may briefly slow initial app launches.",
        patterns=("%SystemRoot%\\Prefetch",),
    ),
    CacheSpec(
        id="recycle_bin",
        name="Windows Recycle Bin",
        category="recycle_bin",
        safety="moderate",
        description="Files previously deleted to the Recycle Bin. Emptying frees space permanently.",
        patterns=(),
        mode="recycle_bin",
    ),
    CacheSpec(
        id="chrome_cache",
        name="Google Chrome Cache",
        category="browser_cache",
        safety="safe",
        description="Chrome web & shader cache only (preserves bookmarks, history, cookies, and logins).",
        patterns=(
            "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*\\Cache",
            "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*\\Code Cache",
            "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*\\GPUCache",
            "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\ShaderCache",
        ),
    ),
    CacheSpec(
        id="edge_cache",
        name="Microsoft Edge Cache",
        category="browser_cache",
        safety="safe",
        description="Edge web & shader cache only (preserves bookmarks, history, cookies, and logins).",
        patterns=(
            "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\*\\Cache",
            "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\*\\Code Cache",
            "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\*\\GPUCache",
            "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\ShaderCache",
        ),
    ),
    CacheSpec(
        id="brave_cache",
        name="Brave Browser Cache",
        category="browser_cache",
        safety="safe",
        description="Brave web & shader cache only (preserves bookmarks, history, cookies, and logins).",
        patterns=(
            "%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\User Data\\*\\Cache",
            "%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\User Data\\*\\Code Cache",
            "%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\User Data\\*\\GPUCache",
        ),
    ),
    CacheSpec(
        id="firefox_cache",
        name="Mozilla Firefox Cache",
        category="browser_cache",
        safety="safe",
        description="Firefox profile disk cache (cache2) only.",
        patterns=("%LOCALAPPDATA%\\Mozilla\\Firefox\\Profiles\\*\\cache2",),
    ),
    CacheSpec(
        id="uv_cache",
        name="uv Python Package Cache",
        category="dev_cache",
        safety="safe",
        description="Downloaded Python wheels and source archives cached by uv.",
        patterns=("%LOCALAPPDATA%\\uv\\cache",),
    ),
    CacheSpec(
        id="pip_cache",
        name="pip Package Cache",
        category="dev_cache",
        safety="safe",
        description="Downloaded Python wheels and HTTP cache stored by pip.",
        patterns=("%LOCALAPPDATA%\\pip\\cache",),
    ),
    CacheSpec(
        id="npm_cache",
        name="npm Cache",
        category="dev_cache",
        safety="safe",
        description="Cached npm tarballs and metadata.",
        patterns=("%LOCALAPPDATA%\\npm-cache", "%APPDATA%\\npm-cache"),
    ),
    CacheSpec(
        id="pnpm_yarn_cache",
        name="pnpm / Yarn Cache",
        category="dev_cache",
        safety="moderate",
        description="Local pnpm store or Yarn package cache. Clearing may require re-downloading packages.",
        patterns=(
            "%LOCALAPPDATA%\\Yarn\\Cache",
            "%LOCALAPPDATA%\\pnpm\\store",
            "%LOCALAPPDATA%\\pnpm-cache",
        ),
    ),
    CacheSpec(
        id="nuget_cache",
        name="NuGet Package Cache",
        category="dev_cache",
        safety="moderate",
        description="Cached .NET NuGet packages and HTTP v3 cache.",
        patterns=("%USERPROFILE%\\.nuget\\packages", "%LOCALAPPDATA%\\NuGet\\v3-cache"),
    ),
    CacheSpec(
        id="cargo_cache",
        name="Rust Cargo Registry Cache",
        category="dev_cache",
        safety="moderate",
        description="Downloaded Rust crate archives in Cargo registry cache.",
        patterns=("%USERPROFILE%\\.cargo\\registry\\cache",),
    ),
    CacheSpec(
        id="gradle_cache",
        name="Gradle Caches",
        category="dev_cache",
        safety="moderate",
        description="Cached Java/Android Gradle dependencies and build caches.",
        patterns=("%USERPROFILE%\\.gradle\\caches",),
    ),
    CacheSpec(
        id="vscode_cache",
        name="VS Code / Electron App Caches",
        category="app_cache",
        safety="safe",
        description="VS Code cached UI assets, VSIX downloads, and GPU cache.",
        patterns=(
            "%APPDATA%\\Code\\Cache",
            "%APPDATA%\\Code\\CachedData",
            "%APPDATA%\\Code\\CachedExtensionVSIXs",
            "%APPDATA%\\Code\\GPUCache",
        ),
    ),
    CacheSpec(
        id="ml_model_cache",
        name="HuggingFace / PyTorch / Ollama Model Caches",
        category="dev_cache",
        safety="caution",
        description="Downloaded AI/ML model weights. Large space saver, but re-downloading models takes bandwidth/time.",
        patterns=(
            "%USERPROFILE%\\.cache\\huggingface",
            "%USERPROFILE%\\.cache\\torch",
            "%USERPROFILE%\\.ollama\\models",
        ),
    ),
)

CACHE_SPEC_MAP: dict[str, CacheSpec] = {spec.id: spec for spec in CACHE_SPECS}


class _SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_ulong),
        ("i64Size", ctypes.c_int64),
        ("i64NumItems", ctypes.c_int64),
    ]


def query_recycle_bin() -> dict[str, Any]:
    """Query total size and item count of the Windows Recycle Bin across all drives."""
    if os.name != "nt":
        return {"size_bytes": 0, "item_count": 0, "supported": False}
    info = _SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
    try:
        hr = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        if hr == 0:
            return {
                "size_bytes": max(0, int(info.i64Size)),
                "item_count": max(0, int(info.i64NumItems)),
                "supported": True,
            }
    except Exception:
        pass
    return {"size_bytes": 0, "item_count": 0, "supported": False}


def resolve_spec_paths(spec: CacheSpec) -> list[str]:
    """Expand and deduplicate safe existing filesystem paths for a CacheSpec."""
    seen: set[str] = set()
    resolved: list[str] = []
    for raw in spec.patterns:
        expanded = os.path.expandvars(os.path.expanduser(raw))
        if "%" in expanded:
            # Unset environment variable
            continue
        matches = glob.glob(expanded) if any(ch in expanded for ch in "*?[]") else [expanded]
        for m in matches:
            norm = os.path.normpath(os.path.abspath(m))
            key = os.path.normcase(norm)
            if key in seen or not os.path.exists(norm):
                continue
            blocked, _ = is_protected_path(norm, allow_system_cache_paths=True)
            if blocked or is_path_or_ancestor_link(norm):
                continue
            seen.add(key)
            resolved.append(norm)
    return resolved


def _measure_spec(spec: CacheSpec, timeout_sec: float) -> dict[str, Any]:
    if spec.mode == "recycle_bin":
        rb = query_recycle_bin()
        return {
            "id": spec.id,
            "name": spec.name,
            "category": spec.category,
            "safety": spec.safety,
            "description": spec.description,
            "mode": spec.mode,
            "paths": ["Recycle Bin"],
            "size_bytes": rb["size_bytes"],
            "size_human": format_bytes(rb["size_bytes"]),
            "file_count": rb["item_count"],
            "timed_out": False,
        }

    paths = resolve_spec_paths(spec)
    total_bytes = 0
    total_files = 0
    any_timeout = False
    deadline = time.monotonic() + timeout_sec

    for p in paths:
        if os.path.isfile(p):
            try:
                total_bytes += os.stat(p).st_size
                total_files += 1
            except OSError:
                pass
        elif os.path.isdir(p):
            b, f, _, _, to = fast_dir_size(p, deadline=deadline)
            total_bytes += b
            total_files += f
            if to:
                any_timeout = True

    return {
        "id": spec.id,
        "name": spec.name,
        "category": spec.category,
        "safety": spec.safety,
        "description": spec.description,
        "mode": spec.mode,
        "paths": paths,
        "size_bytes": total_bytes,
        "size_human": format_bytes(total_bytes),
        "file_count": total_files,
        "timed_out": any_timeout,
    }


def scan_caches(
    *,
    categories: list[str] | None = None,
    safety_levels: list[str] | None = None,
    include_empty: bool = False,
    timeout_per_target: float = 5.0,
) -> dict[str, Any]:
    """
    Scan standard Windows temp, browser cache, Recycle Bin, and developer package caches.
    """
    start = time.monotonic()
    cat_filter = {c.lower().strip() for c in categories} if categories else None
    safe_filter = {s.lower().strip() for s in safety_levels} if safety_levels else None

    specs = [
        s
        for s in CACHE_SPECS
        if (cat_filter is None or s.category in cat_filter)
        and (safe_filter is None or s.safety in safe_filter)
    ]

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(specs)))) as pool:
        futures = [pool.submit(_measure_spec, s, timeout_per_target) for s in specs]
        for fut in as_completed(futures):
            item = fut.result()
            if include_empty or item["size_bytes"] > 0 or item["file_count"] > 0:
                results.append(item)

    results.sort(key=lambda r: r["size_bytes"], reverse=True)

    total_bytes = sum(r["size_bytes"] for r in results)
    safe_bytes = sum(r["size_bytes"] for r in results if r["safety"] == "safe")
    moderate_bytes = sum(r["size_bytes"] for r in results if r["safety"] == "moderate")
    caution_bytes = sum(r["size_bytes"] for r in results if r["safety"] == "caution")

    return {
        "targets_scanned": len(specs),
        "targets_with_data": len(results),
        "total_reclaimable_bytes": total_bytes,
        "total_reclaimable_human": format_bytes(total_bytes),
        "by_safety": {
            "safe_bytes": safe_bytes,
            "safe_human": format_bytes(safe_bytes),
            "moderate_bytes": moderate_bytes,
            "moderate_human": format_bytes(moderate_bytes),
            "caution_bytes": caution_bytes,
            "caution_human": format_bytes(caution_bytes),
        },
        "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1),
        "targets": results,
    }


DEFAULT_DEV_ARTIFACTS: tuple[str, ...] = (
    "node_modules",
    ".venv",
    "venv",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".next",
    ".turbo",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "obj",
    "bin",
)


def find_dev_artifacts(
    root_path: str,
    *,
    artifact_names: list[str] | None = None,
    max_depth: int = 5,
    min_size_mb: float = 5.0,
    limit: int = 50,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """
    Find regenerable developer build/dependency folders (node_modules, .venv, target, etc.)
    under `root_path` without recursing inside matched artifact directories.
    """
    start = time.monotonic()
    target = expand_path(root_path)
    if not os.path.isdir(target):
        return {"error": f"Directory does not exist: {target}"}

    deadline = start + min(max(1.0, timeout_sec), 120.0)
    max_depth = max(1, min(max_depth, 20))
    limit = max(1, min(limit, 500))
    min_bytes = int(max(0.0, min_size_mb) * 1024 * 1024)
    names = {n.strip().lower() for n in (artifact_names or DEFAULT_DEV_ARTIFACTS) if n.strip()}

    candidate_dirs: list[tuple[str, str, float]] = []
    stack: list[tuple[str, int]] = [(target, 0)]
    timed_out = False
    steps = 0

    while stack:
        current, depth = stack.pop()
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
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        lname = entry.name.lower()
                        if lname == ".git":
                            continue
                        if lname in names:
                            st = entry.stat(follow_symlinks=False)
                            candidate_dirs.append((entry.path, entry.name, st.st_mtime))
                            # Do NOT recurse into matched artifact dir
                        elif depth < max_depth:
                            stack.append((entry.path, depth + 1))
                    except OSError:
                        pass
        except OSError:
            pass

    measured: list[dict[str, Any]] = []
    if candidate_dirs and time.monotonic() < deadline:
        max_workers = min(8, max(2, os.cpu_count() or 4), len(candidate_dirs))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            future_map = {
                pool.submit(fast_dir_size, path, deadline=deadline): (path, name, mtime)
                for path, name, mtime in candidate_dirs
            }
            for fut in as_completed(future_map):
                path, name, mtime = future_map[fut]
                b, f, _, _, to = fut.result()
                if to:
                    timed_out = True
                if b >= min_bytes:
                    measured.append(
                        {
                            "path": path,
                            "artifact_type": name,
                            "project_dir": os.path.dirname(path),
                            "size_bytes": b,
                            "size_human": format_bytes(b),
                            "file_count": f,
                            "modified_at": format_timestamp(mtime),
                            "age_days": round((time.time() - mtime) / 86400.0, 1),
                        }
                    )

    measured.sort(key=lambda x: x["size_bytes"], reverse=True)
    returned = measured[: max(1, limit)]
    total_bytes = sum(x["size_bytes"] for x in measured)

    return {
        "root_path": target,
        "candidates_found": len(candidate_dirs),
        "artifacts_above_threshold": len(measured),
        "total_bytes": total_bytes,
        "total_human": format_bytes(total_bytes),
        "timed_out": timed_out,
        "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1),
        "artifacts": returned,
    }
