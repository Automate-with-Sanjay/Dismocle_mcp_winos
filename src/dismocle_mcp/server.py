from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from .apps import list_installed_apps as _list_installed_apps
from .apps import uninstall_app as _uninstall_app
from .caches import find_dev_artifacts as _find_dev_artifacts
from .caches import scan_caches as _scan_caches
from .cleaner import clean_caches as _clean_caches
from .cleaner import delete_paths as _delete_paths
from .cleaner import empty_recycle_bin as _empty_recycle_bin
from .scanner import analyze_directory as _analyze_directory
from .scanner import find_large_files as _find_large_files
from .scanner import get_drives_overview as _get_drives_overview
from .system_info import get_system_storage_insights as _get_system_storage_insights

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
MUTATING = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

mcp = MCPServer(
    name="dismocle-mcp-winos",
    instructions=(
        "Fast, lightweight Windows disk space analyzer, cache cleaner, and app manager. "
        "Always run read-only scan tools first, present findings clearly, and call mutating "
        "tools with dry_run=True before executing dry_run=False after user confirmation."
    ),
)


@mcp.tool(annotations=READ_ONLY)
def get_drives_overview() -> dict[str, Any]:
    """Get instant disk usage statistics (total, used, free, %) for all mounted Windows drives."""
    return _get_drives_overview()


@mcp.tool(annotations=READ_ONLY)
def analyze_directory(
    path: str,
    top_n: int = 25,
    min_size_mb: float = 1.0,
    include_top_files: int = 15,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    """
    Fast parallel disk usage breakdown of a directory (e.g. 'C:\\Users\\name' or 'C:\\').
    Returns largest subdirectories and largest files without following NTFS junctions.
    """
    return _analyze_directory(
        path,
        top_n=top_n,
        min_size_mb=min_size_mb,
        include_top_files=include_top_files,
        timeout_sec=timeout_sec,
    )


@mcp.tool(annotations=READ_ONLY)
def find_large_files(
    root_path: str,
    min_size_mb: float = 100.0,
    limit: int = 50,
    extensions: list[str] | None = None,
    older_than_days: int | None = None,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """
    Find the largest files under `root_path`, optionally filtered by file extensions
    (e.g. ['.iso', '.zip', '.exe', '.mp4']) and minimum age in days.
    """
    return _find_large_files(
        root_path,
        min_size_mb=min_size_mb,
        limit=limit,
        extensions=extensions,
        older_than_days=older_than_days,
        timeout_sec=timeout_sec,
    )


@mcp.tool(annotations=READ_ONLY)
def scan_caches(
    categories: list[str] | None = None,
    safety_levels: list[str] | None = None,
    include_empty: bool = False,
) -> dict[str, Any]:
    """
    Scan Windows temp folders, browser caches, GPU shader caches, Recycle Bin, and dev
    package caches (uv, pip, npm, nuget, cargo, gradle, vscode, ML models).
    Categories: 'windows_temp', 'browser_cache', 'dev_cache', 'app_cache', 'recycle_bin'.
    Safety levels: 'safe', 'moderate', 'caution'.
    """
    return _scan_caches(
        categories=categories,
        safety_levels=safety_levels,
        include_empty=include_empty,
    )


@mcp.tool(annotations=READ_ONLY)
def find_dev_artifacts(
    root_path: str,
    artifact_names: list[str] | None = None,
    max_depth: int = 5,
    min_size_mb: float = 5.0,
    limit: int = 50,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """
    Scan a projects folder for regenerable dev artifacts (node_modules, .venv, venv,
    target, dist, build, __pycache__, .next, etc.) with size and age in days.
    """
    return _find_dev_artifacts(
        root_path,
        artifact_names=artifact_names,
        max_depth=max_depth,
        min_size_mb=min_size_mb,
        limit=limit,
        timeout_sec=timeout_sec,
    )


@mcp.tool(annotations=READ_ONLY)
def list_installed_apps(
    search: str | None = None,
    sort_by: str = "size",
    limit: int = 50,
    min_size_mb: float = 0.0,
    include_system_components: bool = False,
    include_store_apps: bool = False,
    measure_missing_sizes: bool = False,
) -> dict[str, Any]:
    """
    List installed Windows desktop apps from the Registry (<50ms) and optionally Store apps.
    `sort_by`: 'size', 'name', or 'oldest'. Set `measure_missing_sizes=True` to measure
    on-disk InstallLocation sizes when EstimatedSize is missing in the registry.
    """
    return _list_installed_apps(
        search=search,
        sort_by=sort_by,
        limit=limit,
        min_size_mb=min_size_mb,
        include_system_components=include_system_components,
        include_store_apps=include_store_apps,
        measure_missing_sizes=measure_missing_sizes,
    )


@mcp.tool(annotations=READ_ONLY)
def get_system_storage_insights() -> dict[str, Any]:
    """
    Inspect large Windows system storage consumers (hiberfil.sys, pagefile.sys,
    Windows.old, Package Cache, WSL2 & Docker .vhdx virtual disks) and return advice.
    """
    return _get_system_storage_insights()


@mcp.tool(annotations=MUTATING)
def clean_caches(
    target_ids: list[str],
    dry_run: bool = True,
    move_to_trash: bool = False,
    allow_caution: bool = False,
) -> dict[str, Any]:
    """
    Clean cache targets by ID (from `scan_caches`).
    Defaults to `dry_run=True` for safety; pass `dry_run=False` after user confirmation.
    Targets marked 'caution' require `allow_caution=True`.
    """
    return _clean_caches(
        target_ids,
        dry_run=dry_run,
        move_to_trash=move_to_trash,
        allow_caution=allow_caution,
    )


@mcp.tool(annotations=MUTATING)
def delete_paths(
    paths: list[str],
    dry_run: bool = True,
    move_to_trash: bool = True,
) -> dict[str, Any]:
    """
    Delete or move to Recycle Bin specific user-approved files or directories.
    Blocks protected Windows/user roots. Defaults to `dry_run=True` and `move_to_trash=True`.
    """
    return _delete_paths(paths, dry_run=dry_run, move_to_trash=move_to_trash)


@mcp.tool(annotations=MUTATING)
def empty_recycle_bin(drive: str | None = None, dry_run: bool = True) -> dict[str, Any]:
    """
    Preview (`dry_run=True`) or permanently empty the Windows Recycle Bin (`dry_run=False`).
    """
    return _empty_recycle_bin(drive=drive, dry_run=dry_run)


@mcp.tool(annotations=MUTATING)
def uninstall_app(
    name_or_id: str,
    silent: bool = False,
    dry_run: bool = True,
    include_store_apps: bool = True,
) -> dict[str, Any]:
    """
    Preview (`dry_run=True`) or launch the uninstaller (`dry_run=False`) for an installed app.
    """
    return _uninstall_app(
        name_or_id,
        silent=silent,
        dry_run=dry_run,
        include_store_apps=include_store_apps,
    )


def run_server() -> None:
    mcp.run(transport="stdio")
