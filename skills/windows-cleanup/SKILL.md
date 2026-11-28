---
name: windows-cleanup
description: Workflow for analyzing Windows disk space, caches, dev build artifacts, and unused apps with dismocle-windows MCP tools and safely reclaiming storage.
---

# Windows Disk & App Cleanup Workflow

Use the `dismocle-windows` MCP tools to inspect Windows drives fast and clean only user-approved targets.

## Step 1: Fast Parallel Triage
Run these read-only tools in parallel first:
1. `get_drives_overview` — See capacity and free space on all drives.
2. `scan_caches` — Measure Windows temp, GPU shaders, browser caches, Recycle Bin, and dev package caches (`uv`, `pip`, `npm`, `nuget`, `cargo`, `gradle`, `vscode`, ML models).
3. `get_system_storage_insights` — Check `hiberfil.sys`, `pagefile.sys`, `Windows.old`, `Package Cache`, and WSL2/Docker `.vhdx` files.

## Step 2: Deep Dive Where Space Is Tight
Based on which drive or area is largest:
- **Directory breakdown**: `analyze_directory(path="C:\\Users\\...")` to pinpoint heavy folders.
- **Large / stale files**: `find_large_files(root_path="...", min_size_mb=100)` or with `older_than_days=90` on `Downloads`.
- **Dev projects**: `find_dev_artifacts(root_path="...")` to locate heavy `node_modules`, `.venv`, `target`, `dist`, `build` folders.
- **Unused apps**: `list_installed_apps(sort_by="size", measure_missing_sizes=True)` or `sort_by="oldest"`.

## Step 3: Propose Categorized Cleanup Plan
Present findings grouped by safety before deleting anything:
- **Safe caches** (`safety="safe"`): Windows/user temp, browser caches, GPU shader caches, `uv`/`pip`/`npm` caches.
- **Moderate** (`safety="moderate"`): Recycle Bin, Prefetch, NuGet/Cargo/Gradle/pnpm caches.
- **Caution / User Files / Apps** (`safety="caution"`): ML model weights, stale project artifacts, large personal files, installed apps.

## Step 4: Preview (`dry_run=True`) -> Confirm -> Execute (`dry_run=False`)
- Always run `clean_caches`, `delete_paths`, `empty_recycle_bin`, or `uninstall_app` with `dry_run=True` first (the default), show the exact targets and reclaimable size, and only call with `dry_run=False` after explicit user confirmation.
- For individual files/folders (`delete_paths`), keep `move_to_trash=True` unless the user explicitly asks for permanent deletion.
