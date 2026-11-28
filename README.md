# Dismocle MCP (`dismocle-mcp`)

Lightweight, high-speed Windows disk analyzer, cache cleaner, and installed app manager for AI agents via the Model Context Protocol (MCP) and as an Antigravity plugin.

## Features

- **Instant Drive Overview** (`get_drives_overview`): Total, used, and free space across all drives in milliseconds.
- **Parallel Directory Analyzer** (`analyze_directory`): Multi-threaded `os.scandir` breakdown that skips NTFS junctions/symlinks to prevent double-counting.
- **Large & Stale File Finder** (`find_large_files`): Filter by minimum MB, file extensions (`.iso`, `.zip`, `.mp4`, etc.), and age in days.
- **Windows & Dev Cache Scanner/Cleaner** (`scan_caches`, `clean_caches`):
  - **Safe**: User/Windows Temp, Windows Update cache, Delivery Optimization, Crash Dumps/WER, GPU/DirectX shader caches, Explorer thumbnails, Chrome/Edge/Brave/Firefox caches, `uv`/`pip`/`npm`/VS Code caches.
  - **Moderate**: Recycle Bin (`empty_recycle_bin`), Prefetch, `pnpm`/`yarn`/`NuGet`/`Cargo`/`Gradle` caches.
  - **Caution**: HuggingFace / PyTorch / Ollama model caches (requires explicit `allow_caution=True`).
- **Dev Artifact Finder** (`find_dev_artifacts`): Scans project roots for regenerable `node_modules`, `.venv`, `target`, `dist`, `build`, `__pycache__`, etc.
- **Fast Registry App Inventory & Uninstaller** (`list_installed_apps`, `uninstall_app`): Reads Windows Uninstall Registry directly (`<50 ms`) with optional Store/AppX listing and `InstallLocation` measurement.
- **System Storage Insights** (`get_system_storage_insights`): Checks `hiberfil.sys`, `pagefile.sys`, `Windows.old`, `Package Cache`, and WSL2/Docker `.vhdx` virtual disks.
- **Safety First**: Mutating tools default to `dry_run=True`, `delete_paths` defaults to Recycle Bin (`move_to_trash=True`), and critical OS/user roots are hard-blocked.

---

## Global Installation

### Option 1: Antigravity Plugin (Recommended)
1. Install [`uv`](https://docs.astral.sh/uv/) (so `uvx` is on `PATH`).
2. Clone or download this repository and install the plugin with Antigravity CLI:
   ```powershell
   git clone https://github.com/<your-username>/Dismocle_mcp_winos.git
   agy plugin install .\Dismocle_mcp_winos
   ```
   *(Includes the `dismocle-windows` MCP server, the `windows-cleanup` skill, and safety rules.)*

### Option 2: Standalone MCP Server (`mcp_config.json` / Claude Desktop / Cursor)

If published to PyPI (`dismocle-mcp`):
```json
{
  "mcpServers": {
    "dismocle-windows": {
      "command": "uvx",
      "args": ["dismocle-mcp"]
    }
  }
}
```

Or directly from GitHub without PyPI:
```json
{
  "mcpServers": {
    "dismocle-windows": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/<your-username>/Dismocle_mcp_winos", "dismocle-mcp"]
    }
  }
}
```

### Option 3: Local / Development

```powershell
uv sync
uv run python -m unittest discover -s tests -v
.venv\Scripts\dismocle-mcp.exe
```

## License

MIT
