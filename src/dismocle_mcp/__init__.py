from __future__ import annotations

import argparse
from importlib.metadata import PackageNotFoundError, version

from .server import mcp, run_server


def _get_version() -> str:
    try:
        return version("dismocle-mcp-winos")
    except PackageNotFoundError:
        return "0.1.1"


def main(argv: list[str] | None = None) -> None:
    """Entry point for the dismocle-mcp-winos stdio server."""
    parser = argparse.ArgumentParser(
        prog="dismocle-mcp-winos",
        description="Lightweight Windows disk analyzer, cache cleaner, and app manager MCP server (stdio).",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {_get_version()}",
    )
    parser.parse_args(argv)
    run_server()


__all__ = ["main", "mcp", "run_server"]
