from .server import mcp, run_server


def main() -> None:
    """Entry point for the dismocle-mcp stdio server."""
    run_server()


__all__ = ["main", "mcp", "run_server"]
