"""Command-line interface. Phase 4: ``cda verify-log``. Phase 5 adds ``cda run``."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from cda.audit import verify_log
from cda.config import ConfigError, load_settings

NOTICE = (
    "Authorized use only: scan and change only systems you own or have written permission "
    "to test. Not legal advice; see the README."
)

app = typer.Typer(help="Cyber Defense Agent: the LLM proposes, code disposes.")


@app.callback()
def main() -> None:
    """Print the authorized-use notice before every command."""
    typer.echo(NOTICE)


@app.command("verify-log")
def verify_log_command(
    path: Annotated[
        Path | None, typer.Argument(help="Audit log (default: audit_log in settings)")
    ] = None,
) -> None:
    """Check the audit log's hash chain. Exit 0 = intact, 1 = tampered, 2 = missing/bad config."""
    if path is None:
        try:
            path = load_settings().audit_log
        except ConfigError as exc:
            typer.echo(f"Config error: {exc}", err=True)
            raise typer.Exit(2) from exc
    if not path.exists():
        typer.echo(f"Log not found: {path}", err=True)
        raise typer.Exit(2)
    result = verify_log(path)
    if result.ok:
        typer.echo(f"OK: {path} has {result.entries} entries, chain intact.")
        return
    typer.echo(
        f"FAILED: {path} line {result.bad_line}: {result.message}. "
        f"The first {result.entries} entries are intact."
    )
    raise typer.Exit(1)
