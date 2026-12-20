"""Allow ``python -m cda`` (used by the portable launcher)."""

from cda.cli import app

if __name__ == "__main__":
    app(prog_name="cda")
