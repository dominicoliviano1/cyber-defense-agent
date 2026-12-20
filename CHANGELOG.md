# Changelog

## Phase 1: Foundations
- `util/validation.py`: IP / CIDR / target parsing, network size cap, public-IP check,
  `check_blockable` (refuses loopback, unspecified, multicast, link-local, protected IPs).
- `util/proc.py`: the single subprocess wrapper (`shell=False`, argument list, timeout,
  captured output); refuses string commands.
- `util/admin.py`: `is_admin()` / `require_admin()`.
- `models.py`: `ToolCall`, `Plan`, `Finding`, `ActionRecord` (unknown fields rejected).
- `config.py`: settings and scope loading from YAML; safe defaults when files are missing
  (dry-run on, private ranges only); public ranges need `authorized: true`.
- Tests run without admin rights or network access.

## Phase 0: Repo and setup
- Project skeleton, `pyproject.toml`, ruff and pytest configured, README, `.gitignore`.
