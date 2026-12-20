# Changelog

## Phase 2: Tools
- Tool base class (`name`, `args_schema`, `risk`, `run`, `undo`) and registry (the allowlist).
- `nmap_scan` (read): three fixed profiles, scope + size checks, `-oX -` parsed with
  defusedxml; synthetic `samples/nmap_sample.xml`. New setting `nmap_path`.
- `list_listening_ports` (read): psutil, flags FTP/Telnet/SMB/RDP on all interfaces.
- `list_firewall_rules` (read): parses `netsh ... show rule name=all`, CDA- rules by default.
- `block_ip` (change): inbound + outbound rule `CDA-BLOCK-<ip>-<UTC time>`, refuses loopback,
  special, protected, own and gateway IPs (fails closed if the gateway can't be read),
  requires admin, rolls back a half-applied block; `undo` only deletes CDA-BLOCK rules.
- New dependencies: psutil, defusedxml.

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
