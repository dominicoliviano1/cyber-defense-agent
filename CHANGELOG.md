# Changelog

## Firewall rule findings
- Enabled inbound Allow rules from any address on a port in the rule table are now findings
  ("Firewall allows MySQL database from any address"), with the port's severity; rules for
  any port (per-program rules) are not rated.
- The parser reads `LocalPort` and `Profiles`; `list_firewall_rules` lists all rules by
  default (`cda_only: true` for the agent's own rules) and prints a count, not 15 names.
- WinRM (5985/5986) added to the rule table as medium.

## Phase 9: Scale-out design (no code)
- `docs/case-study.md`, "Scaling beyond one PC": central controller, host agents with no
  inbound ports, job queue with per-site limits, Ed25519-signed jobs re-checked against
  each agent's own scope and allowlist, two-person approval for changes, role-based access,
  per-tenant encryption, anchored audit chains, fail-closed behaviour, rollout order.

## Phase 8: Documentation
- `docs/architecture.md`: components, data flow, spec safety rules mapped to code and tests,
  trust boundaries, stored data, subagents.
- `docs/system-requirements.md`: requirements, versions used, measured timings, known issues.
- `docs/case-study.md`: portfolio case study (design decisions, real results, bugs
  found, limitations).
- Final README with screenshot placeholders (`docs/images/`).

## Phase 7: Portable offline mode and encrypted log
- `util/crypto.py`: AES-256-GCM, key from passphrase via scrypt (n=2^15); salt and nonce
  stored with the file, passphrase never stored; header authenticated. Folder pack/unpack
  with path-escape protection.
- `cda engage`: written-consent check, customer name, passphrase; checks run in a temp
  folder on the host; customer accepts/rejects each finding; internet-needing fixes ask for
  separate consent; everything sealed into `engagements/engagement-<time>.cda`; temp folder
  always deleted. Decisions are recorded, fixes are applied by hand.
- `cda unseal FILE --out DIR`: decrypt and extract (wrong passphrase or tampering fails).
- `launch.bat`: no autorun; relative paths; bundled `python\`, `nmap\`, `ollama\` used if
  present; `python -m cda` support. Drive setup in `docs/portable.md`.
- Baseline: `cda run` flags new open ports (medium) and new devices (info) since the
  previous scan (`baseline_file`, default `reports/baseline.json`).
- Fixes: removed the old 4-port "risky" flag (findings rules are the one source);
  severity-aware summaries (no "urgent" for medium/low). New dependency: cryptography.

## Phase 6: Findings, reports and subagents
- `findings.py`: rule table (`PORT_RULES`) gives every finding its severity and
  recommendation (RDP/Telnet/VNC/MongoDB high; SMB/FTP/databases medium; RPC/NetBIOS/HTTP
  admin low; other open ports info). Local listeners count only on all interfaces.
  `FindingsStore` dedupes, sorts most severe first, saves JSON.
- `reporter.py`: `report.md`, `report.html` (standard library, everything escaped) and
  `findings.json` per run in `reports/<timestamp>/`. Plain-language summary from the LLM
  (sees only rule-made fields) with a rule-based fallback.
- `agents.py`: ScanAgent (one per scan target), AnalysisAgent, RemediationAgent (change
  steps, still behind the policy gate), ReportAgent; typed messages; `AgentPool` enforces
  `max_agents` (default 6, minimum 4); spawns are audited.
- Orchestrator: drops duplicate steps and top_ports scans covered by a services scan;
  progress line before each step.
- New settings: `reports_dir`, `max_agents`.
- Not yet: "unexpected new open port" (needs a saved baseline to compare with).

## Phase 5: LLM planner and `cda run`
- `planner.py`: `OllamaClient` (`/api/chat`, `stream: false`, JSON schema in `format`,
  temperature 0.1, 4096 context). `LLMPlanner` validates the plan (schema, known tools,
  each tool's args), retries once with the error fed back, then falls back to `RulePlanner`.
- `RulePlanner`: deterministic plans for "scan my network", "what devices are on my
  network", "scan <ip/cidr> services", "check this pc", "block <ip>".
- Home network detection: the in-scope network of the adapter holding the default gateway.
- `orchestrator.py`: goal -> plan -> policy, audited (`goal`, `plan`, `tool_call`, `approval`).
- `cda run "<goal>" [--apply] [--no-llm]`. New dependency: httpx.
- Optional real-Ollama test: `CDA_OLLAMA_TEST=1` (model via `CDA_OLLAMA_MODEL`).

## Phase 4: Audit log
- `audit.py`: append-only JSONL log (timestamp, session id, event, actor, details) with a
  SHA-256 hash chain; each entry stores the previous entry's hash. Entries are fsynced.
- `verify_log` finds the first edited, deleted, inserted or reordered line.
- `Policy` (optional `audit=`) logs every tool call outcome and every human approval decision.
- `cda verify-log [PATH]` (exit 0 intact, 1 tampered, 2 missing). New dependency: typer.
- New setting `audit_log` (default `logs/audit.jsonl`, git-ignored).
- Known limit: removing lines from the very end leaves a valid shorter chain.

## Phase 3: Policy and approval gate
- `policy.py`: `Policy.execute(ToolCall)` and `Policy.undo(record)` are the only path to a
  running tool. Order: allowlist, session limit, argument validation, target checks
  (scope, size, protected IPs), then read tools run; change tools go through the gate.
- Dry run unless BOTH `dry_run: false` in settings AND `apply=True` (`--apply`, phase 5).
  Dry run shows the exact commands and runs nothing.
- Live changes need admin rights (checked before asking) and a human typing `yes` at
  `console_approver`, which shows each command exactly as Windows will run it.
- The approved commands are exactly the executed ones (one shared timestamp).
- Every tool now has `commands()` (preview) and a `needs_admin` flag.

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
