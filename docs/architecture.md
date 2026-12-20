# Architecture

Cyber Defense Agent (`cda`) is a Windows-first Python tool that uses a **local** LLM to plan
security checks, while deterministic Python code validates and executes every action.
The core rule: **the LLM proposes, code disposes.**

## 1. Components

```mermaid
flowchart TD
    U[User / technician] -->|goal| CLI[cli.py<br>cda run / engage / unseal / verify-log]
    CLI --> ORC[orchestrator.py]
    ORC -->|goal| PL[planner.py<br>LLMPlanner -> RulePlanner fallback]
    PL -->|HTTP, localhost only| OL[(Ollama<br>local model)]
    PL -->|validated Plan| ORC
    ORC --> AG[agents.py<br>Scan / Analysis / Remediation / Report]
    AG -->|every ToolCall| POL[policy.py<br>allowlist, limits, scope, dry run, admin, approval]
    POL -->|approved| TOOLS[tools/<br>nmap_scan, list_listening_ports,<br>list_firewall_rules, block_ip]
    TOOLS --> PROC[util/proc.py<br>shell=False, timeout]
    PROC --> OS[(nmap, netsh, route)]
    AG --> FIND[findings.py<br>rule table + baseline]
    AG --> REP[reporter.py<br>summary, Markdown, HTML]
    POL --> AUD[audit.py<br>hash-chained JSONL]
    ORC --> AUD
    CLI -->|engage| CRY[util/crypto.py<br>AES-256-GCM + scrypt]
```

| Module | Responsibility |
|---|---|
| `cli.py` | Commands, prompts, printing. `run`, `engage`, `unseal`, `verify-log`. |
| `config.py` | Loads `config/settings.yaml` and `config/scope.yaml`; safe defaults when missing. |
| `models.py` | Pydantic models shared everywhere: `ToolCall`, `Plan`, `Finding`, `ActionRecord`. All reject unknown fields. |
| `planner.py` | Ollama client, prompt, JSON-schema output, validation, one retry, rule-based fallback, home-network detection. |
| `orchestrator.py` | Goal -> plan -> agents -> findings -> report. Removes duplicate steps; reports progress. |
| `agents.py` | Four subagents passing typed messages; `AgentPool` enforces the spawn cap. |
| `policy.py` | The only path from a `ToolCall` to a running tool (see section 3). |
| `tools/` | One class per allowed action. `base.py` defines `name`, `args_schema`, `risk`, `commands()`, `run()`, `undo()`. `__init__.py` is the allowlist. |
| `findings.py` | Port/service rule table -> severity + recommendation; findings store; scan baseline. |
| `reporter.py` | Plain-language summary (LLM or rules) and the Markdown/HTML/JSON report files. |
| `audit.py` | Append-only JSONL log with a SHA-256 hash chain; `verify_log`. |
| `util/validation.py` | All IP/CIDR parsing (`ipaddress`), size caps, never-block checks. |
| `util/proc.py` | The single subprocess wrapper. |
| `util/admin.py` | `is_admin()` / `require_admin()`. |
| `util/crypto.py` | AES-256-GCM with scrypt key; folder pack/unpack. |

## 2. Data flow of one run (`cda run "scan my network"`)

1. **Goal** is recorded in the audit log (`actor: user`).
2. **Planning.** `LLMPlanner` sends a short prompt (tool list with exact arguments, the
   detected home network, two examples) and the `Plan` JSON schema to Ollama
   (`temperature 0.1`, `num_ctx 4096`). The reply is validated: schema, known tool names,
   and each tool's own argument model. One retry with the error fed back; then
   `RulePlanner` (keyword rules) takes over. The plan is audited with its source
   (`llm`, `llm_retry` or `rules`).
3. **Dedupe.** Exact repeats are dropped, and a `top_ports` scan is dropped when a
   `services` scan of the same target is planned.
4. **Agents.** Read steps go to ScanAgents (one per scan target, up to the cap), change
   steps to the RemediationAgent. Agents never call tools directly: each step goes through
   `Policy.execute`.
5. **Policy** checks and runs each step (section 3) and audits the outcome.
6. **Analysis.** The AnalysisAgent turns outcomes into findings using the rule table, and
   compares network scans with the previous scan (new device = info, new open port = medium).
7. **Report.** The ReportAgent gets a summary (LLM with rule fallback) and writes
   `reports/<timestamp>/report.md`, `report.html`, `findings.json`.

## 3. Safety design: where each rule from the specification is enforced

| Spec rule | Enforcement in code | Test evidence |
|---|---|---|
| 1. LLM proposes, code disposes | LLM output is only parsed into `Plan`; `validate_plan` + `extra="forbid"` models; tools rebuild every command from validated values | `test_planner_schema.py`, `test_models.py` |
| 2. No shell | `util/proc.run`: argument list only, `shell=False`, timeout, refuses a string command | `test_proc.py` (`a & echo pwned` stays one argument) |
| 3. Scope file | `Scope.check` in every scan; public ranges need `authorized: true` at load time; default private ranges only | `test_config.py`, `test_nmap_parser.py` |
| 4. Approval gate | `Policy._gate`: change tools need a typed `yes` showing the exact commands | `test_policy.py` |
| 5. Undo | `block_ip` records the rule name in an `ActionRecord`; `undo` deletes only `CDA-BLOCK-*` rules; partial blocks are rolled back | `test_firewall_commands.py` |
| 6. Dry run default | `dry_run: true` default **and** `--apply` required; both must allow a change | `test_policy.py` |
| 7. Limits | `max_actions_per_session`, `max_scan_addresses` (a /24), scan timeout, `max_agents` | `test_policy.py`, `test_agents.py` |
| 8. Audit log | Every goal, plan, tool call, approval, decision, finding set and report; hash chain | `test_audit.py` |
| 9. Least privilege | Runs as a normal user; `block_ip` checks admin **before** asking for approval | `test_policy.py` |
| 10. Authorized use | Notice before every command and in every report; `engage` stops without written consent | `test_audit.py`, `test_engage.py` |

Additional protections found necessary while building:

- **Never-block list:** loopback, unspecified, multicast, link-local, this PC's own
  addresses, the default gateway (read from the routing table; if it cannot be read, the
  block is refused) and `protected_ips` from settings.
- **Untrusted network text:** hostnames and service banners come from scanned devices.
  They are escaped in HTML and Markdown and are **never sent to the LLM** (the summary
  prompt only gets rule-made fields), which limits prompt injection.
- **Untrusted XML:** nmap output is parsed with `defusedxml` (entity-expansion attacks fail).
- **Approved = executed:** the firewall rule name contains a timestamp; one timestamp is
  shared between the approval preview and the run, so what is approved is byte-for-byte
  what runs.

## 4. Trust boundaries

```
untrusted                         | validated / trusted
----------------------------------+-------------------------------------------
LLM output (plan, summary)        | Plan model + tool arg models; summary is display text only
User goal and CLI arguments       | parse_target / parse_ip; scope; size caps
config/*.yaml                     | pydantic models, fail loudly with the file name
nmap XML, netsh text, hostnames   | defusedxml; parsers; escaped on output; kept from the LLM
Encrypted .cda files              | AES-GCM authentication; zip paths checked before extract
```

## 5. Data stored

| Data | Where | Protection |
|---|---|---|
| Audit log | `logs/audit.jsonl` | Hash chain (detects edits, not a rewrite of the whole chain); git-ignored |
| Reports and findings | `reports/<timestamp>/` | git-ignored |
| Scan baseline | `reports/baseline.json` | git-ignored |
| Customer engagement | `engagements/engagement-<time>.cda` | AES-256-GCM, scrypt key from a passphrase that is never stored |
| Engagement working files | host PC temp folder | deleted at the end, also after errors |

## 6. Subagents

| Agent | Input message | Output message | Can change the system? |
|---|---|---|---|
| ScanAgent | `StepsTask` (read steps) | `StepsDone` (outcomes) | No (read tools only) |
| AnalysisAgent | `AnalysisTask` (outcomes) | `AnalysisDone` (count); writes the findings store | No |
| RemediationAgent | `StepsTask` (change steps) | `StepsDone` | Only through the policy gate |
| ReportAgent | `ReportTask` | `ReportDone` (summary, findings, paths) | No (writes report files) |

Agents run one at a time, so only one model is loaded in RAM. The pool spawns the core
agents first, then one ScanAgent per scan target until `max_agents` is reached; after that,
work is shared among the existing ScanAgents.
