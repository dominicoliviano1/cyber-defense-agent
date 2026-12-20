# Case study: a local-LLM security agent that can't go rogue

**Dominic Oliviano**, BS Information Technology. Personal project.

## The idea

Small businesses rarely have security staff, yet their PCs expose the same risky things
as large companies: remote desktop, file sharing and databases reachable from the network.
I wanted a tool a technician can run from a flash drive at a customer's site: ask it in
plain English ("scan my network"), see what is vulnerable, let the customer decide on each
fix, and leave with an encrypted record of the visit.

The interesting part is the AI. Letting a language model run security commands is
dangerous: models make mistakes, and text coming from the network (a device's hostname,
a service banner) can try to manipulate them. So the design rule was:

> **The LLM proposes, code disposes.** The model only writes a plan as JSON. Ordinary
> Python validates every step, limits it to authorized targets, logs it, and asks a human
> before anything changes.

## What I built

A Python command-line tool for Windows (about 2,350 lines of code, 336 passing tests, 1 skipped):

| Command | What it does |
|---|---|
| `cda run "<goal>"` | Plans with a local model (Ollama) or built-in rules, runs the checks, rates findings, writes an HTML/Markdown report |
| `cda engage` | Customer visit: written-consent check, checks, customer accepts or rejects each fix, everything sealed in an encrypted file |
| `cda unseal` | Opens an engagement file back at the office |
| `cda verify-log` | Proves the audit log has not been edited |

Checks: listening ports and firewall rules on the PC (enabled rules that let any address reach a risky port are flagged), Nmap scans of the local network,
and changes since the last scan (new devices, newly opened ports). One action can change
the system: blocking an IP in Windows Firewall, with undo.

Stack: Python 3.12, pydantic, typer, httpx, psutil, defusedxml, cryptography, Ollama
(Qwen 2.5), Nmap, Windows `netsh`, pytest, ruff.

## Key design decisions

| Decision | Why |
|---|---|
| **Local model only** (Ollama, 3B parameters, CPU) | Customer data never leaves the site; works offline; runs on an 8 GB laptop. |
| **Model output is untrusted input** | The plan must match a strict schema, use allowlisted tools and pass each tool's argument validation. Invalid output gets one retry, then deterministic rules plan instead. |
| **Severity comes from rules, not the model** | The same scan always gives the same ratings, and each one can be explained. The model only writes the plain-language summary. |
| **The model never sees network text** | Hostnames and banners could carry prompt-injection attempts, so the summary prompt only gets rule-made fields. They are also escaped in reports. |
| **Commands are rebuilt, never passed through** | Tools construct argument lists from validated values and run them without a shell; `1.1.1.1; del C:\` is rejected as an invalid IP before anything runs. |
| **Two switches + a human for any change** | `dry_run: false` in settings *and* `--apply` per run, then admin rights, then typing `yes` after seeing the exact commands. The approved command is byte-for-byte the one that runs. |
| **Never block yourself** | The firewall tool refuses loopback, this PC's addresses, the gateway (read from the routing table; if that fails, it refuses) and protected IPs. |
| **Tamper-evident log, encrypted at rest** | Each log line hashes the previous one; engagement files use AES-256-GCM with a scrypt-derived key, so a wrong passphrase or any changed byte fails. Plaintext is only ever in the host's temp folder, never on the drive. |

Full details: [architecture.md](architecture.md).

## How I built it

Ten phases, each with acceptance checks that had to pass before moving on: foundations,
tools, policy gate, audit log, LLM planner, findings and reports, portable mode,
documentation, and a scale-out design. Tests were written first or alongside the code,
and every step was committed and pushed.

All 336 regular tests run **without admin rights and without a network**: Nmap, netsh,
the routing table and Ollama are replaced by fakes that record what would have run. One
optional test calls the real model.

To make sure the safety tests actually protect something, I deliberately broke the
safety code and checked that tests failed: removing the dry-run check broke 7 tests,
the approval check 5, the target checks 12, the agent cap 2.

## Results on real systems (my own laptop and home network)

| Check | Result |
|---|---|
| `check this pc` | Read 51 listening ports and 716 firewall rules without admin; found SMB and a MySQL database exposed to the network (medium), RPC (low), and the firewall rules that let anyone reach MySQL and RPC |
| `scan my network` | Found 7 devices and 8 findings on the home /24 |
| LLM planning | Valid plans from `qwen2.5:3b`; about 84 s for the first call on CPU |
| Model missing or Ollama down | Rule planner took over; nothing unsafe ran |
| Block preview | Showed the exact `netsh` commands; refused my real gateway as a target |
| Audit log | Editing one line was detected with the line number |
| Customer engagement | Sealed on the "drive", unsealed with the passphrase, 15-entry log intact |

The scan also found a real problem on my own PC: MySQL listening on all interfaces with a
firewall rule allowing it in from anywhere.

## Bugs I found and fixed

| Bug | How it was caught |
|---|---|
| The Nmap parser silently dropped every IPv4 address: an XML element with no children evaluates as `False` in Python, so `a or b` skipped it | Unit test against a sample scan file |
| When the model's second attempt succeeded, the failed first attempt vanished from the audit log | Unit test |
| The launcher always returned the wrong exit code: `%ERRORLEVEL%` inside a batch `( )` block is expanded before the command runs | Code review |
| Non-English firewall rule names came out garbled: `netsh` wrote UTF-8, the code read it as Windows-1252 | Real run on my PC |
| The model called medium findings "urgent" | Real run; fixed with severity-specific wording rules (and the same in the rule-based summary) |
| Network scans hung or crashed | Real run; traced to a known crash in Nmap 7.80 (an environment issue, fixed by upgrading Nmap) |

## Limitations

- Accepted fixes are recorded, not applied; only IP blocking changes the system.
- Firewall parsing depends on English Windows.
- The plain audit log detects edits, but someone could rewrite the whole chain; only the
  encrypted engagement file fully prevents that.
- A small local model sometimes plans redundant steps (now removed automatically) and its
  summary wording varies.
- The flash-drive setup with bundled Python is documented but not yet tested on a clean PC.

## What I would add next

- Approved one-click fixes for common findings (for example, binding a database to localhost).
- Rating per-program firewall rules (any port); Windows Defender, update and RDP-configuration checks.
- Reading the firewall through PowerShell so any Windows language works.

## Scaling beyond one PC (design only)

This section is a design, not an implementation. The goal: one technician (or a small
managed-service team) looking after many PCs across many customer sites, without giving
up any of the single-PC safety rules.

```mermaid
flowchart LR
    subgraph Controller["Central controller (office / data center)"]
        UI[Web dashboard] --> API[API + RBAC]
        API --> PL[Planner<br>LLM on one GPU server]
        API --> Q[(Job queue)]
        API --> DB[(Findings DB<br>per-tenant keys)]
        API --> SIGN[Signing service<br>Ed25519]
        AUD[(Audit store<br>append-only)]
    end
    subgraph SiteA["Customer site A"]
        A1[Host agent] & A2[Host agent]
    end
    subgraph SiteB["Customer site B"]
        B1[Host agent]
    end
    A1 & A2 & B1 -->|outbound mTLS: poll jobs, send results| API
```

### Components

- **Host agent.** A small Windows service on each PC containing only what the prototype
  already has below the planner: the tool registry, `util/proc.py`, the never-block
  checks and a **local** `Policy` with its own scope file. It has no model and no
  inbound port: it connects out to the controller over mutual TLS, pulls jobs and
  returns results.
- **Controller.** Holds the planner (one model on one GPU server instead of a model on
  every laptop), the rule table, scopes, users, approvals and the findings database.
- **Job queue.** Each job is a `ToolCall` plus a target host, an expiry time and a unique
  ID. Agents poll; results are keyed by job ID so a retried job is never applied twice.
  Per-site limits (the cluster version of `max_agents` and `max_actions_per_session`)
  stop a large plan from scanning a whole site at once, and scans can be restricted to
  maintenance windows.

### Signed actions

Every job is signed by the controller (Ed25519) over: tool, arguments, target host,
expiry, job ID and, for change jobs, the approvers' identities. The host agent verifies,
in order:

1. The signature is valid and from the pinned controller key.
2. The job has not expired and its ID was not seen before (no replays).
3. The tool is on the agent's own allowlist and the target is in the agent's **own** scope.
4. For a change: approvals are present, from two different people (requester and approver
   may not be the same person), and the agent's local dry-run switch allows it.

Because the agent re-checks scope and the allowlist locally, even a fully compromised
controller cannot make an agent scan outside its site or run a tool it does not have.

### Role-based access

| Role | Can |
|---|---|
| Viewer | Read reports and findings for assigned customers |
| Operator | Start read-only checks (scans, inspection) |
| Approver | Approve change jobs; cannot approve their own request |
| Administrator | Manage scopes, rules, users and keys; every change to these is itself audited |

Every record carries a tenant (customer) ID, every query is filtered by it, and each
tenant's findings are encrypted with its own key, so one customer's data cannot leak into
another's report.

### Audit at scale

Each host agent keeps the same hash-chained log as the prototype and ships entries to an
append-only audit store. The controller periodically records each chain's latest hash in
write-once storage. That fixes the prototype's known weakness: deleting the last lines or
rewriting a whole chain no longer goes unnoticed, because the anchored hash would not match.

### Failure behaviour

- Controller unreachable: agents run nothing new. Change jobs always fail closed.
- Agent offline: its jobs expire instead of running late and unexpectedly.
- Model unavailable: the rule-based planner is used, as in the prototype.

### What carries over from the prototype

`ToolCall`, `ActionRecord`, the tool classes, `Policy` (now running on each agent), the
rule table, the report format and the audit entry format all stay the same. The new work
is transport (mTLS), signing, the queue, RBAC and the database.

### Rollout order

1. Controller and agents with read-only tools only.
2. Signed change jobs with two-person approval.
3. Multiple customers (tenants), per-tenant keys and the dashboard.

## Legal and ethical note

Everything was tested only on my own devices. The tool prints an authorized-use notice
before every command, refuses targets outside the configured scope, and the customer flow
stops without confirmed written consent. Customer work in the Philippines must follow the
Data Privacy Act (RA 10173) and the Cybercrime Prevention Act (RA 10175).
