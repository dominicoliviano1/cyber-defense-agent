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

A Python command-line tool for Windows (about 2,300 lines of code, 321 tests):

| Command | What it does |
|---|---|
| `cda run "<goal>"` | Plans with a local model (Ollama) or built-in rules, runs the checks, rates findings, writes an HTML/Markdown report |
| `cda engage` | Customer visit: written-consent check, checks, customer accepts or rejects each fix, everything sealed in an encrypted file |
| `cda unseal` | Opens an engagement file back at the office |
| `cda verify-log` | Proves the audit log has not been edited |

Checks: listening ports and firewall rules on the PC, Nmap scans of the local network,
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

All 320 regular tests run **without admin rights and without a network**: Nmap, netsh,
the routing table and Ollama are replaced by fakes that record what would have run. One
optional test calls the real model.

To make sure the safety tests actually protect something, I deliberately broke the
safety code and checked that tests failed: removing the dry-run check broke 7 tests,
the approval check 5, the target checks 12, the agent cap 2.

## Results on real systems (my own laptop and home network)

| Check | Result |
|---|---|
| `check this pc` | Read 51 listening ports and 716 firewall rules without admin; found SMB and a MySQL database exposed to the network (medium) and RPC (low) |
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
- Rating risky firewall rules; Windows Defender, update and RDP-configuration checks.
- Reading the firewall through PowerShell so any Windows language works.

## Scaling beyond one PC (design only)

**[Written in phase 9.]**

## Legal and ethical note

Everything was tested only on my own devices. The tool prints an authorized-use notice
before every command, refuses targets outside the configured scope, and the customer flow
stops without confirmed written consent. Customer work in the Philippines must follow the
Data Privacy Act (RA 10173) and the Cybercrime Prevention Act (RA 10175).
