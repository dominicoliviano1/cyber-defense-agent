# Cyber Defense Agent (cda)

A Windows-first Python agent that uses a **local LLM (Ollama)** to plan security tasks
(scan a network, analyze findings, recommend fixes). Deterministic Python code validates
and executes every action. **The LLM never runs commands, and a human approves every change.**

> **Authorized use only.** Only scan and change systems you own or have written permission
> to test. This is not legal advice: check your obligations under the Philippine Data Privacy
> Act (RA 10173) and the Cybercrime Prevention Act (RA 10175) before any customer work.

## Status

Phase 7 of 9: `cda run` plans, runs checks through the policy gate, rates findings with
fixed rules, flags changes since the last scan, and writes `reports/<timestamp>/report.html`,
`report.md` and `findings.json`. `cda engage` is the portable customer-visit flow with an
encrypted log; see [docs/portable.md](docs/portable.md).

## Usage

```powershell
cda run "check this pc"                 # listening ports + firewall rules
cda run "scan my network"               # nmap top 100 ports on your LAN
cda run "what devices are on my network"
cda run "block 192.168.1.99"            # previewed only (dry run)
cda run "block 192.168.1.99" --apply    # needs dry_run: false, admin, and typing yes
cda run "scan my network" --no-llm      # skip Ollama, use the rule planner
cda engage                              # customer visit: consent, accept/reject, encrypted log
cda unseal engagements\x.cda --out unsealed\x   # open an encrypted engagement file
```

The LLM needs [Ollama](https://ollama.com) running and the model from `config/settings.yaml`
pulled (default `qwen2.5-coder:1.5b`: `ollama pull qwen2.5-coder:1.5b`). If Ollama is down,
the model is missing, or its plan is invalid twice, the rule planner takes over.

## Safety switches

Changes (like blocking an IP) are previewed only, unless both switches are on:
`dry_run: false` in `config/settings.yaml` (per install) and `--apply` (per run).
Even then, each change shows the exact commands and runs only if you type `yes`. See `CHANGELOG.md`.

Scanning needs [Nmap for Windows](https://nmap.org/download.html#windows); set `nmap_path`
in `config/settings.yaml` if `nmap` is not on your PATH.

## Setup (Windows, Python 3.11+)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
ruff check .
```

## Audit log

Every tool call and approval decision is appended to `logs/audit.jsonl`. Each line
contains the SHA-256 of the line before it, so edits are detectable:

```powershell
cda verify-log            # uses audit_log from config/settings.yaml
cda verify-log path\to\audit.jsonl
```

## Scope

Copy `config/scope.example.yaml` to `config/scope.yaml` and edit it. Targets outside the
listed CIDRs are refused. Public addresses are refused unless their entry has
`authorized: true`. If `config/scope.yaml` is missing, only private ranges are in scope.
`config/scope.yaml` is git-ignored.
