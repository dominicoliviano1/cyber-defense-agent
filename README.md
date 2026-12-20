# Cyber Defense Agent (cda)

A Windows-first Python agent that uses a **local LLM (Ollama)** to plan security tasks
(scan a network, analyze findings, recommend fixes). Deterministic Python code validates
and executes every action. **The LLM never runs commands, and a human approves every change.**

> **Authorized use only.** Only scan and change systems you own or have written permission
> to test. This is not legal advice: check your obligations under the Philippine Data Privacy
> Act (RA 10173) and the Cybercrime Prevention Act (RA 10175) before any customer work.

## Status

Phase 2 of 9 (tools: nmap scan, listening ports, firewall rules, block/unblock IP).
There is no CLI or approval prompt yet (phase 3 and 5). See `CHANGELOG.md`.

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

## Scope

Copy `config/scope.example.yaml` to `config/scope.yaml` and edit it. Targets outside the
listed CIDRs are refused. Public addresses are refused unless their entry has
`authorized: true`. If `config/scope.yaml` is missing, only private ranges are in scope.
`config/scope.yaml` is git-ignored.
