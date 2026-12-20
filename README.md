# Cyber Defense Agent (cda)

A Windows security assistant that uses a **local LLM** to plan checks, while plain Python
code validates and runs every step. **The LLM never runs commands, and a human approves
every change.** A personal portfolio project.

> **Authorized use only.** Only scan and change systems you own or have written permission
> to test. This is not legal advice: check your obligations under the Philippine Data Privacy
> Act (RA 10173) and the Cybercrime Prevention Act (RA 10175) before any customer work.

<!-- SCREENSHOT 1: docs/images/run-check-pc.png
     PowerShell window after:  .venv\Scripts\cda run "check this pc"
     Show the plan, the findings list and the "Report:" line.
     Uncomment when the file exists:
![cda run "check this pc"](docs/images/run-check-pc.png) -->

## What it does

- **Plans** a goal like "scan my network" with a local model (Ollama), or with built-in
  rules when no model is available.
- **Checks** this PC (listening ports, firewall rules) and the local network (Nmap, three
  fixed scan profiles).
- **Rates** findings with a fixed rule table (for example RDP exposed = high, SMB or a
  database reachable from the LAN = medium) and flags new devices and newly opened ports
  since the last scan.
- **Reports** in plain language: `report.html`, `report.md` and `findings.json`.
- **Changes** things only with your approval: blocking an IP in Windows Firewall shows the
  exact `netsh` commands first, and can be undone.
- **Records** everything in a hash-chained audit log.
- **Goes portable:** a flash-drive launcher for customer visits. The customer accepts or
  rejects each fix, and the visit is sealed in an AES-256-GCM encrypted file.

<!-- SCREENSHOT 2: docs/images/report.png
     The report.html from a "scan my network" run, opened in a browser.
     Blur or crop IP addresses and hostnames you do not want public.
     Uncomment when the file exists:
![HTML report](docs/images/report.png) -->

## How it stays safe

| Layer | What it does |
|---|---|
| Allowlist | Only four tools exist; the model cannot invent others or pass extra flags. |
| Validation | Every IP and CIDR is parsed with Python's `ipaddress`; plans are checked against strict schemas. |
| Scope | Targets must be inside `config/scope.yaml` (default: private ranges only), at most a /24. |
| Never block | Loopback, this PC, the gateway and protected IPs are refused. |
| No shell | Programs run with argument lists, `shell=False` and a timeout. |
| Dry run | Changes are previewed unless `dry_run: false` **and** `--apply` are both set. |
| Approval | Each change needs admin rights and a typed `yes` after showing the exact commands. |
| Audit | Every goal, plan, step, approval and decision is logged; `cda verify-log` detects edits. |
| Untrusted text | Hostnames and banners from the network are escaped and never shown to the model. |

Details: [docs/architecture.md](docs/architecture.md).

## Quick start (Windows, Python 3.11+)

```powershell
git clone https://github.com/dominicoliviano1/cyber-defense-agent.git
cd cyber-defense-agent
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest                      # 320 tests, no admin or network needed
```

Optional:

- [Nmap](https://nmap.org/download.html#windows) (current version) for network scans.
- [Ollama](https://ollama.com) with a model, for example `ollama pull qwen2.5:3b`.

Then create `config\settings.yaml` (see `config\settings.example.yaml`), for example:

```yaml
model: qwen2.5:3b
nmap_path: "C:/Program Files (x86)/Nmap/nmap.exe"
```

## Usage

```powershell
cda run "check this pc"                 # listening ports + firewall rules
cda run "scan my network"               # Nmap top 100 ports on your LAN
cda run "what devices are on my network"
cda run "scan 192.168.1.0/24 services"  # service and version detection
cda run "block 192.168.1.99"            # previewed only (dry run)
cda run "block 192.168.1.99" --apply    # needs dry_run: false, admin, and typing yes
cda run "scan my network" --no-llm      # rule planner only, fully offline
cda verify-log                          # check the audit log
cda engage                              # customer visit (see docs/portable.md)
cda unseal engagements\<file>.cda --out unsealed\<name>
```

<!-- SCREENSHOT 3 (or a GIF): docs/images/engage.gif
     .\launch.bat: consent question, review of one finding, the "Sealed:" line.
     Use a test customer name, not a real one.
     Uncomment when the file exists:
![Portable engagement](docs/images/engage.gif) -->

## Documentation

- [Architecture](docs/architecture.md): components, data flow, safety rules mapped to code
- [System requirements](docs/system-requirements.md): hardware, versions, measured timings
- [Portable mode](docs/portable.md): flash-drive setup and the customer-visit flow
- [Case study](docs/case-study.md): the design decisions, test results and bugs found
- [Changelog](CHANGELOG.md): what each phase added

## Status and limitations

All 10 phases (0 to 9) are done; phase 9 is a design for many PCs and sites, in the
[case study](docs/case-study.md#scaling-beyond-one-pc-design-only).
Accepted fixes are recorded but applied by hand, firewall parsing needs English Windows,
and the bundled-Python drive setup has not been tested on a clean PC yet.
See the [case study](docs/case-study.md#limitations).

## License

MIT. See [LICENSE](LICENSE).
