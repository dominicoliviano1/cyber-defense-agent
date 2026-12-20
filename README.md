# Cyber Defense Agent (cda)

A Windows security assistant that uses a **local LLM** to plan checks, while plain Python
code validates and runs every step. **The LLM never runs commands, and a human approves
every change.** A personal portfolio project.

Built with Claude Code (Anthropic's AI coding tool). I designed the safety rules and tested
the result.

> **Authorized use only.** Only scan and change systems you own or have written permission
> to test. This is not legal advice: check your obligations under the Philippine Data Privacy
> Act (RA 10173) and the Cybercrime Prevention Act (RA 10175) before any customer work.

![cda run "check this pc"](docs/images/run-check-pc.png)

## What it does

- **Plans** a goal like "scan my network" with a local model (Ollama), or with built-in
  rules when no model is available.
- **Checks** this PC (listening ports, firewall rules) and the local network (Nmap, three
  fixed scan profiles).
- **Rates** findings with a fixed rule table (for example RDP exposed = high, SMB or a
  database reachable from the LAN = medium), flags firewall rules that let anyone reach a
  risky port, and flags new devices and newly opened ports since the last scan.
- **Reports** in plain language: `report.html`, `report.md` and `findings.json`.
- **Changes** things only with your approval: blocking an IP in Windows Firewall shows the
  exact `netsh` commands first, and can be undone.
- **Records** everything in a hash-chained audit log.
- **Goes portable:** a flash-drive launcher for customer visits. The customer accepts or
  rejects each fix, and the visit is sealed in an AES-256-GCM encrypted file.

![HTML report, summary](docs/images/report1.png)
![HTML report, findings](docs/images/report2.png)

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

## Installation (Windows 10 or 11)

### 1. Install the prerequisites

- **Python 3.11 or newer** from [python.org](https://www.python.org/downloads/windows/).
  In the installer, tick **"Add python.exe to PATH"**.
- **Git** from [git-scm.com](https://git-scm.com/download/win) (default options are fine).

Open a **new** PowerShell window and check both:

```powershell
python --version   # 3.11 or newer
git --version
```

### 2. Get the code and install it

```powershell
git clone https://github.com/dominicoliviano1/cyber-defense-agent.git
cd cyber-defense-agent
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
```

If `Activate.ps1` fails with *"running scripts is disabled on this system"*, allow
scripts for your user once, then run the activate line again:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

When the venv is active, your prompt starts with `(.venv)`. Activate it again in every new
PowerShell window (or call `.venv\Scripts\cda` directly).

### 3. First run (no Nmap or Ollama needed)

```powershell
cda run "check this pc" --no-llm
```

You should see the authorized-use notice, a plan, your listening ports and findings, and
a `Report:` line. Open that `report.html` in a browser.

### 4. Optional: network scans (Nmap)

1. Install the current **Nmap for Windows** from [nmap.org](https://nmap.org/download.html#windows)
   (include Npcap when asked).
2. Open a new PowerShell window and run `nmap --version`.
3. Try `cda run "what devices are on my network" --no-llm`.

### 5. Optional: the local LLM (Ollama)

1. Install [Ollama](https://ollama.com/download) and pull a model:
   ```powershell
   ollama pull qwen2.5:3b
   ```
2. Create your settings file from the example:
   ```powershell
   copy config\settings.example.yaml config\settings.yaml
   ```
3. In `config\settings.yaml`, set `model:` to the model you pulled (`qwen2.5:3b`).
4. Run without `--no-llm`: `cda run "check this pc"`. The first answer can take a
   minute or two on a CPU while the model loads.

Without Ollama everything still works: the built-in rule planner and summary are used.

### 6. Optional: your scope

By default only private ranges (your home or office network) can be scanned. To narrow
it, or to add an address you are authorized to test, copy the example and edit it:

```powershell
copy config\scope.example.yaml config\scope.yaml
```

Both `config\settings.yaml` and `config\scope.yaml` are git-ignored.

### Troubleshooting

| Problem | Fix |
|---|---|
| `running scripts is disabled on this system` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate again |
| `'cda' is not recognized` | Activate the venv (`.venv\Scripts\Activate.ps1`) or use `.venv\Scripts\cda` |
| `program not found: nmap` | Open a new PowerShell window after installing Nmap, or set `nmap_path: "C:/Program Files (x86)/Nmap/nmap.exe"` in `config\settings.yaml` |
| `LLM plan rejected` ... `404` | The model in `config\settings.yaml` is not pulled: run `ollama pull <model>` or change `model:` |
| `LLM plan rejected` ... connection error | Start Ollama (open the Ollama app), or use `--no-llm` |
| Scan crashes with `Assertion failed: htn.toclock_running` | Old Nmap 7.80: install the current version |
| Firewall rule list is empty | Rule parsing needs English Windows (known limit) |

### For developers

```powershell
pip install -e ".[dev]"
pytest          # 336 passing, 1 skipped; no admin or network needed
ruff check .
```

## Usage

```powershell
cda run "check this pc"                 # listening ports + rated firewall rules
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

![Portable engagement with launch.bat](docs/images/engage.png)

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
