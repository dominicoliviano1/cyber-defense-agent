# System requirements

## Requirements

| | Minimum | Recommended |
|---|---|---|
| OS | Windows 10 (64-bit) | Windows 11 |
| CPU | 4 cores | 6+ cores |
| RAM | 8 GB (with a 1.5B model) | 16 GB (for 3B to 7B models) |
| Storage | 10 GB free | 20 GB free (models, reports) |
| GPU | Not required | Optional, speeds up larger models |
| Software | Python 3.11+, Ollama, Nmap 7.9x+ | plus Npcap for discovery scans |
| Privileges | Standard user for scans and inspection | Administrator only for firewall changes |

The LLM is optional: without Ollama, the rule-based planner and summary are used.
`check this pc` needs neither Ollama nor Nmap.

## Software versions used during development

| Component | Version |
|---|---|
| Windows | 11 Home, build 26200 |
| Python | 3.12.10 (64-bit) |
| Ollama | 0.40.24 |
| Model | `qwen2.5:3b` (1.9 GB on disk); spec default `qwen2.5-coder:1.5b` |
| Nmap | 7.80 crashed on /24 scans (see below); upgrade to the current 7.9x |
| Python packages | pydantic, pyyaml, psutil, defusedxml, typer, httpx, cryptography; pytest and ruff for development |

## Measured on the development laptop (about 7.5 GB RAM, no GPU)

| Task | Observed |
|---|---|
| Full test suite (336 passing, 1 skipped; no network, no admin) | about 4 seconds |
| First LLM plan (model loads into RAM) | about 84 seconds |
| `check this pc` (51 listening ports, 716 firewall rules) | a few seconds plus the LLM time |
| `scan my network`, top 100 ports on a /24 with 7 hosts up | a few minutes |
| Encrypt/decrypt with scrypt (n = 2^15, about 32 MB RAM) | well under a second |

## Known environment issues

- **Nmap 7.80 on Windows** (32-bit, Npcap 0.9982) fails with
  `Assertion failed: htn.toclock_running == true, file Target.cc, line 503` during host
  discovery of larger ranges, while single hosts and a /28 worked. Installing a current
  Nmap from nmap.org fixed it.
- **A new PATH needs a new terminal.** After installing Nmap, open a new PowerShell window
  or set `nmap_path` in `config/settings.yaml`.
- **Model not installed:** if the configured model is missing, Ollama returns 404 and the
  rule planner takes over (shown in the output as `LLM plan rejected`).
- **Firewall rule parsing** reads English `netsh` labels; on a non-English Windows the rule
  list is empty.
- Close heavy applications before using a 3B model on an 8 GB machine.
