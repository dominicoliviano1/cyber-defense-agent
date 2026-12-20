# Portable offline mode (flash drive)

Run the agent at a customer's site from a USB drive, with no internet and nothing installed.

> Get the owner's **written consent** before every engagement. Only check systems
> covered by that consent. Not legal advice: check the Data Privacy Act (RA 10173)
> and the Cybercrime Prevention Act (RA 10175).

## What happens during `launch.bat`

1. Asks whether written consent is on file. Without it, nothing runs.
2. Asks for the customer/site name and a passphrase (8+ characters, typed twice, never stored).
3. Runs the checks (default goal: `check this pc`). Working files live in a temporary
   folder **on the host PC**, not on the drive.
4. Shows each finding. The customer accepts or rejects it. Rejected = report only.
   A fix that needs the internet (for example a firmware download) asks for separate consent.
5. Writes `engagements\engagement-<UTC time>.cda` to the drive: the audit log, reports and
   findings, zipped and encrypted with AES-256-GCM (key from the passphrase via scrypt).
6. Deletes the temporary folder, also after an error or Ctrl+C.

This version records decisions only; accepted fixes are applied by hand.

Back at the office:

```powershell
cda unseal engagements\engagement-20261220-101500.cda --out unsealed\acme
cda verify-log unsealed\acme\audit.jsonl
```

A wrong passphrase and a changed file both fail. If the passphrase is lost, the file cannot
be opened by anyone.

## Preparing the drive

Do this once at the office (with internet), on a PC with the project's `.venv`
(Python 3.12, 64-bit). `E:\cda` is an example path.

```powershell
$D = "E:\cda"
New-Item -ItemType Directory -Force "$D\config" | Out-Null
robocopy src "$D\src" /E
Copy-Item launch.bat $D
Copy-Item config\settings.example.yaml "$D\config\settings.yaml"   # then edit it

# Dependencies, built for the same Python version as the bundled python below
.venv\Scripts\python -m pip install --target "$D\lib" pydantic pyyaml psutil defusedxml typer httpx cryptography
```

**Python:** download the *Windows embeddable package (64-bit)* for Python 3.12 from python.org,
extract it to `E:\cda\python`, then let it find the code (embedded Python ignores PYTHONPATH):

```powershell
Add-Content "$D\python\python312._pth" "..\src`r`n..\lib"
```

**nmap (optional):** copy the Nmap install folder to `E:\cda\nmap`. Host discovery on Windows
needs the Npcap driver, which must be installed on the host; without it, scans of other
devices may fail. `check this pc` does not need nmap.

**Ollama (optional):** copy `ollama.exe` (and its `lib` folder) to `E:\cda\ollama` and the model
files to `E:\cda\ollama\models`. The launcher starts it if it is not running. Without it, the
rule planner and rule-based summary are used, which work fully offline.

## Layout

```
E:\cda\
  launch.bat
  config\settings.yaml   (optional: scope.yaml)
  src\                   the agent
  lib\                   dependencies
  python\                embedded Python (optional if the PC has Python 3.12 + deps)
  nmap\  ollama\         optional
  engagements\           encrypted .cda files (created on first run)
```

## Known limits

- The embedded-Python and bundled-nmap setups are documented but were not tested on a
  separate clean PC yet.
- Deleting files on a flash drive does not securely erase them; that is why plaintext is
  only ever written to the host's temporary folder, never to the drive.
