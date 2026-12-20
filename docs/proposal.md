# A Local-LLM Cyber Defense Agent with Human Approval for Small Businesses

**Proponent:** Dominic Oliviano, BS Information Technology
**Status:** Draft. Sections marked **[TO DO]** need the proponent's own research, data or
school formatting before submission.

---

## Abstract

Small businesses rarely have security staff, yet their PCs and networks expose the same
risky services as larger organizations: remote desktop, file sharing and databases left
reachable from the network. This project builds a Windows tool that a technician can run
from a flash drive. A small language model running **locally** (no cloud) turns a plain
goal such as "scan my network" into a plan, but it never executes anything: deterministic
Python code validates every step, limits it to an authorized scope, and asks a human to
approve any change. Findings are rated by fixed rules, explained in plain language, and
recorded in a tamper-evident audit log that is encrypted before it leaves the customer's
site. The prototype has 321 automated tests that run without administrator rights or a
network, and was validated on a real home network.

---

## Chapter 1. The Problem and Its Background

### 1.1 Background

Basic security checks (which devices are on the network, which services they expose,
which firewall rules allow traffic in) need tools such as Nmap and Windows Firewall
commands, plus the knowledge to read their output. Small-business owners usually lack
both. Large language models (LLMs) can translate a plain request into technical steps,
but letting a model run commands directly is unsafe: models make mistakes, and text from
the network can manipulate them (prompt injection). Cloud LLMs also send customer data
off-site.

### 1.2 Statement of the Problem

General problem: *How can a technician give small businesses a clear, safe and private
security check using AI assistance?*

Specific problems:

1. How can an LLM plan security tasks without being able to run commands or act outside
   the authorized systems?
2. How can every change be shown to, and approved by, a human before it happens, and be
   undone?
3. How can findings be rated consistently and explained to non-technical owners?
4. How can the work be done offline, and the customer's data be protected after the visit?
5. How can the system run on an ordinary laptop (about 8 GB RAM, no GPU)?

### 1.3 Objectives

**General objective:** to design, build and test a local-LLM security agent in which the
model only proposes actions and deterministic code validates, limits, logs and (with human
approval) executes them.

**Specific objectives:**

1. Implement read-only tools (network scan, listening ports, firewall rules) and one
   state-changing tool (block an IP) with undo.
2. Implement a policy engine: tool allowlist, scope check, size and session limits,
   dry run by default, administrator check and human approval showing exact commands.
3. Implement an LLM planner with schema validation, retry and a rule-based fallback.
4. Rate findings with a fixed rule table and produce Markdown and HTML reports with a
   plain-language summary.
5. Keep a hash-chained audit log, and encrypt engagement records with AES-256-GCM.
6. Provide a portable flow in which the customer accepts or rejects each recommended fix.
7. Verify all of the above with automated tests that need no administrator rights or network.

### 1.4 Scope and Delimitations

**In scope:** Windows 10/11; scanning of private networks and explicitly authorized
addresses; TCP connect scans with three fixed profiles; inspection of the local PC; blocking
and unblocking an IP in Windows Firewall; local models through Ollama; offline operation.

**Out of scope:** exploitation, password cracking or any attack; automatic changes without
approval; cloud LLM services; Linux and macOS; Wi-Fi and web-application testing;
multi-site and data-center deployment (design only, section 7).

### 1.5 Significance of the Study

- **Small businesses** get an understandable security check without sending data to the cloud.
- **Technicians** get a repeatable process with consent, decisions and evidence recorded.
- **Students and researchers** get a worked example of keeping an LLM agent safe: the model
  is treated as untrusted input, not as a trusted operator.

### 1.6 Definition of Terms

| Term | Meaning in this study |
|---|---|
| Agent | Software that plans and carries out steps toward a goal. |
| Allowlist | The fixed set of tools the agent may use; anything else is refused. |
| Dry run | Showing exactly what would run without running it. |
| Finding | One observed issue with a severity, evidence and a recommendation. |
| Hash chain | Each log entry stores the hash of the previous one, so edits are detectable. |
| Prompt injection | Text that tries to make an LLM ignore its instructions. |
| Scope | The address ranges the operator is authorized to check. |

---

## Chapter 2. Review of Related Literature **[TO DO]**

Suggested topics and starting points (verify each source and format it in the school's
citation style):

- Security testing methodology: NIST SP 800-115, *Technical Guide to Information Security
  Testing and Assessment*.
- Network scanning: the official Nmap documentation (nmap.org).
- Risks of LLM applications: OWASP Top 10 for Large Language Model Applications
  (prompt injection, excessive agency, insecure output handling).
- Human-in-the-loop automation and least privilege.
- Philippine law: Republic Act 10173 (Data Privacy Act of 2012) and Republic Act 10175
  (Cybercrime Prevention Act of 2012).
- Comparable tools (for example, existing vulnerability scanners) and how this project
  differs: local LLM, plain-language output, human approval, portable engagement log.

---

## Chapter 3. Methodology

### 3.1 Development approach

Incremental development in nine phases, each with written acceptance checks that had to
pass before the next phase started:

| Phase | Deliverable | Acceptance check |
|---|---|---|
| 0 | Repository, tooling | Tests run; first commit pushed |
| 1 | Validation, safe subprocess, admin check, config, scope, models | Valid/invalid IPs and CIDRs, scope allow/deny, loopback and public refusal, mocked admin check |
| 2 | Tools | All tests pass without admin or network; one real scan of the own machine |
| 3 | Policy and approval gate | Change tools never run without approval; blocked targets refused |
| 4 | Audit log | Changing one line makes verification fail |
| 5 | LLM planner, `cda run` | Fake-planner tests; real model produces a valid plan; bad output falls back safely |
| 6 | Findings, reports, subagents | Full run produces a report with severities; spawn cap enforced |
| 7 | Portable mode, encrypted log | Encrypt/decrypt round trip; wrong passphrase fails; runs from another folder offline |
| 8 | Documentation | This document, architecture, system requirements, README |
| 9 | Scale-out design | Written design only |

Tests were written before or alongside the code. Every change was committed and pushed to
a private GitHub repository.

### 3.2 Tools and technologies

Python 3.12; pydantic (validation), typer (command line), httpx (Ollama API), psutil
(local ports), defusedxml (safe XML), PyYAML (configuration), cryptography (AES-GCM,
scrypt); Ollama with the Qwen 2.5 model family; Nmap; Windows `netsh`; pytest and ruff.

### 3.3 Ethical and legal safeguards

Only systems owned by the proponent were tested. The tool prints an authorized-use notice
before every command, refuses targets outside the configured scope, and the engagement
flow stops unless written consent is confirmed. Customer data is encrypted on the drive
and working files are deleted from the host.

---

## Chapter 4. System Design

See `docs/architecture.md` for diagrams and module details. In summary:

1. **Planner.** The local model receives the goal, the list of allowed tools with their
   exact arguments, and the detected home network. It must reply with JSON matching a
   schema. Invalid output gets one retry; then deterministic keyword rules plan instead.
2. **Policy engine.** For every step: the tool must be allowlisted; the session limit must
   not be reached; arguments and targets must validate (scope, at most a /24, never the
   PC's own address, the gateway, loopback or protected IPs). Read-only steps then run.
   A change runs only if dry run is off in settings, `--apply` was given, the user is an
   administrator, and the human types `yes` after seeing the exact commands.
3. **Tools.** Commands are built from validated values only and run without a shell.
4. **Findings and reports.** A fixed table maps services to severities and
   recommendations. The model may only write the summary, and never sees hostnames or
   banners from the network. Reports are escaped against injected HTML.
5. **Audit and encryption.** Every event is appended to a hash-chained log. In portable
   mode the whole engagement is sealed with AES-256-GCM using a key derived from a
   passphrase with scrypt.

---

## Chapter 5. Testing and Results

### 5.1 Automated tests

321 tests (320 run by default; 1 optional test calls the real model). They need no
administrator rights and no network: nmap, netsh, the routing table and Ollama are
replaced by fakes that record what would have run.

| Area | Tests |
|---|---|
| Input validation | 43 |
| Policy and approval gate | 37 |
| Planner, schema, Ollama client | 33 |
| Configuration and scope | 31 |
| Firewall command construction | 31 |
| Audit log | 22 |
| Nmap parser and scan command | 21 |
| Encryption | 18 |
| Other (proc, local inspection, reports, findings, agents, engagement, models, CLI) | 85 |

**Mutation checks** confirmed the tests detect broken safety code: removing the dry-run
check made 7 tests fail, removing the approval check 5, removing target checks 12, and
removing the agent spawn cap 2.

### 5.2 Validation on real systems (proponent's own laptop and home network)

| Check | Result |
|---|---|
| Local inspection (`check this pc`) | 51 listening ports and 716 firewall rules read without admin; 3 findings (SMB and MySQL exposed: medium; RPC: low) |
| Network scan of the home /24 | 7 devices found; 8 findings, including a MySQL database reachable from the LAN |
| LLM planning (qwen2.5:3b) | Valid plan for "scan my network"; about 84 s on first load |
| LLM unavailable or model missing | Rule planner took over; nothing unsafe ran |
| Block preview | Exact `netsh` commands shown; the real gateway was refused as a target |
| Audit log | Verified intact; editing one line was detected and the line number reported |
| Portable engagement | Consent, review of 3 findings, sealed file; unsealed with the passphrase, 15-entry log intact |
| Launcher | Ran from a different folder (path with a space), wrote only next to itself |

### 5.3 Defects found during testing

| Defect | Found by | Fix |
|---|---|---|
| Parser dropped every IPv4 address (an XML element with no children evaluates as false) | Unit test with a sample file | Explicit `is None` check |
| First failed LLM attempt missing from the audit when the retry succeeded | Unit test | Errors kept on success |
| Launcher always returned the wrong exit code (`%ERRORLEVEL%` inside a batch block) | Code review | Restructured with `goto` |
| Non-English firewall rule names garbled | Real run | Decode tool output as UTF-8 first |
| LLM summary called medium findings "urgent" | Real run | Severity-specific wording rules |
| Nmap 7.80 crashed on /24 scans | Real run | Environment: upgrade Nmap |

---

## Chapter 6. Limitations and Future Work

**Limitations**

- Accepted fixes are recorded, not applied automatically; only `block_ip` can change the
  system.
- Firewall rule parsing depends on English `netsh` output.
- The plain hash chain detects edits but not a full rewrite or removal of the last lines;
  only the encrypted engagement file is fully protected.
- A small local model sometimes plans redundant steps or overstates risk; rules correct
  severities, but the summary wording can still vary.
- The bundled-Python flash-drive setup is documented but not yet tested on a clean PC.
- Severity rules cover common services only; firewall rules are listed but not rated.

**Future work**

- Automatic, approved fixes for common findings (for example, binding a database to localhost).
- Rating risky firewall rules; Windows Defender, update and RDP-configuration checks.
- Localization-independent firewall reading (PowerShell `Get-NetFirewallRule`).
- Usability testing with real small-business owners **[TO DO: data]**.

---

## Chapter 7. Scale-out Design (multi-device and data-center)

**[Written in phase 9.]**

---

## References **[TO DO]**

Format all sources from Chapter 2 in the required citation style.
