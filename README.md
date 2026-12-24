# air-sec

Full-spectrum offensive security skill for authorized pentesting and bug bounty work.
Recon, enumeration, vulnerability discovery, exploitation, and reporting — in one workflow.

> **Authorization first.** Only run active scans and exploitation against targets you own,
> have written permission to test, or that are in a bug-bounty program's scope. Passive
> recon is always safe.

## What it does

- **Recon** — subdomain mining, port scanning, tech fingerprinting, endpoint/param discovery,
  cloud/secret hunting, CVE matching.
- **Discovery** — SQLi, XSS, CSRF, SSRF, IDOR, XXE, SSTI, LFI/RFI, command injection,
  file upload, deserialization, auth/session flaws, race conditions, CORS, subdomain
  takeover, open redirect, GraphQL issues, cache poisoning/smuggling, business logic.
- **Exploitation** — minimal proof → impact expansion → report-ready evidence.
- **Reporting** — consistent per-finding template, grouped by severity.
- **Custom tooling** — allowed and encouraged. Build your own scanner/PoC when the
  standard toolchain doesn't fit (custom protocol, new CVE, weird auth, JS-heavy target).
  Python, Go, Rust, Bash, PowerShell, Node — your pick.

## Modes

| Mode | What it sends | When to use |
|---|---|---|
| `passive` | OSINT only, no packets to target infra | always safe, first pass |
| `active` | Scans the in-scope infra (nmap, httpx, nuclei, fuzzing) | default for authorized work |
| `aggressive` | Exploitation, brute-force, high-rate fuzzing | per-target confirmation, rate-limited |

## Install

### 1. Drop the skill in

<your-skill-dir>/air-sec/SKILL.md
<your-skill-dir>/air-sec/cheatsheet.md   # optional, deep payload sets

### 2. Install the core toolchain

# ProjectDiscovery stack (Go 1.21+)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest

# Other Go tools
go install -v github.com/owasp-amass/amass/v4/...@master
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/hahwul/dalfox/v2@latest

# Python tools
pip install sqlmap ghauri arjun

# System
# nmap, whatweb, nikto, gobuster, dirsearch, masscan, hydra — via your package manager

### 3. Pull templates

nuclei -update-templates

### 4. Optional — Burp Suite

PortSwigger Burp Suite (Community or Pro) with extensions: Autorize, DOM Invader,
Param Miner, Logger++, Collaborator. Feed captured requests to sqlmap -r req.txt.

## Usage

Talk to the skill in plain language. It parses intent, picks a mode, runs the pipeline.

"Recon target.com — full pipeline, active mode."
"Check this endpoint for SQLi: https://target.com/api/user?id=1"
"Run nuclei CVE templates against live.txt, severity critical+high."
"Analyze this captured request for IDOR."
"IDOR test across these two accounts — here are the cookies."
"Build me a custom param fuzzer for /api/search with response diffing."
"Report the findings in the standard format."

Shorthand works:

scan target.com
recon domain.com --passive
sqli https://target.com/login
takeover check subs.txt

## Workflow (what the skill runs)

### Phase 1 — Recon

subfinder → dnsx → httpx → naabu → nmap
katana / gau → ffuf → arjun
nuclei (cves/ exposures/ misconfiguration/)

Produces: assets.txt, live.txt, urls.txt, params.txt, tech.json.

### Phase 2 — Vulnerability discovery

Class-by-class checks across every asset and parameter. Each class has a detection
strategy, an automation tool, and a pointer to deeper payload sets in cheatsheet.md.

### Phase 3 — Exploitation

Minimal proof first (@@version, current_user, document.domain). Expand to
demonstrate impact. Stop at the minimum needed. Report-ready evidence: request/response
pair, timestamp, curl reproduction.

### Phase 4 — Report

Standard per-finding format:

### <Title>
- Severity: critical / high / medium / low / info
- Class: SQLi / XSS / IDOR / ...
- CWE: CWE-XXX
- OWASP: A0X:2021
- Endpoint: <URL or request>
- Reproduction: <curl command or steps>
- Payload: <exact payload used>
- Evidence: <response snippet proving impact>
- Impact: <business consequence>
- Fix: <remediation, one paragraph>

Grouped by severity, with the recon map attached so scope coverage is visible.

## Example session

> scan target.com, active mode

[Phase 1] Recon
  subfinder: 47 subdomains
  httpx: 23 live hosts
  naabu: 14 hosts with open 80/443, 2 with 8080
  katana: 412 endpoints
  nuclei: 3 hits (CVE-2023-XXXXX, exposed .git, weak TLS)

[Phase 2] Class checks
  SQLi: /api/user?id=1 — error-based confirmed
  XSS: /search?q= — reflected, script context
  IDOR: /api/invoice/1042 — B account reads A's invoice

[Phase 4] Report
  3 critical, 4 high, 2 medium, 6 info

## Building your own tools

air-sec can write custom scanners, PoCs, and clients when the standard toolchain
doesn't fit. It follows its own rules:

1. Local test first — prove the PoC works against a vulnerable app on 127.0.0.1.
2. --target + --confirm flags — no accidental scans of the world.
3. Log every request (--log) — reproducible evidence.
4. Handle errors cleanly — retries with backoff, no hammering.
5. Keep it small — a 200-line script beats a 2000-line framework.

Ask for one:

"Write a Python scanner that checks every endpoint in urls.txt for reflected XSS."
"Build a Go client for the gRPC API at api.target.com — test message-level authz."
"PoC for CVE-2024-XXXXX, target runs v2.3.1."

## Files in this repo

| File | Purpose |
|---|---|
| SKILL.md | main skill definition, workflow, class checks, toolchain, reporting |
| cheatsheet.md | per-class deep payload sets (SQLi per-DB, XSS context maps, SSTI engines, XXE blind, etc.) |
| README.md | this file |

## Requirements

- Linux / macOS / WSL (Windows works with Go tools + Python).
- Go 1.21+, Python 3.10+.
- Network access to targets in scope.
- An operator with authorization — the only hard requirement.

## Verification checklist (before calling a target clean)

- [ ] Every subdomain resolved and HTTP-probed
- [ ] Port scan on all in-scope IPs (top 1000 + full on hits)
- [ ] All crawled + historical URLs fuzzed
- [ ] All params (URL, body, headers, cookies) tested for injection
- [ ] Tech fingerprints matched against CVE database
- [ ] IDOR matrix tested (two accounts, replay IDs)
- [ ] Auth/session: JWT, cookies, OAuth, reset flow
- [ ] Business logic reviewed manually
- [ ] Race conditions tested on state-changing endpoints
- [ ] Subdomain takeover check on dangling CNAMEs
- [ ] Cloud misconfig check on related buckets
- [ ] Report drafted with reproduction steps and impact

## References

- PortSwigger Web Security Academy — https://portswigger.net/web-security
- OWASP Testing Guide — https://owasp.org/www-project-web-security-testing-guide/
- HackTricks — https://book.hacktricks.xyz/
- PayloadsAllTheThings — https://github.com/swisskyrepo/PayloadsAllTheThings
- nuclei-templates — https://github.com/projectdiscovery/nuclei-templates
- ProjectDiscovery docs — https://docs.projectdiscovery.io/

## License

Use it on targets you're authorized to test. The tool is neutral; the operator's scope
determines what's legal. Keep your authorization in writing and your report honest.
