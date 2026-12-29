# Security & Safe Lab Policy — AegisID

## Authorized Lab Scope

AegisID is an educational B.Tech IT cybersecurity project. All experiments must run strictly inside:
- A private, isolated VirtualBox **Host-Only** network (with NAT only temporarily enabled for package downloads and updates).
- Owned, authorized lab VMs or your personal laptop (monitoring-only mode with explicit consent).

**Prohibited activities:**
- Password spraying, brute-force attacks, or credential stuffing — even in scripts.
- Intentional account lockouts on production or daily-use accounts.
- Credential extraction, offensive payloads, or scanning public/third-party IP addresses.
- Enabling automatic firewall containment on a daily-use laptop.

## Network Exposure Rules

Do **not** expose any Wazuh service to the public internet:
- `443/TCP` (Wazuh Dashboard) — Host-Only lab network only.
- `1517/TCP` (Wazuh 5.x Agent Enrollment & Connection) — Host-Only lab network only.
- `55000/TCP` (Wazuh Manager API) — Internal / localhost or Host-Only admin only.
- `9200/TCP` (Wazuh Indexer API) — Internal / localhost only.
- `1516/TCP`, `9300-9400/TCP` — Cluster-internal only (not needed in single-node all-in-one lab).

## Secrets & Privacy Redaction Rules

Never commit the following to Git:
1. Generated Wazuh passwords (`wazuh-passwords.txt` or `wazuh-install-files.tar`).
2. TLS private keys, client keys (`client.keys`), API tokens, or certificates.
3. Real Windows usernames, personal computer names, real user SIDs, or home/campus IP addresses.
4. Unredacted `.evtx` exports, raw `event.original` XML containing secrets, or full command lines with tokens/passwords.
5. Screenshots showing passwords, real public IPs, or personal email addresses.

Use anonymous identifiers (`student01`, `LAB-WIN01`, `LAB-ADMIN01`) and RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) in all documentation, fixtures, and examples.

## Pre-Publish Verification

Before pushing to GitHub, run:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Check-Sanitization.ps1
```

Inspect every staged file manually as well (`git diff --cached --stat`).

## Active Response Safeguards

- Default response mode is **record-only** (writes a minimal JSONL incident record to a protected local directory).
- Never execute untrusted text from event fields as shell commands.
- Always use fixed executable and output paths.
- Never weaken the system-wide PowerShell execution policy (`Set-ExecutionPolicy Unrestricted` is forbidden).
- Optional Windows Firewall containment (`responses/aegisid-firewall-containment.example.ps1`) is **disabled by default** and requires: disposable VM, snapshot, console recovery access, explicit single test IP, protected management allowlist, short expiration, and verified rollback.
