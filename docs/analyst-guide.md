# Analyst Guide & Investigation Checklist

## Five Key Terms Every Analyst Must Know

| Term | Plain-English Meaning | Where You See It in Wazuh 5.0 |
| --- | --- | --- |
| **Event** | One normalized log entry describing something that happened (e.g., a single login success `4624`). **Not automatically bad!** | `wazuh-events-v5-system-activity` (`Explore > Discover`) |
| **Finding** | Created when a **Security Analytics** detector matches one event against a Sigma rule (enriched with severity & MITRE tags). | `wazuh-findings-v5-system-activity` (`Threat intelligence > Threat Hunting > Findings`) |
| **Monitor Alert** | Created when a scheduled **Alerting** monitor meets its condition (e.g., 5 failed logins within 5 minutes). | `Explore > Alerting > Alerts` |
| **Incident** | A confirmed or actively investigated security case grouping related events, findings, alerts, and analyst notes. | Project incident report (`reports/`) |
| **Response Result** | What the endpoint script **actually executed and logged** — separate from the queued request in `wazuh-active-responses`. | Local protected JSONL file (`responses/output/`) |

## Windows Event 4624 — Why It Does NOT Always Mean a Human Logged In

Read **General > Logon Type** carefully before calling any `4624` a user sign-in:

| Logon Type | Name | Meaning | Treat as Human Interactive? |
| --- | --- | --- | --- |
| `2` | Interactive | User typed credentials directly at the physical keyboard/console. | **Yes** |
| `3` | Network | SMB file share, mapped drive, IPC$, remote auth over network. Very common background traffic. | Context-dependent (check account & source IP) |
| `5` | Service | Windows Service Control Manager started a background service (`SYSTEM`, `LOCAL SERVICE`). | **No — routine background service** |
| `7` | Unlock | User unlocked an already-signed-in locked screen. | **Yes (session resume)** |
| `10` | RemoteInteractive | Remote Desktop Protocol (RDP) / Terminal Services login. | **Yes (remote human logon)** |

> **Why AegisID checks Logon Type:** A background service logon (type `5`) or stray SMB check (type `3` for `SYSTEM`) right after someone mistypes a password must **not** trigger a compromised-account correlation (`AEG-02`).

## Event 4798 & 5379 (You Already Saw These!)

- **Event 4798**: A user's local group membership was enumerated. Windows does this routinely during login, Settings UI checks, and software installs. Alone, it is normal noise.
- **Event 5379**: Credential Manager credentials were read. Routine browsers, Windows services, and OneDrive generate many `5379` events for the logged-in user.

## Timezone Convention

- **Storage & Correlation**: Always **UTC** (`Z` suffix, e.g., `2026-01-01T09:00:00Z`) to avoid daylight-saving or VM clock mismatch bugs.
- **Analyst Display**: Convert to **`Asia/Kolkata` (IST, UTC+05:30)** when writing reports or presenting in India.
  - Example: `2026-01-01T09:00:00Z` = `2026-01-01 14:30:00 IST`.

## Analyst Review Checklist (For Every Alert)

1. **Identity check**: Who is the **actor** (`user.name`) vs. the **target** (`user.target.name`)? Are either blank, `-`, or a machine account (`*$`)?
2. **Episode & ordering**: Do distinct `EventRecordID`s support the alert? For `AEG-02`, did the 5 failures genuinely happen **before** the matching `4624`?
3. **Source IP reliability**: Is `source.ip` a real remote address, or is it missing / `127.0.0.1` / `::1` / `0.0.0.0`? Never block loopback or missing sources!
4. **Synthetic/demo filter**: Is the event marked `synthetic: true` or `DEMO-01`? Exclude it from threat metrics.
5. **Benign explanation (false-positive check)**:
   - Did the user have Caps Lock on or mistype a password?
   - Is a saved Windows Credential Manager / mapped drive retrying a stale password after a password change?
   - Was there an approved IT admin change (e.g., lab setup adding a test account)?
6. **Uncertainty statement**: Explicitly state what the log **does** prove and what it **does not** prove (e.g., `AEG-02` flags elevated risk — **not** confirmed compromise).
7. **Response verification**: Check whether the Active Response was merely *queued* (`wazuh-active-responses`) or *actually completed* on the endpoint (local JSONL record).

## False-Positive Investigation Template (Mini Example)

- **Alert**: `AEG-01` (5 failed logons for `student01` on `LAB-WIN01` within 5 minutes)
- **Observation**: All 5 events have `logon_type: 3`, `status: 0xC000006A` (bad password), same office/lab laptop IP, 1 second apart.
- **Root Cause**: Stale cached credential in a mapped SMB drive after the student rotated their password.
- **Resolution**: Marked **benign false positive**, documented in evaluation sheet, recommended clearing Windows Credential Manager — **no** IP block triggered.
