# AegisID Data Dictionary (Windows Events -> Wazuh Common Schema 5.x)

In **Wazuh 5.0.0**, events are normalized to the **Wazuh Common Schema (WCS)** and stored in managed data streams:
- Events: `wazuh-events-v5-system-activity` (Windows integration category is `system-activity`).
- Findings: `wazuh-findings-v5-system-activity` (created when a detector matches a Sigma rule).
- Active Response requests: `wazuh-active-responses`.
- Raw event indexing (`wazuh-events-raw-v5`) is **OFF by default** to save disk.

> **Verification Legend:**
> - **Doc-verified**: Field name confirmed directly in official Wazuh 5.0.0 documentation.
> - **VERIFY ON LIVE VM**: Likely WCS path, **must** be confirmed by inspecting `_mapping` and one real decoded document on your live Wazuh 5.0.0 Indexer before using in production rules. Never assume a field is populated without checking.

## Mapping Table

| Concept | Windows XML / Event Source | WCS Field Path | Type | Sanitized Example | Status | Missing-Value Behavior | Privacy Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Ingestion / finding time | Indexer / Agent clock | `@timestamp` | `date` (UTC ISO-8601) | `"2026-01-01T09:00:02.120Z"` | Doc-verified | Always set by Wazuh | Low sensitivity; display as `Asia/Kolkata` (+05:30) for local review |
| Original event time | `System/TimeCreated/@SystemTime` | `event.start` | `date` (UTC ISO-8601) | `"2026-01-01T09:00:00.000Z"` | Doc-verified | May be absent on unparsed logs | Check clock skew between Windows VM & Ubuntu VM |
| Event dataset | Channel integration | `event.dataset` | `keyword` | `"sysmon"` / `"windows"` | Doc-verified (`sysmon`, `defender`) | Always set by decoder | Low sensitivity |
| Provider name | `System/Provider/@Name` | `event.provider` | `keyword` | `"Microsoft-Windows-Security-Auditing"` | **VERIFY ON LIVE VM** | May be absent if decoder skips | Low sensitivity |
| Windows Event ID | `System/EventID` | `event.code` | `keyword` (string!) | `"4625"` | Doc-verified (issue #438) | Absent if non-Windows event | **Use exact string equality; never `gt`/`gte`/`lt`/`lte`** |
| Record ID | `System/EventRecordID` | `event.id` or `wazuh.event.id` | `keyword` | `"101"` / UUID | **VERIFY ON LIVE VM** (`wazuh.event.id` is Wazuh UUID) | Preserve Windows `EventRecordID` for distinct-event dedup | Needed to prevent counting duplicates |
| Event action | Normalized outcome verb | `event.action` | `keyword` | `"authentication-failure"`, `"logged-in"` | Doc-verified (`detection-workflow.html`) | May differ by rule/decoder | Low sensitivity |
| Event outcome | Success vs failure | `event.outcome` | `keyword` | `"failure"`, `"success"` | Doc-verified | May be `"unknown"` | Low sensitivity |
| Endpoint (host) | `System/Computer` / Agent metadata | `wazuh.agent.name` / `wazuh.agent.id` | `keyword` | `"LAB-WIN01"` / `"001"` | Doc-verified | `wazuh.agent.id` required for `Local` AR | Replace real computer names with lab aliases in Git |
| Actor (who performed action) | `SubjectUserName` (4720/4732/4625) | `user.name` | `keyword` | `"labadmin01"` | Doc-verified (verify per event ID) | May be `"-"` or `SYSTEM` | Mask real usernames before sharing evidence |
| Target account (account changed / signed in) | `TargetUserName` (4624/4625/4720/4740) | `user.target.name` | `keyword` | `"student01"` | Doc-verified (`fedramp/index.html`; verify for 4624/4625) | **Never merge blank/`-` names into one identity** | Keep actor vs target clearly separated! |
| Domain | `TargetDomainName` / `SubjectDomainName` | `user.domain` / `user.target.domain` | `keyword` | `"LAB"` | **VERIFY ON LIVE VM** | May be host name for local accounts | Mask real domain names if non-lab |
| Target group SID | `TargetSid` (4732) | `group.id` (or `winlog` / `event.original`) | `keyword` | `"S-1-5-32-544"` | **VERIFY ON LIVE VM** | Critical for `AEG-04`! Check exact mapping before relying | Well-known built-in SID `S-1-5-32-544` is NOT personal data |
| Added member SID | `MemberSid` (4732) | `user.target.id` / `event.original` | `keyword` | `"S-1-5-21-...-1001"` | **VERIFY ON LIVE VM** | May be empty if only `MemberName` logged | **Redact real domain/machine SIDs** before Git push |
| Logon type | `LogonType` (4624/4625) | `winlog` / `event.original` | `keyword` | `"2"`, `"3"`, `"5"`, `"7"`, `"10"` | **VERIFY ON LIVE VM** (see issue #41183!) | Known 5.0 issue reports `LogonType` dropped on 4625 | Low sensitivity |
| Source IP | `IpAddress` (4624/4625) | `source.ip` | `ip` | `"192.0.2.10"` | Doc-verified | Often absent, `-`, `::1`, `127.0.0.1`, or `0.0.0.0` | Treat absent/loopback/placeholder IPs as **unsuitable for blocking** |
| Failure status / sub-status | `Status` / `SubStatus` (4625) | `event.reason` / `event.original` | `keyword` | `"0xC000006A"` (wrong password) | **VERIFY ON LIVE VM** | Absent on non-failure events | Low sensitivity; helps diagnose typos vs expired accounts |
| Process executable | Sysmon `Image` (Event 1) | `process.executable` | `keyword` | `"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"` | Doc-verified | Present on Sysmon 1 | Note lowercase paths in some Windows contexts |
| Process command line | Sysmon `CommandLine` (Event 1) | `process.command_line` | `keyword` | `"notepad.exe C:\\Lab\\AegisID-Demo.txt"` | Doc-verified | May contain secrets if over-collected | **High privacy risk** — keep Sysmon XML minimal! |
| Parent process | Sysmon `ParentImage` (Event 1) | `process.parent.executable` / `process.parent.name` | `keyword` | `"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\winword.exe"` (synthetic test) | **VERIFY ON LIVE VM** | Required for `AEG-06` | Low sensitivity |
| Rule metadata | Sigma rule | `wazuh.rule.id`, `wazuh.rule.title`, `wazuh.rule.level`, `wazuh.rule.tags` | `keyword` | `"AegisID Demo - Notepad Demo File"` | Doc-verified | Present on findings only (not raw events) | Note: Content Manager reassigns `wazuh.rule.id` on create |
| Active response result | Local handler JSONL | Local file (`action`, `status`, `reason`) | JSONL | `{"status":"recorded","action":"record-only"}` | AegisID schema | Not automatically stored in `wazuh-active-responses` | `wazuh-active-responses` only proves the **request** was queued |

## Actor vs. Target Account (Crucial Viva Concept)

- **Actor** (`SubjectUserName` -> who clicked or ran the command): Example: `labadmin01` running `net localgroup Administrators student01 /add`.
- **Target Account** (`TargetUserName` / `MemberName` -> the account being modified or signed into): Example: `student01`.
- Mixing these up leads analysts to investigate the wrong person!

## Live Verification Command (Run After Wazuh 5.0.0 Install)

Run on the Ubuntu server (never commit credentials or unredacted output):

```bash
curl -sk -u admin https://127.0.0.1:9200/wazuh-events-v5-system-activity/_mapping | jq '.[]?.mappings.properties | keys'
```

And inspect one sanitized `4625` and one `4732` document in **Explore > Discover** (`wazuh-events-v5-system-activity`) to confirm every `VERIFY ON LIVE VM` row above.

## Retention & Storage Notes

- **Raw event indexing** (`wazuh-events-raw-v5`) is **OFF by default** in Wazuh 5.0.0. Keep it off in a student VM lab to save disk.
- The small all-in-one server sizing (4 vCPU, 8 GB RAM, 120 GB disk) targets **90 days of findings** with raw event indexing disabled.
- Active Response requests in `wazuh-active-responses` roll over at 20 GB or 200M documents; the default ISM policy deletes rolled-over indices **3 days after rollover**.
- If events expire earlier than findings, a dashboard chart covering "Last 30 days" may show findings whose supporting events are no longer available in Discover.
