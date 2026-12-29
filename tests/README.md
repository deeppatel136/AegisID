# AegisID Test Plan & Offline Test Runner

## Single Command to Run the Offline Suite

From the `AegisID` repository root (PowerShell 5.1 on Windows or PowerShell 7+ on Linux/macOS):

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-AegisIdTests.ps1
```

- Exits **`0`** only when every offline assertion passes.
- Exits **`1`** if any assertion fails.
- Writes honest results to [test-matrix.csv](test-matrix.csv), keeping unrun live Wazuh checks marked **`PENDING`**.

> **Offline vs. Live Distinction:** Passing `Run-AegisIdTests.ps1` verifies AegisID's **PowerShell correlation engine**, **WCS adapter**, **Active Response handler**, and **containment safety gates**. It does **not** prove live Wazuh 5.0.0 Sigma rules, Detectors, Alerting monitors, or Windows agent delivery — complete [integration-checklist.md](integration-checklist.md) for live evidence.

## Worked Example (`09:00`–`09:06 UTC` = `14:30`–`14:36 IST`)

| Time (UTC) | Time (IST) | Record ID | Event | User | Source IP | Logon Type | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `09:00:00Z` | `14:30:00 IST` | `101` | `4625` | `student01` | `192.0.2.10` | `3` | Failure #1 |
| `09:01:00Z` | `14:31:00 IST` | `102` | `4625` | `student01` | `192.0.2.10` | `3` | Failure #2 |
| `09:02:00Z` | `14:32:00 IST` | `103` | `4625` | `student01` | `192.0.2.10` | `3` | Failure #3 |
| `09:03:00Z` | `14:33:00 IST` | `104` | `4625` | `student01` | `192.0.2.10` | `3` | Failure #4 |
| `09:04:00Z` | `14:34:00 IST` | `105` | `4625` | `student01` | `192.0.2.10` | `3` | Failure #5 -> **`AEG-01` (Medium)** |
| `09:06:00Z` | `14:36:00 IST` | `106` | `4624` | `student01` | `192.0.2.10` | `3` | Match within +10m -> **`AEG-02` (High)** |

**Why changing the account on `106` leaves only `AEG-01`:**
If record `106` belongs to `other_user`, the correlation key (`endpoint|domain|target_user|source_ip`) does **not** match `student01`'s open episode. Therefore `AEG-01` stays (5 failures for `student01`), and `AEG-02` does **not** fire (tested automatically as `T04b`!).
