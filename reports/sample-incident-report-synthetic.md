# SAMPLE INCIDENT REPORT — SYNTHETIC DATA ONLY

> **Label:** `SYNTHETIC` — Generated from fabricated fixture `tests/fixtures/synthetic-events.jsonl` using RFC 5737 documentation IP `192.0.2.10`. **Do not present as a real attack or live breach.**

- **Incident Reference**: `AEGIS-SYNTH-2026-001`
- **Project IDs**: `AEG-01` (Medium) -> `AEG-02` (High — Review Required)
- **Endpoint Alias**: `LAB-WIN01`
- **Domain / Target Account**: `LAB\student01` (masked: `st***1`)
- **Source IP**: `192.0.2.10` (RFC 5737 test range; reliable remote format)
- **Confidence**: `normal` (known source IP matched across all 6 events)

## Ordered Timeline

| Time (UTC) | Time (IST / Asia/Kolkata) | Record ID | Event ID | Logon Type | Summary |
| --- | --- | --- | --- | --- | --- |
| `2026-01-01T09:00:00Z` | `2026-01-01 14:30:00 IST` | `101` | `4625` | `3` (Network) | Failed logon #1 |
| `2026-01-01T09:01:00Z` | `2026-01-01 14:31:00 IST` | `102` | `4625` | `3` (Network) | Failed logon #2 |
| `2026-01-01T09:02:00Z` | `2026-01-01 14:32:00 IST` | `103` | `4625` | `3` (Network) | Failed logon #3 |
| `2026-01-01T09:03:00Z` | `2026-01-01 14:33:00 IST` | `104` | `4625` | `3` (Network) | Failed logon #4 |
| `2026-01-01T09:04:00Z` | `2026-01-01 14:34:00 IST` | `105` | `4625` | `3` (Network) | Failed logon #5 -> **`AEG-01` raised (Medium)** |
| `2026-01-01T09:06:00Z` | `2026-01-01 14:36:00 IST` | `106` | `4624` | `3` (Network) | Matching success (+2 min) -> **`AEG-02` raised (High)** |

## What the Evidence Proves — and What It Does NOT Prove

- **Proves**: Five distinct failed network logons (`4625`) for `LAB\student01` from `192.0.2.10` occurred within 4 minutes, strictly followed 2 minutes later by a successful network logon (`4624`, Type `3`) from the same IP for the same account on `LAB-WIN01`.
- **Does NOT Prove**: Confirmed account compromise or malicious intent. A legitimate user could have mistyped their password 5 times before entering the right one.

## Automated Response & Analyst Action

- **Automated Response**: None (blocking is disabled for `AEG-01`/`AEG-02` by default to prevent self-lockout).
- **Recommended Analyst Steps**:
  1. Confirm with `student01` whether they attempted network sign-ins around `14:30 IST`.
  2. Check `192.0.2.10` ownership in lab inventory.
  3. Inspect subsequent events on `LAB-WIN01` for `4720` (new user) or `4732` (admin group addition).
  4. Document verdict (`Benign False Positive` vs `Confirmed Lab Test` vs `Suspicious`).
