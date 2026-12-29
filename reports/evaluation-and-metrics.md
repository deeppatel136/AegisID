# Evaluation & Measured Results

> **Methodology Rule:** Offline fixture results and live Wazuh lab results are reported **separately**. Always state **denominators and sample sizes**. Do **not** claim a machine-learning "model accuracy" score — AegisID is a deterministic rule-and-correlation system.

## 1. Scenario Detection Coverage

| Metric | Formula | Offline Result | Live Wazuh 5.0.0 Lab |
| --- | --- | --- | --- |
| Defined scenario coverage (`AEG-01`–`AEG-06`) | Detected scenarios / 6 | **6 / 6** (`100%` offline synthetic & WCS checks) | `PENDING` |
| Functional demo path (`DEMO-01`) | Verified end-to-end / 1 | **1 / 1** (offline correlation + AR handler; `homework.txt` rejected) | `PENDING` |
| Benign false positives | False alerts / benign negative test groups | **0 / 6** benign groups (`T01`, `T02`, `T06`, `4732/545`, normal PS, `homework.txt`) | `PENDING` |
| Duplicate suppression | Extra alerts on replay / total replayed events | **0 / 38** (`38` duplicates skipped via checkpoint) | `PENDING` |
| Safe AR error handling | Safely rejected invalid/protected cases / tested failure cases | **3 / 3** (`badJson`, `denyWrite`, `protectedIp`) + dry-run default (`T14`) | `PENDING` |

## 2. Latency Measurements (Event -> Alert -> Response)

| Stage | Target / Expected Bound (Wazuh 5.0.0 Docs) | Measured Live Time | Status |
| --- | --- | --- | --- |
| Event created -> Indexed in `wazuh-events-v5-system-activity` | Seconds (real-time agent channel `1517/TCP`) | `PENDING` | `PENDING` |
| Indexed -> Finding in `wazuh-findings-v5-system-activity` | ≤ ~2 min (custom Detector interval) | `PENDING` | `PENDING` |
| Finding -> AR Request in `wazuh-active-responses` | ≤ ~1 min (AR Monitor interval) | `PENDING` | `PENDING` |
| AR Request -> Confirmed local JSONL record | Seconds after manager dispatch | `PENDING` | `PENDING` |

## 3. Documented False-Positive Investigation Slot

Record at least one real or controlled lab false-positive investigation once the lab is online:
- **Trigger**: e.g., `AEG-01` (5 failed `4625` events from stale credentials) or `AEG-03` (authorized lab account setup).
- **Evidence**: `PENDING`
- **Root Cause**: `PENDING`
- **Tuning / Resolution**: `PENDING`
