# Offline Run Evidence (`evidence/offline-runs/`)

> **HONESTY BANNER:** Every file in this folder is a **real execution capture** from AegisID's scripts running against **fabricated, non-sensitive synthetic fixtures** (RFC 5737 IPs `192.0.2.x`, `198.51.100.x`, `203.0.113.x`). These are **OFFLINE** verification artifacts — they are **NOT** live Wazuh 5.0.0 screenshots or real attack logs.

| File | Produced By | What It Proves |
| --- | --- | --- |
| `repo-validation.txt` | `python3 scripts/validate_repo.py` | 15/15 Sigma YAML, JSON monitor/config, XML config, and JSONL fixture files parse cleanly with 0 errors. |
| `offline-demo-transcript.txt` | `scripts/Run-OfflineDemo.ps1` | Complete 5-step offline viva walkthrough (`AEG-01`–`AEG-06`, `DEMO-01`, `other_user` mismatch, reversed WCS delivery, AR dedup, firewall guards). |
| `correlation-synthetic-output.json` | `scripts/Invoke-AegisIdCorrelation.ps1 -EmitJson` | Full structured JSON alerts showing UTC + IST timestamps, evidence record IDs, confidence labels, and containment policies. |
| `ar-self-test.txt` | `responses/self-test.ps1` | 9/9 Active Response handler self-tests passing (including STDIN JSON validation, dedup, denied write, and protected IP rejection). |
| `offline-test-suite.txt` | `tests/Run-AegisIdTests.ps1` | 15/15 offline scenario assertions passing; 6 live lab checks honestly remain `PENDING`. |
