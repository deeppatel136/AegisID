# AegisID — Identity Attack Detection and Automated Response System

**AegisID** is a B.Tech Information Technology final-year cybersecurity project built on **Wazuh 5.0.0** (SIEM/XDR platform) to detect suspicious Windows identity activity, correlate multi-step sign-in sequences, investigate false positives, and execute safe, auditable automated responses.

> **Honesty & Status Notice:** This repository was scaffolded and **offline-tested** in a Linux development workspace using PowerShell 7.7.1 and Python 3. No software has been installed on your Windows laptop yet, and all live lab checks (Event 4624 logon type, Wazuh agent enrollment, Sysmon ingestion, Dashboard export, and live Active Response execution) are explicitly marked `PENDING` in [PROGRESS.md](PROGRESS.md) and [tests/test-matrix.csv](tests/test-matrix.csv).

## What Wazuh Provides vs. What AegisID Builds

| Capability | Provided by Wazuh 5.0.0 | Original AegisID Work |
| --- | --- | --- |
| Log shipping & TLS transport | Wazuh Agent (`1517/TCP`) + Manager | Windows Advanced Audit Policy baseline & minimal Sysmon XML ([config/](config/)) |
| Storage & search | Wazuh Indexer (OpenSearch 3) & WCS data streams | Field mapping & privacy dictionary ([docs/data-dictionary.md](docs/data-dictionary.md)) |
| Single-event detection engine | Security Analytics (Sigma rules + Detectors) | Custom rules `AEG-03` to `AEG-06` and `DEMO-01` ([detections/rules/](detections/rules/)) |
| Multi-event correlation | Alerting module (Per-bucket monitors, Painless) | `AEG-01` & `AEG-02` monitors + strict-ordering PowerShell correlation engine ([scripts/Invoke-AegisIdCorrelation.ps1](scripts/Invoke-AegisIdCorrelation.ps1)) |
| Web UI | Wazuh Dashboard (OpenSearch Dashboards) | `AegisID \| Identity Monitoring` design, KPIs, drill-downs & false-positive filters ([dashboard/](dashboard/)) |
| Automated response framework | Active Response monitor + `wazuh-execd` STDIN JSON | Safe record-only Windows handler, launcher, dry-run self-test & disabled-by-default firewall extension ([responses/](responses/)) |
| Evaluation & governance | — | 14-scenario synthetic fixture suite, automated PowerShell test runner, metrics matrix, redaction checker, reports & viva pack ([tests/](tests/), [reports/](reports/)) |

## Core Architecture

```text
Windows Endpoint (Lab VM) ──(1517/TCP TLS)──► Wazuh Manager ──(9200/TCP TLS)──► Wazuh Indexer (OpenSearch 3)
   (Security + Sysmon)                        (Normalize → WCS)                 (Events, Sigma Rules, Findings,
                                                                                 Monitors, Active Response Queue)
                                                     ▲                                        │
                                                     └──────────(AR Dispatch)─────────────────┘
                                                                                              ▼
                                                                              Wazuh Dashboard (443/TCP HTTPS)
```

See [docs/architecture.md](docs/architecture.md) for Mermaid diagrams covering both the **Detection Path** and the **Response Path**.

## Quick Start (Offline Demo & Tests — Safe on Any Machine)

Run the **5-minute examiner-friendly offline demo** (PowerShell 5.1 on Windows or `pwsh` on Linux/macOS):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Run-OfflineDemo.ps1
```

Run the full **14-scenario offline test suite** (`15/15` checks):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-AegisIdTests.ps1
```

Validate YAML Sigma rules, JSON monitors, XML configs, and JSONL fixtures with Python 3:

```bash
python3 ./scripts/validate_repo.py
```

Run the read-only Active Response self-test (`9/9` checks):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\responses\self-test.ps1
```

Ready-to-submit academic deliverables:
- Full B.Tech IT Report Draft: [reports/final-project-report-draft.md](reports/final-project-report-draft.md)
- 10-Slide Presentation Deck (Marp/Markdown): [reports/slides-10-deck.md](reports/slides-10-deck.md)
- 20 Viva Q&As: [reports/viva-qa.md](reports/viva-qa.md)
- Real captured **offline synthetic** outputs: [evidence/offline-runs/](evidence/offline-runs/)

## Repository Structure

| Directory / File | Purpose |
| --- | --- |
| [README.md](README.md) | Project overview, quick start, and credits |
| [PROGRESS.md](PROGRESS.md) | Honest tracker distinguishing generated, syntax-checked, offline-tested, and lab-verified items |
| [SECURITY.md](SECURITY.md) | Safe lab rules, secret handling, and vulnerability/redaction policy |
| [.gitignore](.gitignore) | Prevents secrets, VM images, raw `.evtx`, and unredacted logs from entering Git |
| [docs/](docs/) | Architecture, setup guide, verified versions, ports, data dictionary, analyst guide, troubleshooting, backup/rollback, 30-day learning notes |
| [config/](config/) | Windows auditing instructions, agent XML snippet, minimal Sysmon XML, example lab settings |
| [detections/](detections/) | Custom Wazuh 5.0 Sigma rules (YAML), Alerting monitor JSONs, MITRE mapping, deployment guide |
| [responses/](responses/) | Record-only PowerShell Active Response handler, batch launcher, disabled-by-default firewall example, self-test |
| [dashboard/](dashboard/) | `AegisID \| Identity Monitoring` panel definitions, queries, filters, manual recreation guide |
| [scripts/](scripts/) | Correlation helper, read-only Windows/Ubuntu lab inspectors, sanitization checker, repo validator |
| [tests/](tests/) | Synthetic & WCS-shaped JSONL fixtures, expected outcomes, PowerShell test runner, results matrix, live checklist |
| [evidence/](evidence/) | Screenshot checklist and redaction checklist (no fabricated screenshots) |
| [reports/](reports/) | Abstract, synthetic sample incident report, live template, evaluation framework, report outline, slides/demo, 20 viva Q&As, resume bullets |

## Project Safety Rules

- Lab testing uses **only** synthetic JSONL fixtures and harmless authorized activity on isolated lab machines.
- Never run password guessing, intentional lockouts, credential dumping, or testing against public systems.
- Keep all Wazuh ports on a private host-only network — never expose `443`, `1517`, `9200`, or `55000` to the public internet.
- Firewall containment is **disabled by default** and must never be enabled on a daily-use laptop.
- Always check staged files with [scripts/Check-Sanitization.ps1](scripts/Check-Sanitization.ps1) before publishing to Git.
