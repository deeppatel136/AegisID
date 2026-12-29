#!/usr/bin/env python3
"""Static syntax validator for AegisID YAML Sigma rules, JSON configs/monitors, XML configs, and JSONL fixtures."""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent.parent
REQUIRED_SIGMA_KEYS = {"status", "level", "metadata", "logsource", "detection"}
VALID_STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}


def main() -> int:
    errors: list[str] = []
    checked = 0

    # 1. Validate YAML Sigma rules
    for yml_path in sorted((ROOT / "detections" / "rules").glob("*.yml")):
        checked += 1
        try:
            doc = yaml.safe_load(yml_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"YAML parse error in {yml_path.relative_to(ROOT)}: {exc}")
            continue
        missing = REQUIRED_SIGMA_KEYS - set(doc.keys())
        if missing:
            errors.append(f"{yml_path.relative_to(ROOT)} missing required keys: {sorted(missing)}")
        if str(doc.get("status", "")).lower() not in VALID_STATUSES:
            errors.append(f"{yml_path.relative_to(ROOT)} invalid status: {doc.get('status')}")
        if str(doc.get("level", "")).lower() not in VALID_LEVELS:
            errors.append(f"{yml_path.relative_to(ROOT)} invalid level: {doc.get('level')}")
        if not doc.get("metadata", {}).get("title"):
            errors.append(f"{yml_path.relative_to(ROOT)} missing metadata.title")
        if not doc.get("logsource", {}).get("product"):
            errors.append(f"{yml_path.relative_to(ROOT)} missing logsource.product")
        if not doc.get("detection", {}).get("condition"):
            errors.append(f"{yml_path.relative_to(ROOT)} missing detection.condition")
        # Ensure event.code does not use numeric range modifiers (Wazuh 5.0 issue #438)
        for sel_name, sel_val in doc.get("detection", {}).items():
            if isinstance(sel_val, dict):
                for field_key in sel_val.keys():
                    if field_key.startswith("event.code|") and any(
                        op in field_key for op in ("gt", "gte", "lt", "lte")
                    ):
                        errors.append(
                            f"{yml_path.relative_to(ROOT)} uses numeric modifier on keyword field {field_key} (issue #438)"
                        )
        print(f"[OK] Sigma YAML: {yml_path.relative_to(ROOT)}")

    # 2. Validate JSON files
    for json_path in sorted(ROOT.rglob("*.json")):
        if ".git" in json_path.parts:
            continue
        checked += 1
        try:
            json.loads(json_path.read_text(encoding="utf-8"))
            print(f"[OK] JSON      : {json_path.relative_to(ROOT)}")
        except Exception as exc:
            errors.append(f"JSON parse error in {json_path.relative_to(ROOT)}: {exc}")

    # 3. Validate XML files
    for xml_path in sorted((ROOT / "config").glob("*.xml")):
        checked += 1
        try:
            ET.parse(xml_path)
            print(f"[OK] XML       : {xml_path.relative_to(ROOT)}")
        except Exception as exc:
            errors.append(f"XML parse error in {xml_path.relative_to(ROOT)}: {exc}")

    # 4. Validate JSONL fixtures
    for jsonl_path in sorted((ROOT / "tests" / "fixtures").glob("*.jsonl")):
        checked += 1
        line_no = 0
        try:
            for idx, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
                line_no = idx
                if line.strip():
                    json.loads(line)
            print(f"[OK] JSONL     : {jsonl_path.relative_to(ROOT)} ({line_no} lines)")
        except Exception as exc:
            errors.append(f"JSONL parse error in {jsonl_path.relative_to(ROOT)} line {line_no}: {exc}")

    print(f"\nValidated {checked} file(s); {len(errors)} error(s).")
    if errors:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
