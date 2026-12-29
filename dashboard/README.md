# AegisID Dashboard Guide — `AegisID | Identity Monitoring`

> **No Fabricated Exports:** Because your live Wazuh 5.0.0 Dashboard has not yet been installed, this directory deliberately does **not** include a fabricated `.ndjson` export with invented saved-object IDs. Build the dashboard once in Wazuh Dashboard using the exact manual recreation specs below, verify every count against Discover, and *then* export a sanitized `.ndjson` copy here via **Dashboard Management > Saved Objects > Export**.

## Key Principles

1. **Separate counts honestly**: Never mix raw normalized events (`wazuh-events-v5-system-activity`), Security Analytics findings (`wazuh-findings-v5-system-activity`), Alerting monitor alerts (`Explore > Alerting > Alerts`), and Active Response requests (`wazuh-active-responses`).
2. **Exclude synthetic & demo data from threat metrics**: Apply the filter `NOT wazuh.rule.tags:aegisid.demo` on all real KPI panels and clearly label a separate `DEMO-01` indicator when demonstrating live.
3. **Least-privilege demos**: Present the dashboard using the read-only `aegisid_viewer` account whenever possible.
4. **Timezone display**: Set Wazuh Dashboard > **Stack Management > Advanced Settings > Timezone** to `Asia/Kolkata` (while underlying data remains UTC).

## Manual Creation Click Path

1. Open Wazuh Dashboard (`https://<UBUNTU_HOST_ONLY_IP>`).
2. Create **Index Patterns** (if not auto-created) under **Dashboard Management > Index patterns**:
   - `wazuh-events-v5-system-activity` (time field: `@timestamp`)
   - `wazuh-findings-v5-system-activity` (time field: `@timestamp`)
   - `wazuh-active-responses` (time field: `@timestamp`)
3. Open **Visualize Library** (or **Dashboards > Create dashboard > Create visualization**).
4. Build each panel from [panel-definitions.md](panel-definitions.md) using queries from [saved-searches.md](saved-searches.md).
5. Add **Controls / Filters** at the top: Time range, `wazuh.agent.name` (Endpoint), `user.target.name` (Account alias), `wazuh.rule.tags` (Project ID), and `wazuh.rule.level` (Severity).
6. Save the dashboard as **`AegisID | Identity Monitoring`**.

## How to Verify a Chart Count Manually

1. Click any KPI number or bar slice (or apply the exact filter in **Explore > Discover** with the **same time range**).
2. Confirm the `hits` total shown at the top-left of Discover matches the dashboard KPI panel exactly.
3. For **Active Response outcome counts**: Remember that `wazuh-active-responses` counts **queued requests**, *not* guaranteed script execution! Cross-check confirmed outcomes against the local Windows record file `C:\AegisID-Responses\aegisid-responses.jsonl`.
