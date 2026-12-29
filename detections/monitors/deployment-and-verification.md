# Monitor Deployment & Verification Guide (Wazuh 5.0.0)

## 1. Create the Per-Bucket Monitors (`AEG-01` & `AEG-02`)

1. Open Wazuh Dashboard > **Explore > Alerting > Monitors > Create monitor**.
2. Choose **Per bucket monitor** and **Extraction query editor**.
3. Set **Frequency**: `By interval`, **Run every**: `1 Minute(s)`.
4. Set **Index**: `wazuh-findings-v5-system-activity` (verify in Discover that your `4625`/`4624` findings land here; otherwise adjust to the matching stream).
5. Paste the `inputs[0].search.query` object from:
   - [aeg-01-repeated-failed-logons.json](aeg-01-repeated-failed-logons.json)
   - [aeg-02-failures-then-success.json](aeg-02-failures-then-success.json)
6. Click **Run** to preview buckets before saving!
7. Add the **Trigger** condition from each file and click **Create**.

### Polling Delay, Cooldown & Restart Behavior
- **Polling delay**: Expect up to `60 seconds` after a finding is indexed (plus detector interval of `2 minutes` if coming from a custom detector).
- **Alert state / cooldown**: An alert stays `Active` while the 5-minute or 15-minute window still meets the trigger threshold; once findings age out, it moves to `Completed`.
  - Note: By default in Wazuh 5.0.0, `plugins.alerting.alert_history_enabled` is `false` — meaning completed alerts are deleted unless you enable history in cluster settings!
- **Monitor restart**: If the Indexer restarts, scheduled runs resume on the next interval and evaluate the sliding `@timestamp` range from OpenSearch storage (no in-memory loss for indexed findings).
- **Deduplication**: Using `cardinality` on `event.id` approximates distinct events — verify that `event.id` holds a unique ID per source record on your live build.

## 2. Create the Active Response & AR Monitor (`AEG-04` & `DEMO-01`)

1. First place `aegisid-ar-launcher.cmd` and `aegisid-record-response.ps1` in `C:\Program Files (x86)\ossec-agent\active-response\bin\` on the Windows **test VM**.
2. Open **Explore > Active Responses > Create active response**:
   - **Name**: `aegisid-record-only`
   - **Executable**: `aegisid-ar-launcher.cmd` (include `.cmd` extension!)
   - **Location**: `Local` (or `Defined agent` -> `<TEST_VM_AGENT_ID>` during initial testing)
   - **Type**: `Stateless`
3. Open **Explore > Alerting > Monitors > Create monitor**:
   - **Monitor type**: **`Active Response monitor`**
   - **Frequency**: `By interval`, **Run every**: `1 Minute(s)` (maximum allowed is 60s; cron is NOT supported)
   - **Index**: `wazuh-findings-v5-system-activity`
   - **Query**: Use **Extraction query editor** with `wazuh.rule.tags:"aegisid.id.aeg-04"` and `wazuh.rule.tags:"aegisid.id.demo-01"`
   - **Trigger**: `DocumentLevelTrigger` -> `query[tag=aegisid_record_only]`
   - **Action**: Select `aegisid-record-only` (Dashboard auto-sets `message_template: {{ctx.alerts.0.related_doc_ids}}` and `per_alert` scope).
4. **Test with a FRESH event** created *after* the monitor is saved — Active Response monitors ignore findings indexed before their first run!
5. Confirm **both** places:
   - Request queued: **Security operations > Incident Response > Responses** (`wazuh.active_response.name:aegisid-record-only`).
   - Confirmed execution: local JSONL record inside `C:\AegisID-Responses\aegisid-responses.jsonl`.
