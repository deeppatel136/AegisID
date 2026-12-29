# AegisID Detection Rules (Wazuh 5.0.0 Sigma Format)

> **Important Wazuh 5.0.0 Rules:**
> 1. Replace `<INTEGRATION_TITLE>` in each rule's `logsource.product` with the **exact title** of the Draft space integration you create (for example, `aegisid-windows-identity`). Content Manager returns `400 Bad Request` if it does not match.
> 2. **Keep packaged Standard-space rules intact.** Create AegisID rules inside the **Draft** space, validate with **Log test** in the **Test** space, and promote to the **Custom** space.
> 3. **Content Manager reassigns `id`** (UUIDv4) when you create a rule in the UI/API. Keep filtering monitors on stable tags (`aegisid.id.aeg-04`) or exact `wazuh.rule.title` rather than assuming a static UUID.
> 4. **Known issue `wazuh-indexer-security-analytics#438`**: `event.code` is mapped as `keyword` (string). All rules use exact string matching (`"4720"`, `"4732"`, `"4740"`, `"1"`), never numeric range modifiers.
> 5. **Known issue `wazuh/wazuh#41183`**: Pre-release reports noted `LogonType` dropped on normalized `4625` events. Verify your live decoded `4625` document before writing Sigma filters on `logon_type`.

## Workflow: Draft -> Test -> Custom -> Detector

1. Open Wazuh Dashboard > **Ruleset management > Overview**.
2. Confirm the top-right **Space selector** reads **`Draft`**.
3. Create integration: **Actions > Create**
   - Title: `aegisid-windows-identity`
   - Category: `System Activity` (matches `wazuh-events-v5-system-activity`)
   - Enabled: `Yes`
4. Create each custom rule under **Ruleset management > Rules > Actions > Create > YAML Editor**, selecting `aegisid-windows-identity`, pasting the YAML from [rules/](rules/).
   - *Before pasting*, inspect one real normalized event in `wazuh-events-v5-system-activity` to confirm any field annotated `# VERIFY ON LIVE VM` (e.g., `group.id` for `4732`, `process.parent.executable` for Sysmon `1`).
5. **Space actions > Promote** (`Draft` -> `Test`, type `promote`).
6. Open **Ruleset management > Log test** (select **`Test`** space and **`aegisid-windows-identity`** integration!) and test each positive and negative sample.
7. **Space actions > Promote** (`Test` -> `Custom`).
   - Note from official docs: The Wazuh manager loads the Custom space on a polling cycle (~2 minutes). Wait ~2 minutes before testing live events.
8. Create a **Detector** under **Ruleset management > Detectors > Create detector**:
   - Name: `aegisid-windows-identity-detector`
   - Index: `wazuh-events-v5-system-activity`
   - Space: `Custom`
   - Integration: `aegisid-windows-identity`
   - Selected rules: `AEG-03`, `AEG-04`, `AEG-05`, `AEG-06`, `DEMO-01`
   - Run every: `2 minutes`

## Why Single-Event Rules vs. Correlation Monitors vs. PowerShell Helper?

- **Single-event rules (`AEG-03`–`AEG-06`, `DEMO-01`)**: Best handled natively by **Security Analytics Sigma rules** + a **Detector**.
- **Count-in-window (`AEG-01`)**: Wazuh rules inspect *one* event at a time, so `AEG-01` uses an **Alerting Per-Bucket Monitor** ([monitors/aeg-01-repeated-failed-logons.json](monitors/aeg-01-repeated-failed-logons.json)).
- **Ordered sequence (`AEG-02`)**: Five failures **strictly followed by** a matching success for the same endpoint, domain, account, and known source IP (excluding service logons `type 5`). We provide a Wazuh Per-Bucket Monitor ([monitors/aeg-02-failures-then-success.json](monitors/aeg-02-failures-then-success.json)) adapted from official Wazuh 5.0 docs — **AND** honestly note its limitation: `max(@timestamp)`/`min(@timestamp)` checks overlap, not strictly *"success after the 5th failure"*. Therefore, AegisID also includes a verified, read-only PowerShell correlation helper ([../scripts/Invoke-AegisIdCorrelation.ps1](../scripts/Invoke-AegisIdCorrelation.ps1)) that enforces strict event ordering, distinct `record_id` deduplication, persistent checkpointing, and missing-IP confidence separation.
