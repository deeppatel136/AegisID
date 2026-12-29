# Lab Setup Guide — VirtualBox, Ubuntu 24.04 & Wazuh 5.0.0

> **Before installing anything:** Complete Checkpoints **C1** (Event 4624 Logon Type), **C2** (laptop RAM/disk/CPU/virtualization inventory), and **C3** (check if Wazuh 4.x/5.x already exists). Only install after confirming hardware headroom!

## Hardware Sizing Reference (Official Wazuh 5.0.0 Quickstart)

| Component | Official Small Server (1–25 agents, 90d findings) | Student Lab Recommendation |
| --- | --- | --- |
| Ubuntu Server 24.04 VM (Wazuh all-in-one) | 4 vCPU, 8 GB RAM, 120 GB disk | Same if host has ≥16 GB RAM & ≥200 GB free SSD. If host has 8–12 GB RAM, **start with offline fixtures** or use a separate authorized Linux machine (do not guarantee VM performance). |
| Windows 11 Test VM (optional, disposable) | — | 2 vCPU, 4 GB RAM, 60 GB disk (for containment & `DEMO-01`). |
| Host Windows Laptop | — | Keep at least 4–6 GB RAM free for host OS! Monitoring-only agent with your explicit consent; **never** run containment tests on it. |

## Step 1: Private Lab Network (VirtualBox)

1. Open **Oracle VirtualBox > File > Tools > Network Manager > Host-only Networks**.
2. Create or verify one private Host-Only adapter (e.g., `192.168.56.0/24`, DHCP disabled or constrained to lab range).
3. Attach to the Ubuntu VM:
   - **Adapter 1**: `Host-only Adapter` (primary lab IP for Dashboard `443`, Agents `1517`, SSH `22`).
   - **Adapter 2**: `NAT` (temporary internet for `apt update` and downloading Wazuh packages; disable after setup if you want an air-gapped demo).
4. **Snapshot `S0-Clean-Ubuntu`** after updating Ubuntu and verifying time sync (`timedatectl status`).

## Step 2: Install Wazuh 5.0.0 All-in-One (Ubuntu Bash)

Source verified: https://documentation.wazuh.com/current/quickstart.html

```bash
# 1. Confirm Ubuntu 24.04 and time synchronization (UTC recommended on server)
lsb_release -a
timedatectl status

# 2. Download the official Wazuh 5.0.0 installation assistant
curl -sO https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-install-5.0.0.sh

# 3. Run all-in-one installation (add -as <HOST_ONLY_IP> if agents connect via Host-Only IP)
sudo bash ./wazuh-install-5.0.0.sh -a -id -as <UBUNTU_HOST_ONLY_IP>
```

**Expected output** at the end:
- Dashboard URL: `https://<WAZUH_ADDRESS>:443`
- Generated `admin` username & password — **store safely in a password manager, never paste into chat or commit to Git!**
- Also note `wazuh-install-files.tar` contains generated credentials/keys — protect permissions (`chmod 600`) and keep out of Git.

**Snapshot `S1-Wazuh-5.0-Installed`** after verifying all three services are active:

```bash
sudo systemctl status wazuh-indexer wazuh-manager wazuh-dashboard --no-pager
sudo ss -tlnp | grep -E '443|1517|9200|55000'
```

## Step 3: Verify Dashboard Login & TLS Trust

1. From your Windows laptop browser, open `https://<UBUNTU_HOST_ONLY_IP>`.
2. Expect a self-signed certificate warning on the first visit (Wazuh generates its own CA). Verify the IP matches your Ubuntu VM before accepting for the lab (or import the Wazuh root CA into your browser's trusted store).
3. Log in as `admin`, verify **Dashboard > Overview** loads, and then create a **least-privilege viewer** user (`aegisid_viewer`) for demonstrations.

## Step 4: Enroll the Windows Lab Agent (5.0.0)

1. In Wazuh Dashboard, go to **Agents > Deploy new agent** (follow the exact generated command for **Windows** matching server version `5.0.0`).
2. Confirm the manager address is `<UBUNTU_HOST_ONLY_IP>` (port **`1517/TCP`**).
3. Run the installer in an **elevated PowerShell** on the Windows lab VM (`LAB-WIN01`).
4. Verify on Windows (PowerShell):
   ```powershell
   Get-Service -Name WazuhSvc
   ```
5. Verify on Ubuntu (Bash):
   ```bash
   sudo /var/ossec/bin/wazuh-manager-control list-agents
   ```
   (Check exact CLI subcommand on your build if changed; Dashboard **Endpoints > Summary** also displays Active status.)
6. **Snapshot `S2-Agent-Enrolled`** on the Windows VM.

## Step 5: Configure Auditing, Sysmon & Agent Collection

Follow [config/windows-auditing.md](../config/windows-auditing.md) to:
1. Back up existing `auditpol` settings.
2. Confirm Success & Failure auditing for Logon, User Account Management, and Security Group Management.
3. Install **Microsoft Sysmon** using [config/sysmon-aegisid-minimal.xml](../config/sysmon-aegisid-minimal.xml).
4. Add `Microsoft-Windows-Sysmon/Operational` and `<active-response><allowlist>` to `C:\Program Files (x86)\ossec-agent\ossec.conf` using [config/ossec.windows.localfile.example.xml](../config/ossec.windows.localfile.example.xml).
5. Restart `WazuhSvc`:
   ```powershell
   Restart-Service -Name WazuhSvc
   ```
6. Trace one harmless event (e.g., launching `C:\Windows\System32\whoami.exe`) from Event Viewer -> **Explore > Discover** (`wazuh-events-v5-system-activity`, `event.dataset: sysmon`).

## Undo / Recovery

- Restore VM snapshot (`S0`, `S1`, or `S2`) if a change breaks Wazuh or Windows.
- See [backup-rollback.md](backup-rollback.md) for non-snapshot rollbacks of `auditpol`, `ossec.conf`, Sysmon, and Active Response.
