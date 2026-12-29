# Required Ports & Network Isolation — Wazuh 5.0.0

All Wazuh ports in this lab **must remain on the private VirtualBox Host-Only network** (for example `192.168.56.0/24` — replace with your actual Host-Only subnet in your local notes, never commit real home/campus IPs). Do **not** port-forward any of these on your router or expose them to the public internet.

## Inbound Ports on the Wazuh Ubuntu VM

Verified against https://documentation.wazuh.com/current/getting-started/architecture.html (Wazuh 5.0.0):

| Port | Protocol / Encryption | Component | Purpose | Exposure Policy |
| --- | --- | --- | --- | --- |
| `443/TCP` | HTTPS (TLS) | Wazuh Dashboard | Web UI for analyst browser | Host-Only network only |
| `1517/TCP` | HTTPS (TLS) | Wazuh Manager | **Wazuh 5.x agent enrollment & connection** (events, state sync, AR dispatch) | Host-Only network only |
| `55000/TCP` | HTTPS (TLS) | Wazuh Manager API | Management REST API (Dashboard -> Manager) | Internal / localhost (all-in-one) |
| `9200/TCP` | HTTPS (TLS) | Wazuh Indexer API | Storage/search REST API (Manager & Dashboard -> Indexer) | Internal / localhost (all-in-one) |
| `1516/TCP` | Wazuh cluster (encrypted) | Wazuh Manager cluster | Multi-node manager cluster sync | **Keep closed** (single-node lab) |
| `9300–9400/TCP` | TLS | Wazuh Indexer cluster | Multi-node indexer cluster transport | **Keep closed** (single-node lab) |
| `22/TCP` | SSH | Ubuntu administration | Optional admin SSH from Host laptop | Host-Only network only |

> **4.x vs 5.x Difference:** Wazuh 4.x used `1514/TCP` (agent events) and `1515/TCP` (agent enrollment). Wazuh 5.x consolidates both onto **`1517/TCP`** over HTTPS/TLS. Only open `1514`/`1515` if enrolling legacy 4.x agents.

## Outbound Connections (During Installation / Updates Only)

Enable the VM's **NAT** adapter temporarily for installing Ubuntu packages, Wazuh, and updates. Check these destinations from official docs:

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| All central components | `packages.wazuh.com` | `443/TCP` | Installation & upgrades |
| Wazuh Indexer | `api.cloud.wazuh.com` | `443/TCP` | CTI content updates (ruleset, IoCs, vulnerability data) & daily ping |
| Wazuh Manager | `api.cloud.wazuh.com` | `443/TCP` | GeoIP database updates |
| Wazuh Dashboard | `api.cloud.wazuh.com` | `443/TCP` | CTI registration |
| Wazuh Manager | `packages.wazuh.com` | `443/TCP` | Signed agent upgrade packages (WPK) |

## Recommended Ubuntu UFW Firewall (After Confirming Interface Name)

Do **not** blindly run until you know your Host-Only interface name (e.g., `enp0s8`) and subnet:

```bash
# Example only — verify interface and subnet with: ip -br addr
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow in on <HOST_ONLY_IFACE> to any port 22 proto tcp comment "Lab SSH"
sudo ufw allow in on <HOST_ONLY_IFACE> to any port 443 proto tcp comment "Wazuh Dashboard"
sudo ufw allow in on <HOST_ONLY_IFACE> to any port 1517 proto tcp comment "Wazuh 5.x Agents"
sudo ufw enable
sudo ufw status verbose
```

Notice `9200/TCP`, `55000/TCP`, `1516/TCP`, and `9300–9400/TCP` are **not** allowed inbound on the network interface in an all-in-one server — local processes reach them on `127.0.0.1`.
