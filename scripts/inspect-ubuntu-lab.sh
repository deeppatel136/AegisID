#!/usr/bin/env bash
# AegisID Read-Only Ubuntu Server & Wazuh 5.x Health Check
# Makes NO changes and prints NO passwords, tokens, or private keys.

set -u

echo "=== AegisID Read-Only Ubuntu Lab Check ==="
echo "OS Version : $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')"
echo "CPU Cores  : $(nproc)"
echo "RAM Total  : $(free -h | awk '/^Mem:/ {print $2}')"
echo "Disk Free  : $(df -h / | awk 'NR==2 {print $4 " free of " $2}')"
echo "Time Sync  : $(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown) (TZ=$(timedatectl show -p Timezone --value 2>/dev/null || echo unknown))"

echo "--- Wazuh Services ---"
for svc in wazuh-indexer wazuh-manager wazuh-dashboard; do
  if systemctl list-unit-files | grep -q "^${svc}\.service"; then
    echo "  ${svc}: $(systemctl is-active "${svc}" 2>/dev/null)"
  else
    echo "  ${svc}: NOT INSTALLED"
  fi
done

echo "--- Installed Wazuh Packages ---"
dpkg -l 2>/dev/null | awk '/^ii  wazuh-/ {print "  " $2 " " $3}' || true

echo "--- Listening Wazuh Ports ---"
ss -tln 2>/dev/null | grep -E ':(443|1514|1515|1516|1517|9200|9300|55000)\b' || echo "  (none detected)"

echo "=== Done (No changes made) ==="
