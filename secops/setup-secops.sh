#!/usr/bin/env bash
# PerimeterWatch - SecOps server bootstrap (Ubuntu Server 22.04/24.04, 10.10.20.10)
# Installs Docker, deploys Wazuh single-node, enables syslog intake from pfSense,
# and loads the PerimeterWatch detection rules.
#
# Usage: sudo ./setup-secops.sh
set -euo pipefail

WAZUH_VERSION="v4.9.2"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WAZUH_DIR="/opt/wazuh-docker"
PFSENSE_IP="10.10.20.1"   # pfSense address on the SECOPS segment (syslog source)

[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)."; exit 1; }

echo "[1/5] Installing Docker"
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker

echo "[2/5] Kernel setting required by the Wazuh indexer"
sysctl -w vm.max_map_count=262144
grep -q '^vm.max_map_count' /etc/sysctl.conf || echo 'vm.max_map_count=262144' >> /etc/sysctl.conf

echo "[3/5] Fetching Wazuh docker ${WAZUH_VERSION}"
if [[ ! -d "$WAZUH_DIR" ]]; then
  git clone --depth 1 -b "$WAZUH_VERSION" https://github.com/wazuh/wazuh-docker.git "$WAZUH_DIR"
fi
cd "$WAZUH_DIR/single-node"

MANAGER_CONF="config/wazuh_cluster/wazuh_manager.conf"
if ! grep -q 'PerimeterWatch syslog' "$MANAGER_CONF"; then
  echo "[3b] Adding pfSense syslog listener to manager config"
  # Insert a <remote> syslog block before the first closing </ossec_config>
  python3 - "$MANAGER_CONF" "$PFSENSE_IP" <<'PY'
import sys
path, src = sys.argv[1], sys.argv[2]
block = f"""
  <!-- PerimeterWatch syslog: pfSense filterlog + Suricata EVE JSON -->
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>{src}</allowed-ips>
  </remote>
"""
s = open(path).read()
i = s.index("</ossec_config>")
open(path, "w").write(s[:i] + block + s[i:])
PY
fi

echo "[4/5] Generating indexer certificates and starting the stack"
[[ -f config/wazuh_indexer_ssl_certs/root-ca.pem ]] || docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d

echo "Waiting for the Wazuh manager to come up..."
for _ in $(seq 1 60); do
  docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-control status >/dev/null 2>&1 && break
  sleep 5
done

echo "[5/5] Deploying PerimeterWatch detection rules"
"$REPO_ROOT/secops/deploy-rules.sh"

cat <<EOF

Done.
  Wazuh dashboard:  https://10.10.20.10  (default admin / SecretPassword - CHANGE IT NOW,
                    see docs/04-secops-server.md "Harden the defaults")
  Agent enrolment:  10.10.20.10:1514-1515/tcp
  Syslog intake:    10.10.20.10:514/udp (from ${PFSENSE_IP} only)
EOF
