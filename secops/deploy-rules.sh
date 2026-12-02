#!/usr/bin/env bash
# Copy PerimeterWatch rules into the running Wazuh manager, test the config, and restart.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONTAINER="$(docker ps --filter name=wazuh.manager --format '{{.Names}}' | head -n1)"
[[ -n "$CONTAINER" ]] || { echo "Wazuh manager container not running."; exit 1; }

docker cp "$REPO_ROOT/detections/wazuh/perimeterwatch_rules.xml" \
  "$CONTAINER:/var/ossec/etc/rules/perimeterwatch_rules.xml"
docker exec "$CONTAINER" chown wazuh:wazuh /var/ossec/etc/rules/perimeterwatch_rules.xml

# wazuh-analysisd -t validates the whole ruleset without restarting
docker exec "$CONTAINER" /var/ossec/bin/wazuh-analysisd -t
docker exec "$CONTAINER" /var/ossec/bin/wazuh-control restart
echo "PerimeterWatch rules loaded into $CONTAINER."
echo "Test a sample with: docker exec -it $CONTAINER /var/ossec/bin/wazuh-logtest"
