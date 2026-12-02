#!/usr/bin/env bash
# Replays tests/pcap/perimeterwatch.pcap through Suricata with local.rules and checks
# that every PerimeterWatch SID fires. Requires suricata (7.x) and jq.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$(mktemp -d)"
CONF="${SURICATA_CONF:-/etc/suricata/suricata.yaml}"
suricata -c "$CONF" -S "$ROOT/suricata/local.rules" -r "$ROOT/tests/pcap/perimeterwatch.pcap" -l "$OUT" -k none \
  --set vars.address-groups.HOME_NET="[10.10.10.0/24]" >/dev/null 2>&1
fired=$(jq -r 'select(.event_type=="alert") | .alert.signature_id' "$OUT/eve.json" | sort -u)
missing=0
for sid in $(grep -oE 'sid:[0-9]+' "$ROOT/suricata/local.rules" | cut -d: -f2); do
  if grep -qx "$sid" <<<"$fired"; then echo "  fired   $sid"; else echo "  MISSING $sid"; missing=1; fi
done
rm -rf "$OUT"
[[ $missing -eq 0 ]] && echo "All Suricata rules fired." || { echo "Some rules did not fire."; exit 1; }
