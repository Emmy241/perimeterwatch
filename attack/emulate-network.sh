#!/usr/bin/env bash
# PerimeterWatch - network emulation from the Kali VM (10.10.30.10).
# Requires the pfSense "EXERCISE: attack -> LAN" rule to be ENABLED for the duration
# (docs/02-pfsense.md). Disable it again when finished.
# Usage: ./emulate-network.sh [target]   (default 10.10.10.10)
set -uo pipefail
TARGET="${1:-10.10.10.10}"
LOG="emulation-network-$(date -u +%Y%m%dT%H%M%SZ).log"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$LOG"; }

log "PW-026 SYN scan of top 1000 ports on $TARGET"
sudo nmap -sS -T4 --top-ports 1000 -Pn "$TARGET" -oN "nmap-$TARGET.txt" >/dev/null

sleep 5
log "PW-027 SMB connection attempts (null session listing)"
smbclient -L "//$TARGET" -N >/dev/null 2>&1 || true

sleep 5
log "PW-028 RDP connection flood (20 TCP connects in ~20s, no credentials sent)"
for i in $(seq 1 20); do nc -z -w1 "$TARGET" 3389 >/dev/null 2>&1; sleep 1; done

log "Done. Check Wazuh for PW-026..PW-028 (rule IDs 100140-100142) and note times in reports/validation-results.md"
