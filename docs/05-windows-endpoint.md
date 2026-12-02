# 5. Windows endpoint

1. Install Windows 10/11 Enterprise **evaluation** (free for 90 days) on `pw-win`. Give it the static IP
   `10.10.10.10/24`, with gateway and DNS `10.10.10.1`.
2. Install VMware Tools, apply Windows updates, then take a snapshot: `os-installed`.
3. Copy the repo to the VM (download the ZIP from GitHub), open an **elevated** PowerShell, and run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\endpoint\install-endpoint.ps1 -WazuhManager 10.10.20.10
```

The script installs Sysmon with Olaf Hartong's `sysmon-modular` config, turns on PowerShell script
block and module logging, installs the Wazuh agent, and adds the Sysmon and PowerShell Operational
channels to agent log collection.

4. Install the Velociraptor client MSI from docs/04.
5. Check:
   - Wazuh dashboard → **Agents**: `pw-win` is *Active*.
   - Threat Hunting: `rule.groups:sysmon` returns events within a minute.
   - Velociraptor: the client is online.
6. Snapshot: `clean-baseline`. Every exercise starts from this snapshot.

## Hardening baseline (also a VulnOps input later)

Leave Defender **on**. The detections should work against a protected host, and anything Defender
blocks still produces the telemetry. Record CIS Benchmark gaps now, with CIS-CAT Lite or a short
manual check (SMBv1 off, LAPS-style local admin, audit policy). VulnOps will fix and re-measure them.
