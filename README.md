# PerimeterWatch: Network & Endpoint Defence Lab

A segmented home SOC lab that defends a Windows endpoint with network controls (pfSense firewall,
Suricata IDS/IPS, WireGuard), collects telemetry (Sysmon, firewall and IDS logs) into Wazuh and
Splunk, detects ATT&CK techniques with 30 custom detections, and runs investigations from alert
to containment with Velociraptor.

![validate-detections](https://github.com/Emmy241/perimeterwatch/actions/workflows/validate.yml/badge.svg)

> **Status:** detections, configs and automation are complete and CI-tested. Lab validation results are
> recorded in [`reports/validation-results.md`](reports/validation-results.md) as exercises are run.

## Architecture

```mermaid
flowchart LR
  subgraph WAN["VMware NAT / Internet"]
    host["Analyst host<br/>WireGuard client"]
  end
  subgraph FW["pw-fw · pfSense"]
    pf["Firewall policy<br/>default deny + logging"]
    suri["Suricata IDS/IPS<br/>ET Open + 6 custom rules"]
    wg["WireGuard<br/>10.10.99.0/24"]
  end
  subgraph LAN["LAN 10.10.10.0/24"]
    win["pw-win<br/>Sysmon · Wazuh agent · Velociraptor"]
  end
  subgraph SEC["SECOPS 10.10.20.0/24"]
    wazuh["Wazuh 4.9<br/>30 PW detections"]
    velo["Velociraptor<br/>DFIR + response"]
    splunk["Splunk Free<br/>(optional)"]
  end
  subgraph ATK["ATTACK 10.10.30.0/24"]
    kali["pw-kali"]
  end
  host -- "UDP 51820" --> wg
  wg -- "443 / 8889 / 8001 only" --> SEC
  win -- "1514-1515, 8000, 9997" --> SEC
  kali -. "exercise rule, off by default" .-> win
  kali -- "always blocked" --x SEC
  pf -- "syslog: filterlog + Suricata EVE" --> wazuh
  win --- pf
  kali --- pf
```

**Design choices**
- **The monitoring plane is unreachable from the attack segment**, and attack traffic only reaches the
  LAN through an exercise rule that is disabled by default. A compromised victim cannot touch the
  SIEM beyond its agent ports.
- **Admin access goes only through WireGuard.** Consoles are not exposed on any lab segment.
- **Two independent sources per technique where possible.** Endpoint (Sysmon) and network
  (Suricata, firewall logs) evidence corroborate each other, as with DNS tunnelling (PW-025 and PW-029).

## What's in the repo

| Path | Contents |
|---|---|
| [`docs/`](docs/) | Step-by-step build: VMware networks, pfSense policy, Suricata, SecOps server, endpoint, exercises |
| [`detections/`](detections/README.md) | 30 Wazuh rules mapped to ATT&CK, plus 10 Splunk hunts |
| [`suricata/local.rules`](suricata/local.rules) | 6 custom IDS signatures (scan, SMB, RDP flood, DNS tunnelling, scripted HTTP) |
| [`secops/`](secops/) | One-command Wazuh deployment, rule deployment, Splunk compose file |
| [`endpoint/`](endpoint/) | Sysmon + PowerShell logging + Wazuh agent installer |
| [`attack/`](attack/) | Safe adversary emulation for every detection, with cleanup |
| [`reports/`](reports/) | Validation results, incident report template, completed investigations |
| [`tests/`](tests/) | Rule validator with 98 sample-event checks, and a pcap replay test for Suricata |

## Detection coverage

| Tactic | Detections |
|---|---|
| Execution | Encoded PowerShell, download cradles, Office spawning shells, WMI and PsExec execution |
| Defence evasion | LOLBins (certutil, mshta, rundll32, regsvr32), Defender tampering, log clearing |
| Credential access | LSASS handle access, LSASS memory dumps |
| Persistence / privilege | Run keys, scheduled tasks, services, new local admins |
| Discovery | Recon commands, plus a burst correlation rule |
| Command & control | LOLBin egress, scripted HTTP clients, DNS tunnelling (endpoint + network) |
| Impact | Shadow copy deletion and recovery inhibition |
| Network | Port scans, SMB from untrusted segment, RDP brute force |

Full list: [`detections/README.md`](detections/README.md).

## Quick start

1. Build the network and VMs: [docs/01](docs/01-vmware-network.md) → [02](docs/02-pfsense.md) → [03](docs/03-suricata.md)
2. SecOps server: `sudo ./secops/setup-secops.sh` ([docs/04](docs/04-secops-server.md))
3. Endpoint: `.\endpoint\install-endpoint.ps1` ([docs/05](docs/05-windows-endpoint.md))
4. Run the exercises and investigate: [docs/06](docs/06-exercises-and-investigation.md)

Runs on a 16 GB host in stages (see [docs/01](docs/01-vmware-network.md#run-in-stages)).

## Testing

```bash
python3 tests/validate.py          # rule structure, ATT&CK mapping, 98 sample-event checks
python3 tests/make_pcap.py         # builds synthetic attack traffic (needs scapy)
sudo bash tests/test_suricata.sh   # replays it through Suricata, checks all 6 SIDs fire
```

Both run in GitHub Actions on every push.

## Results

See [`reports/validation-results.md`](reports/validation-results.md) for detections fired, time to alert,
false-positive tuning, and IDS-to-IPS changes, and [`reports/`](reports/) for investigation write-ups.

## Safety

Emulation scripts are for this isolated lab only. They use benign payloads, log every action, and
include `-Cleanup`. High-impact scenarios (LSASS dump, shadow copy deletion, log clearing) need an
explicit `-IncludeHighImpact` switch. Snapshot before running them.

## License

MIT
