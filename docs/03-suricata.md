# 3. Suricata IDS/IPS on pfSense

## Install and enable

1. **System → Package Manager → Available:** install `suricata`.
2. **Services → Suricata → Global Settings:** enable the free **Emerging Threats Open** rules and set
   the update interval to 12 hours. Click **Update** on the Updates tab.
3. **Pass Lists → Add:** create `PW_HOME`. Untick the defaults, add `10.10.10.0/24`, and save.
   pfSense otherwise treats every attached segment (including ATTACK) as HOME_NET.
4. **Interfaces → Add → LAN.** Then:
   - Home Net: `PW_HOME`
   - **EVE JSON Log:** enable it, with output type **SYSLOG**, facility LOCAL1, priority NOTICE.
     Log types: **Alerts**, plus DNS and HTTP if you want hunting data (noisier).
   - Save.
5. **LAN → LAN Categories:** select the ET Open categories below. Then go to **LAN Rules → custom.rules**,
   paste in [`suricata/local.rules`](../suricata/local.rules) and save.
6. Start Suricata on LAN (the play icon on the Interfaces tab).

Suggested ET Open categories: `emerging-scan`, `emerging-exploit`, `emerging-malware`,
`emerging-trojan`, `emerging-dns`, `emerging-policy`, `emerging-attack_response`, `emerging-shellcode`.

## Moving from IDS to IPS

Run in IDS mode (alert only) for at least one full set of exercises, then tune:

1. **Alerts tab:** for any ET signature that fires on normal lab traffic (Windows Update, telemetry), use
   **Suppress** (suppression list), not delete. Record each suppression and its reason in
   `reports/validation-results.md`.
2. **Interface → Block settings:** choose **Inline IPS mode** and set the **IPS policy** to *Connectivity*.
3. **SID Mgmt:** change `emerging-malware` and `emerging-trojan` from alert to **drop**. Keep the
   PerimeterWatch custom rules as alerts. They exist for visibility, not blocking.
4. Re-run `attack/emulate-network.sh` and confirm the scan still alerts (and that drop rules block their test traffic).

Inline IPS needs a NIC that supports netmap. VMware's `vmxnet3` does. If you used `e1000`,
change the adapter type in the VM's `.vmx` file (`ethernet1.virtualDev = "vmxnet3"`).

## The custom rules

| SID | Detection | What it catches |
|---|---|---|
| 9000001 | PW-026 | 30+ SYNs from one ATTACK host in 10 s (port scan) |
| 9000002 | PW-027 | SMB session attempts from ATTACK to LAN |
| 9000003 | PW-028 | 15+ RDP connections from one source in 60 s |
| 9000004 | PW-029 | DNS labels of 40+ characters leaving the LAN |
| 9000005 | PW-030 | curl, wget and python HTTP clients leaving the LAN |
| 9000006 | PW-030 | PowerShell HTTP client leaving the LAN |

All six rules are tested offline by `tests/test_suricata.sh`. That script replays a synthetic pcap
through Suricata 7 and checks that every SID fires.

## Check delivery to Wazuh

After an exercise, search Wazuh **Threat Hunting** for `rule.groups:suricata`. You should see
built-in rule 86601 events and PerimeterWatch rules 100140–100144. If nothing arrives:

- Confirm pfSense remote logging points at `10.10.20.10:514` with source **SECOPS**.
- On the SecOps server run `sudo tcpdump -ni any udp port 514` and look for packets.
- If packets arrive but Wazuh drops them, the source IP may differ from `allowed-ips` in the manager
  config. Widen it to `10.10.20.0/24` and redeploy.
