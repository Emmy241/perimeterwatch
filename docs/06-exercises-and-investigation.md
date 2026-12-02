# 6. Running exercises and investigating alerts

## Exercise loop

1. Revert `pw-win` to `clean-baseline`. Start `pw-fw`, `pw-secops` and `pw-win` (plus `pw-kali` for network scenarios).
2. **Endpoint scenarios** (on pw-win, elevated):
   ```powershell
   .\attack\emulate-endpoint.ps1 -List
   .\attack\emulate-endpoint.ps1 -All
   .\attack\emulate-endpoint.ps1 -Scenario PW-012,PW-019,PW-020 -IncludeHighImpact   # snapshot first
   ```
   Each run writes UTC timestamps to `C:\PerimeterWatch\emulation-log.csv`.
3. **Network scenarios:** enable the pfSense rule `EXERCISE: attack -> LAN`, then on pw-kali run
   `./attack/emulate-network.sh 10.10.10.10`. Disable the rule afterwards.
4. In Wazuh Threat Hunting, filter `rule.groups:perimeterwatch` for the exercise window.
5. For each detection, fill in its row in [`reports/validation-results.md`](../reports/validation-results.md):
   fired (yes/no), time to alert, false positives seen, and any tuning.
6. Pick at least one alert per exercise and work it through the investigation below. Write it up with
   [`reports/incident-report-template.md`](../reports/incident-report-template.md).
7. `.\attack\emulate-endpoint.ps1 -Cleanup`, or revert the snapshot.

PW-003 needs Microsoft Office on pw-win. Without Office, cover it with
Atomic Red Team `Invoke-AtomicTest T1566.001 -ShowDetailsBrief`, or mark it *not tested* with the reason.

## Investigation workflow (alert → report)

**1. Triage (under 5 minutes).** Open the alert in Wazuh and note the rule, agent, user, time,
process and parent. Ask three questions: is it expected admin activity? Is it one of the emulation
timestamps? Has it happened before on this host?

**2. Scope with Sysmon.** Pivot on `win.eventdata.processGuid` to rebuild the process tree, then on the
same host and time window across event IDs 1 (process), 3 (network), 11 (file), 13 (registry) and
22 (DNS). Check pfSense firewall and Suricata events for the host's IP in the same window.

**3. Collect with Velociraptor** (Hunt or Collect on the client):

| Question | Artifact |
|---|---|
| What is running now, and from where? | `Windows.System.Pslist` |
| Who is it talking to? | `Windows.Network.NetstatEnriched` |
| What persists? | `Windows.Sysinternals.Autoruns` |
| What ran recently? | `Windows.Forensics.Prefetch`, `Windows.Timeline.Prefetch` |
| What did PowerShell do? | `Windows.EventLogs.PowershellScriptblock` |
| Is the file known-bad? | `Generic.Detection.Yara.Glob` with your rule, or hash lookup |

**4. Contain.** Choose the lightest action that stops the harm:
- Network: add the host to a pfSense `QUARANTINE` alias, with a block rule at the top of LAN that
  still allows Wazuh and Velociraptor ports, so you keep visibility.
- Endpoint: the Velociraptor `Windows.Remediation.Quarantine` artifact does the same from the host side.
- Account: disable the user or reset the credential if credential access is suspected (PW-011/PW-012).

**5. Eradicate and recover.** Remove the persistence found in step 3, then revert or rebuild. In a
real environment, reset any credentials the host held.

**6. Report.** Write a timeline in UTC, the ATT&CK techniques, evidence (rule IDs, artifact output,
screenshots), impact, actions taken, and detection gaps found. Turn each gap into a new rule or tuning item.
