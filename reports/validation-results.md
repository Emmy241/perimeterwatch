# Validation results

Fill this in from real exercise runs. Nothing in this table is pre-filled: a detection only counts as
validated once it has fired in the lab and been checked here.

**Exercise date:** _YYYY-MM-DD_ · **Wazuh:** 4.9.2 · **Sysmon config:** sysmon-modular (commit _____) · **Suricata:** _version_

| ID | Detection | Fired? | Time to alert (s) | False positives / 24 h | Tuning applied |
|---|---|---|---|---|---|
| PW-001 | PowerShell launched with an encoded command | Not run | | | |
| PW-002 | PowerShell download-and-execute cradle | Not run | | | |
| PW-003 | Office application spawned a shell or script host | Not run | | | |
| PW-004 | certutil used to download or decode a file | Not run | | | |
| PW-005 | mshta executing remote or inline script | Not run | | | |
| PW-006 | rundll32 executing script or a DLL from a user-writable path | Not run | | | |
| PW-007 | regsvr32 loading a remote scriptlet (Squiblydoo) | Not run | | | |
| PW-008 | WMI provider host spawned a shell (WMI execution) | Not run | | | |
| PW-009 | PsExec service executed a process (remote service execution) | Not run | | | |
| PW-010 | Process executed from an unusual user-writable location | Not run | | | |
| PW-011 | Suspicious handle opened to LSASS memory | Not run | | | |
| PW-012 | LSASS memory dump attempted (comsvcs MiniDump or ProcDump) | Not run | | | |
| PW-013 | Registry Run key value set (autostart persistence) | Not run | | | |
| PW-014 | Scheduled task created with schtasks | Not run | | | |
| PW-015 | Windows service created or modified with sc.exe | Not run | | | |
| PW-016 | Local user account created with net user /add | Not run | | | |
| PW-017 | Account added to the local Administrators group | Not run | | | |
| PW-018 | Microsoft Defender protection disabled or exclusion added | Not run | | | |
| PW-019 | Windows event log cleared | Not run | | | |
| PW-020 | Shadow copies deleted or recovery disabled (ransomware precursor) | Not run | | | |
| PW-021 | Host or user discovery command executed | Not run | | | |
| PW-022 | Burst of 5+ discovery commands on one host within 2 minutes | Not run | | | |
| PW-023 | Living-off-the-land binary made an outbound network connection | Not run | | | |
| PW-024 | Script host or LOLBin wrote an executable to a user-writable folder | Not run | | | |
| PW-025 | Unusually long DNS label queried (possible DNS tunnelling) | Not run | | | |
| PW-026 | Suricata - TCP port scan from the attack segment | Not run | | | |
| PW-027 | Suricata - SMB connection from the attack segment to the LAN | Not run | | | |
| PW-028 | Suricata - RDP connection flood (possible brute force) | Not run | | | |
| PW-029 | Suricata - long DNS query from the LAN (possible tunnelling) | Not run | | | |
| PW-030 | Suricata - scripted HTTP client (curl/wget/python/PowerShell) leaving the LAN | Not run | | | |

## Summary

| Metric | Value |
|---|---|
| Detections fired / tested | _ / 30 |
| Median time to alert | _ s |
| False positives per day, before → after tuning | _ → _ |
| Suricata ET suppressions added | _ |
| Scenarios blocked by Defender | _ |

## Tuning log

| Date | Rule | Change | Reason |
|---|---|---|---|
