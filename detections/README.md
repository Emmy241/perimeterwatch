# Detection catalog

30 detections: 25 endpoint (Sysmon) and 5 network (Suricata on pfSense). Every rule is mapped to
MITRE ATT&CK and has an emulation that triggers it. Rule logic is checked in CI against sample
events (`tests/validate.py`), and the Suricata rules against a replayed pcap (`tests/test_suricata.sh`).

| ID | Wazuh rule | Detection | ATT&CK | Source | Level | Triggered by |
|---|---|---|---|---|---|---|
| PW-001 | 100100 | PowerShell launched with an encoded command | T1059.001, T1027 | Sysmon | 10 | PW-001 |
| PW-002 | 100101 | PowerShell download-and-execute cradle | T1059.001, T1105 | Sysmon | 10 | PW-002 |
| PW-003 | 100102 | Office application spawned a shell or script host | T1566.001, T1204.002 | Sysmon | 12 | Manual (needs Office) |
| PW-004 | 100103 | certutil used to download or decode a file | T1105, T1140 | Sysmon | 10 | PW-004 |
| PW-005 | 100104 | mshta executing remote or inline script | T1218.005 | Sysmon | 10 | PW-005 |
| PW-006 | 100105 | rundll32 executing script or a DLL from a user-writable path | T1218.011 | Sysmon | 10 | PW-006 |
| PW-007 | 100106 | regsvr32 loading a remote scriptlet (Squiblydoo) | T1218.010 | Sysmon | 12 | PW-007 |
| PW-008 | 100107 | WMI provider host spawned a shell (WMI execution) | T1047 | Sysmon | 10 | PW-008 |
| PW-009 | 100108 | PsExec service executed a process (remote service execution) | T1569.002, T1021.002 | Sysmon | 10 | PW-009 |
| PW-010 | 100109 | Process executed from an unusual user-writable location | T1036.005 | Sysmon | 8 | PW-010 |
| PW-011 | 100110 | Suspicious handle opened to LSASS memory | T1003.001 | Sysmon | 14 | PW-012 (high-impact) |
| PW-012 | 100111 | LSASS memory dump attempted (comsvcs MiniDump or ProcDump) | T1003.001 | Sysmon | 14 | PW-012 (high-impact) |
| PW-013 | 100112 | Registry Run key value set (autostart persistence) | T1547.001 | Sysmon | 10 | PW-013 |
| PW-014 | 100113 | Scheduled task created with schtasks | T1053.005 | Sysmon | 8 | PW-014 |
| PW-015 | 100114 | Windows service created or modified with sc.exe | T1543.003 | Sysmon | 8 | PW-015 |
| PW-016 | 100115 | Local user account created with net user /add | T1136.001 | Sysmon | 10 | PW-016 |
| PW-017 | 100116 | Account added to the local Administrators group | T1098 | Sysmon | 12 | PW-016 |
| PW-018 | 100117 | Microsoft Defender protection disabled or exclusion added | T1562.001 | Sysmon | 12 | PW-018 |
| PW-019 | 100118 | Windows event log cleared | T1070.001 | Sysmon | 12 | PW-019 (high-impact) |
| PW-020 | 100119 | Shadow copies deleted or recovery disabled (ransomware precursor) | T1490 | Sysmon | 14 | PW-020 (high-impact) |
| PW-021 | 100120 | Host or user discovery command executed | T1033, T1082, T1016 | Sysmon | 3 | PW-021 |
| PW-022 | 100121 | Burst of 5+ discovery commands on one host within 2 minutes | T1082 | Sysmon | 10 | PW-021 |
| PW-023 | 100122 | Living-off-the-land binary made an outbound network connection | T1218, T1105 | Sysmon | 10 | PW-004 |
| PW-024 | 100123 | Script host or LOLBin wrote an executable to a user-writable folder | T1105 | Sysmon | 8 | PW-004 |
| PW-025 | 100124 | Unusually long DNS label queried (possible DNS tunnelling) | T1071.004, T1048 | Sysmon | 8 | PW-025 |
| PW-026 | 100140 | Suricata - TCP port scan from the attack segment | T1046 | Suricata via pfSense | 8 | emulate-network.sh |
| PW-027 | 100141 | Suricata - SMB connection from the attack segment to the LAN | T1021.002 | Suricata via pfSense | 10 | emulate-network.sh |
| PW-028 | 100142 | Suricata - RDP connection flood (possible brute force) | T1110.001 | Suricata via pfSense | 10 | emulate-network.sh |
| PW-029 | 100143 | Suricata - long DNS query from the LAN (possible tunnelling) | T1071.004 | Suricata via pfSense | 8 | PW-025 |
| PW-030 | 100144 | Suricata - scripted HTTP client (curl/wget/python/PowerShell) leaving the LAN | T1071.001, T1105 | Suricata via pfSense | 7 | PW-030 |

Hunting queries for the same behaviour in Splunk are in [`splunk/hunts.spl`](splunk/hunts.spl).
