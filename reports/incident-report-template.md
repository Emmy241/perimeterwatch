# Incident report: <short title>

| Field | Value |
|---|---|
| Report ID | PW-IR-YYYY-NNN |
| Date (UTC) | |
| Analyst | Emmanuel Ajayi |
| Severity | Low / Medium / High / Critical |
| Status | Open / Contained / Closed |
| Affected hosts | pw-win (10.10.10.10) |
| Detections | PW-___ (Wazuh rule ______) |
| ATT&CK | T____ |

## 1. Summary
Two or three sentences: what happened, how it was detected, current state.

## 2. Timeline (UTC)

| Time | Source | Event |
|---|---|---|
| | Wazuh / Sysmon EID _ | |
| | Suricata SID _ | |
| | pfSense filterlog | |
| | Velociraptor artifact | |

## 3. Investigation
- **Triage:** why this was treated as a true positive.
- **Scope:** process tree, network connections, files and registry changes, and other hosts checked.
- **Evidence:** artifact names, hashes, screenshots (store them in `reports/evidence/<report-id>/`).

## 4. Impact
What the attacker could reach or did reach. Data or credentials exposed.

## 5. Response actions

| Time | Action | By | Result |
|---|---|---|---|
| | Contain: quarantine alias on pfSense | | |
| | Eradicate: removed persistence | | |
| | Recover: reverted to baseline | | |

## 6. Detection review
- What fired, and how quickly?
- What did not fire, but should have? (gap → new rule or tuning item)
- False positives raised during the investigation.

## 7. Lessons and follow-ups

| # | Follow-up | Owner | Due |
|---|---|---|---|
