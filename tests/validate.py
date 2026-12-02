#!/usr/bin/env python3
"""PerimeterWatch rule validator (runs in CI and locally: python3 tests/validate.py).

Checks:
  * Wazuh rules parse, IDs are unique and inside 100100-100199, each has a PW-### description
    and at least one MITRE technique.
  * Every PCRE2 field pattern compiles.
  * Sample events in tests/samples.json fire (or do not fire) the rules they target, with
    paths written both with single and doubled backslashes, as Wazuh eventchannel can emit either.
  * Suricata SIDs in suricata/local.rules are unique and each is referenced by a Wazuh rule.
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "detections/wazuh/perimeterwatch_rules.xml"
SURICATA = ROOT / "suricata/local.rules"
SAMPLES = ROOT / "tests/samples.json"

errors: list[str] = []


def fail(msg: str) -> None:
    errors.append(msg)


# Wazuh rule files contain several top-level <group> elements, so wrap them in a root.
tree = ET.fromstring(f"<root>{RULES.read_text()}</root>")
rules = {}
pw_ids = set()
for rule in tree.iter("rule"):
    rid = rule.get("id")
    if rid in rules:
        fail(f"duplicate rule id {rid}")
    if not 100100 <= int(rid) <= 100199:
        fail(f"rule {rid} outside the 100100-100199 range")
    desc = (rule.findtext("description") or "").strip()
    m = re.match(r"PW-(\d{3}):", desc)
    if not m:
        fail(f"rule {rid} description must start with PW-###:")
    elif m.group(1) in pw_ids:
        fail(f"rule {rid} reuses detection number PW-{m.group(1)}")
    else:
        pw_ids.add(m.group(1))
    if not rule.findall("mitre/id"):
        fail(f"rule {rid} has no MITRE ATT&CK mapping")
    fields = []
    for f in rule.findall("field"):
        pattern = f.text or ""
        if f.get("type") == "pcre2":
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                fail(f"rule {rid} field {f.get('name')}: bad regex: {exc}")
                continue
        else:
            # OS_regex patterns used here are simple anchors; Python re is close enough to test them.
            compiled = re.compile(pattern)
        fields.append((f.get("name"), compiled))
    rules[rid] = fields

print(f"Wazuh rules: {len(rules)} rules, {len(pw_ids)} PW detections")


def rule_fires(fields, event: dict) -> bool:
    return all(name in event and pat.search(event[name]) for name, pat in fields)


samples = json.loads(SAMPLES.read_text())
tested = 0
for rid, cases in samples.items():
    if rid.startswith("_"):
        continue
    if rid not in rules:
        fail(f"samples reference unknown rule {rid}")
        continue
    for expect, events in (("match", cases.get("match", [])), ("nomatch", cases.get("nomatch", []))):
        for ev in events:
            for variant in (ev, {k: v.replace("\\", "\\\\") for k, v in ev.items()}):
                fired = rule_fires(rules[rid], variant)
                if fired != (expect == "match"):
                    fail(f"rule {rid}: expected {expect} but got {'match' if fired else 'nomatch'} for {variant}")
                tested += 1
print(f"Sample tests: {tested} checks across {len([k for k in samples if not k.startswith('_')])} rules")

sids = re.findall(r"\bsid:(\d+);", SURICATA.read_text())
if len(sids) != len(set(sids)):
    fail("duplicate Suricata SIDs")
sid_fields = [pat for fields in rules.values() for name, pat in fields if name == "alert.signature_id"]
for sid in sids:
    if not any(p.search(sid) for p in sid_fields):
        fail(f"Suricata SID {sid} is not mapped to any Wazuh rule")
print(f"Suricata rules: {len(sids)} SIDs, all mapped" if not errors else f"Suricata rules: {len(sids)} SIDs")

if errors:
    print("\nFAILED:")
    for e in errors:
        print("  -", e)
    sys.exit(1)
print("\nAll checks passed.")
