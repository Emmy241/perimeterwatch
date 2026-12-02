#!/usr/bin/env python3
"""Generate tests/pcap/perimeterwatch.pcap: synthetic traffic that should trigger every
PerimeterWatch Suricata rule. Used by tests/test_suricata.sh."""
from pathlib import Path
from scapy.all import IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap

ATTACK, VICTIM, EXT = "10.10.30.10", "10.10.10.10", "93.184.215.14"
pkts, t = [], 1_700_000_000.0

def add(p):
    global t
    t += 0.05
    p.time = t
    pkts.append(p)

def syn(src, dst, sport, dport):
    add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=1000))

def http_get(sport, ua):
    c, s = 5000, 9000
    add(IP(src=VICTIM, dst=EXT) / TCP(sport=sport, dport=80, flags="S", seq=c))
    add(IP(src=EXT, dst=VICTIM) / TCP(sport=80, dport=sport, flags="SA", seq=s, ack=c + 1))
    add(IP(src=VICTIM, dst=EXT) / TCP(sport=sport, dport=80, flags="A", seq=c + 1, ack=s + 1))
    req = f"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {ua}\r\nAccept: */*\r\n\r\n".encode()
    add(IP(src=VICTIM, dst=EXT) / TCP(sport=sport, dport=80, flags="PA", seq=c + 1, ack=s + 1) / Raw(req))
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    add(IP(src=EXT, dst=VICTIM) / TCP(sport=80, dport=sport, flags="PA", seq=s + 1, ack=c + 1 + len(req)) / Raw(resp))

for port in range(1, 41):                       # 9000001 port scan
    syn(ATTACK, VICTIM, 40000 + port, port)
syn(ATTACK, VICTIM, 41000, 445)                 # 9000002 SMB
for i in range(20):                             # 9000003 RDP flood
    syn(ATTACK, VICTIM, 42000 + i, 3389)
long_label = "qwertyuiopasdfghjklzxcvbnm0123456789abcdefghij"
add(IP(src=VICTIM, dst="10.10.10.1") / UDP(sport=53000, dport=53) /
    DNS(id=1, rd=1, qd=DNSQR(qname=f"{long_label}.example.com")))   # 9000004
http_get(50001, "curl/8.4.0")                                       # 9000005
http_get(50002, "Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0.19045; en-US) WindowsPowerShell/5.1.19041.4648")  # 9000006

out = Path(__file__).parent / "pcap" / "perimeterwatch.pcap"
out.parent.mkdir(exist_ok=True)
wrpcap(str(out), pkts)
print(f"wrote {len(pkts)} packets to {out}")
