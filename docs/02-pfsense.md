# 2. pfSense: segmentation, firewall policy, WireGuard, log forwarding

## Install and assign interfaces

1. Get pfSense CE from Netgate (the CE installer image) and install it on `pw-fw` with defaults.
2. Assign interfaces at the console: `em0` → WAN, `em1` → LAN, `em2` → OPT1, `em3` → OPT2.
3. Set addresses (console option 2): LAN `10.10.10.1/24`, OPT1 `10.10.20.1/24`, OPT2 `10.10.30.1/24`.
4. In the web GUI (from pw-win at `https://10.10.10.1`), rename OPT1 → **SECOPS** and OPT2 → **ATTACK**
   (Interfaces → OPT1/OPT2 → Description) and tick **Enable**.
5. **Interfaces → WAN:** untick *Block private networks* (VMware NAT uses a private range, and the
   host must reach WireGuard on WAN). Leave *Block bogon networks* ticked.
6. **System → Advanced → Admin Access:** set the GUI to HTTPS only and change the admin password.
7. DHCP: either set static IPs on each VM (as in docs/01) or enable DHCP with static mappings per
   segment. DNS Resolver stays enabled; every segment uses its pfSense address as DNS.

## Aliases (Firewall → Aliases)

| Alias | Type | Value |
|---|---|---|
| `RFC1918` | Network | 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 |
| `SECOPS_SERVER` | Host | 10.10.20.10 |
| `WAZUH_AGENT_PORTS` | Port | 1514, 1515 |
| `WEB_PORTS` | Port | 80, 443 |
| `ADMIN_PORTS` | Port | 443 (Wazuh), 8889 (Velociraptor GUI), 8001 (Splunk) |

## Firewall rules (evaluated top-down, per ingress interface)

Default posture: deny everything not listed, and log the denies (tick *Log* on every block rule).

**LAN** (victim endpoints)

| # | Action | Proto | Source | Destination | Port | Why |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP | LAN net | SECOPS_SERVER | WAZUH_AGENT_PORTS | Wazuh agent → manager |
| 2 | Pass | TCP | LAN net | SECOPS_SERVER | 8000 | Velociraptor client → server |
| 3 | Pass | TCP | LAN net | SECOPS_SERVER | 9997 | Splunk forwarder (optional stage) |
| 4 | Pass | TCP/UDP | LAN net | LAN address | 53 | DNS via pfSense only |
| 5 | Block | Any | LAN net | RFC1918 | any | No lateral access to other segments |
| 6 | Pass | TCP | LAN net | any | WEB_PORTS | Internet browsing and updates |

Remove the default *LAN to any* allow rules once these are in place.

**SECOPS**

| # | Action | Proto | Source | Destination | Port | Why |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP/UDP | SECOPS net | SECOPS address | 53 | DNS |
| 2 | Block | Any | SECOPS net | RFC1918 | any | Tooling never initiates into other segments |
| 3 | Pass | TCP | SECOPS net | any | WEB_PORTS | Package and image pulls |

**ATTACK**

| # | Action | Proto | Source | Destination | Port | Why |
|---|---|---|---|---|---|---|
| 1 | Pass (**disabled**) | Any | ATTACK net | LAN net | any | `EXERCISE: attack -> LAN`. Enable only during exercises |
| 2 | Block | Any | ATTACK net | SECOPS net | any | The attacker never reaches the monitoring plane |
| 3 | Block | Any | ATTACK net | RFC1918 | any | No other internal access |
| 4 | Pass | TCP/UDP | ATTACK net | ATTACK address | 53 | DNS |
| 5 | Pass | TCP | ATTACK net | any | WEB_PORTS | Tool updates |

**WireGuard** (admin access from your host)

| # | Action | Proto | Source | Destination | Port | Why |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP | WG net | SECOPS_SERVER | ADMIN_PORTS | Analyst consoles |
| 2 | Pass | TCP | WG net | SECOPS address | 443 | pfSense GUI |

**WAN:** one pass rule, UDP 51820 → WAN address (WireGuard). Nothing else inbound.

## WireGuard remote admin

1. **System → Package Manager:** install `WireGuard`.
2. **VPN → WireGuard → Tunnels:** add `tun_wg0`, listen port 51820, generate keys; interface
   address `10.10.99.1/24`.
3. **Peers:** add your host as a peer, allowed IPs `10.10.99.2/32`.
4. **Interfaces → Assignments:** assign `tun_wg0`, enable it, name it **WG**, no IP config (it uses the tunnel address).
5. On your host, install the WireGuard client. Use the tunnel address `10.10.99.2/32`, peer endpoint
   `<pfSense WAN IP>:51820`, and AllowedIPs `10.10.20.0/24`. Only the SecOps segment is routed through the tunnel.

From the host you can then open `https://10.10.20.10` (Wazuh) and `https://10.10.20.10:8889`
(Velociraptor). The ADMIN_PORTS rule is the only path to them.

## Send logs to Wazuh

**Status → System Logs → Settings → Remote Logging Options**

- Enable remote logging. Source address: **SECOPS**. IP protocol: IPv4.
- Remote log server: `10.10.20.10:514`.
- Remote syslog contents: **Firewall Events** and **System Events** (Suricata EVE also arrives via
  syslog once configured in docs/03).

Firewall block logs give you a second network source next to Suricata. Use them in investigations:
did pfSense block the outbound call the endpoint tried to make?

## Screenshots to capture for the README

- Firewall rule tables for LAN, ATTACK and WG.
- Firewall log showing ATTACK → SECOPS blocked during an exercise.
- WireGuard status with the handshake up.
