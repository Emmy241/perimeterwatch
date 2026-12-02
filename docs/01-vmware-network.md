# 1. VMware network and VM sizing

## Virtual networks

Open **Edit → Virtual Network Editor** (as administrator) and create three host-only networks.
Untick **"Connect a host virtual adapter"** and **"Use local DHCP"** on each, so pfSense is the only
gateway and the host stays outside the lab segments.

| VMnet | Type | Segment | Purpose |
|---|---|---|---|
| VMnet8 | NAT (default) | VMware-assigned | pfSense WAN, internet access |
| VMnet2 | Host-only | 10.10.10.0/24 | LAN: Windows victim |
| VMnet3 | Host-only | 10.10.20.0/24 | SECOPS: Wazuh, Velociraptor, Splunk |
| VMnet4 | Host-only | 10.10.30.0/24 | ATTACK: Kali |

## Virtual machines (16 GB host)

| VM | OS | vCPU | RAM | Disk | NICs | IP |
|---|---|---|---|---|---|---|
| pw-fw | pfSense CE 2.7.x | 1 | 1 GB | 16 GB | VMnet8, VMnet2, VMnet3, VMnet4 (in that order) | WAN DHCP · .10.1 · .20.1 · .30.1 |
| pw-secops | Ubuntu Server 24.04 | 2 | 6 GB (8 GB with Splunk) | 80 GB | VMnet3 | 10.10.20.10 |
| pw-win | Windows 10/11 Enterprise evaluation | 2 | 4 GB | 60 GB | VMnet2 | 10.10.10.10 |
| pw-kali | Kali Linux | 2 | 2 GB | 40 GB | VMnet4 | 10.10.30.10 |

## Run in stages

16 GB will not hold every VM plus Splunk plus your host OS at once. Run these combinations:

| Stage | Running VMs | Approx. RAM |
|---|---|---|
| Build and endpoint detections | pw-fw, pw-secops, pw-win | 11 GB |
| Network exercises | pw-fw, pw-secops, pw-win, pw-kali | 13 GB |
| Splunk comparison | pw-fw, pw-secops (8 GB), pw-win | 13 GB, Kali off |

## Snapshots

Take a snapshot of every VM once it is built (`clean-baseline`), and of pw-win again before each
exercise. Emulation changes the victim; reverting is faster and cleaner than tidying up.
