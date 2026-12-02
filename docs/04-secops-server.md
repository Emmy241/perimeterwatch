# 4. SecOps server: Wazuh, Velociraptor, Splunk (optional)

## Base install

Install Ubuntu Server 24.04 on `pw-secops` with a static IP `10.10.20.10/24`, gateway and DNS
`10.10.20.1`, and OpenSSH enabled. Then:

```bash
git clone https://github.com/Emmy241/perimeterwatch.git
cd perimeterwatch
sudo ./secops/setup-secops.sh
```

The script:

- installs Docker and deploys Wazuh 4.9.2 single-node (manager, indexer, dashboard);
- adds a syslog listener for pfSense (UDP 514, accepting only `10.10.20.1`);
- loads `detections/wazuh/perimeterwatch_rules.xml` and runs `wazuh-analysisd -t` before restarting.

After editing a rule later, run `sudo ./secops/deploy-rules.sh` to push it again.

## Harden the defaults

The Wazuh docker images ship with known default passwords. Change them before you do anything else.

1. Follow Wazuh's *Change the password of Wazuh users* guide for the docker single-node deployment.
   It covers the `admin` indexer user and the `kibanaserver` user. Store the new values in a
   password manager, not in this repo.
2. Restrict the dashboard to the WireGuard path: pfSense already only allows ADMIN_PORTS from WG net.
   You can also add `ufw allow from 10.10.99.0/24 to any port 443` on the server.
3. Enable unattended security updates: `sudo apt install unattended-upgrades`.

## Testing a rule without an endpoint

```bash
docker exec -it $(docker ps -qf name=wazuh.manager) /var/ossec/bin/wazuh-logtest
```

Paste a Sysmon event (JSON) exported from Event Viewer, and logtest shows which rule fires.
Save the working samples into `tests/samples.json` so CI keeps checking them.

## Velociraptor (endpoint forensics and response)

```bash
# On pw-secops. Get the latest Linux binary from github.com/Velocidex/velociraptor/releases
chmod +x velociraptor-*-linux-amd64 && sudo mv velociraptor-*-linux-amd64 /usr/local/bin/velociraptor

velociraptor config generate -i
#   deployment: Self signed SSL
#   public DNS/IP for the frontend: 10.10.20.10, port 8000
#   GUI port 8889; when asked, bind the GUI to 0.0.0.0 (it is only reachable over WireGuard)
#   create an admin user

# Install as a service
velociraptor --config server.config.yaml debian server --binary /usr/local/bin/velociraptor
sudo dpkg -i velociraptor_server_*.deb

# Build the Windows client installer
velociraptor --config server.config.yaml config client > client.config.yaml
# Download velociraptor-<version>-windows-amd64.msi from the same release page, then:
velociraptor config repack --msi velociraptor-<version>-windows-amd64.msi client.config.yaml pw-velociraptor-client.msi
```

Copy `pw-velociraptor-client.msi` to `pw-win` and install it. The endpoint then appears under
**Search clients** in the GUI (`https://10.10.20.10:8889` over WireGuard).

## Splunk Free (optional comparison stage)

Splunk runs next to Wazuh so you can compare each Wazuh rule with its SPL equivalent.

```bash
cd secops/splunk
cp .env.example .env && nano .env      # set SPLUNK_PASSWORD
docker compose up -d                   # UI: http://10.10.20.10:8001 (over WireGuard)
```

In Splunk: create the index `windows` and enable receiving on 9997 (**Settings → Forwarding and receiving**).
On `pw-win`, install the Splunk Universal Forwarder pointing at `10.10.20.10:9997`, and add the
*Splunk Add-on for Microsoft Windows* with the Sysmon channel enabled. The hunts are in
[`detections/splunk/hunts.spl`](../detections/splunk/hunts.spl).

Upload `detections/splunk/run_key_baseline.csv` as a lookup **after** recording the Run keys on a
clean pw-win snapshot. Hunt H-05 then shows only new keys.
