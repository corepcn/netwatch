# CPCN Netwatch

A native-service network monitor for 64-bit Raspberry Pi OS / Debian. It installs Prometheus, Grafana, the Prometheus node exporter, ARP host discovery, and a scheduled speed test without containers.
This suite performs READ ONLY operations. It will not attempt to modify your network or PCs.

## What it monitors

- Current LAN interface, subnet, and gateway, as configured per Pi.
- Hosts responding to an ARP scan of the directly connected LAN.
- Gateway reachability and independent HTTPS probes for Internet availability.
- Public IP through a configurable HTTPS lookup endpoint.
- Pi model, hostname, operating system, architecture, and kernel version.
- Pi CPU, memory, root disk usage, uptime, interface traffic, and monitoring-service health from node exporter.
- Download, upload, and latency measurements every 30 minutes.
- Prometheus time series and outage history (45-day retention).

ARP discovery only covers the directly connected broadcast domain. Some sleeping, isolated, or wireless-client-isolated devices may not respond. Internet reachability is considered available if at least one configured HTTPS probe succeeds. Alerts are recorded as Prometheus rules; notification delivery requires a separately configured Alertmanager.

## Prepare a Pi

1. Clone this repository to the Pi.
2. Copy `.env.example` to `.env`.
3. Set `MONITOR_INTERFACE`, `MONITOR_LAN_CIDR`, and `MONITOR_GATEWAY` for that Pi. `ip -brief address` and `ip route` show these values.
4. By default, Grafana and the exporter bind to loopback. To make Grafana reachable over the LAN, change `GRAFANA_HTTP_ADDR` to the Pi's LAN address or `0.0.0.0` and set a unique `GF_SECURITY_ADMIN_PASSWORD` in `.env`. Keep `.env` private; it is ignored by Git.
5. Install:

   ```sh
   python3 scripts/install.py --check
   sudo -A python3 scripts/install.py
   ```

Re-run the installer after changing `.env`; it restarts Grafana to apply the updated settings. The installer supports 64-bit Debian/Raspberry Pi OS, installs native packages, configures systemd services and timers, and provisions Prometheus and the Grafana dashboard. It adds Grafana's official signed apt repository. It does not change firewall rules.

## Access Grafana

With the default loopback binding, open `http://127.0.0.1:3000` on the Pi, or create an SSH tunnel from another computer:

```sh
ssh -L 3000:127.0.0.1:3000 <user>@cpcn-netwatch01
```

The initial Grafana login is `admin` / `admin`; Grafana asks you to change the password. If enabling LAN access, set `GF_SECURITY_ADMIN_PASSWORD` before installation and restrict access to your trusted LAN. Do not expose Grafana directly to the public Internet.

The dashboard is provisioned in the **Network** folder. Prometheus stores metrics for 45 days. Speed tests are initiated shortly after boot and then every 30 minutes; they use an external test server and consume bandwidth.

## Service checks

```sh
systemctl status cpcn-netwatch prometheus prometheus-node-exporter grafana-server
systemctl list-timers cpcn-netwatch-speedtest.timer
journalctl -u cpcn-netwatch -u cpcn-netwatch-speedtest --since today
```

The collector exposes its metrics locally at `http://127.0.0.1:9108/metrics`.

## Repository safety

Keep machine-specific settings and credentials in `.env`; commit only `.env.example`. The checked-in defaults use loopback for Grafana and the exporter, and the installer refuses non-loopback Grafana binding unless an admin password is configured.
