#!/usr/bin/env python3
import ipaddress
import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


LOG = logging.getLogger("cpcn-netwatch")
ARP_LINE = re.compile(
    r"^\s*((?:\d{1,3}\.){3}\d{1,3})\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})(?:\s+.*)?$"
)
ARM_CPU_PARTS = {
    ("0x41", "0xd03"): "ARM Cortex-A53",
    ("0x41", "0xd07"): "ARM Cortex-A57",
    ("0x41", "0xd08"): "ARM Cortex-A72",
    ("0x41", "0xd0b"): "ARM Cortex-A76",
}


def cpu_model_from_fields(fields):
    if fields.get("model name"):
        return fields["model name"]
    implementer = fields.get("cpu implementer", "").lower()
    part = fields.get("cpu part", "").lower()
    return ARM_CPU_PARTS.get(
        (implementer, part),
        f"ARM CPU part {part}" if part else "Not reported by OS",
    )


def get_pi_specs():
    model_path = "/proc/device-tree/model"
    try:
        with open(model_path, "rb") as model_file:
            model = model_file.read().rstrip(b"\0").decode("utf-8")
    except (OSError, UnicodeError):
        model = "Unknown"
    cpu_fields = {}
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as cpuinfo:
            for line in cpuinfo:
                key, separator, value = line.partition(":")
                if separator:
                    cpu_fields.setdefault(key.strip().lower(), value.strip())
    except OSError:
        pass
    cpu = cpu_fields.get("model name") or platform.processor()
    if not cpu:
        cpu = cpu_model_from_fields(cpu_fields)
    os_release = platform.freedesktop_os_release()
    return {
        "hostname": socket.gethostname(),
        "model": model,
        "cpu": cpu,
        "os": os_release.get("PRETTY_NAME", platform.system()),
        "architecture": platform.machine(),
        "kernel": platform.release(),
    }


def escape_label(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def parse_arp_scan(output):
    hosts = {}
    for line in output.splitlines():
        match = ARP_LINE.match(line)
        if not match:
            continue
        address, mac = match.groups()
        try:
            ipaddress.ip_address(address)
        except ValueError:
            continue
        hosts[address] = mac.lower()
    return hosts


def probe_url(url, timeout=4):
    request = Request(url, headers={"User-Agent": "cpcn-netwatch/1.0"})
    try:
        with urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 500
    except HTTPError as error:
        return error.code < 500
    except (TimeoutError, URLError, OSError):
        return False


def fetch_public_ip(url):
    request = Request(url, headers={"User-Agent": "cpcn-netwatch/1.0"})
    with urlopen(request, timeout=5) as response:
        address = response.read(64).decode("ascii").strip()
    return str(ipaddress.ip_address(address))


class MonitorState:
    def __init__(self):
        self.lock = threading.Lock()
        self.data = {
            "gateway_up": 0,
            "internet_up": 0,
            "public_ip": "",
            "public_ip_last_success": 0,
            "host_scan_success": 0,
            "hosts": {},
            "probe_results": {},
        }

    def render(self, config):
        with self.lock:
            state = {
                **self.data,
                "hosts": {address: dict(info) for address, info in self.data["hosts"].items()},
                "probe_results": dict(self.data["probe_results"]),
            }

        lines = [
            "# HELP network_pi_info Static Raspberry Pi hardware and operating system details.",
            "# TYPE network_pi_info gauge",
            (
                'network_pi_info{hostname="%s",model="%s",cpu="%s",os="%s",architecture="%s",kernel="%s"} 1'
                % tuple(
                    escape_label(value)
                    for value in (
                        config["pi_specs"]["hostname"],
                        config["pi_specs"]["model"],
                        config["pi_specs"]["cpu"],
                        config["pi_specs"]["os"],
                        config["pi_specs"]["architecture"],
                        config["pi_specs"]["kernel"],
                    )
                )
            ),
            "# HELP network_interface_info Network interface and configured LAN.",
            "# TYPE network_interface_info gauge",
            (
                'network_interface_info{interface="%s",cidr="%s",gateway="%s"} 1'
                % tuple(
                    escape_label(value)
                    for value in (config["interface"], config["cidr"], config["gateway"])
                )
            ),
            "# HELP network_gateway_up Whether the configured gateway responds to ping.",
            "# TYPE network_gateway_up gauge",
            f'network_gateway_up {state["gateway_up"]}',
            "# HELP network_internet_up Whether at least one configured internet probe succeeds.",
            "# TYPE network_internet_up gauge",
            f'network_internet_up {state["internet_up"]}',
            "# HELP network_internet_probe_up Whether a configured HTTP probe succeeded.",
            "# TYPE network_internet_probe_up gauge",
        ]
        for target, is_up in sorted(state["probe_results"].items()):
            lines.append(f'network_internet_probe_up{{target="{escape_label(target)}"}} {is_up}')

        lines.extend(
            [
                "# HELP network_public_ip_info Public IP address from the configured lookup service.",
                "# TYPE network_public_ip_info gauge",
            ]
        )
        if state["public_ip"]:
            lines.append(
                f'network_public_ip_info{{address="{escape_label(state["public_ip"])}"}} 1'
            )
        lines.extend(
            [
                "# HELP network_public_ip_last_success_timestamp_seconds Last successful public IP lookup.",
                "# TYPE network_public_ip_last_success_timestamp_seconds gauge",
                f'network_public_ip_last_success_timestamp_seconds {state["public_ip_last_success"]}',
                "# HELP network_host_scan_success Whether the most recent ARP scan succeeded.",
                "# TYPE network_host_scan_success gauge",
                f'network_host_scan_success {state["host_scan_success"]}',
                "# HELP network_host_active Whether a host was seen in the most recent successful ARP scan.",
                "# TYPE network_host_active gauge",
                "# HELP network_host_last_seen_timestamp_seconds Last successful ARP observation of a host.",
                "# TYPE network_host_last_seen_timestamp_seconds gauge",
            ]
        )
        for address, host in sorted(state["hosts"].items()):
            labels = f'ip="{escape_label(address)}",mac="{escape_label(host["mac"])}"'
            lines.append(f'network_host_active{{{labels}}} {host["active"]}')
            lines.append(
                f'network_host_last_seen_timestamp_seconds{{{labels}}} {host["last_seen"]}'
            )
        return "\n".join(lines) + "\n"


def run_arp_scan(interface):
    executable = shutil.which("arp-scan")
    if not executable:
        raise FileNotFoundError("arp-scan is not installed")
    result = subprocess.run(
        [
            executable,
            f"--interface={interface}",
            "--localnet",
            "--plain",
            "--retry=1",
            "--timeout=500",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return parse_arp_scan(result.stdout)


def collect(state, config):
    try:
        gateway = subprocess.run(
            ["/usr/bin/ping", "-n", "-c", "1", "-W", "2", config["gateway"]],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
            check=False,
        )
        gateway_up = int(gateway.returncode == 0)
    except (OSError, subprocess.SubprocessError) as error:
        LOG.warning("Gateway probe failed: %s", error)
        gateway_up = 0
    probes = {url: int(probe_url(url)) for url in config["probe_urls"]}

    public_ip = None
    try:
        public_ip = fetch_public_ip(config["public_ip_url"])
    except (HTTPError, URLError, OSError, UnicodeError, ValueError) as error:
        LOG.warning("Public IP lookup failed: %s", error)

    try:
        hosts = run_arp_scan(config["interface"])
    except (OSError, subprocess.SubprocessError) as error:
        LOG.warning("ARP scan failed: %s", error)
        scan_success = False
    else:
        scan_success = True

    now = int(time.time())
    with state.lock:
        state.data["gateway_up"] = gateway_up
        state.data["probe_results"] = probes
        state.data["internet_up"] = int(any(probes.values()))
        if public_ip:
            state.data["public_ip"] = public_ip
            state.data["public_ip_last_success"] = now
        state.data["host_scan_success"] = int(scan_success)
        if scan_success:
            for host in state.data["hosts"].values():
                host["active"] = 0
            for address, mac in hosts.items():
                state.data["hosts"][address] = {
                    "mac": mac,
                    "active": 1,
                    "last_seen": now,
                }


class MetricsHandler(BaseHTTPRequestHandler):
    state = None
    config = None

    def do_GET(self):
        if self.path == "/healthz":
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path != "/metrics":
            self.send_error(404)
            return
        body = self.state.render(self.config).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        LOG.debug("HTTP %s", fmt % args)


def load_config():
    interface = os.environ.get("MONITOR_INTERFACE", "eth0")
    cidr = os.environ.get("MONITOR_LAN_CIDR", "192.168.1.0/24")
    gateway = os.environ.get("MONITOR_GATEWAY", "192.168.1.1")
    ipaddress.ip_network(cidr, strict=False)
    ipaddress.ip_address(gateway)
    interval = int(os.environ.get("MONITOR_INTERVAL", "60"))
    port = int(os.environ.get("MONITOR_PORT", "9108"))
    if not 10 <= interval <= 3600:
        raise ValueError("MONITOR_INTERVAL must be between 10 and 3600 seconds")
    if not 1 <= port <= 65535:
        raise ValueError("MONITOR_PORT must be between 1 and 65535")
    probe_urls = [
        item.strip()
        for item in os.environ.get(
            "PROBE_URLS", "https://www.google.com/generate_204,https://one.one.one.one"
        ).split(",")
        if item.strip()
    ]
    if not probe_urls:
        raise ValueError("At least one PROBE_URLS entry is required")
    return {
        "interface": interface,
        "cidr": cidr,
        "gateway": gateway,
        "interval": interval,
        "bind_address": os.environ.get("MONITOR_BIND_ADDRESS", "127.0.0.1"),
        "port": port,
        "probe_urls": probe_urls,
        "public_ip_url": os.environ.get("PUBLIC_IP_URL", "https://api.ipify.org"),
        "pi_specs": get_pi_specs(),
    }


def polling_loop(state, config):
    while True:
        started = time.monotonic()
        try:
            collect(state, config)
        except Exception:
            LOG.exception("Unexpected monitor collection failure")
        time.sleep(max(1, config["interval"] - (time.monotonic() - started)))


def main():
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    config = load_config()
    state = MonitorState()
    worker = threading.Thread(target=polling_loop, args=(state, config), daemon=True)
    worker.start()
    MetricsHandler.state = state
    MetricsHandler.config = config
    server = ThreadingHTTPServer(
        (config["bind_address"], config["port"]), MetricsHandler
    )
    LOG.info(
        "Serving metrics on %s:%s; discovery is limited to %s",
        config["bind_address"],
        config["port"],
        config["interface"],
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
