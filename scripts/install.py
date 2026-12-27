#!/usr/bin/env python3
import ipaddress
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
ETC = Path("/etc/cpcn-netwatch")
OPT = Path("/opt/cpcn-netwatch")
MONITOR_ENV = ETC / "monitor.env"
GRAFANA_ENV = ETC / "grafana.env"


def read_env(path):
    values = {}
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"{path}:{line_number}: expected NAME=value")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError(f"{path}:{line_number}: invalid environment variable name")
        if value.startswith(("'", '"')):
            quote = value[0]
            if len(value) < 2 or value[-1] != quote:
                raise ValueError(f"{path}:{line_number}: unmatched quote")
            value = value[1:-1]
        if "\n" in value or "\r" in value:
            raise ValueError(f"{path}:{line_number}: newlines are not supported")
        values[key] = value
    return values


def write_env_file(path, values, mode=0o640):
    content = "".join(f"{key}={value}\n" for key, value in values.items())
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


def run(*args):
    print("+", " ".join(str(arg) for arg in args), flush=True)
    subprocess.run(args, check=True)


def require_root():
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo: sudo -A python3 scripts/install.py")


def install_grafana_repository():
    key_path = Path("/etc/apt/keyrings/grafana.asc")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    with urlopen("https://apt.grafana.com/gpg.key", timeout=20) as response:
        key_path.write_bytes(response.read())
    os.chmod(key_path, 0o644)
    source = Path("/etc/apt/sources.list.d/grafana.list")
    source.write_text(
        "deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main\n",
        encoding="utf-8",
    )


def ensure_service_user():
    if subprocess.run(["id", "-u", "cpcn-netwatch"], capture_output=True).returncode != 0:
        run("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "cpcn-netwatch")
    run("usermod", "-a", "-G", "prometheus", "cpcn-netwatch")


def validate_config(values):
    required = (
        "MONITOR_INTERFACE",
        "MONITOR_LAN_CIDR",
        "MONITOR_GATEWAY",
        "MONITOR_BIND_ADDRESS",
        "MONITOR_PORT",
        "MONITOR_INTERVAL",
        "PROBE_URLS",
        "PUBLIC_IP_URL",
        "GRAFANA_HTTP_ADDR",
    )
    missing = [key for key in required if not values.get(key)]
    if missing:
        raise ValueError("Missing .env settings: " + ", ".join(missing))
    ipaddress.ip_network(values["MONITOR_LAN_CIDR"], strict=False)
    ipaddress.ip_address(values["MONITOR_GATEWAY"])
    ipaddress.ip_address(values["MONITOR_BIND_ADDRESS"])
    grafana_address = ipaddress.ip_address(values["GRAFANA_HTTP_ADDR"])
    port = int(values["MONITOR_PORT"])
    interval = int(values["MONITOR_INTERVAL"])
    if not 1 <= port <= 65535:
        raise ValueError("MONITOR_PORT must be between 1 and 65535")
    if not 10 <= interval <= 3600:
        raise ValueError("MONITOR_INTERVAL must be between 10 and 3600 seconds")
    if not grafana_address.is_loopback and not values.get("GF_SECURITY_ADMIN_PASSWORD"):
        raise ValueError(
            "Set a private GF_SECURITY_ADMIN_PASSWORD in .env before exposing Grafana beyond localhost"
        )
    password = values.get("GF_SECURITY_ADMIN_PASSWORD", "")
    if password and not re.fullmatch(r"[A-Za-z0-9._!@%+=-]{16,128}", password):
        raise ValueError(
            "GF_SECURITY_ADMIN_PASSWORD must be 16-128 characters using letters, numbers, . _ ! @ % + = or -"
        )


def copy_configuration():
    (Path("/etc/prometheus")).mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "config/prometheus.yml", "/etc/prometheus/prometheus.yml")
    shutil.copy2(ROOT / "config/prometheus-alerts.yml", "/etc/prometheus/cpcn-netwatch-alerts.yml")

    source_root = ROOT / "config/grafana"
    shutil.copytree(
        source_root / "provisioning",
        "/etc/grafana/provisioning",
        dirs_exist_ok=True,
    )
    dashboard_dir = Path("/etc/grafana/dashboards/cpcn-netwatch")
    dashboard_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_root / "dashboards/network.json", dashboard_dir / "network.json")

    shutil.copytree(ROOT / "monitor", OPT / "monitor", dirs_exist_ok=True)
    shutil.copytree(ROOT / "scripts", OPT / "scripts", dirs_exist_ok=True)
    shutil.copytree(ROOT / "systemd", "/etc/systemd/system", dirs_exist_ok=True)
    shutil.chown(OPT, user="root", group="root")
    for directory, subdirs, files in os.walk(OPT):
        os.chmod(directory, 0o755)
        for filename in files:
            os.chmod(Path(directory) / filename, 0o644)


def configure_systemd(values):
    prometheus_override = Path(
        "/etc/systemd/system/prometheus.service.d/cpcn-netwatch.conf"
    )
    prometheus_override.parent.mkdir(parents=True, exist_ok=True)
    prometheus_override.write_text(
        "[Service]\n"
        "ExecStart=\n"
        "ExecStart=/usr/bin/prometheus "
        "--config.file=/etc/prometheus/prometheus.yml "
        "--storage.tsdb.path=/var/lib/prometheus/metrics2 "
        "--storage.tsdb.retention.time=45d "
        "--web.listen-address=127.0.0.1:9090\n",
        encoding="utf-8",
    )

    node_override = Path(
        "/etc/systemd/system/prometheus-node-exporter.service.d/cpcn-netwatch.conf"
    )
    node_override.parent.mkdir(parents=True, exist_ok=True)
    node_override.write_text(
        "[Service]\n"
        "ExecStart=\n"
        "ExecStart=/usr/bin/prometheus-node-exporter "
        "--web.listen-address=127.0.0.1:9100 "
        "--collector.textfile.directory=/var/lib/prometheus/node-exporter\n",
        encoding="utf-8",
    )

    grafana_override = Path(
        "/etc/systemd/system/grafana-server.service.d/cpcn-netwatch.conf"
    )
    grafana_override.parent.mkdir(parents=True, exist_ok=True)
    grafana_override.write_text(
        "[Service]\n"
        f"Environment=GF_SERVER_HTTP_ADDR={values['GRAFANA_HTTP_ADDR']}\n"
        "EnvironmentFile=-/etc/cpcn-netwatch/grafana.env\n",
        encoding="utf-8",
    )
    run("systemctl", "daemon-reload")


def main():
    check_only = "--check" in sys.argv[1:]
    if any(argument != "--check" for argument in sys.argv[1:]):
        raise SystemExit("Usage: python3 scripts/install.py [--check]")
    if check_only:
        env_path = ROOT / ".env"
        if not env_path.exists():
            raise SystemExit("Create .env from .env.example and set the Pi-specific network values first.")
        values = read_env(env_path)
        validate_config(values)
        print("Configuration is valid.")
        return
    require_root()
    if platform.system() != "Linux" or platform.machine() not in ("aarch64", "arm64"):
        raise SystemExit("This installer supports 64-bit ARM Linux Raspberry Pi OS / Debian.")
    if not Path("/etc/os-release").exists():
        raise SystemExit("Cannot identify this operating system.")
    os_release = read_env(Path("/etc/os-release"))
    if os_release.get("ID") not in ("debian", "raspbian"):
        raise SystemExit("This installer currently supports Debian and Raspberry Pi OS.")

    env_path = ROOT / ".env"
    if not env_path.exists():
        raise SystemExit("Create .env from .env.example and set the Pi-specific network values first.")
    values = read_env(env_path)
    validate_config(values)

    monitor_values = {
        key: value
        for key, value in values.items()
        if key.startswith("MONITOR_") or key in ("PROBE_URLS", "PUBLIC_IP_URL")
    }
    grafana_values = {}
    if values.get("GF_SECURITY_ADMIN_PASSWORD"):
        grafana_values["GF_SECURITY_ADMIN_PASSWORD"] = values["GF_SECURITY_ADMIN_PASSWORD"]
    ETC.mkdir(mode=0o750, parents=True, exist_ok=True)
    write_env_file(MONITOR_ENV, monitor_values)
    write_env_file(GRAFANA_ENV, grafana_values, mode=0o600)

    # Apply loopback defaults and the chosen Grafana binding before package
    # installation can start any of the services.
    configure_systemd(values)

    install_grafana_repository()
    run("apt-get", "update")
    run(
        "apt-get",
        "install",
        "-y",
        "arp-scan",
        "grafana",
        "prometheus",
        "prometheus-node-exporter",
        "speedtest-cli",
    )
    ensure_service_user()
    copy_configuration()
    configure_systemd(values)

    textfile = Path("/var/lib/prometheus/node-exporter")
    textfile.mkdir(parents=True, exist_ok=True)
    os.chown(textfile, -1, __import__("grp").getgrnam("prometheus").gr_gid)
    os.chmod(textfile, 0o2775)
    run("systemctl", "enable", "--now", "prometheus", "prometheus-node-exporter")
    run("systemctl", "enable", "grafana-server")
    run("systemctl", "restart", "grafana-server")
    run("systemctl", "enable", "--now", "cpcn-netwatch.service")
    run("systemctl", "enable", "--now", "cpcn-netwatch-speedtest.timer")
    print()
    grafana_address = values["GRAFANA_HTTP_ADDR"]
    print("Native services installed.")
    if ipaddress.ip_address(grafana_address).is_loopback:
        print("Open http://127.0.0.1:3000 on the Pi, or use an SSH tunnel from another computer.")
        if not values.get("GF_SECURITY_ADMIN_PASSWORD"):
            print("On first Grafana login, change the initial admin password.")
    else:
        print(f"Grafana is listening at http://{grafana_address}:3000.")
        print("Keep this service restricted to your trusted LAN; do not expose it publicly.")
    print("The initial speed test runs shortly after boot; subsequent runs are 30 minutes apart.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Installation failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
