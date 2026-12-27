#!/usr/bin/env python3
import json
import logging
import os
import subprocess
import tempfile
import time
from pathlib import Path


LOG = logging.getLogger("cpcn-netwatch-speedtest")
METRICS_FILE = Path(
    os.environ.get(
        "SPEEDTEST_METRICS_FILE",
        "/var/lib/prometheus/node-exporter/cpcn-netwatch-speedtest.prom",
    )
)


def write_metrics(lines):
    METRICS_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".speedtest-", dir=METRICS_FILE.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write("\n".join(lines) + "\n")
        os.chmod(temp_path, 0o644)
        os.replace(temp_path, METRICS_FILE)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    now = int(time.time())
    try:
        result = subprocess.run(
            ["/usr/bin/speedtest-cli", "--json"],
            capture_output=True,
            text=True,
            timeout=180,
            check=True,
        )
        data = json.loads(result.stdout)
        download = float(data["download"]) / 1_000_000
        upload = float(data["upload"]) / 1_000_000
        ping = float(data["ping"])
        if min(download, upload, ping) < 0:
            raise ValueError("Speedtest returned a negative measurement")
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
        write_metrics(
            [
                "# HELP speedtest_success Whether the most recent speed test succeeded.",
                "# TYPE speedtest_success gauge",
                "speedtest_success 0",
                "# HELP speedtest_last_run_timestamp_seconds Time of the most recent speed test attempt.",
                "# TYPE speedtest_last_run_timestamp_seconds gauge",
                f"speedtest_last_run_timestamp_seconds {now}",
            ]
        )
        LOG.error("Speed test failed: %s", error)
        return 1

    write_metrics(
        [
            "# HELP speedtest_success Whether the most recent speed test succeeded.",
            "# TYPE speedtest_success gauge",
            "speedtest_success 1",
            "# HELP speedtest_download_mbps Latest download rate in megabits per second.",
            "# TYPE speedtest_download_mbps gauge",
            f"speedtest_download_mbps {download:.6f}",
            "# HELP speedtest_upload_mbps Latest upload rate in megabits per second.",
            "# TYPE speedtest_upload_mbps gauge",
            f"speedtest_upload_mbps {upload:.6f}",
            "# HELP speedtest_ping_ms Latest test latency in milliseconds.",
            "# TYPE speedtest_ping_ms gauge",
            f"speedtest_ping_ms {ping:.6f}",
            "# HELP speedtest_last_run_timestamp_seconds Time of the most recent speed test attempt.",
            "# TYPE speedtest_last_run_timestamp_seconds gauge",
            f"speedtest_last_run_timestamp_seconds {now}",
        ]
    )
    LOG.info("Speed test succeeded: download %.2f Mbps, upload %.2f Mbps, ping %.2f ms", download, upload, ping)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
