import unittest

from monitor.collector import (
    MonitorState,
    cpu_model_from_fields,
    escape_label,
    parse_arp_scan,
)


class ParseArpScanTests(unittest.TestCase):
    def test_extracts_valid_hosts_and_normalizes_macs(self):
        result = parse_arp_scan(
            "Interface: eth0\n"
            "10.10.1.1 aa:BB:cc:DD:ee:FF router\n"
            "10.10.1.44 00:11:22:33:44:55 device\n"
            "2 packets received\n"
        )
        self.assertEqual(
            result,
            {
                "10.10.1.1": "aa:bb:cc:dd:ee:ff",
                "10.10.1.44": "00:11:22:33:44:55",
            },
        )

    def test_ignores_invalid_addresses(self):
        self.assertEqual(
            parse_arp_scan("999.10.1.1 00:11:22:33:44:55 invalid\n"),
            {},
        )


class EscapeLabelTests(unittest.TestCase):
    def test_escapes_prometheus_label_values(self):
        self.assertEqual(escape_label('router\\name"\nnext'), 'router\\\\name\\"\\nnext')


class PiSpecsTests(unittest.TestCase):
    def test_maps_raspberry_pi_arm_cpu_part(self):
        self.assertEqual(
            cpu_model_from_fields({"cpu implementer": "0x41", "cpu part": "0xd03"}),
            "ARM Cortex-A53",
        )

    def test_exports_machine_specs_as_escaped_labels(self):
        config = {
            "interface": "eth0",
            "cidr": "10.10.1.0/24",
            "gateway": "10.10.1.1",
            "pi_specs": {
                "hostname": "netwatch",
                "model": 'Pi "3"',
                "cpu": "ARM Cortex-A53",
                "os": "Debian 13",
                "architecture": "aarch64",
                "kernel": "6.12",
            },
        }
        metrics = MonitorState().render(config)
        self.assertIn('model="Pi \\"3\\""', metrics)
        self.assertIn('cpu="ARM Cortex-A53"', metrics)


if __name__ == "__main__":
    unittest.main()
