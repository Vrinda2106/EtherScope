import subprocess
import unittest
from pathlib import Path
import tempfile
import struct
import re

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "etherscope"


def run_capture(filename):
    result = subprocess.run(
        [str(BINARY), "--read", str(filename)],
        capture_output=True,
        text=True,
        check=True
    )

    return result.stdout


class TestEtherScope(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.output = run_capture(
            ROOT / "sample_pcaps/test.pcap"
        )

        cls.tcp_output = run_capture(
            ROOT / "sample_pcaps/tcp_test.pcap"
        )

    def test_01_ethernet_mac(self):
        self.assertIn(
            "Source MAC: 02:00:00:00:00:01",
            self.output
        )

    def test_02_ipv4_decoding(self):
        self.assertIn(
            "IP Version: 4", self.output
        )

    def test_03_source_ip(self):
        self.assertIn(
            "Source IP: 192.0.2.1", self.output
        )

    def test_04_destination_ip(self):
        self.assertIn(
            "Destination IP: 192.0.2.2",
            self.output
        )

    def test_05_ttl(self):
        self.assertIn("TTL: 64", self.output)

    def test_06_udp_protocol(self):
        self.assertIn(
            "Transport Protocol: UDP",
            self.output
        )

    def test_07_udp_source_port(self):
        self.assertIn(
            "Source Port: 12345", self.output
        )

    def test_08_udp_destination_port(self):
        self.assertIn(
            "Destination Port: 8080",
            self.output
        )

    def test_09_arp_request(self):
        self.assertIn(
            "ARP Operation: Request", self.output
        )

    def test_10_arp_target(self):
        self.assertIn(
            "Target IP: 192.0.2.2", self.output
        )

    def test_11_vlan_id(self):
        self.assertIn("VLAN ID: 100", self.output)

    def test_12_vlan_priority(self):
        self.assertIn(
            "VLAN Priority: 0", self.output
        )

    def test_13_malformed_ethernet(self):
        self.assertIn(
            "[ERROR] Ethernet header too short",
            self.output
        )

    def test_14_packet_count(self):
        self.assertRegex(
            self.output, r"Total packets:\s+4"
        )

    def test_15_error_count(self):
        self.assertRegex(
            self.output,
            r"(?m)^Parsing errors:\s+1"
        )

    def test_16_tcp_protocol(self):
        self.assertIn(
            "Transport Protocol: TCP",
            self.tcp_output
        )

    def test_17_tcp_source_port(self):
        self.assertIn(
            "Source Port: 54321", self.tcp_output
        )

    def test_18_tcp_destination_port(self):
        self.assertIn(
            "Destination Port: 443",
            self.tcp_output
        )

    def test_19_tcp_syn_flag(self):
        self.assertIn(
            "TCP Flags: SYN", self.tcp_output
        )

    def test_20_missing_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.pcap"

            result = subprocess.run(
                [str(BINARY), "--read", str(missing)],
                capture_output=True,
                text=True
            )

            self.assertNotEqual(result.returncode, 0)

    def test_21_truncated_vlan(self):
        frame = bytes(12) + bytes.fromhex("8100")

        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp) / "invalid_vlan.pcap"

            with capture.open("wb") as file:
                file.write(struct.pack(
                    "<IHHIIII",
                    0xa1b2c3d4, 2, 4,
                    0, 0, 65535, 1
                ))

                file.write(struct.pack(
                    "<IIII",
                    1700000000, 0,
                    len(frame), len(frame)
                ))

                file.write(frame)

            output = run_capture(capture)

            self.assertIn(
                "[ERROR] Truncated VLAN header",
                output
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
