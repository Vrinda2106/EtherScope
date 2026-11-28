import subprocess
import re
import json
import sys
from pathlib import Path
from collections import Counter
from datetime import datetime

ROOT = Path(__file__).resolve().parents[1]

def analyze_capture(pcap_file):
    result = subprocess.run(
        [str(ROOT / "etherscope"), "--read", str(pcap_file)],
        capture_output=True,
        text=True,
        check=True
    )

    output = result.stdout

    packets = re.split(
        r"(?m)^Packet #\d+\s*$", output
    )[1:]

    protocols = Counter()
    errors = Counter()
    vlan_ids = Counter()
    total_bytes = 0
    malformed = 0

    for packet in packets:

        length = re.search(
            r"Captured length:\s*(\d+)", packet
        )

        if length:
            total_bytes += int(length.group(1))

        for protocol in [
            "IPv4", "ARP", "TCP", "UDP", "ICMP"
        ]:
            if re.search(
                rf"(?m)^(?:Transport )?Protocol: {protocol}$",
                packet
            ):
                protocols[protocol] += 1

        vlan = re.search(r"VLAN ID:\s*(\d+)", packet)

        if vlan:
            protocols["VLAN"] += 1
            vlan_ids[vlan.group(1)] += 1

        packet_errors = re.findall(
            r"(?m)^\[ERROR\]\s*(.+)$", packet
        )

        if packet_errors:
            malformed += 1
            errors.update(packet_errors)

    total = len(packets)

    return {
        "capture": Path(pcap_file).name,
        "generated_at": datetime.now().isoformat(),
        "total_packets": total,
        "packets_without_parsing_errors": total - malformed,
        "malformed_packets": malformed,
        "captured_bytes": total_bytes,
        "error_percentage": round(
            malformed / total * 100, 2
        ) if total else 0,
        "protocol_counts": dict(protocols),
        "vlan_ids": dict(vlan_ids),
        "diagnostics": dict(errors)
    }


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 scripts/report.py <pcap_file>")
        sys.exit(1)

    try:
        report = analyze_capture(sys.argv[1])
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"Analysis failed: {error}", file=sys.stderr)
        sys.exit(1)

    output_dir = ROOT / "reports"
    output_dir.mkdir(exist_ok=True)

    output_file = output_dir / "diagnostics.json"

    output_file.write_text(
        json.dumps(report, indent=4)
    )

    print("\n===== ETHERSCOPE DIAGNOSTICS =====\n")

    print("Total packets:", report["total_packets"])
    print("Malformed packets:", report["malformed_packets"])
    print("Captured bytes:", report["captured_bytes"])
    print("Error percentage:", report["error_percentage"], "%")

    print("\nProtocol Distribution:")

    for protocol, count in report["protocol_counts"].items():
        print(f"  {protocol}: {count}")

    print("\nDetected Issues:")

    for issue, count in report["diagnostics"].items():
        print(f"  {issue}: {count}")

    print(f"\nReport saved to: {output_file}")


if __name__ == "__main__":
    main()
