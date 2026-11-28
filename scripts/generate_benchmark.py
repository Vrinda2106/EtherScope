import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

source = ROOT / "sample_pcaps/tcp_test.pcap"
output = ROOT / "sample_pcaps/benchmark.pcap"

PACKET_COUNT = 100000

data = source.read_bytes()

global_header = data[:24]

captured_length = struct.unpack_from(
    "<I", data, 32
)[0]

packet = data[40:40 + captured_length]

with output.open("wb") as file:

    file.write(global_header)

    for i in range(PACKET_COUNT):

        packet_header = struct.pack(
            "<IIII",
            1700000000 + i // 1000000,
            i % 1000000,
            len(packet),
            len(packet)
        )

        file.write(packet_header)
        file.write(packet)

print("Benchmark dataset generated")
print(f"Total packets: {PACKET_COUNT:,}")
print(f"File size: {output.stat().st_size / 1024 / 1024:.2f} MiB")
print(f"Location: {output}")
