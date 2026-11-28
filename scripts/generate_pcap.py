import struct
from pathlib import Path

OUTPUT = Path("sample_pcaps/test.pcap")

destination = bytes.fromhex("ffffffffffff")
source = bytes.fromhex("020000000001")

# Synthetic IPv4 packet with UDP header
ip_header = bytes.fromhex(
    "4500001c000100004011f6ccc0000201c0000202"
)
udp_header = struct.pack("!HHHH", 12345, 8080, 8, 0)
ip_packet = ip_header + udp_header

# Standard Ethernet IPv4 frame
frame1 = destination + source + b"\x08\x00" + ip_packet

# Ethernet ARP request
arp_packet = (
    struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
    + source
    + bytes([192, 0, 2, 1])
    + bytes(6)
    + bytes([192, 0, 2, 2])
)

frame2 = destination + source + b"\x08\x06" + arp_packet

# VLAN-tagged Ethernet frame: VLAN ID 100
frame3 = (
    destination + source
    + struct.pack("!HHH", 0x8100, 100, 0x0800)
    + ip_packet
)

# Deliberately invalid short Ethernet frame
frame4 = bytes(10)

frames = [
    frame1.ljust(60, b"\x00"),
    frame2.ljust(60, b"\x00"),
    frame3.ljust(60, b"\x00"),
    frame4
]

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

with OUTPUT.open("wb") as file:
    file.write(
        struct.pack(
            "<IHHIIII",
            0xa1b2c3d4, 2, 4, 0, 0, 65535, 1
        )
    )

    for index, frame in enumerate(frames):
        file.write(
            struct.pack(
                "<IIII",
                1700000000 + index,
                0,
                len(frame),
                len(frame)
            )
        )
        file.write(frame)

print(f"Created: {OUTPUT}")
print(f"Total synthetic packets: {len(frames)}")
