import struct
from pathlib import Path

def checksum(data):
    if len(data) % 2:
        data += b"\x00"

    total = sum(
        struct.unpack(f"!{len(data)//2}H", data)
    )

    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF

source_ip = bytes([192, 0, 2, 1])
dest_ip = bytes([192, 0, 2, 2])

ethernet = bytes.fromhex(
    "0200000000020200000000010800"
)

ip = struct.pack(
    "!BBHHHBBH4s4s",
    0x45, 0, 40, 1, 0, 64, 6, 0,
    source_ip, dest_ip
)

ip = ip[:10] + struct.pack(
    "!H", checksum(ip)
) + ip[12:]

tcp = struct.pack(
    "!HHIIBBHHH",
    54321, 443, 1000, 0,
    0x50, 0x02, 65535, 0, 0
)

pseudo = source_ip + dest_ip + struct.pack(
    "!BBH", 0, 6, len(tcp)
)

tcp = tcp[:16] + struct.pack(
    "!H", checksum(pseudo + tcp)
) + tcp[18:]

frame = (ethernet + ip + tcp).ljust(60, b"\x00")

output = Path("sample_pcaps/tcp_test.pcap")

with output.open("wb") as file:
    file.write(
        struct.pack(
            "<IHHIIII",
            0xa1b2c3d4, 2, 4, 0, 0, 65535, 1
        )
    )

    file.write(
        struct.pack(
            "<IIII",
            1700000000, 0, len(frame), len(frame)
        )
    )

    file.write(frame)

print(f"Created: {output}")
print("Synthetic TCP SYN packet generated.")
