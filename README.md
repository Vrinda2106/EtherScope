# EtherScope

### Ethernet Network Diagnostics & Packet Analysis Engine

![Language](https://img.shields.io/badge/Language-C-blue)
![Python](https://img.shields.io/badge/Python-3-yellow)
![Tests](https://img.shields.io/badge/Tests-21%2F21-brightgreen)
![Platform](https://img.shields.io/badge/Platform-macOS-lightgrey)
![Library](https://img.shields.io/badge/Library-libpcap-orange)

## Overview

EtherScope is a modular C-based network diagnostics engine
that captures live network traffic, analyzes offline PCAP
files, decodes networking protocols, detects malformed
headers, and generates automated diagnostic reports.

## Key Features

- Live network packet capture using libpcap
- Offline PCAP file analysis
- Network interface discovery
- Ethernet MAC address extraction
- IEEE 802.1Q VLAN decoding
- IPv4 header parsing
- TCP port and flag analysis
- UDP datagram analysis
- ARP request and reply decoding
- Bounds-checked packet parsing
- Malformed and truncated header detection
- Automated JSON diagnostics
- HTML reporting dashboard
- Regression testing
- Performance benchmarking
- AddressSanitizer and UndefinedBehaviorSanitizer
- Shell-based validation automation

## System Architecture

```mermaid
flowchart TD
    A[Live Network Interface] --> C[C Capture Engine]
    B[Offline PCAP Files] --> C
    C --> D[Ethernet Parser]
    D --> E[VLAN Decoder]
    D --> F[IPv4 Parser]
    D --> G[ARP Parser]
    E --> F
    E --> G
    F --> H[TCP Parser]
    F --> I[UDP Parser]
    D --> J[Diagnostics Engine]
    G --> J
    H --> J
    I --> J
    J --> K[Python Reporting]
    K --> L[JSON Report]
    K --> M[HTML Dashboard]
```

## Performance Benchmark

Measured on an Apple Silicon MacBook Air using
100,000 repeated synthetic TCP packets.

| Metric | Result |
|---|---:|
| Packets benchmarked | 100,000 |
| Benchmark runs | 5 |
| Average execution time | 0.148446 s |
| Median execution time | 0.150025 s |
| Processing throughput | 666,554 packets/sec |
| Captured data processing rate | 38.14 MiB/sec |
| Benchmark parsing errors | 0 |
| Regression tests | 21/21 passed |
| Live capture demonstration | 20 packets |
| Live capture parsing errors | 0 |

The benchmark measures end-to-end offline analysis,
including PCAP reading, parsing and output formatting.
It does not represent physical Ethernet line speed.

## Technology Stack

- C11
- Python 3
- libpcap
- Clang
- Makefile
- Bash
- HTML/CSS
- AddressSanitizer
- UndefinedBehaviorSanitizer
- Git

## Installation

Requirements:

- C compiler (Clang)
- libpcap development library
- Python 3
- Make

Clone the repository:

```bash
git clone https://github.com/Vrinda2106/EtherScope.git
cd EtherScope
make
```

## Usage

List available network interfaces:

```bash
./etherscope --interfaces
```

Generate synthetic test captures:

```bash
make sample
```

Analyze an offline PCAP file:

```bash
./etherscope --read sample_pcaps/test.pcap
```

Analyze TCP packets:

```bash
./etherscope --read sample_pcaps/tcp_test.pcap
```

Capture live traffic on macOS:

```bash
sudo ./etherscope --live en0
```

Only capture traffic on devices and networks you
are authorized to monitor.

## Testing and Validation

Run regression tests:

```bash
make test
```

Run sanitizer checks:

```bash
make sanitize
```

Run performance benchmarks:

```bash
make benchmark
```

Execute the complete validation workflow:

```bash
./scripts/validate.sh
```

## Diagnostic Dashboard

Generate the HTML dashboard:

```bash
make dashboard
open reports/dashboard.html
```

## Engineering Concepts Demonstrated

- Modular C programming
- Pointer arithmetic
- Bitwise operations
- Network byte-order conversion
- Defensive bounds checking
- Ethernet frame structure
- VLAN tagging
- TCP/IP protocol stack
- Operating system network interfaces
- Library integration
- Software debugging
- Automated testing
- Performance evaluation

## Project Structure

- src/ - C capture and parsing modules
- include/ - C header files
- scripts/ - Python and Shell automation
- tests/ - Regression tests
- sample_pcaps/ - Generated synthetic captures
- reports/ - Generated diagnostic reports
- docs/ - Documentation and screenshots

## Current Limitations

- IPv6 is identified but not fully decoded.
- IPv4 fragmentation reassembly is not implemented.
- Incoming protocol checksums are not validated.
- Only Ethernet-compatible link-layer captures are supported.
- Live capture is limited to 20 packets or 15 seconds.
- The dashboard is generated from offline analysis.
- Benchmark results depend on hardware and workload.
- Sanitizer checks cover the tested inputs only.

## Author

Ishita Singhal

B.Tech Computer Science and Engineering (IoT)

Vellore Institute of Technology, Vellore

