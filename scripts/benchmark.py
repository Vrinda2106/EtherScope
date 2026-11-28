import subprocess
import time
import statistics
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

BINARY = ROOT / "etherscope"
CAPTURE = ROOT / "sample_pcaps/benchmark.pcap"

RUNS = 5

# Verify packet count and parser correctness first.
validation = subprocess.run(
    [str(BINARY), "--read", str(CAPTURE)],
    capture_output=True,
    text=True,
    check=True
)

count_match = re.search(
    r"(?m)^Total packets:\s+(\d+)",
    validation.stdout
)

error_match = re.search(
    r"(?m)^Parsing errors:\s+(\d+)",
    validation.stdout
)

if not count_match or not error_match:
    raise RuntimeError("Missing analysis summary")

PACKETS = int(count_match.group(1))
ERRORS = int(error_match.group(1))

if PACKETS != 100000 or ERRORS != 0:
    raise RuntimeError("Benchmark validation failed")

del validation

timings = []

print("\n===== ETHERSCOPE BENCHMARK =====\n")
print(f"Dataset: {PACKETS:,} packets")
print(f"Benchmark runs: {RUNS}")
print(f"Validation errors: {ERRORS}\n")

for i in range(RUNS):

    start = time.perf_counter()

    subprocess.run(
        [str(BINARY), "--read", str(CAPTURE)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=True
    )

    elapsed = time.perf_counter() - start

    timings.append(elapsed)

    print(
        f"Run {i + 1}: {elapsed:.6f} seconds | "
        f"{PACKETS / elapsed:,.0f} packets/sec"
    )

average = statistics.mean(timings)
median = statistics.median(timings)

throughput = PACKETS / median

captured_bytes = PACKETS * 60

data_rate = (
    captured_bytes / median / (1024 * 1024)
)

report = {
    "packets": PACKETS,
    "runs": RUNS,
    "validation_errors": ERRORS,
    "execution_times": timings,
    "average_seconds": average,
    "median_seconds": median,
    "packets_per_second": round(throughput, 2),
    "captured_mib_per_second": round(data_rate, 2)
}

output = ROOT / "reports/benchmark.json"
output.parent.mkdir(exist_ok=True)

output.write_text(
    json.dumps(report, indent=4)
)

print("\n========== FINAL RESULTS ==========")
print(f"Packets processed: {PACKETS:,}")
print(f"Average time: {average:.6f} seconds")
print(f"Median time: {median:.6f} seconds")
print(f"Throughput: {throughput:,.0f} packets/sec")
print(f"Data processing rate: {data_rate:.2f} MiB/sec")
print(f"Validation errors: {ERRORS}")
print(f"\nBenchmark saved to: {output}")
