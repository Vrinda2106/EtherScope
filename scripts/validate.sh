#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/.."

echo "===== BUILDING ETHERSCOPE ====="
make

echo "===== RUNNING REGRESSION TESTS ====="
make test

echo "===== RUNNING MEMORY SAFETY CHECKS ====="
make sanitize

echo "===== GENERATING DIAGNOSTICS ====="
make dashboard

echo "===== RUNNING PERFORMANCE BENCHMARK ====="
make benchmark

echo "===== ALL VALIDATION STEPS COMPLETED ====="
