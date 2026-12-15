#!/usr/bin/env bash
# Fetch the OWASP Benchmark v1.2 test cases (GPL-2.0, not vendored in this repo).
# Only the expected-results file and the ~2,740 test-case sources are checked out.
set -euo pipefail
DEST="${1:-data/BenchmarkJava}"
if [ -f "$DEST/expectedresults-1.2.csv" ]; then
  echo "OWASP Benchmark already present in $DEST"
  exit 0
fi
mkdir -p "$(dirname "$DEST")"
git clone --depth 1 --filter=blob:none --sparse https://github.com/OWASP-Benchmark/BenchmarkJava.git "$DEST"
git -C "$DEST" sparse-checkout set src/main/java/org/owasp/benchmark/testcode
echo "Fetched $(ls "$DEST/src/main/java/org/owasp/benchmark/testcode" | wc -l) test cases into $DEST"
