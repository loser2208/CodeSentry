PROVIDER ?= sarvam
MODEL ?= sarvam-105b
SAMPLE ?= 220

.PHONY: install test bench static-eval eval gate scan-demo

install:
	pip install -e ".[dev]"

test:
	pytest -q

bench:
	./scripts/fetch_owasp_benchmark.sh

static-eval: bench
	codesentry eval --static-only --sample 0 --out results/static_baseline_full.json

eval: bench
	codesentry eval --provider $(PROVIDER) --model $(MODEL) --sample $(SAMPLE) --out results/$(MODEL).json

gate:
	codesentry gate --current results/$(MODEL).json --baseline results/$(MODEL).baseline.json

scan-demo:
	codesentry scan tests/fixtures --provider mock --out-dir codesentry-out
