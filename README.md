# CodeSentry

An LLM agent pipeline that reviews source code for security bugs. A cheap pattern
pass decides what is worth looking at, an **analyst agent** traces untrusted input
to sinks and reports structured findings, a **verifier agent** tries to knock each
finding down, and what survives is ranked with a suggested fix. Every LLM call is
metered, cached and retried, and the whole thing is scored on the public
[OWASP Benchmark](https://owasp.org/www-project-benchmark/) with a regression gate
so prompt or model changes cannot quietly make it worse.

Runs on [Sarvam](https://docs.sarvam.ai) (`sarvam-105b`), any OpenAI-compatible
endpoint, or Anthropic. Standard library only, no SDKs.

```
            repo / file
                 │
   ┌─────────────▼─────────────┐
   │ 1. Static candidate pass  │  regex sinks per category, comments stripped,
   │    (no LLM)               │  multi-line call chains matched
   └─────────────┬─────────────┘
                 │ files with sinks + "pattern hits" as hints
   ┌─────────────▼─────────────┐
   │ 2. Analyst agent          │  SOURCES → TRACE → REPORT in one JSON reply;
   │                           │  schema-validated, one repair retry on bad JSON
   └─────────────┬─────────────┘
                 │ findings {category, CWE, line, severity, confidence, trace, fix}
   ┌─────────────▼─────────────┐
   │ 3. Verifier agent         │  sceptical checklist: real source? overwritten or
   │                           │  sanitised? dead branch? weak algorithm really used?
   └─────────────┬─────────────┘
                 │ confirmed / rejected + reason
   ┌─────────────▼─────────────┐
   │ 4. Rank + report          │  risk = severity × confidence → Markdown, JSON,
   │                           │  SARIF (GitHub code scanning)
   └───────────────────────────┘
   cross-cutting: token/cost ledger per stage · SQLite response cache ·
                  backoff on 429/5xx · rate limit · thread pool
```

## Why a verifier

Pattern matching finds almost everything and is almost useless. Measured here on
**all 2,740 OWASP Benchmark v1.2 cases**, the static pass alone
([`results/static_baseline_full.md`](results/static_baseline_full.md)):

| Mode | Precision | Recall | False-positive rate | Benchmark score |
|---|---|---|---|---|
| static pass only | 0.516 | 1.000 | 1.000 | 0.000 |

It flags every real vulnerability and every deliberately safe look-alike, so the
OWASP score (true-positive rate minus false-positive rate) is zero. The analyst
and verifier exist to bring the false-positive rate down without losing recall,
and the eval measures exactly that.

## Quickstart

```bash
pip install -e ".[dev]"

# offline demo with the rule-based mock (no key needed)
codesentry scan tests/fixtures --provider mock

# real scan with Sarvam
export SARVAM_API_KEY=sk_...
codesentry scan path/to/repo --provider sarvam --model sarvam-105b --out-dir codesentry-out

# OpenAI-compatible (OpenAI, vLLM, Ollama, OpenRouter...) or Anthropic
export OPENAI_API_KEY=... OPENAI_BASE_URL=https://api.openai.com/v1
codesentry scan path/to/repo --provider openai --model gpt-4.1-mini
export ANTHROPIC_API_KEY=...
codesentry scan path/to/repo --provider anthropic --model claude-haiku-5-5
```

Reasoning models such as `sarvam-105b` think before answering, and the thinking is
billed as output and counts against the token budget. CodeSentry sends
`reasoning_effort=low` to Sarvam by default; use `--reasoning-effort off|low|medium|high|max`
and `--max-tokens` (default 8,000) to trade accuracy for cost. Set
`CODESENTRY_DEBUG_DIR=some/dir` to save every raw API response for debugging.

`scan` writes `report.md` (ranked findings with fixes), `findings.json` (kept and
rejected findings with the verifier's reasons, plus the cost ledger) and
`findings.sarif`. `--fail-on high` exits non-zero for CI. Add
`--price-in/--price-out` (USD per 1M tokens) to get dollar costs next to tokens. Reasoning models such as `sarvam-105b` spend output tokens on thinking; raise `--max-tokens` (default 4000) if replies come back empty or cut off.

Supported: Java (11 OWASP categories: SQLi, command injection, path traversal,
XSS, LDAP/XPath injection, trust boundary, weak cipher, weak hash, weak random,
insecure cookie) and Python (injection, `eval`/`exec`, unsafe deserialisation,
weak hash/random/cipher, disabled TLS verification).

## Evaluation

```bash
./scripts/fetch_owasp_benchmark.sh              # sparse clone, ~2,740 Java test cases
codesentry eval --provider sarvam --model sarvam-105b --sample 220 --rpm 60 \
    --price-in <usd/1M> --price-out <usd/1M> --out results/sarvam-105b.json
```

- **Sample**: stratified by category × (real, fake), fixed seed, so small
  categories are not drowned out and runs are comparable. `--sample 0` runs all
  2,740 cases.
- **Scoring**: a case counts as flagged when a finding of the case's own category
  is reported in its file, as in the official OWASP scorecards. Reported for three
  modes side by side: `static`, `analyst`, `verified`.
- **Metrics**: precision, recall, false-positive rate, F1, OWASP Benchmark score
  (mean over categories of TPR − FPR) with 95% bootstrap CIs, per-category
  confusion matrices, and the verifier's effect (false positives removed, true
  positives kept).
- **Cost**: calls, input/output tokens, USD and p50/p95 latency per stage
  (`analyze`, `verify`, and the `*_repair` retries), plus tokens and USD per file.
  The eval skips verifier calls that cannot change the score.
- **Regression gate**: `codesentry gate --current new.json --baseline old.json`
  fails if the benchmark score drops more than 0.02, the false-positive rate rises
  more than 0.02, or tokens per file rise more than 25%.

CI (`.github/workflows/ci.yml`) runs the unit tests on Python 3.10 and 3.12, then
runs the whole eval offline with the mock and gates it against
[`results/mock_baseline.json`](results/mock_baseline.json), so a parsing, scoring
or accounting bug fails the build. A manual `live-eval` job runs Sarvam with the
`SARVAM_API_KEY` repository secret.

### Results

| Run | Model | Cases | Precision | Recall | FPR | Benchmark score | Tokens / file |
|---|---|---|---|---|---|---|---|
| static pass | none | 2,740 | 0.516 | 1.000 | 1.000 | 0.000 | 0 |
| analyst + verifier | `sarvam-105b` | 220 | *re-run pending* | | | | |

The first live run failed in an instructive way and is kept in
[`results/sarvam-105b_run1_failed.md`](results/sarvam-105b_run1_failed.md): 183 of 220
files returned no usable answer because the model's default reasoning used up the whole
4,000-token budget before it wrote any JSON, and 6 command-injection files were refused
by the API gateway (HTML 403). The fixes are in the commit that follows it, and the eval
now reports errors by type plus a score on answered cases only, so a run like that can
no longer look like a model result.
`results/mock_baseline.md` shows numbers from the rule-based mock; they only
exist to exercise the plumbing and say nothing about any model.

## Design notes

- **Whole-file context.** The analyst sees the full file with line numbers and the
  pattern hits as hints, not conclusions. There is no cross-file taint tracking yet.
- **Structured output without trusting it.** Replies are parsed leniently (code
  fences, stray prose, `<think>` blocks), validated against the schema, clamped
  (line range, confidence), and off-schema categories are dropped. A reply that
  still fails gets one repair round with the error message.
- **Fail soft.** A file that errors is reported, not fatal; a verifier reply that
  cannot be parsed leaves the finding unverified rather than dropping it. Replies cut
  off at the token limit are not "repaired" (the retry would be cut off the same way)
  and are never cached.
- **Deterministic reruns.** Temperature 0 plus the SQLite cache keyed on
  (model, prompts, settings) makes re-scoring free and reproducible.

## Layout

```
codesentry/
  sinks.py, ingest.py      static candidate pass
  prompts.py, agents.py    analyst + verifier prompts, parsing, repair
  pipeline.py              orchestration, threads, rate limit, ranking
  cost.py                  token / cost / latency ledger
  report.py                Markdown, JSON, SARIF
  llm/                     sarvam + openai-compatible, anthropic, mock, cache, retries
  bench/                   OWASP loader + stratified sampler, metrics, runner, gate
tests/                     unit + end-to-end tests (mock provider, fake HTTP server)
results/                   committed baselines
```

## Limitations

- OWASP Benchmark cases are synthetic Java servlets; scores there will not
  transfer one-to-one to real codebases.
- Single-file analysis misses flows that cross files or services.
- LLM output varies across model versions; pin the model and keep a baseline.
- Some providers' gateways reject requests that contain exploit-looking code (seen as
  HTML 403s on command-injection files with Sarvam). CodeSentry reports these as
  `ProviderBlocked` errors and does not try to get around them.

The OWASP Benchmark is GPL-2.0 and is downloaded, not vendored. CodeSentry is MIT.
