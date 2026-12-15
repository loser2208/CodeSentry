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
- **Held-out check**: verifier v2 was written after reading run 2's mistakes on
  the seed-7 sample, so its seed-7 numbers are optimistic. `--seed 8` draws a
  different 220 cases that no prompt was tuned on.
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

| Run | Model | Cases | Precision | Recall | FPR | Benchmark score (95% CI) | Tokens / file |
|---|---|---|---|---|---|---|---|
| static pass | none | 2,740 | 0.516 | 1.000 | 1.000 | 0.000 | 0 |
| run 2: analyst only | `sarvam-105b` | 220 | 0.559 | 0.473 | 0.373 | 0.100 [-0.024, 0.223] | 3,615 (both stages) |
| run 2: analyst + verifier v1 | `sarvam-105b` | 220 | 0.809 | 0.154 | 0.036 | 0.118 [0.048, 0.188] | |
| run 3: analyst + verifier v2 (seed 7, tuned on) | `sarvam-105b` | 220 | *pending* | | | | |
| run 4: analyst + verifier v2 (seed 8, held out) | `sarvam-105b` | 220 | *pending* | | | | |

What the runs showed:

- **Run 1** ([`results/sarvam-105b_run1_failed.md`](results/sarvam-105b_run1_failed.md)):
  183 of 220 files returned no usable answer. The model's default reasoning used the
  whole 4,000-token budget before it wrote any JSON. Fixed with `--reasoning-effort`
  (default `low`) and a larger budget; tokens per run fell from 2.46M to 0.80M.
- **Run 2** ([`results/sarvam-105b_run2_verifier_v1.md`](results/sarvam-105b_run2_verifier_v1.md)):
  13 of 220 files errored (6 gateway 403s on command-injection files). The verifier cut
  the false-positive rate from 37% to 4% and raised precision from 0.56 to 0.81, but it
  also rejected 35 of 52 real bugs, so recall fell from 0.47 to 0.15 and the overall
  score barely moved. Reading those rejections found two causes: weak-primitive findings
  rejected because "the input is not attacker-controlled", and real bugs rejected because
  the analyst's trace was worded wrongly. Some hash/cipher cases also read their algorithm
  from `benchmark.properties`, which the agents could not see.
- **Verifier v2** (this commit): separate prompts for injection and weak-primitive
  findings, "judge the code, not the trace", and referenced project config values passed
  to both agents. Run 3 re-uses the cached analyst replies, so only the verifier is re-run.

`results/mock_baseline.md` shows numbers from the rule-based mock; they only exist to
exercise the plumbing and say nothing about any model.

## Design notes

- **Whole-file context.** The analyst sees the full file with line numbers, the
  pattern hits as hints (not conclusions), and the values of any `.properties` keys the
  file reads. There is no cross-file taint tracking yet.
- **Category-aware verification.** Injection findings are checked for a real
  attacker-controlled path; weak-primitive findings are checked for the algorithm or
  flag actually used, since they need no tainted input.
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
