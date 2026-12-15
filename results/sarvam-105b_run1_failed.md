> **Run 1 (failed, kept for the record).** 183 of 220 files got no usable answer: sarvam-105b reasons by default and its reasoning used the whole 4,000-token budget (about 3,900 output tokens per call, `finish_reason: length`), so most replies had no JSON. 6 command-injection files were refused with an HTML 403 by the API gateway, and 2 calls hit dropped connections. Fixed in the next commit: `--reasoning-effort` (default `low`), 8,000-token default budget, no repair retry or caching for cut-off replies, retries on dropped connections, gateway 403s reported separately, and an answered-only score.

# Eval: OWASP Benchmark v1.2 (Java)

- Model: `sarvam-105b`
- Cases: 220 (110 real, 110 fake), stratified by category and label, seed 7
- Run at: 2026-12-15T16:00:51+00:00

| Mode | Precision | Recall (TPR) | FPR | F1 | Benchmark score (95% CI) |
|---|---|---|---|---|---|
| static | 0.500 | 1.000 | 1.000 | 0.667 | 0.000 [0.000, 0.000] |
| analyst | 0.800 | 0.036 | 0.009 | 0.070 | 0.027 [-0.008, 0.072] |
| verified | 0.800 | 0.036 | 0.009 | 0.070 | 0.027 [-0.008, 0.072] |

Verifier: removed 0 false positives (0.0% of the analyst's), kept 100.0% of true positives.

Cost: 412 LLM calls, 868,425 in / 1,596,389 out tokens.

| Stage | Calls | Input tokens | Output tokens | p50 latency (s) | p95 latency (s) |
|---|---|---|---|---|---|
| analyze | 212 | 443,908 | 833,291 | 11.842 | 19.215 |
| analyze_repair | 190 | 409,366 | 748,098 | 11.8 | 19.118 |
| verify | 5 | 7,508 | 7,500 | 4.835 | 6.469 |
| verify_repair | 5 | 7,643 | 7,500 | 5.886 | 6.438 |

Per category (verified):

| Category | TP | FP | FN | TN | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|
| cmdi | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| crypto | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| hash | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| ldapi | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| pathtraver | 1 | 0 | 9 | 10 | 0.10 | 0.00 | 0.10 |
| securecookie | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| sqli | 1 | 0 | 9 | 10 | 0.10 | 0.00 | 0.10 |
| trustbound | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| weakrand | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| xpathi | 1 | 0 | 9 | 10 | 0.10 | 0.00 | 0.10 |
| xss | 1 | 1 | 9 | 9 | 0.10 | 0.10 | 0.00 |
