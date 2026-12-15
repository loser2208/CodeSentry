> **Run 2 (verifier v1).** `--reasoning-effort low`, 8,000-token budget. 13 of 220 files errored (6 gateway 403s on command-injection files, 5 cut off at the token limit, 2 unparseable). The verifier removed 37 of the analyst's 41 false positives but also rejected 35 of its 52 true positives. Reading those 35 rejections showed two patterns, fixed in verifier v2: weak-primitive findings (weak random, hash, cipher, insecure cookie) were rejected because "the input is not attacker-controlled", and real bugs were rejected because the analyst's trace was worded wrongly. Hash/cipher cases that read their algorithm from `benchmark.properties` also could not be judged without that file; scans now pass referenced config values to both agents.

# Eval: OWASP Benchmark v1.2 (Java)

- Model: `sarvam-105b`
- Cases: 220 (110 real, 110 fake), stratified by category and label, seed 7
- Run at: 2026-12-15T17:02:19+00:00
- **Errors: 13 of 220 files got no usable answer** (ParseError x2, ProviderBlocked x6, TruncatedOutput x5). They count as 'not flagged' below; see the answered-only row.

| Mode | Precision | Recall (TPR) | FPR | F1 | Benchmark score (95% CI) |
|---|---|---|---|---|---|
| static | 0.500 | 1.000 | 1.000 | 0.667 | 0.000 [0.000, 0.000] |
| analyst | 0.559 | 0.473 | 0.373 | 0.512 | 0.100 [-0.024, 0.223] |
| verified | 0.809 | 0.154 | 0.036 | 0.260 | 0.118 [0.048, 0.188] |
| verified, answered only (n=207) | 0.809 | 0.162 | 0.039 | 0.270 | 0.119 [0.042, 0.200] |

Verifier: removed 37 false positives (90.2% of the analyst's), kept 32.7% of true positives.

Cost: 327 LLM calls, 662,978 in / 132,394 out tokens.

| Stage | Calls | Input tokens | Output tokens | p50 latency (s) | p95 latency (s) |
|---|---|---|---|---|---|
| analyze | 214 | 448,857 | 63,037 | 0.84 | 3.527 |
| analyze_repair | 12 | 25,951 | 10,396 | 1.358 | 8.596 |
| verify | 94 | 176,553 | 51,454 | 1.872 | 10.039 |
| verify_repair | 7 | 11,617 | 7,507 | 2.452 | 380.422 |

Per category (verified):

| Category | TP | FP | FN | TN | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|
| cmdi | 1 | 0 | 9 | 10 | 0.10 | 0.00 | 0.10 |
| crypto | 1 | 0 | 9 | 10 | 0.10 | 0.00 | 0.10 |
| hash | 0 | 1 | 10 | 9 | 0.00 | 0.10 | -0.10 |
| ldapi | 4 | 0 | 6 | 10 | 0.40 | 0.00 | 0.40 |
| pathtraver | 2 | 0 | 8 | 10 | 0.20 | 0.00 | 0.20 |
| securecookie | 1 | 0 | 9 | 10 | 0.10 | 0.00 | 0.10 |
| sqli | 4 | 1 | 6 | 9 | 0.40 | 0.10 | 0.30 |
| trustbound | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| weakrand | 1 | 1 | 9 | 9 | 0.10 | 0.10 | 0.00 |
| xpathi | 2 | 1 | 8 | 9 | 0.20 | 0.10 | 0.10 |
| xss | 1 | 0 | 9 | 10 | 0.10 | 0.00 | 0.10 |
