# Eval: OWASP Benchmark v1.2 (Java)

- Model: `mock-rules-v1`
- Cases: 220 (110 real, 110 fake), stratified by category and label, seed 7
- Run at: 2026-12-15T15:36:03+00:00

| Mode | Precision | Recall (TPR) | FPR | F1 | Benchmark score (95% CI) |
|---|---|---|---|---|---|
| static | 0.500 | 1.000 | 1.000 | 0.667 | 0.000 [0.000, 0.000] |
| analyst | 0.500 | 1.000 | 1.000 | 0.667 | 0.000 [0.000, 0.000] |
| verified | 0.716 | 0.527 | 0.209 | 0.607 | 0.318 [0.255, 0.391] |

Verifier: removed 87 false positives (79.1% of the analyst's), kept 52.7% of true positives.

Cost: 440 LLM calls, 712,091 in / 44,198 out tokens.

| Stage | Calls | Input tokens | Output tokens | p50 latency (s) | p95 latency (s) |
|---|---|---|---|---|---|
| analyze | 220 | 387,251 | 39,578 | 0.0 | 0.0 |
| verify | 220 | 324,840 | 4,620 | 0.0 | 0.0 |

Per category (verified):

| Category | TP | FP | FN | TN | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|
| cmdi | 3 | 2 | 7 | 8 | 0.30 | 0.20 | 0.10 |
| crypto | 10 | 8 | 0 | 2 | 1.00 | 0.80 | 0.20 |
| hash | 10 | 7 | 0 | 3 | 1.00 | 0.70 | 0.30 |
| ldapi | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| pathtraver | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| securecookie | 10 | 0 | 0 | 10 | 1.00 | 0.00 | 1.00 |
| sqli | 5 | 3 | 5 | 7 | 0.50 | 0.30 | 0.20 |
| trustbound | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| weakrand | 10 | 0 | 0 | 10 | 1.00 | 0.00 | 1.00 |
| xpathi | 0 | 0 | 10 | 10 | 0.00 | 0.00 | 0.00 |
| xss | 10 | 3 | 0 | 7 | 1.00 | 0.30 | 0.70 |
