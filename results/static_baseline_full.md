# Eval: OWASP Benchmark v1.2 (Java)

- Model: `none (static pass only)`
- Cases: 2740 (1415 real, 1325 fake), stratified by category and label, seed 7
- Run at: 2026-12-15T15:33:28+00:00

| Mode | Precision | Recall (TPR) | FPR | F1 | Benchmark score (95% CI) |
|---|---|---|---|---|---|
| static | 0.516 | 1.000 | 1.000 | 0.681 | 0.000 [0.000, 0.000] |

Per category (static):

| Category | TP | FP | FN | TN | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|
| cmdi | 126 | 125 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| crypto | 130 | 116 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| hash | 129 | 107 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| ldapi | 27 | 32 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| pathtraver | 133 | 135 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| securecookie | 36 | 31 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| sqli | 272 | 232 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| trustbound | 83 | 43 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| weakrand | 218 | 275 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| xpathi | 15 | 20 | 0 | 0 | 1.00 | 1.00 | 0.00 |
| xss | 246 | 209 | 0 | 0 | 1.00 | 1.00 | 0.00 |
