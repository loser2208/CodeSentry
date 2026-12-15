"""Detection metrics with bootstrap confidence intervals."""

from __future__ import annotations

import random
from collections import defaultdict
from typing import Callable, Sequence


def confusion(preds: Sequence[bool], labels: Sequence[bool]) -> dict[str, int]:
    tp = sum(1 for p, y in zip(preds, labels) if p and y)
    fp = sum(1 for p, y in zip(preds, labels) if p and not y)
    fn = sum(1 for p, y in zip(preds, labels) if not p and y)
    tn = sum(1 for p, y in zip(preds, labels) if not p and not y)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def _div(a: float, b: float) -> float:
    return a / b if b else 0.0


def rates(c: dict[str, int]) -> dict[str, float]:
    tpr = _div(c["tp"], c["tp"] + c["fn"])
    fpr = _div(c["fp"], c["fp"] + c["tn"])
    precision = _div(c["tp"], c["tp"] + c["fp"])
    f1 = _div(2 * precision * tpr, precision + tpr)
    acc = _div(c["tp"] + c["tn"], sum(c.values()))
    return {"tpr": tpr, "fpr": fpr, "precision": precision, "f1": f1, "accuracy": acc, "youden": tpr - fpr}


def benchmark_score(preds: Sequence[bool], labels: Sequence[bool], categories: Sequence[str]) -> float:
    """OWASP Benchmark score: mean over categories of (TPR - FPR)."""
    by_cat: dict[str, tuple[list[bool], list[bool]]] = defaultdict(lambda: ([], []))
    for p, y, c in zip(preds, labels, categories):
        by_cat[c][0].append(p)
        by_cat[c][1].append(y)
    scores = [rates(confusion(p, y))["youden"] for p, y in by_cat.values()]
    return sum(scores) / len(scores) if scores else 0.0


def bootstrap_ci(
    n: int, stat: Callable[[list[int]], float], *, iters: int = 1000, seed: int = 0, alpha: float = 0.05
) -> tuple[float, float]:
    """Percentile bootstrap over case indices."""
    if n == 0:
        return (0.0, 0.0)
    rng = random.Random(seed)
    vals = []
    for _ in range(iters):
        idx = [rng.randrange(n) for _ in range(n)]
        vals.append(stat(idx))
    vals.sort()
    lo = vals[int(alpha / 2 * iters)]
    hi = vals[min(iters - 1, int((1 - alpha / 2) * iters))]
    return (lo, hi)


def evaluate(preds: list[bool], labels: list[bool], categories: list[str], *, ci_iters: int = 1000) -> dict:
    """Overall + per-category metrics, with 95% CIs on the benchmark score, precision and FPR."""
    c = confusion(preds, labels)
    out = {**c, **{k: round(v, 4) for k, v in rates(c).items()}}
    out["benchmark_score"] = round(benchmark_score(preds, labels, categories), 4)

    def sub(idx: list[int]):
        return [preds[i] for i in idx], [labels[i] for i in idx], [categories[i] for i in idx]

    n = len(preds)
    out["ci95"] = {
        "benchmark_score": [round(x, 4) for x in bootstrap_ci(n, lambda i: benchmark_score(*sub(i)), iters=ci_iters)],
        "precision": [round(x, 4) for x in bootstrap_ci(n, lambda i: rates(confusion(*sub(i)[:2]))["precision"], iters=ci_iters)],
        "fpr": [round(x, 4) for x in bootstrap_ci(n, lambda i: rates(confusion(*sub(i)[:2]))["fpr"], iters=ci_iters)],
    }
    per_cat = {}
    for cat in sorted(set(categories)):
        idx = [i for i, x in enumerate(categories) if x == cat]
        cc = confusion([preds[i] for i in idx], [labels[i] for i in idx])
        r = rates(cc)
        per_cat[cat] = {**cc, "tpr": round(r["tpr"], 4), "fpr": round(r["fpr"], 4), "score": round(r["youden"], 4)}
    out["per_category"] = per_cat
    return out
