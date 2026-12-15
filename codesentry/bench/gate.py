"""Regression gate: fail CI when a prompt or model change makes the eval worse."""

from __future__ import annotations

from typing import Any


def check(
    current: dict[str, Any],
    baseline: dict[str, Any],
    *,
    mode: str = "verified",
    max_score_drop: float = 0.02,
    max_fpr_increase: float = 0.02,
    max_cost_increase: float | None = 0.25,
) -> tuple[bool, list[str]]:
    msgs: list[str] = []
    cur, base = current["modes"].get(mode), baseline["modes"].get(mode)
    if cur is None or base is None:
        return False, [f"mode '{mode}' missing from current or baseline results"]
    ok = True

    d_score = cur["benchmark_score"] - base["benchmark_score"]
    if d_score < -max_score_drop:
        ok = False
        msgs.append(f"FAIL benchmark score dropped {base['benchmark_score']:.3f} -> {cur['benchmark_score']:.3f}")
    else:
        msgs.append(f"ok   benchmark score {base['benchmark_score']:.3f} -> {cur['benchmark_score']:.3f}")

    d_fpr = cur["fpr"] - base["fpr"]
    if d_fpr > max_fpr_increase:
        ok = False
        msgs.append(f"FAIL false-positive rate rose {base['fpr']:.3f} -> {cur['fpr']:.3f}")
    else:
        msgs.append(f"ok   false-positive rate {base['fpr']:.3f} -> {cur['fpr']:.3f}")

    if max_cost_increase is not None and current.get("cost") and baseline.get("cost"):
        ct = current["cost"].get("per_file", {}).get("tokens")
        bt = baseline["cost"].get("per_file", {}).get("tokens")
        if ct and bt:
            if ct > bt * (1 + max_cost_increase):
                ok = False
                msgs.append(f"FAIL tokens per file rose {bt:.0f} -> {ct:.0f}")
            else:
                msgs.append(f"ok   tokens per file {bt:.0f} -> {ct:.0f}")

    if current["meta"].get("cases") != baseline["meta"].get("cases") or current["meta"].get("seed") != baseline["meta"].get("seed"):
        msgs.append("warn current and baseline were run on different samples; compare with care")
    return ok, msgs
