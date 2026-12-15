"""Run CodeSentry on OWASP Benchmark cases and score three modes side by side:

  static    - the pattern-matching candidate pass alone (no LLM)
  analyst   - analyst agent findings
  verified  - analyst findings that survive the verifier agent

A case counts as flagged when a finding of the case's own category is reported
in its file, which is how the OWASP Benchmark scorecards count tool results.
"""

from __future__ import annotations

import datetime as dt
from collections import Counter
from pathlib import Path
from typing import Any

from ..cost import CostLedger
from ..ingest import attach_config, build_candidate, find_properties, load_properties
from ..llm import LLMClient
from ..pipeline import Pipeline, PipelineConfig
from .metrics import evaluate
from .owasp import load_cases, stratified_sample


def run_eval(
    bench_dir: str,
    client: LLMClient | None,
    *,
    sample: int | None = 220,
    seed: int = 7,
    workers: int = 4,
    rpm: int | None = None,
    price_in: float | None = None,
    price_out: float | None = None,
    ci_iters: int = 1000,
    progress: bool = True,
    max_tokens: int = 8000,
) -> dict[str, Any]:
    cases = stratified_sample(load_cases(bench_dir), sample, seed)
    root = Path(bench_dir) / "src/main/java/org/owasp/benchmark/testcode"
    cands = {c.name: build_candidate(c.path, root) for c in cases}
    # the benchmark picks some algorithms from benchmark.properties (e.g. hashAlg1=MD5);
    # a real scan reads project config the same way
    config = load_properties(find_properties(Path(bench_dir) / "src/main/resources"))
    for cand in cands.values():
        if cand is not None:
            attach_config(cand, config)

    labels = [c.real for c in cases]
    cats = [c.category for c in cases]
    static = [bool(cands[c.name]) and c.category in cands[c.name].categories for c in cases]
    modes: dict[str, Any] = {"static": evaluate(static, labels, cats, ci_iters=ci_iters)}
    rows: list[dict[str, Any]] = []
    cost: dict[str, Any] = {}
    meta: dict[str, Any] = {
        "benchmark": "OWASP Benchmark v1.2 (Java)",
        "cases": len(cases),
        "real": sum(labels),
        "fake": len(labels) - sum(labels),
        "seed": seed,
        "date": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "model": None,
        "config_values": len(config),
    }

    if client is not None:
        meta["model"] = client.model
        ledger = CostLedger(price_in, price_out)
        verify_only = {Path(c.path).name: {c.category} for c in cases}
        cfg = PipelineConfig(
            verify=True,
            workers=workers,
            rpm=rpm,
            verify_only=verify_only,
            analyst_max_tokens=max_tokens,
            verifier_max_tokens=max(500, max_tokens * 3 // 8),
        )
        pipe = Pipeline(client, ledger, cfg)
        todo = [cands[c.name] for c in cases if cands[c.name] is not None]
        results = {r.file: r for r in pipe.run(todo, progress=progress)}
        analyst, verified = [], []
        for i, c in enumerate(cases):
            r = results.get(Path(c.path).name)
            same = [f for f in (r.findings if r else []) if f.category == c.category]
            analyst.append(bool(same))
            verified.append(any(f.verdict != "rejected" for f in same))
            rows.append(
                {
                    "case": c.name,
                    "category": c.category,
                    "real": c.real,
                    "static": static[i],
                    "analyst": analyst[-1],
                    "verified": verified[-1],
                    "error": r.error if r else None,
                    "verifier_reason": next((f.verdict_reason for f in same if f.verdict_reason), None),
                }
            )
        modes["analyst"] = evaluate(analyst, labels, cats, ci_iters=ci_iters)
        modes["verified"] = evaluate(verified, labels, cats, ci_iters=ci_iters)
        a, v = modes["analyst"], modes["verified"]
        modes["verifier_effect"] = {
            "false_positives_removed": a["fp"] - v["fp"],
            "fp_reduction": round(1 - v["fp"] / a["fp"], 4) if a["fp"] else 0.0,
            "true_positives_kept": round(v["tp"] / a["tp"], 4) if a["tp"] else 0.0,
        }
        cost = ledger.summary(n_files=len(todo))
        errs = [r.error for r in results.values() if r.error]
        meta["errors"] = len(errs)
        meta["error_types"] = dict(sorted(Counter(e.split(":", 1)[0] for e in errs).items()))
        # Same metrics on the cases the model actually answered, so a provider outage or
        # gateway block is visible instead of silently counting as "not vulnerable".
        ok = [i for i, row in enumerate(rows) if not row["error"]]
        if ok and len(ok) < len(cases):
            sub = lambda xs: [xs[i] for i in ok]
            modes["verified_answered_only"] = evaluate(sub(verified), sub(labels), sub(cats), ci_iters=ci_iters)
            modes["verified_answered_only"]["cases"] = len(ok)
    else:
        rows = [
            {"case": c.name, "category": c.category, "real": c.real, "static": s} for c, s in zip(cases, static)
        ]
    return {"meta": meta, "modes": modes, "cost": cost, "cases": rows}


def eval_markdown(res: dict[str, Any]) -> str:
    m = res["meta"]
    out = [
        f"# Eval: {m['benchmark']}",
        "",
        f"- Model: `{m['model'] or 'none (static pass only)'}`",
        f"- Cases: {m['cases']} ({m['real']} real, {m['fake']} fake), stratified by category and label, seed {m['seed']}",
        f"- Run at: {m['date']}",
    ]
    if m.get("errors"):
        kinds = ", ".join(f"{k} x{v}" for k, v in (m.get("error_types") or {}).items())
        out += [
            f"- **Errors: {m['errors']} of {m['cases']} files got no usable answer** ({kinds}). "
            "They count as 'not flagged' below; see the answered-only row.",
        ]
    out += [
        "",
        "| Mode | Precision | Recall (TPR) | FPR | F1 | Benchmark score (95% CI) |",
        "|---|---|---|---|---|---|",
    ]
    for name in ("static", "analyst", "verified", "verified_answered_only"):
        x = res["modes"].get(name)
        if not x:
            continue
        lo, hi = x["ci95"]["benchmark_score"]
        label = f"verified, answered only (n={x['cases']})" if name == "verified_answered_only" else name
        out.append(
            f"| {label} | {x['precision']:.3f} | {x['tpr']:.3f} | {x['fpr']:.3f} | {x['f1']:.3f} | "
            f"{x['benchmark_score']:.3f} [{lo:.3f}, {hi:.3f}] |"
        )
    eff = res["modes"].get("verifier_effect")
    if eff:
        out += [
            "",
            f"Verifier: removed {eff['false_positives_removed']} false positives "
            f"({eff['fp_reduction']:.1%} of the analyst's), kept {eff['true_positives_kept']:.1%} of true positives.",
        ]
    cost = res.get("cost") or {}
    if cost:
        t = cost["total"]
        usd = f", ${t['usd']:.4f} total" if t.get("usd") is not None else ""
        out += ["", f"Cost: {t['calls']} LLM calls, {t['input_tokens']:,} in / {t['output_tokens']:,} out tokens{usd}."]
        out += ["", "| Stage | Calls | Input tokens | Output tokens | p50 latency (s) | p95 latency (s) |", "|---|---|---|---|---|---|"]
        for s, v in cost["stages"].items():
            out.append(
                f"| {s} | {v['calls']} | {v['input_tokens']:,} | {v['output_tokens']:,} | {v['latency_p50_s']} | {v['latency_p95_s']} |"
            )
    last = "verified" if "verified" in res["modes"] else "static"
    out += ["", f"Per category ({last}):", "", "| Category | TP | FP | FN | TN | TPR | FPR | Score |", "|---|---|---|---|---|---|---|---|"]
    for cat, v in res["modes"][last]["per_category"].items():
        out.append(f"| {cat} | {v['tp']} | {v['fp']} | {v['fn']} | {v['tn']} | {v['tpr']:.2f} | {v['fpr']:.2f} | {v['score']:.2f} |")
    return "\n".join(out) + "\n"
