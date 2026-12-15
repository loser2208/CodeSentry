"""Command-line interface: `codesentry scan`, `codesentry eval`, `codesentry gate`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .cost import CostLedger
from .ingest import collect_candidates
from .llm import PROVIDERS, make_client
from .models import SEVERITY_WEIGHT
from .pipeline import Pipeline, PipelineConfig, ranked_findings
from .report import dump, to_json, to_markdown, to_sarif


def _add_llm_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--provider", choices=PROVIDERS, default="sarvam", help="LLM provider (default: sarvam)")
    p.add_argument("--model", help="model id, e.g. sarvam-105b, gpt-4.1-mini, claude-haiku-5-5")
    p.add_argument("--workers", type=int, default=4, help="parallel files (default: 4)")
    p.add_argument("--rpm", type=int, default=None, help="max LLM calls started per minute")
    p.add_argument("--price-in", type=float, default=None, help="USD per 1M input tokens, for cost reporting")
    p.add_argument("--price-out", type=float, default=None, help="USD per 1M output tokens, for cost reporting")
    p.add_argument("--no-cache", action="store_true", help="do not read or write the response cache")
    p.add_argument("--max-tokens", type=int, default=8000, help="max output tokens per analyst call (verifier gets 3/8)")
    p.add_argument(
        "--reasoning-effort",
        choices=["off", "low", "medium", "high", "max"],
        default=None,
        help="reasoning level for reasoning models; 'off' disables thinking (sarvam default: low)",
    )


def cmd_scan(a: argparse.Namespace) -> int:
    cands, scanned = collect_candidates(a.path)
    print(f"Scanned {scanned} source files; {len(cands)} have candidate sinks.")
    client = make_client(
        a.provider,
        a.model,
        cache_path=None if a.no_cache else ".codesentry_cache/responses.sqlite",
        reasoning_effort=a.reasoning_effort,
    )
    ledger = CostLedger(a.price_in, a.price_out)
    pipe = Pipeline(
        client,
        ledger,
        PipelineConfig(
            verify=not a.no_verify,
            workers=a.workers,
            rpm=a.rpm,
            analyst_max_tokens=a.max_tokens,
            verifier_max_tokens=max(500, a.max_tokens * 3 // 8),
        ),
    )
    results = pipe.run(cands, progress=True)
    cost = ledger.summary(n_files=len(cands) or None)
    meta = {"target": str(a.path), "model": client.model, "files_scanned": scanned, "candidates": len(cands)}
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    dump(to_json(results, cost, meta), str(out / "findings.json"))
    dump(to_markdown(results, cost, meta), str(out / "report.md"))
    dump(to_sarif(results), str(out / "findings.sarif"))
    findings = ranked_findings(results)
    print(f"{len(findings)} findings kept. Reports written to {out}/ (report.md, findings.json, findings.sarif)")
    if a.fail_on:
        threshold = SEVERITY_WEIGHT[a.fail_on]
        if any(SEVERITY_WEIGHT[f.severity] >= threshold for f in findings):
            print(f"Failing: at least one finding at or above '{a.fail_on}'.")
            return 1
    return 0


def cmd_eval(a: argparse.Namespace) -> int:
    from .bench.runner import eval_markdown, run_eval

    client = None
    if not a.static_only:
        client = make_client(
            a.provider,
            a.model,
            cache_path=None if a.no_cache else ".codesentry_cache/responses.sqlite",
            reasoning_effort=a.reasoning_effort,
        )
    res = run_eval(
        a.bench_dir,
        client,
        sample=a.sample or None,
        seed=a.seed,
        workers=a.workers,
        rpm=a.rpm,
        price_in=a.price_in,
        price_out=a.price_out,
        ci_iters=a.ci_iters,
        max_tokens=a.max_tokens,
    )
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    dump(res, a.out)
    md = eval_markdown(res)
    dump(md, str(Path(a.out).with_suffix(".md")))
    print(md)
    return 0


def cmd_gate(a: argparse.Namespace) -> int:
    from .bench.gate import check

    cur = json.loads(Path(a.current).read_text())
    base = json.loads(Path(a.baseline).read_text())
    ok, msgs = check(
        cur,
        base,
        mode=a.mode,
        max_score_drop=a.max_score_drop,
        max_fpr_increase=a.max_fpr_increase,
        max_cost_increase=a.max_cost_increase,
    )
    print("\n".join(msgs))
    print("GATE PASSED" if ok else "GATE FAILED")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="codesentry", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a file or directory")
    s.add_argument("path")
    _add_llm_args(s)
    s.add_argument("--no-verify", action="store_true", help="skip the verifier agent")
    s.add_argument("--out-dir", default="codesentry-out")
    s.add_argument("--fail-on", choices=list(SEVERITY_WEIGHT), help="exit 1 if a kept finding is at or above this severity")
    s.set_defaults(func=cmd_scan)

    e = sub.add_parser("eval", help="evaluate on the OWASP Benchmark")
    e.add_argument("--bench-dir", default="data/BenchmarkJava")
    _add_llm_args(e)
    e.add_argument("--sample", type=int, default=220, help="stratified sample size; 0 = all 2,740 cases")
    e.add_argument("--seed", type=int, default=7)
    e.add_argument("--ci-iters", type=int, default=1000, help="bootstrap iterations for confidence intervals")
    e.add_argument("--static-only", action="store_true", help="score the pattern pass only (no LLM calls)")
    e.add_argument("--out", default="results/eval.json")
    e.set_defaults(func=cmd_eval)

    g = sub.add_parser("gate", help="fail if an eval regressed against a baseline")
    g.add_argument("--current", required=True)
    g.add_argument("--baseline", required=True)
    g.add_argument("--mode", default="verified", choices=["static", "analyst", "verified"])
    g.add_argument("--max-score-drop", type=float, default=0.02)
    g.add_argument("--max-fpr-increase", type=float, default=0.02)
    g.add_argument("--max-cost-increase", type=float, default=0.25, help="allowed relative rise in tokens per file")
    g.set_defaults(func=cmd_gate)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
