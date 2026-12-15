from pathlib import Path

from codesentry.bench.gate import check
from codesentry.bench.metrics import benchmark_score, bootstrap_ci, confusion, evaluate, rates
from codesentry.bench.owasp import load_cases, stratified_sample
from codesentry.bench.runner import eval_markdown, run_eval
from codesentry.cost import CostLedger, percentile
from codesentry.llm import LLMResponse


def test_confusion_and_rates():
    c = confusion([True, True, False, False], [True, False, True, False])
    assert c == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}
    r = rates(c)
    assert r["tpr"] == 0.5 and r["fpr"] == 0.5 and r["youden"] == 0.0


def test_benchmark_score_is_mean_over_categories():
    preds = [True, False, True, True]
    labels = [True, False, True, False]
    cats = ["a", "a", "b", "b"]
    # a: TPR 1, FPR 0 -> 1.0 ; b: TPR 1, FPR 1 -> 0.0
    assert benchmark_score(preds, labels, cats) == 0.5


def test_bootstrap_ci_is_deterministic_and_brackets_estimate():
    preds = [True] * 30 + [False] * 30
    labels = [True] * 25 + [False] * 5 + [True] * 5 + [False] * 25
    stat = lambda idx: rates(confusion([preds[i] for i in idx], [labels[i] for i in idx]))["precision"]
    lo, hi = bootstrap_ci(60, stat, iters=300, seed=1)
    assert (lo, hi) == bootstrap_ci(60, stat, iters=300, seed=1)
    assert lo <= 25 / 30 <= hi


def test_gate_passes_and_fails():
    base = {"meta": {"cases": 10, "seed": 7}, "modes": {"verified": {"benchmark_score": 0.5, "fpr": 0.2}}}
    better = {"meta": {"cases": 10, "seed": 7}, "modes": {"verified": {"benchmark_score": 0.55, "fpr": 0.18}}}
    worse = {"meta": {"cases": 10, "seed": 7}, "modes": {"verified": {"benchmark_score": 0.40, "fpr": 0.30}}}
    assert check(better, base)[0] is True
    ok, msgs = check(worse, base)
    assert ok is False and sum(m.startswith("FAIL") for m in msgs) == 2


def test_ledger_prices_and_cache():
    led = CostLedger(price_in=2.0, price_out=10.0)
    led.record("analyze", LLMResponse("x", 1_000_000, 100_000, 1.0, "m"))
    led.record("analyze", LLMResponse("x", 5, 5, 0.0, "m", cached=True))
    s = led.summary(n_files=2)
    assert s["total"]["usd"] == 3.0 and s["stages"]["analyze"]["cached_calls"] == 1
    assert percentile([1, 2, 3, 4], 0.5) == 2.5


def _tiny_bench(root: Path) -> Path:
    code_dir = root / "src/main/java/org/owasp/benchmark/testcode"
    code_dir.mkdir(parents=True)
    rows = ["# test name, category, real vulnerability, cwe"]
    for i, (cat, real, body) in enumerate(
        [
            ("weakrand", True, "java.util.Random r = new java.util.Random();"),
            ("weakrand", False, "java.security.SecureRandom r = new java.security.SecureRandom();"),
            ("hash", True, 'java.security.MessageDigest.getInstance("MD5");'),
            ("hash", False, 'java.security.MessageDigest.getInstance("SHA-256");'),
        ],
        start=1,
    ):
        name = f"BenchmarkTest{i:05d}"
        (code_dir / f"{name}.java").write_text(f"class {name} {{\n  void f() throws Exception {{\n    {body}\n  }}\n}}\n")
        rows.append(f"{name},{cat},{'true' if real else 'false'},{330 if cat == 'weakrand' else 328}")
    (root / "expectedresults-1.2.csv").write_text("\n".join(rows) + "\n")
    return root


def test_owasp_loader_sampler_and_runner(tmp_path, mock_client):
    bench = _tiny_bench(tmp_path / "bench")
    cases = load_cases(bench)
    assert len(cases) == 4 and sum(c.real for c in cases) == 2
    sample = stratified_sample(cases, 2, seed=1)
    assert len(sample) == 2 and len({(c.category, c.real) for c in sample}) == 2
    res = run_eval(str(bench), mock_client, sample=None, ci_iters=50, progress=False)
    v = res["modes"]["verified"]
    assert res["modes"]["static"]["fpr"] == 1.0  # pattern pass flags the safe look-alikes too
    assert v["tp"] == 2 and v["fp"] == 0  # mock verifier rejects SecureRandom / SHA-256
    assert res["modes"]["verifier_effect"]["fp_reduction"] == 1.0
    assert "Benchmark score" in eval_markdown(res)


def test_static_only_eval(tmp_path):
    bench = _tiny_bench(tmp_path / "bench")
    res = run_eval(str(bench), None, sample=None, ci_iters=20, progress=False)
    assert set(res["modes"]) == {"static"} and res["meta"]["model"] is None
    assert evaluate([True], [True], ["x"], ci_iters=5)["tp"] == 1
