from codesentry.cost import CostLedger
from codesentry.ingest import collect_candidates
from codesentry.pipeline import Pipeline, PipelineConfig, ranked_findings
from codesentry.report import to_json, to_markdown, to_sarif


def _run(client, fixtures, verify=True):
    cands, scanned = collect_candidates(fixtures)
    ledger = CostLedger(price_in=1.0, price_out=2.0)
    results = Pipeline(client, ledger, PipelineConfig(verify=verify, workers=2)).run(cands)
    return cands, scanned, results, ledger


def test_end_to_end_with_mock(mock_client, fixtures):
    cands, scanned, results, ledger = _run(mock_client, fixtures)
    assert not any(r.error for r in results)
    all_findings = [f for r in results for f in r.findings]
    assert all_findings and all(f.verdict in ("confirmed", "rejected") for f in all_findings)
    # the mock verifier rejects weak-hash findings when SHA-256 is used
    token = next(r for r in results if r.file.endswith("TokenService.java"))
    assert any(f.category == "hash" and f.verdict == "rejected" for f in token.findings)
    ranked = ranked_findings(results)
    assert [f.risk for f in ranked] == sorted((f.risk for f in ranked), reverse=True)
    assert ranked[0].severity == "critical"


def test_no_verify_mode_leaves_findings_unverified(mock_client, fixtures):
    _, _, results, ledger = _run(mock_client, fixtures, verify=False)
    assert all(f.verdict is None for r in results for f in r.findings)
    assert "verify" not in ledger.summary()["stages"]


def test_cache_makes_reruns_free(mock_client, fixtures):
    _run(mock_client, fixtures)
    _, _, _, ledger2 = _run(mock_client, fixtures)
    s = ledger2.summary()
    assert s["total"]["input_tokens"] == 0
    assert all(v["cached_calls"] == v["calls"] for v in s["stages"].values())


def test_reports(mock_client, fixtures):
    cands, scanned, results, ledger = _run(mock_client, fixtures)
    meta = {"target": "fixtures", "model": mock_client.model, "files_scanned": scanned, "candidates": len(cands)}
    cost = ledger.summary(n_files=len(cands))
    assert cost["total"]["usd"] is not None and cost["per_file"]["tokens"] > 0
    j = to_json(results, cost, meta)
    assert j["findings"] and all(f["verdict"] != "rejected" for f in j["findings"])
    md = to_markdown(results, cost, meta)
    assert "Ranked findings" in md and "CWE-" in md
    sarif = to_sarif(results)
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
