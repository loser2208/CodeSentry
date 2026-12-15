"""Load the OWASP Benchmark v1.2 test cases and their ground-truth labels.

The benchmark (GPL-2.0) is not vendored; fetch it with scripts/fetch_owasp_benchmark.sh.
Each test case is one servlet file that either contains a real vulnerability of its
category or a deliberately safe look-alike, which is what makes it good for measuring
false positives.
"""

from __future__ import annotations

import csv
import random
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

TESTCODE = Path("src/main/java/org/owasp/benchmark/testcode")


@dataclass(frozen=True)
class TestCase:
    __test__ = False  # not a pytest class

    name: str
    category: str
    real: bool
    cwe: int
    path: Path


def load_cases(bench_dir: str | Path) -> list[TestCase]:
    bench = Path(bench_dir)
    expected = bench / "expectedresults-1.2.csv"
    if not expected.exists():
        raise SystemExit(f"{expected} not found. Run scripts/fetch_owasp_benchmark.sh first.")
    cases = []
    with expected.open(newline="") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            name, category, real, cwe = row[0].strip(), row[1].strip(), row[2].strip().lower(), row[3].strip()
            cases.append(TestCase(name, category, real == "true", int(cwe), bench / TESTCODE / f"{name}.java"))
    return cases


def stratified_sample(cases: list[TestCase], n: int | None, seed: int = 7) -> list[TestCase]:
    """Equal draws from every (category, real/fake) cell so small categories are not drowned out."""
    if not n or n >= len(cases):
        return list(cases)
    rng = random.Random(seed)
    cells: dict[tuple[str, bool], list[TestCase]] = defaultdict(list)
    for c in cases:
        cells[(c.category, c.real)].append(c)
    keys = sorted(cells)
    per_cell = n // len(keys)
    if per_cell == 0:  # fewer slots than cells: one case from each of n random cells
        keys, per_cell = sorted(rng.sample(keys, n)), 1
    picked: list[TestCase] = []
    for key in keys:
        pool = sorted(cells[key], key=lambda c: c.name)
        picked.extend(rng.sample(pool, min(per_cell, len(pool))))
    if len(picked) < n:
        rest = sorted(set(cases) - set(picked), key=lambda c: c.name)
        picked.extend(rng.sample(rest, min(n - len(picked), len(rest))))
    return sorted(picked, key=lambda c: c.name)
