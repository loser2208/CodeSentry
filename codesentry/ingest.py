"""Walk a repository and build candidates for the analyst agent."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator

from .models import Candidate
from .sinks import LANG_BY_EXT, match_sinks

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "build", "dist", "target", ".tox", ".mypy_cache"}
MAX_FILE_BYTES = 60_000  # larger files are skipped; analyst context is the whole file


def iter_source_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        if root.suffix in LANG_BY_EXT:
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.suffix in LANG_BY_EXT:
                yield p


def build_candidate(path: Path, root: Path) -> Candidate | None:
    language = LANG_BY_EXT.get(path.suffix)
    if language is None:
        return None
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        code = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    hits = match_sinks(code, language)
    if not hits:
        return None
    rel = str(path.relative_to(root)) if root.is_dir() else path.name
    lines = sorted({ln for v in hits.values() for ln in v})
    return Candidate(file=rel, language=language, categories=sorted(hits), sink_lines=lines, code=code, sinks=hits)


def collect_candidates(root: str | os.PathLike[str]) -> tuple[list[Candidate], int]:
    """Return (candidates, number of source files scanned)."""
    root_path = Path(root).resolve()
    candidates: list[Candidate] = []
    scanned = 0
    for path in iter_source_files(root_path):
        scanned += 1
        cand = build_candidate(path, root_path)
        if cand is not None:
            candidates.append(cand)
    return candidates, scanned
