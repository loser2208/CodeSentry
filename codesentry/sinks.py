"""Sink patterns for the static candidate pass.

The static pass is deliberately high-recall: it only decides which files and
categories are worth an LLM call. Precision comes from the analyst and verifier.
"""

from __future__ import annotations

import re

JAVA_SINKS: dict[str, list[str]] = {
    "sqli": [
        r"\.executeQuery\s*\(", r"\.executeUpdate\s*\(", r"\.execute\s*\(", r"\.prepareStatement\s*\(",
        r"\.prepareCall\s*\(", r"\.addBatch\s*\(", r"\.executeBatch\s*\(", r"\.queryFor\w*\s*\(",
        r"\.batchUpdate\s*\(", r"(?i)jdbctemplate", r"\.query\s*\(", r"\.update\s*\(\s*sql",
    ],
    "cmdi": [r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(", r"\.exec\s*\(", r"new\s+ProcessBuilder\s*\("],
    "pathtraver": [
        r"new\s+(java\.io\.)?File\s*\(", r"new\s+(java\.io\.)?FileInputStream\s*\(",
        r"new\s+(java\.io\.)?FileOutputStream\s*\(", r"new\s+(java\.io\.)?FileReader\s*\(",
        r"new\s+(java\.io\.)?FileWriter\s*\(", r"Paths\s*\.\s*get\s*\(", r"Files\s*\.\s*\w+\s*\(",
    ],
    "xss": [r"getWriter\s*\(\s*\)\s*\.\s*(print|println|write|format|printf|append)\s*\(", r"getWriter\s*\(\s*\)", r"PrintWriter"],
    "ldapi": [r"\.search\s*\(", r"DirContext", r"InitialDirContext"],
    "xpathi": [r"XPath\w*", r"\.evaluate\s*\(", r"\.compile\s*\("],
    "crypto": [r"Cipher\s*\.\s*getInstance\s*\("],
    "hash": [r"MessageDigest\s*\.\s*getInstance\s*\("],
    "weakrand": [r"new\s+(java\.util\.)?Random\s*\(", r"Math\s*\.\s*random\s*\(", r"SecureRandom", r"ThreadLocalRandom"],
    "securecookie": [r"new\s+(javax\.servlet\.http\.)?Cookie\s*\(", r"\.addCookie\s*\(", r"\.setSecure\s*\("],
    "trustbound": [r"getSession\s*\(\s*\)\s*\.\s*(setAttribute|putValue)\s*\(", r"session\s*\.\s*(setAttribute|putValue)\s*\("],
}

PYTHON_SINKS: dict[str, list[str]] = {
    "sqli": [r"\.execute(many)?\s*\(\s*f?[\"'].*(%|\{|\+)", r"\.execute(many)?\s*\(\s*\w+\s*[%+]", r"\.execute(many)?\s*\(\s*\w+\s*\)", r"text\s*\(\s*f[\"']"],
    "cmdi": [r"os\s*\.\s*(system|popen)\s*\(", r"subprocess\s*\.\s*\w+\s*\(.*shell\s*=\s*True", r"commands\s*\.\s*getoutput"],
    "pathtraver": [r"\bopen\s*\(", r"send_file\s*\(", r"os\s*\.\s*path\s*\.\s*join\s*\("],
    "xss": [r"Markup\s*\(", r"\|\s*safe\b", r"render_template_string\s*\(", r"make_response\s*\(\s*f[\"']"],
    "codeinj": [r"\beval\s*\(", r"\bexec\s*\("],
    "deserialization": [r"pickle\s*\.\s*loads?\s*\(", r"yaml\s*\.\s*load\s*\((?!.*SafeLoader)", r"marshal\s*\.\s*loads?\s*\("],
    "hash": [r"hashlib\s*\.\s*(md5|sha1)\s*\(", r"hashlib\s*\.\s*new\s*\(\s*[\"'](md5|sha1)"],
    "weakrand": [r"\brandom\s*\.\s*(random|randint|choice|getrandbits|randrange)\s*\("],
    "tlsverify": [r"verify\s*=\s*False"],
    "crypto": [r"DES\b", r"ARC4", r"MODE_ECB"],
}

_COMPILED: dict[str, dict[str, list[re.Pattern[str]]]] = {
    "java": {k: [re.compile(p) for p in v] for k, v in JAVA_SINKS.items()},
    "python": {k: [re.compile(p) for p in v] for k, v in PYTHON_SINKS.items()},
}

LANG_BY_EXT = {".java": "java", ".py": "python"}


def strip_comments(code: str, language: str) -> str:
    """Blank out comments while keeping line numbers and column positions."""

    def blank(m: re.Match[str]) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in m.group(0))

    if language == "java":
        code = re.sub(r"/\*.*?\*/", blank, code, flags=re.S)
        code = re.sub(r"//[^\n]*", blank, code)
    elif language == "python":
        code = re.sub(r"(?m)^\s*#[^\n]*", blank, code)
    return code


def match_sinks(code: str, language: str) -> dict[str, list[int]]:
    """Return {category: [1-based sink lines]} for every category with a match.

    Patterns run over the whole comment-stripped file, so chained calls split
    across lines (``response.getWriter()\n    .println(...)``) still match.
    """
    patterns = _COMPILED.get(language)
    if not patterns:
        return {}
    clean = strip_comments(code, language)
    hits: dict[str, set[int]] = {}
    for category, regexes in patterns.items():
        for r in regexes:
            for m in r.finditer(clean):
                hits.setdefault(category, set()).add(clean.count("\n", 0, m.start()) + 1)
    return {k: sorted(v) for k, v in hits.items()}
