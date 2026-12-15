from codesentry.ingest import collect_candidates
from codesentry.sinks import match_sinks, strip_comments


def test_chained_call_across_lines_is_matched():
    code = 'class A {\n  void f() {\n    response.getWriter()\n        .println(x);\n  }\n}\n'
    hits = match_sinks(code, "java")
    assert "xss" in hits and hits["xss"][0] == 3


def test_comments_are_ignored_but_lines_preserved():
    code = "/* Runtime.getRuntime().exec(cmd) */\nint x = 1; // new java.util.Random()\n"
    assert match_sinks(code, "java") == {}
    assert strip_comments(code, "java").count("\n") == code.count("\n")


def test_python_sinks():
    hits = match_sinks("import os\nos.system(cmd)\nx = pickle.loads(b)\n", "python")
    assert hits["cmdi"] == [2]
    assert hits["deserialization"] == [3]


def test_collect_candidates(fixtures):
    cands, scanned = collect_candidates(fixtures)
    files = {c.file: c for c in cands}
    assert scanned == 4
    assert "python/clean.py" not in files  # only a commented-out sink
    assert {"sqli", "xss"} <= set(files["java/UserSearch.java"].categories)
    assert {"weakrand", "hash"} <= set(files["java/TokenService.java"].categories)
    assert {"cmdi", "deserialization", "hash", "tlsverify"} <= set(files["python/app.py"].categories)
