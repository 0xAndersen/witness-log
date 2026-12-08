"""examples/swarm/run.py --release checks the downloaded CLI and wheel
against the release's SHA256SUMS. Through 0.7.2 the check passed when the
release had no SHA256SUMS, or when it had no line for a file: the
download then ran unchecked. run.py starts a swarm on import, so the
function is lifted out of its source."""

from __future__ import annotations

import __future__
import ast
import hashlib
import pathlib

RUN = pathlib.Path(__file__).resolve().parents[3] / "examples" / "swarm" / "run.py"


def _checksum_failures():
    tree = ast.parse(RUN.read_text())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "checksum_failures")
    code = compile(ast.Module(body=[fn], type_ignores=[]), str(RUN), "exec", flags=__future__.annotations.compiler_flag)
    ns: dict = {}
    exec(code, ns)  # noqa: S102 -- our own source
    return ns["checksum_failures"]


def test_every_download_must_be_listed_and_match():
    check = _checksum_failures()
    cli, whl = hashlib.sha256(b"cli").hexdigest(), hashlib.sha256(b"whl").hexdigest()
    files = {"cli.tar.gz": cli, "w.whl": whl}
    assert check(f"{cli}  cli.tar.gz\n{whl} *w.whl\n", files) == []
    assert check(f"{cli.upper()}  cli.tar.gz\n{whl}  w.whl\n", files) == []
    assert check(None, files) == ["the release has no SHA256SUMS asset; refusing to run unverified downloads"]
    assert check(f"{cli}  cli.tar.gz\n", files) == ["SHA256SUMS has no entry for w.whl"]
    bad = check(f"{cli}  cli.tar.gz\n{'0' * 64}  w.whl\n", files)
    assert len(bad) == 1 and bad[0].startswith("checksum mismatch for w.whl")
    assert check("", files) == ["SHA256SUMS has no entry for cli.tar.gz", "SHA256SUMS has no entry for w.whl"]
