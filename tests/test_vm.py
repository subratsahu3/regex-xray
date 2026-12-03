"""Tests for regex-xray trace VM, ReDoS detector, and CLI."""

from __future__ import annotations

import json

from regex_xray.cli import main
from regex_xray.vm import analyze_redos, trace_regex


def test_trace_regex_records_backtracks_and_match_span() -> None:
    res = trace_regex(r"^(a|ab)+c$", "aabc")
    assert res.matched is True
    assert res.match_span == (0, 4)
    assert res.backtracks >= 1
    assert any(s.action == "BACKTRACK" for s in res.trace)


def test_redos_profiler_catches_exponential_vs_linear() -> None:
    bad = analyze_redos(r"(a+)+b", max_steps=4000)
    assert "EXPONENTIAL" in bad.classification
    assert bad.static_warnings
    assert bad.suggested_rewrite is not None

    quad = analyze_redos(r"[a-z]+b", max_steps=4000)
    assert "QUADRATIC" in quad.classification
    assert quad.suggested_rewrite is not None

    good = analyze_redos(r"^[a-z]+b", max_steps=4000)
    assert "LINEAR" in good.classification


def test_cli_redos_exit_code_2_and_json_output(capsys) -> None:
    rc = main(["redos", "(a+)+b", "--max-steps", "3000", "--format", "json"])
    assert rc == 2
    data = json.loads(capsys.readouterr().out)
    assert "EXPONENTIAL" in data["classification"]
