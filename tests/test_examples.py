"""Run the examples, so a change that breaks them fails the test suite."""

import json
import sys
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
sys.path.insert(0, str(EXAMPLES))

import appendix_c  # noqa: E402
import tamper_demo  # noqa: E402


def test_appendix_c_example_passes_verify(tmp_path, capsys):
    assert appendix_c.main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "Result: PASS" in out
    assert "ends at the expected head hash" in out
    lines = (tmp_path / "session.jsonl").read_bytes().splitlines()
    assert len(lines) == 1 + 18  # session record plus seq 0-17
    head = (tmp_path / "head.txt").read_text(encoding="utf-8").strip()
    assert head.startswith("sha256:")
    assert json.loads((tmp_path / "profile.json").read_text(encoding="utf-8"))["profile_hash"]


def test_tamper_demo_three_acts(tmp_path, capsys):
    assert tamper_demo.main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert out.count("Result: FAIL") == 2 and out.count("Result: PASS") == 1
    assert "Demo worked as expected." in out
