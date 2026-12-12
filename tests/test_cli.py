import json

import pytest
from conftest import SAMPLES

from phish_triage.analyzer import analyze_file
from phish_triage.cli import main

EXPECTED = {
    "benign_newsletter.eml": "Low",
    "benign_it_notice.eml": "Low",
    "phish_credential_lure.eml": "High",
    "phish_invoice_attachment.eml": "High",
    "phish_link_obfuscation.eml": "High",
    "phish_bec_gift_cards.eml": "Medium",
}


@pytest.mark.parametrize("name,verdict", EXPECTED.items())
def test_sample_verdicts(name, verdict):
    assert analyze_file(SAMPLES / name).verdict == verdict


def test_every_sample_is_covered():
    assert {p.name for p in SAMPLES.glob("*.eml")} == set(EXPECTED)


def test_cli_writes_both_reports(tmp_path, capsys):
    code = main([str(SAMPLES / "phish_invoice_attachment.eml"), "-o", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "HIGH risk" in out
    assert (tmp_path / "phish_invoice_attachment.md").exists()
    assert (tmp_path / "phish_invoice_attachment.html").exists()


def test_cli_json_output(tmp_path, capsys):
    main([str(SAMPLES / "phish_bec_gift_cards.eml"), "--json", "-f", "none", "-o", str(tmp_path)])
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "Medium"
    assert data["reply_to_domain"] == "example.com"
    assert not any(tmp_path.iterdir())


def test_cli_ai_summary_without_key(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    main([str(SAMPLES / "benign_newsletter.eml"), "--ai-summary", "-f", "none"])
    assert "Skipped: ANTHROPIC_API_KEY is not set." in capsys.readouterr().out


def test_cli_missing_file(capsys):
    assert main(["does-not-exist.eml"]) == 1
    assert "not a file" in capsys.readouterr().err
