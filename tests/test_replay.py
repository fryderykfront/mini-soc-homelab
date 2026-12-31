from __future__ import annotations

from pathlib import Path

from mini_soc.replay import run_attack_replay, write_reports


def test_attack_replay_achieves_full_recall_and_zero_fpr(tmp_path: Path) -> None:
    report = run_attack_replay(db_path=tmp_path / "replay.db")
    metrics = report["metrics"]

    assert metrics["true_positives"] == 8
    assert metrics["true_negatives"] == 4
    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["false_positive_rate"] == 0.0
    assert len(report["correlated_incidents"]) >= 1
    assert len(report["containment_summary"]["blocked_ips"]) >= 3
    assert len(report["containment_summary"]["isolated_hosts"]) >= 1

    json_out = tmp_path / "report.json"
    md_out = tmp_path / "report.md"
    write_reports(report, json_out=json_out, md_out=md_out)
    assert json_out.exists()
    assert md_out.exists()
    md_text = md_out.read_text(encoding="utf-8")
    assert "MITRE ATT&CK Coverage" in md_text
    assert "False-Positive Tuning Notes" in md_text
