from __future__ import annotations

import argparse
from pathlib import Path

from mini_soc.replay import run_attack_replay, write_reports


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Mini-SOC Home Lab attack replay demo.")
    parser.add_argument(
        "--json-out",
        type=Path,
        default=Path("reports/detection_effectiveness_report.json"),
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=Path("reports/detection_effectiveness_report.md"),
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=Path("data/replay_soc.db"),
    )
    args = parser.parse_args()

    report = run_attack_replay(db_path=args.db_path)
    write_reports(report, json_out=args.json_out, md_out=args.md_out)
    m = report["metrics"]
    print(
        f"Mini-SOC Demo Complete | TP={m['true_positives']} FP={m['false_positives']} "
        f"FN={m['false_negatives']} TN={m['true_negatives']} | "
        f"Precision={m['precision']:.1%} Recall={m['recall']:.1%} "
        f"FPR={m['false_positive_rate']:.1%} | "
        f"MTTD={m['mttd_ms']:.2f}ms MTTC={m['mttc_ms']:.2f}ms"
    )


if __name__ == "__main__":
    main()
