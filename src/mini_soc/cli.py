from __future__ import annotations

from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from mini_soc.api import create_app
from mini_soc.config import Settings
from mini_soc.config_validator import validate_all_configs
from mini_soc.replay import run_attack_replay, write_reports

app = typer.Typer(
    name="mini-soc",
    help="Open-Source Mini-SOC Home Lab (SIEM + IDS + SOAR) CLI.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def serve(
    host: str = typer.Option("0.0.0.0", help="Bind host"),
    port: int = typer.Option(8090, help="Bind port"),
) -> None:
    """Start the FastAPI SOAR webhook & containment server."""
    settings = Settings(host=host, port=port)
    uvicorn.run(create_app(settings), host=host, port=port)


@app.command("validate-configs")
def validate_configs(
    root: Path = typer.Option(Path("."), help="Repository root directory"),
) -> None:
    """Validate all Wazuh, Suricata, Sysmon, auditd, n8n, and Docker Compose configs."""
    results = validate_all_configs(root)
    table = Table(title="Mini-SOC Configuration Validation")
    table.add_column("File", style="cyan")
    table.add_column("Type", style="magenta")
    table.add_column("Status")
    table.add_column("Detail")

    failed = 0
    for item in results:
        status = "[green]PASS[/green]" if item.ok else "[red]FAIL[/red]"
        if not item.ok:
            failed += 1
        table.add_row(item.path, item.kind, status, item.detail)

    console.print(table)
    if failed:
        raise typer.Exit(code=1)


@app.command()
def replay(
    json_out: Path = typer.Option(
        Path("reports/detection_effectiveness_report.json"),
        help="Path for JSON effectiveness report",
    ),
    md_out: Path = typer.Option(
        Path("reports/detection_effectiveness_report.md"),
        help="Path for Markdown effectiveness report",
    ),
    db_path: Path = typer.Option(
        Path("data/replay_soc.db"),
        help="SQLite DB path for replay run",
    ),
) -> None:
    """Run Atomic Red Team + benign baseline replay and generate SOC effectiveness report."""
    report = run_attack_replay(db_path=db_path)
    write_reports(report, json_out=json_out, md_out=md_out)

    metrics = report["metrics"]
    console.print(
        f"[bold green]Replay complete![/bold green] "
        f"TP={metrics['true_positives']} FP={metrics['false_positives']} "
        f"FN={metrics['false_negatives']} TN={metrics['true_negatives']} | "
        f"Precision={metrics['precision']:.1%} Recall={metrics['recall']:.1%} "
        f"FPR={metrics['false_positive_rate']:.1%} | "
        f"MTTD={metrics['mttd_ms']:.2f}ms MTTC={metrics['mttc_ms']:.2f}ms"
    )
    console.print(f"Reports written to [cyan]{md_out}[/cyan] and [cyan]{json_out}[/cyan]")
