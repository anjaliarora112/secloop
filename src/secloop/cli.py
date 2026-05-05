"""SecLoop CLI entry point."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import click
from rich.console import Console
from rich.table import Table

from secloop.config import AnalysisDepth, FeedbackMode, SecLoopConfig

if TYPE_CHECKING:
    from secloop.core.models import Finding

console = Console()


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


@click.group()
@click.version_option(version="1.0.0", prog_name="secloop")
def main() -> None:
    """SecLoop: Unified Adaptive Security Testing Framework."""


@main.command()
@click.argument("project_path", type=click.Path(exists=True), default=".")
@click.option("--depth", type=click.Choice(["shallow", "standard", "deep"]), default="standard")
@click.option("--feedback", type=click.Choice(["open_loop", "closed_loop"]), default="closed_loop")
@click.option("--base-ref", default="HEAD~1", help="Git ref for incremental analysis")
@click.option("--max-iterations", default=10, help="Max feedback loop iterations")
@click.option("--output", "-o", type=click.Path(), default=".secloop", help="Output directory")
@click.option("--languages", "-l", multiple=True, help="Languages to analyse")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
@click.option("--no-cache", is_flag=True, help="Disable result caching")
@click.option(
    "--fail-on-critical", default=0, type=int, help="Max critical findings before failure"
)
@click.option("--fail-on-high", default=0, type=int, help="Max high findings before failure")
def scan(
    project_path: str,
    depth: str,
    feedback: str,
    base_ref: str,
    max_iterations: int,
    output: str,
    languages: tuple[str, ...],
    verbose: bool,
    no_cache: bool,
    fail_on_critical: int,
    fail_on_high: int,
) -> None:
    """Run a full security analysis on a project."""
    _setup_logging(verbose)

    config = SecLoopConfig(
        project_root=Path(project_path),
        output_dir=Path(output),
        analysis_depth=AnalysisDepth(depth),
        feedback_mode=FeedbackMode(feedback),
        max_iterations=max_iterations,
        languages=list(languages) if languages else ["python", "javascript", "java", "go", "cpp"],
        cache_enabled=not no_cache,
    )

    from secloop.core.engine import SecLoopEngine

    engine = SecLoopEngine(config)
    try:
        session = engine.run(base_ref=base_ref)

        _display_results(session.findings)

        passed, message = engine.check_gate(fail_on_critical, fail_on_high)
        if not passed:
            console.print(f"\n[bold red]{message}[/bold red]")
            sys.exit(1)
        else:
            console.print(f"\n[bold green]{message}[/bold green]")

    finally:
        engine.close()


@main.command()
@click.argument("project_path", type=click.Path(exists=True), default=".")
@click.option("--verbose", "-v", is_flag=True)
def detect_languages(project_path: str, verbose: bool) -> None:
    """Detect programming languages used in a project."""
    _setup_logging(verbose)

    from secloop.polyglot.registry import LanguageRegistry

    registry = LanguageRegistry()
    files = registry.scan_directory(Path(project_path))

    table = Table(title="Detected Languages")
    table.add_column("Language", style="cyan")
    table.add_column("Files", style="green", justify="right")

    for lang, file_list in sorted(files.items(), key=lambda x: -len(x[1])):
        table.add_row(lang, str(len(file_list)))

    console.print(table)


@main.command()
@click.argument("project_path", type=click.Path(exists=True), default=".")
@click.option("--output", "-o", type=click.Path(), default=".secloop")
def init(project_path: str, output: str) -> None:
    """Initialise SecLoop in a project directory."""
    output_dir = Path(project_path) / output
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "cache").mkdir(exist_ok=True)
    (output_dir / "reports").mkdir(exist_ok=True)

    config_file = output_dir / "config.yaml"
    if not config_file.exists():
        config_file.write_text(
            "# SecLoop Configuration\n"
            "analysis_depth: standard\n"
            "feedback_mode: closed_loop\n"
            "max_iterations: 10\n"
            "languages:\n"
            "  - python\n"
            "  - javascript\n"
            "  - java\n"
            "  - go\n"
            "  - cpp\n"
        )

    console.print(f"[green]SecLoop initialised in {output_dir}[/green]")


@main.command()
@click.argument("finding_id")
@click.option(
    "--decision",
    type=click.Choice(["true_positive", "false_positive", "needs_review"]),
    required=True,
)
@click.option("--engineer", default="", help="Engineer name")
@click.option("--notes", default="", help="Triage notes")
@click.option("--db", default=".secloop/secloop.db", help="Database path")
def triage(finding_id: str, decision: str, engineer: str, notes: str, db: str) -> None:
    """Record a triage decision for a finding."""
    from secloop.storage.db import SecLoopDB

    db_instance = SecLoopDB(f"sqlite:///{db}")
    db_instance.save_triage(finding_id, decision, engineer, notes)
    console.print(f"[green]Triage recorded: {finding_id} → {decision}[/green]")
    db_instance.close()


@main.command()
@click.option("--db", default=".secloop/secloop.db", help="Database path")
@click.option("--session-id", default=None, help="Filter by session ID")
def findings(db: str, session_id: str | None) -> None:
    """List findings from the database."""
    from secloop.storage.db import SecLoopDB

    db_instance = SecLoopDB(f"sqlite:///{db}")
    results = db_instance.get_findings(session_id)

    if not results:
        console.print("[yellow]No findings found[/yellow]")
        return

    table = Table(title=f"Security Findings ({len(results)} total)")
    table.add_column("ID", style="dim")
    table.add_column("Severity", style="bold")
    table.add_column("Type")
    table.add_column("File")
    table.add_column("Message", max_width=60)

    for f in results:
        severity_style = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "blue",
        }.get(f["severity"], "")
        table.add_row(
            f["id"][:8],
            f"[{severity_style}]{f['severity']}[/{severity_style}]",
            f["vulnerability_class"],
            f"{f['file_path']}:{f['start_line']}",
            f["message"][:60],
        )

    console.print(table)
    db_instance.close()


def _display_results(findings_list: list[Finding]) -> None:
    """Display findings in a rich table."""
    if not findings_list:
        console.print("\n[bold green]No security findings detected[/bold green]")
        return

    table = Table(title=f"Security Findings ({len(findings_list)} total)")
    table.add_column("Severity", style="bold")
    table.add_column("Type")
    table.add_column("File")
    table.add_column("Line", justify="right")
    table.add_column("Confidence", justify="right")
    table.add_column("Message", max_width=60)

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(findings_list, key=lambda f: severity_order.get(f.severity.value, 5))

    for f in sorted_findings[:50]:
        severity_style = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "blue",
            "info": "dim",
        }.get(f.severity.value, "")
        table.add_row(
            f"[{severity_style}]{f.severity.value.upper()}[/{severity_style}]",
            f.vulnerability_class.value,
            f.file_path.split("/")[-1] if f.file_path else "",
            str(f.start_line),
            f"{f.confidence:.0%}",
            f.message[:60],
        )

    console.print(table)

    if len(findings_list) > 50:
        console.print(f"\n... and {len(findings_list) - 50} more findings")


if __name__ == "__main__":
    main()
