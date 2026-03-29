"""
ReconBot CLI — built with Typer + Rich.
Entry point: reconbot scan <domain>
"""

import asyncio
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.table import Table
from rich import box
from rich.text import Text

from reconbot.core.models import RiskLevel

app = typer.Typer(
    name="reconbot",
    help="ReconBot — Automated passive reconnaissance framework",
    add_completion=False,
)
console = Console()

RISK_COLORS = {
    RiskLevel.CRITICAL: "bold red",
    RiskLevel.HIGH: "bold orange1",
    RiskLevel.MEDIUM: "bold yellow",
    RiskLevel.LOW: "bold blue",
    RiskLevel.INFO: "dim",
}

BANNER = """
[bold cyan]
██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██████╗  ██████╗ ████████╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔══██╗██╔═══██╗╚══██╔══╝
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║██████╔╝██║   ██║   ██║   
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██╔══██╗██║   ██║   ██║   
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██████╔╝╚██████╔╝   ██║   
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═════╝  ╚═════╝    ╚═╝   
[/bold cyan]
[dim]Automated Passive Reconnaissance Framework[/dim]
"""


def _print_banner() -> None:
    console.print(BANNER)


def _print_summary(result) -> None:
    """Print a Rich summary table after scan completes."""
    risk_color = RISK_COLORS.get(result.risk_label, "white")

    console.print()
    console.print(Panel(
        f"[bold]{result.domain}[/bold]  |  "
        f"Scan ID: [cyan]{result.scan_id}[/cyan]  |  "
        f"Duration: [green]{result.duration_seconds}s[/green]  |  "
        f"Risk: [{risk_color}]{result.risk_score}/100 {result.risk_label.upper()}[/{risk_color}]",
        title="[bold]Scan Complete[/bold]",
        border_style="cyan",
    ))

    # Findings table
    if result.all_findings:
        table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan")
        table.add_column("Risk", width=10)
        table.add_column("Finding", min_width=40)
        table.add_column("Source", width=15)

        for f in sorted(result.all_findings, key=lambda x: list(RiskLevel).index(x.risk)):
            color = RISK_COLORS.get(f.risk, "white")
            table.add_row(
                Text(f.risk.upper(), style=color),
                f.title,
                f"[dim]{f.source}[/dim]",
            )
        console.print(table)

    # Stats
    stats = Table(box=box.SIMPLE, show_header=False)
    stats.add_column("Key", style="dim")
    stats.add_column("Value", style="bold")

    sub_count = result.subdomains.total if result.subdomains else 0
    breach_count = len(result.breaches.breaches) if result.breaches else 0
    leak_count = len(result.github_dorks.leaks) if result.github_dorks else 0

    stats.add_row("Subdomains", str(sub_count))
    stats.add_row("Breaches", str(breach_count))
    stats.add_row("GitHub Leaks", str(leak_count))
    stats.add_row("Total Findings", str(len(result.all_findings)))
    console.print(stats)

    if result.executive_summary:
        console.print(Panel(
            result.executive_summary,
            title="[bold]Executive Summary[/bold]",
            border_style="dim",
        ))


@app.command()
def scan(
    domain: str = typer.Argument(..., help="Target domain (e.g. example.com)"),
    pdf: bool = typer.Option(False, "--pdf", help="Export PDF report"),
    skip_github: bool = typer.Option(False, "--skip-github", help="Skip GitHub dorking"),
    skip_llm: bool = typer.Option(False, "--skip-llm", help="Skip LLM executive summary"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress banner and progress"),
) -> None:
    """Run a full passive recon scan against a single domain."""
    if not quiet:
        _print_banner()

    # Validate domain
    if domain.startswith("http") or "/" in domain:
        console.print("[red]Provide a bare domain, not a URL (e.g. example.com)[/red]")
        raise typer.Exit(1)

    from reconbot.main import scan as _scan

    async def _run() -> None:
        if quiet:
            result = await _scan(domain, pdf=pdf, skip_github=skip_github, skip_llm=skip_llm)
        else:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                console=console,
                transient=False,
            ) as progress:
                task = progress.add_task("Initialising...", total=100)

                async def _cb(step: str, pct: int) -> None:
                    progress.update(task, description=f"[cyan]{step}[/cyan]", completed=pct)

                result = await _scan(
                    domain, pdf=pdf, skip_github=skip_github,
                    skip_llm=skip_llm, progress_callback=_cb,
                )

        if not quiet:
            _print_summary(result)

        from reconbot.report.generator import generate_reports
        # Paths already generated inside scan(), just show them
        output_dir = __import__("reconbot.config", fromlist=["settings"]).settings.scan_output_dir / domain
        console.print(f"\n[bold green]Reports:[/bold green] {output_dir}/")

    asyncio.run(_run())


@app.command()
def multi(
    domains_file: Path = typer.Argument(..., help="File with one domain per line"),
    pdf: bool = typer.Option(False, "--pdf"),
    skip_github: bool = typer.Option(False, "--skip-github"),
    skip_llm: bool = typer.Option(False, "--skip-llm"),
) -> None:
    """Scan multiple domains from a file."""
    if not domains_file.exists():
        console.print(f"[red]File not found: {domains_file}[/red]")
        raise typer.Exit(1)

    domains = [d.strip() for d in domains_file.read_text().splitlines() if d.strip()]
    console.print(f"[cyan]Scanning {len(domains)} domain(s)...[/cyan]")

    from reconbot.main import scan_multiple

    async def _run() -> None:
        results = await scan_multiple(domains, pdf=pdf, skip_github=skip_github, skip_llm=skip_llm)
        for r in results:
            risk_color = RISK_COLORS.get(r.risk_label, "white")
            console.print(
                f"  [bold]{r.domain}[/bold] — "
                f"[{risk_color}]{r.risk_score}/100 {r.risk_label.upper()}[/{risk_color}] — "
                f"{r.subdomains.total if r.subdomains else 0} subdomains"
            )

    asyncio.run(_run())


@app.command()
def history(
    domain: str = typer.Argument("", help="Filter by domain (leave empty for all)"),
    limit: int = typer.Option(20, "--limit", "-n"),
) -> None:
    """Show scan history from the local database."""
    from reconbot.core.database import Database

    async def _run() -> None:
        db = Database()
        await db.init()
        filter_domain = domain if domain else None
        scans = await db.list_scans(domain=filter_domain, limit=limit)

        if not scans:
            console.print("[dim]No scans found.[/dim]")
            return

        table = Table(box=box.ROUNDED, header_style="bold cyan")
        table.add_column("Scan ID", width=10)
        table.add_column("Domain")
        table.add_column("Date")
        table.add_column("Risk Score", width=12)
        table.add_column("Label", width=10)

        for s in scans:
            risk = s.get("risk_label", "info")
            color = RISK_COLORS.get(RiskLevel(risk), "white")
            table.add_row(
                s["scan_id"],
                s["domain"],
                s["started_at"][:19],
                str(s.get("risk_score", "—")),
                Text(risk.upper(), style=color),
            )
        console.print(table)

    asyncio.run(_run())


def main() -> None:
    app()


if __name__ == "__main__":
    main()
