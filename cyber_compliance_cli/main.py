from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from .editor import AssessmentEditorApp
from .assessment_schema import validate_assessment
from .diffing import DiffInputError, compare_assessments
from .io_csv import CsvImportError, export_assessment_csv, import_assessment_csv
from .reporting import write_markdown_report, write_pdf_report
from .mcp_client import (
    AssessmentLoadError,
    InvalidFrameworkError,
    MCPUnavailableError,
    VALID_TRANSPORTS,
    get_requirements,
    list_requirement_frameworks,
    load_assessment,
    parse_server_command,
    summarize_all,
    summarize_framework,
)
from .tui import CyberComplianceApp
from .data.framework_catalog import list_controls, list_frameworks

app = typer.Typer(help="Cyber security compliance CLI")
console = Console()


def _normalize_transport(transport: str) -> str:
    value = transport.lower().strip()
    if value not in VALID_TRANSPORTS:
        console.print(f"[red]Unsupported transport:[/red] {transport}")
        console.print(f"Use one of: {', '.join(sorted(VALID_TRANSPORTS))}")
        raise typer.Exit(code=1)
    return value


def _validate_server_command(server_command: str) -> str:
    try:
        parse_server_command(server_command)
    except MCPUnavailableError as exc:
        console.print(f"[red]Invalid --server-command:[/red] {exc}")
        raise typer.Exit(code=1)
    return server_command


@app.command()
def dashboard(
    assessment_file: str = typer.Option("assessment.json", help="Path to assessment JSON."),
    org_type: str = typer.Option("saas", help="Organization type for checklist generation."),
    transport: str = typer.Option("python", help="Transport: python|stdio"),
    server_command: str = typer.Option("cyber-compliance-mcp", help="MCP server command for stdio mode."),
) -> None:
    """Launch beautiful TUI dashboard using live data from MCP logic."""
    transport = _normalize_transport(transport)
    server_command = _validate_server_command(server_command)
    try:
        data = summarize_all(
            assessment_file,
            org_type=org_type,
            transport=transport,
            server_command=server_command,
        )
    except (MCPUnavailableError, AssessmentLoadError) as exc:
        console.print(f"[red]Unable to load dashboard:[/red] {exc}")
        raise typer.Exit(code=2)

    CyberComplianceApp(
        data,
        assessment_file=assessment_file,
        org_type=org_type,
        transport=transport,
        server_command=server_command,
    ).run()


@app.command()
def edit(
    assessment_file: str = typer.Option("assessment.json", help="Path to assessment JSON."),
    org_type: str = typer.Option("saas", help="Organization type for checklist generation."),
    transport: str = typer.Option("python", help="Transport: python|stdio"),
    server_command: str = typer.Option("cyber-compliance-mcp", help="MCP server command for stdio mode."),
) -> None:
    """Interactive TUI editor to update control statuses."""
    transport = _normalize_transport(transport)
    server_command = _validate_server_command(server_command)
    try:
        AssessmentEditorApp(
            assessment_file=assessment_file,
            org_type=org_type,
            transport=transport,
            server_command=server_command,
        ).run()
    except (MCPUnavailableError, AssessmentLoadError) as exc:
        console.print(f"[red]Unable to open editor:[/red] {exc}")
        raise typer.Exit(code=2)


@app.command()
def checklist(
    framework: str = typer.Option(..., help="Framework: nist_csf|iso27001|soc2|cis_v8"),
    assessment_file: str = typer.Option("assessment.json", help="Path to assessment JSON."),
    org_type: str = typer.Option("saas", help="Organization type."),
    transport: str = typer.Option("python", help="Transport: python|stdio"),
    server_command: str = typer.Option("cyber-compliance-mcp", help="MCP server command for stdio mode."),
) -> None:
    """Print control checklist summary via MCP logic."""
    transport = _normalize_transport(transport)
    server_command = _validate_server_command(server_command)
    try:
        assessment = load_assessment(assessment_file)
        summary = summarize_framework(
            framework.lower().strip(),
            assessment,
            org_type,
            transport=transport,
            server_command=server_command,
        )
    except InvalidFrameworkError as exc:
        console.print(f"[red]Unsupported framework:[/red] {exc}")
        raise typer.Exit(code=1) from None
    except (MCPUnavailableError, AssessmentLoadError) as exc:
        console.print(f"[red]Unable to build checklist:[/red] {exc}")
        raise typer.Exit(code=2)

    table = Table(title=f"{framework.upper()} Compliance Summary")
    table.add_column("Metric")
    table.add_column("Value")

    table.add_row("Risk score", f"{summary.get('risk_score')}%")
    table.add_row("Risk level", str(summary.get("risk_level", "")).upper())
    table.add_row("Implemented", str(summary.get("implemented", 0)))
    table.add_row("Partial", str(summary.get("partial", 0)))
    table.add_row("Missing", str(summary.get("missing", 0)))
    table.add_row("Controls total", str(summary.get("controls_total", 0)))

    console.print(table)


@app.command()
def score(
    framework: str = typer.Option(..., help="Framework label"),
    implemented: int = typer.Option(0, min=0),
    partial: int = typer.Option(0, min=0),
    missing: int = typer.Option(0, min=0),
) -> None:
    """Calculate and print a weighted risk score (manual mode)."""
    total = implemented + partial + missing
    if total == 0:
        console.print("[yellow]No controls provided.[/yellow]")
        raise typer.Exit()

    weighted_risk = ((partial * 5) + (missing * 10)) / (total * 10) * 100
    if weighted_risk < 25:
        level = "low"
        color = "green"
    elif weighted_risk < 50:
        level = "medium"
        color = "yellow"
    elif weighted_risk < 75:
        level = "high"
        color = "orange3"
    else:
        level = "critical"
        color = "red"

    console.print(f"Framework: [bold]{framework}[/bold]")
    console.print(f"Risk Score: [bold {color}]{weighted_risk:.2f}%[/bold {color}]")
    console.print(f"Risk Level: [bold {color}]{level.upper()}[/bold {color}]")


@app.command()
def export_csv(
    assessment_file: str = typer.Option("assessment.json", help="Path to assessment JSON."),
    output_csv: str = typer.Option("assessment.csv", help="Output CSV path."),
) -> None:
    """Export assessment control statuses to CSV."""
    try:
        out = export_assessment_csv(assessment_file, output_csv)
    except AssessmentLoadError as exc:
        console.print(f"[red]Export failed:[/red] {exc}")
        raise typer.Exit(code=1)
    console.print(f"[green]Exported CSV[/green] {out}")


@app.command()
def import_csv(
    input_csv: str = typer.Option(..., help="Input CSV path."),
    assessment_file: str = typer.Option("assessment.json", help="Path to assessment JSON."),
) -> None:
    """Import assessment control statuses from CSV."""
    try:
        import_assessment_csv(input_csv, assessment_file)
    except (CsvImportError, AssessmentLoadError) as exc:
        console.print(f"[red]Import failed:[/red] {exc}")
        raise typer.Exit(code=1)
    console.print(f"[green]Imported CSV[/green] {input_csv} -> {assessment_file}")


@app.command()
def report(
    assessment_file: str = typer.Option("assessment.json", help="Path to assessment JSON."),
    output: str = typer.Option("compliance-report.md", help="Report output file."),
    format: str = typer.Option("md", help="Report format: md|pdf"),
    org_type: str = typer.Option("saas", help="Organization type for checklist generation."),
    transport: str = typer.Option("python", help="Transport: python|stdio"),
    server_command: str = typer.Option("cyber-compliance-mcp", help="MCP server command for stdio mode."),
) -> None:
    """Generate compliance report (Markdown/PDF)."""
    transport = _normalize_transport(transport)
    server_command = _validate_server_command(server_command)
    try:
        data = summarize_all(
            assessment_file, org_type=org_type, transport=transport, server_command=server_command
        )
    except (MCPUnavailableError, AssessmentLoadError) as exc:
        console.print(f"[red]Unable to generate report:[/red] {exc}")
        raise typer.Exit(code=2)

    fmt = format.lower().strip()
    if fmt == "md":
        out = write_markdown_report(output, data)
    elif fmt == "pdf":
        try:
            out = write_pdf_report(output, data)
        except RuntimeError as exc:
            console.print(f"[red]{exc}[/red]")
            console.print("Install optional dependency: pip install reportlab")
            raise typer.Exit(code=2)
    else:
        console.print("[red]format must be md or pdf[/red]")
        raise typer.Exit(code=1)
    console.print(f"[green]Report written[/green] {out}")


@app.command("validate-assessment")
def validate_assessment_cmd(
    assessment_file: str = typer.Option("assessment.json", help="Path to assessment JSON."),
) -> None:
    """Validate assessment schema and status values."""
    path = Path(assessment_file)
    if not path.exists():
        console.print(f"[red]File not found:[/red] {assessment_file}")
        raise typer.Exit(code=1)

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        console.print(f"[red]Invalid JSON:[/red] {exc}")
        raise typer.Exit(code=1)

    errors = validate_assessment(data)
    if errors:
        console.print("[red]Assessment invalid:[/red]")
        for e in errors:
            console.print(f" - {e}")
        raise typer.Exit(code=1)

    console.print("[green]Assessment schema valid[/green]")


@app.command("diff")
def diff_cmd(
    old_file: str = typer.Option(..., help="Baseline assessment JSON."),
    new_file: str = typer.Option(..., help="Current assessment JSON."),
) -> None:
    """Compare two assessments and show progress/regressions."""
    p_old = Path(old_file)
    p_new = Path(new_file)
    if not p_old.exists() or not p_new.exists():
        console.print("[red]Both --old-file and --new-file must exist[/red]")
        raise typer.Exit(code=1)

    try:
        old = json.loads(p_old.read_text(encoding="utf-8"))
        new = json.loads(p_new.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        console.print(f"[red]Invalid JSON:[/red] {exc}")
        raise typer.Exit(code=1)

    if not isinstance(old, dict) or not isinstance(new, dict):
        console.print("[red]Both assessment files must contain a JSON object[/red]")
        raise typer.Exit(code=1)

    try:
        out = compare_assessments(old, new)
    except DiffInputError as exc:
        console.print(f"[red]Unable to diff assessments:[/red] {exc}")
        raise typer.Exit(code=1) from None

    console.print(f"Improved: [green]{len(out['improved'])}[/green]")
    console.print(f"Regressed: [red]{len(out['regressed'])}[/red]")
    console.print(f"Unchanged: {out['unchanged_count']}")

    if out["improved"]:
        console.print("\n[green]Top improvements:[/green]")
        for row in out["improved"][:10]:
            console.print(f" - {row['framework']} | {row['control']} : {row['from']} -> {row['to']}")

    if out["regressed"]:
        console.print("\n[red]Regressions:[/red]")
        for row in out["regressed"][:10]:
            console.print(f" - {row['framework']} | {row['control']} : {row['from']} -> {row['to']}")


@app.command("export-bundle")
def export_bundle(
    assessment_file: str = typer.Option("assessment.json", help="Path to assessment JSON."),
    output_dir: str = typer.Option("bundle", help="Output directory."),
    org_type: str = typer.Option("saas", help="Organization type for checklist generation."),
    transport: str = typer.Option("python", help="Transport: python|stdio"),
    server_command: str = typer.Option("cyber-compliance-mcp", help="MCP server command for stdio mode."),
) -> None:
    """Export CSV + Markdown (+PDF if available) into one folder."""
    transport = _normalize_transport(transport)
    server_command = _validate_server_command(server_command)
    outdir = Path(output_dir)
    outdir.mkdir(parents=True, exist_ok=True)

    try:
        csv_path = outdir / "assessment.csv"
        export_assessment_csv(assessment_file, str(csv_path))

        data = summarize_all(
            assessment_file, org_type=org_type, transport=transport, server_command=server_command
        )
        md_path = outdir / "compliance-report.md"
        write_markdown_report(md_path, data)
    except (MCPUnavailableError, AssessmentLoadError) as exc:
        console.print(f"[red]Bundle export failed:[/red] {exc}")
        raise typer.Exit(code=2)

    pdf_msg = "(skipped)"
    try:
        pdf_path = outdir / "compliance-report.pdf"
        write_pdf_report(pdf_path, data)
        pdf_msg = str(pdf_path)
    except RuntimeError:
        pass

    console.print(f"[green]Bundle exported[/green] {outdir}")
    console.print(f" - CSV: {csv_path}")
    console.print(f" - MD:  {md_path}")
    console.print(f" - PDF: {pdf_msg}")


@app.command("controls")
def controls_cmd(
    framework: str = typer.Option(..., help="Framework key (e.g., nist_csf, pci_dss)."),
    query: str = typer.Option("", help="Optional search text."),
    transport: str = typer.Option("python", help="Transport: python|stdio"),
    server_command: str = typer.Option("cyber-compliance-mcp", help="MCP server command for stdio mode."),
) -> None:
    """Browse control requirements from MCP service (with local fallback)."""
    transport = _normalize_transport(transport)
    server_command = _validate_server_command(server_command)
    fw = framework.lower().strip()

    rows = []
    all_fw = []
    source = "mcp"
    try:
        all_fw = list_requirement_frameworks(transport=transport, server_command=server_command)
        if fw not in all_fw:
            console.print(f"[red]Unsupported framework:[/red] {framework}")
            console.print(f"Available: {', '.join(all_fw)}")
            raise typer.Exit(code=1)
        out = get_requirements(fw, query=query, transport=transport, server_command=server_command)
        rows = out.get("requirements", [])
    except typer.Exit:
        raise
    except (MCPUnavailableError, OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        # Local fallback for resilience — only for expected integration failures.
        source = "local-fallback"
        all_fw = list_frameworks()
        if fw not in all_fw:
            console.print(f"[red]Unsupported framework:[/red] {framework}")
            console.print(f"Available: {', '.join(all_fw)}")
            raise typer.Exit(code=1)
        rows = list_controls(fw, query=query or None)

    if not rows:
        console.print("[yellow]No controls matched your query.[/yellow]")
        raise typer.Exit(code=0)

    table = Table(title=f"{fw.upper()} Controls [{source}]")
    table.add_column("ID")
    table.add_column("Domain")
    table.add_column("Requirement")
    for r in rows:
        table.add_row(r["id"], r["domain"], r["title"])
    console.print(table)


@app.command("init-assessment")
def init_assessment(
    output: str = typer.Option("assessment.json", help="Where to write starter assessment file."),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing assessment file."),
) -> None:
    """Create starter assessment.json for live dashboard data."""
    template: dict[str, object] = {
        "frameworks": {
            "nist_csf": {"statuses": {}},
            "iso27001": {"statuses": {}},
            "soc2": {"statuses": {}},
            "cis_v8": {"statuses": {}},
        }
    }

    path = Path(output)
    if path.exists() and not force:
        console.print(f"[red]Refusing to overwrite existing file:[/red] {path}")
        console.print("Pass --force to overwrite.")
        raise typer.Exit(code=1)

    from .safe_io import atomic_write_text

    atomic_write_text(path, json.dumps(template, indent=2) + "\n")
    console.print(f"[green]Created[/green] {path}")
    console.print("Fill statuses with implemented|partial|missing and rerun dashboard.")


if __name__ == "__main__":
    app()
