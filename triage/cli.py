"""Command-line interface: ``python -m triage run samples/01_ssh_bruteforce_success.json``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table

from triage.config import Settings, load_settings
from triage.render import summarise_result
from triage.schemas import TriageReport
from triage.store import Store

app = typer.Typer(
    help="AI Alert Triage Agent: local LLM triage with read-only tools and human approval.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

VERDICT_STYLE = {
    "true_positive": "bold red",
    "benign": "bold green",
    "needs_investigation": "bold yellow",
}
SEVERITY_STYLE = {
    "low": "green",
    "medium": "yellow",
    "high": "red",
    "critical": "bold white on red",
}

MockOpt = Annotated[
    bool | None,
    typer.Option(
        "--mock/--live", help="Force mock or live enrichment (default: mock if keys missing)."
    ),
]
ModelOpt = Annotated[str | None, typer.Option("--model", "-m", help="Override TRIAGE_MODEL.")]
ModeOpt = Annotated[
    str | None,
    typer.Option(
        "--mode",
        help="pre: code looks up all indicators first (default). agent: the model chooses.",
    ),
]


def _store() -> Store:
    settings = load_settings()
    return Store(settings.db_path, settings.audit_path)


def _settings(mock: bool | None, model: str | None = None, mode: str | None = None) -> Settings:
    settings = load_settings()
    if mode is not None:
        if mode not in ("pre", "agent"):
            raise typer.BadParameter("--mode must be 'pre' or 'agent'.")
        settings = settings.with_mode(mode)  # type: ignore[arg-type]
    if mock is not None:
        settings = settings.with_mock(mock)
    if model:
        settings = settings.with_model(model)
    return settings


def load_alert(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(f"Cannot read alert JSON from {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise typer.BadParameter("The alert must be a JSON object.")
    return data


def _summarise_result(result: dict[str, Any]) -> str:
    return summarise_result(result, markup=True)


def print_report(report: TriageReport, show_ticket: bool = True) -> None:
    header = (
        f"[{VERDICT_STYLE[report.verdict]}]{report.verdict.upper()}[/]   "
        f"severity [{SEVERITY_STYLE[report.severity]}]{report.severity}[/]   "
        f"confidence {report.confidence:.0%}"
    )
    meta = (
        f"[dim]{report.alert_id} | model {report.model} | "
        f"{'mock' if report.mock_mode else 'live'} enrichment | "
        f"{report.tool_calls_made} tool calls | {report.duration_seconds:.1f}s | "
        f"run {report.run_id[:12]}[/]"
    )
    title = "Triage report" + (
        "  [bold red](NEEDS HUMAN REVIEW)[/]" if report.needs_human_review else ""
    )
    console.print(Panel(f"{header}\n\n{report.summary}\n\n{meta}", title=title, expand=False))

    for warning in report.warnings:
        console.print(f"[bold yellow]Warning:[/] {warning}")

    if report.trace:
        t = Table(title="Agent trace", show_lines=False, title_justify="left")
        for col in ("#", "tool", "argument", "result", "cache"):
            t.add_column(col)
        for rec in report.trace:
            arg = ", ".join(str(v) for v in rec.arguments.values())
            t.add_row(
                str(rec.step),
                rec.tool,
                arg,
                _summarise_result(rec.result),
                "hit" if rec.cached else "",
            )
        console.print(t)

    if report.iocs:
        t = Table(title="Indicators", title_justify="left")
        for col in ("type", "value", "sent out?", "enrichment"):
            t.add_column(col)
        for ioc in report.iocs:
            enr = (
                "; ".join(_summarise_result(e.model_dump()) for e in ioc.enrichment) or "[dim]-[/]"
            )
            t.add_row(ioc.type, ioc.value, "yes" if ioc.external else "[dim]never[/]", enr)
        console.print(t)

    if report.mitre:
        t = Table(title="MITRE ATT&CK", title_justify="left")
        for col in ("id", "name", "why"):
            t.add_column(col)
        for m in report.mitre:
            t.add_row(m.id, m.name, m.why)
        console.print(t)

    if report.recommended_actions:
        t = Table(
            title="Proposed actions (pending approval, nothing executed)", title_justify="left"
        )
        for col in ("#", "action", "target", "reason"):
            t.add_column(col)
        for i, a in enumerate(report.recommended_actions, 1):
            t.add_row(str(i), a.action, a.target, a.reason)
        console.print(t)

    if show_ticket:
        console.print(Panel(Markdown(report.ticket_markdown), title="Ticket draft", expand=False))


@app.command()
def run(
    alert_file: Annotated[Path, typer.Argument(help="Path to an alert JSON file.")],
    mock: MockOpt = None,
    model: ModelOpt = None,
    mode: ModeOpt = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the report as JSON.")] = False,
) -> None:
    """Triage one alert with the local LLM agent."""
    from triage.agent import TriageAgent  # imported lazily so `--help` stays fast

    settings = _settings(mock, model, mode)
    alert = load_alert(alert_file)
    store = Store(settings.db_path, settings.audit_path)
    try:
        if not as_json:
            console.print(
                f"[dim]Triaging {alert_file.name} with {settings.model} "
                f"({'mock' if settings.mock_mode else 'live'} enrichment). "
                "Runs locally; only public indicators are sent for enrichment.[/]"
            )
        try:
            with console.status("Agent working...", spinner="dots"):
                report = TriageAgent(settings, store).run(alert)
        except ValidationError as exc:
            raise typer.BadParameter(f"Not a valid alert: {exc.errors()[0]['msg']}") from exc
    finally:
        store.close()
    if as_json:
        print(report.model_dump_json(indent=2))
    else:
        print_report(report)


@app.command("runs")
def list_runs(limit: Annotated[int, typer.Option(help="How many runs to show.")] = 20) -> None:
    """List recent logged runs."""
    store = _store()
    rows = store.list_runs(limit)
    store.close()
    t = Table(title="Recent runs", title_justify="left")
    for col in ("run", "alert", "when (UTC)", "model", "enrichment", "verdict", "severity"):
        t.add_column(col)
    for r in rows:
        verdict = r["verdict"] + (" (review)" if r["needs_review"] else "")
        t.add_row(
            r["run_id"][:12],
            r["alert_id"],
            r["created_at"][:19],
            r["model"],
            "mock" if r["mock_mode"] else "live",
            verdict,
            r["severity"],
        )
    console.print(t)


@app.command()
def replay(
    run_id: Annotated[str, typer.Argument(help="Run ID (or a unique prefix) from `triage runs`.")],
    show_messages: Annotated[
        bool, typer.Option("--messages", help="Also print the full LLM conversation.")
    ] = False,
    svg: Annotated[
        Path | None, typer.Option(help="Also save the report as an SVG 'screenshot'.")
    ] = None,
) -> None:
    """Show a logged run again without calling the LLM."""
    global console
    store = _store()
    run_data = store.get_run(run_id)
    store.close()
    if run_data is None:
        console.print(f"[red]No unique run matches '{run_id}'.[/]")
        raise typer.Exit(1)
    if svg:
        console = Console(record=True, width=110)
    print_report(run_data["report"])
    if svg:
        svg.parent.mkdir(parents=True, exist_ok=True)
        console.save_svg(str(svg), title=f"triage replay {run_id[:12]}")
    if show_messages:
        for m in run_data["messages"]:
            body = m.get("content") or json.dumps(m.get("tool_calls"), indent=1)
            label = m["role"] + (f" ({m['tool_name']})" if m.get("tool_name") else "")
            console.print(Panel(body[:4000], title=label, expand=False))


@app.command("eval")
def evaluate(
    model: ModelOpt = None,
    mode: ModeOpt = None,
    out: Annotated[
        Path | None,
        typer.Option(help="Where to write the Markdown results (default: eval/<model>.md)."),
    ] = None,
) -> None:
    """Run all labelled samples in mock mode and score the verdicts."""
    from triage.agent import TriageAgent
    from triage.evaluate import accuracy, run_eval, to_markdown

    settings = _settings(mock=True, model=model, mode=mode)
    store = Store(settings.db_path, settings.audit_path)
    agent = TriageAgent(settings, store)
    console.print(
        f"[dim]Evaluating {settings.samples_dir.name}/ with {settings.model} "
        "(mock enrichment)...[/]"
    )
    try:
        with console.status("Running samples...", spinner="dots"):
            rows = run_eval(agent, settings.samples_dir)
    finally:
        store.close()

    # The model actually used (after fallback) is in the reports; take it from the log.
    used_model = settings.model
    store = Store(settings.db_path, settings.audit_path)
    first = store.get_run(rows[0].run_id) if rows else None
    store.close()
    if first:
        used_model = first["report"].model

    t = Table(title=f"Evaluation: {used_model}", title_justify="left")
    for col in ("alert", "expected", "agent verdict", "match", "tool calls", "time (s)"):
        t.add_column(col)
    for r in rows:
        verdict = r.verdict + (" (fallback)" if r.needs_review else "")
        mark = "[green]yes[/]" if r.match else "[red]no[/]"
        t.add_row(r.alert_id, r.expected, verdict, mark, str(r.tool_calls), f"{r.seconds:.1f}")
    console.print(t)
    console.print(f"Accuracy: {sum(r.match for r in rows)}/{len(rows)} ({accuracy(rows):.0%})")

    out = out or Path("eval") / (
        f"{used_model.replace(':', '_').replace('/', '_')}"
        f"{'' if settings.enrichment_mode == 'pre' else '_agent'}.md"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(to_markdown(rows, used_model), encoding="utf-8")
    console.print(f"[dim]Wrote {out}[/]")


@app.command()
def serve(
    port: Annotated[int, typer.Option(help="Port for the local API / web app.")] = 8000,
    host: Annotated[
        str, typer.Option(help="Interface to bind. Keep 127.0.0.1 unless inside a container.")
    ] = "127.0.0.1",
    reload: Annotated[bool, typer.Option(help="Auto-reload on code changes (dev).")] = False,
) -> None:
    """Start the web app and API: open http://127.0.0.1:<port> (API docs at /api/docs)."""
    import uvicorn

    from triage.api import WEB_DIR

    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(
            f"[yellow]Binding to {host}: only do this inside a container whose port is published "
            "to 127.0.0.1. The app has no login.[/]"
        )
    built = (WEB_DIR / "index.html").is_file()
    console.print(
        f"[bold]AI Alert Triage[/] on [link]http://127.0.0.1:{port}[/link]  ·  "
        f"API docs /api/docs  ·  {'web app built' if built else '[yellow]web app not built[/]'}"
    )
    uvicorn.run(
        "triage.api:create_app",
        factory=True,
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )


audit_app = typer.Typer(help="The hash-chained JSONL audit trail.", no_args_is_help=True)
app.add_typer(audit_app, name="audit")


@audit_app.command("verify")
def audit_verify(
    path: Annotated[
        Path | None, typer.Argument(help="Audit file (default: TRIAGE_AUDIT_PATH).")
    ] = None,
) -> None:
    """Check that no audit record was changed, reordered or removed."""
    from triage.audit import verify

    target = path or load_settings().audit_path
    result = verify(target)
    if result.ok:
        console.print(f"[green]OK[/]: {result.records} records, chain intact ({target})")
        return
    console.print(f"[red]BROKEN[/] after {result.records} good records: {result.problem}")
    raise typer.Exit(1)


if __name__ == "__main__":
    app()
