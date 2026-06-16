"""ARJUN Scanner — main entry point."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import typer
from rich.console import Console

from arjun import __version__

app = typer.Typer(
    name="zerodimension",
    help="Zero - Dimension | Automated Security Assessment Scanner",
    add_completion=False,
)
console = Console()


def banner():
    console.print("""
[bold red]
 _____                    ____  _                           _
|__  /___ _ __ ___       |  _ \\(_)_ __ ___   ___ _ __  ___(_) ___  _ __
  / // _ \\ '__/ _ \\ _____| | | | | '_ ` _ \\ / _ \\ '_ \\/ __| |/ _ \\| '_ \\
 / /|  __/ | | (_) |_____| |_| | | | | | | |  __/ | | \\__ \\ | (_) | | | |
/____\\___|_|  \\___/      |____/|_|_| |_| |_|\\___|_| |_|___/_|\\___/|_| |_|
[/bold red]
    [dim]Automated Security Assessment Scanner v{ver}[/dim]
""".format(ver=__version__))


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target URL to scan"),
    config: str = typer.Option("config.yaml", "--config", "-c", help="Config file path"),
    proxy: bool = typer.Option(True, "--proxy/--no-proxy", help="Route traffic through Burp proxy"),
    proxy_port: int = typer.Option(8080, "--proxy-port", "-pp", help="Proxy port"),
    llm_provider: str = typer.Option("ollama", "--llm", "-l", help="LLM provider (ollama, groq, openai_compat)"),
    llm_model: str = typer.Option(None, "--model", "-m", help="Override LLM model name"),
    report_format: str = typer.Option("html", "--format", "-f", help="Report format (html, json)"),
    no_llm: bool = typer.Option(False, "--no-llm", help="Disable LLM, use rule-based only"),
    no_nuclei: bool = typer.Option(False, "--no-nuclei", help="Skip nuclei validation"),
    output: str = typer.Option("./reports", "--output", "-o", help="Report output directory"),
    # Auth credential flags
    username: str = typer.Option("", "--username", "-u", help="Username for auth checks"),
    password: str = typer.Option("", "--password", "-p", help="Password for auth checks"),
    cookie: str = typer.Option("", "--cookie", help="Session cookie string (e.g. 'PHPSESSID=abc123')"),
    token: str = typer.Option("", "--token", help="Access token (Bearer) for auth checks"),
    token_type: str = typer.Option("Bearer", "--token-type", help="Token type (Bearer, Basic, etc.)"),
    login_url: str = typer.Option("", "--login-url", help="Login page URL"),
    logout_url: str = typer.Option("", "--logout-url", help="Logout URL"),
    password_reset_url: str = typer.Option("", "--reset-url", help="Password reset URL"),
    password_change_url: str = typer.Option("", "--change-url", help="Password change URL"),
    mfa_url: str = typer.Option("", "--mfa-url", help="MFA verification URL"),
    no_auth: bool = typer.Option(False, "--no-auth", help="Skip authentication checks"),
):
    """Run a security scan against a target."""
    banner()

    from arjun.core.config import load_config

    cfg = load_config(config)
    cfg.target.url = target
    cfg.proxy.enabled = proxy
    cfg.proxy.port = proxy_port
    cfg.llm.active_provider = llm_provider
    cfg.reporting.format = report_format
    cfg.reporting.output_dir = output

    if llm_model:
        provider_cfg = cfg.llm.providers.get(llm_provider)
        if provider_cfg:
            provider_cfg.model = llm_model

    if no_llm:
        cfg.llm.tasks.recon_advisor = False
        cfg.llm.tasks.request_planner = False
        cfg.llm.tasks.confidence_scorer = False
        cfg.llm.tasks.manual_advisor = False
        cfg.llm.tasks.report_narrator = False

    if no_nuclei:
        cfg.tools.nuclei.mandatory = False

    if no_auth:
        cfg.checks.auth.enabled = False

    # Set auth credentials from CLI flags
    creds = cfg.checks.credentials
    if username:
        creds.username = username
    if password:
        creds.password = password
    if cookie:
        creds.session_cookie = cookie
    if token:
        creds.access_token = token
    if token_type:
        creds.token_type = token_type
    if login_url:
        creds.login_url = login_url
    if logout_url:
        creds.logout_url = logout_url
    if password_reset_url:
        creds.password_reset_url = password_reset_url
    if password_change_url:
        creds.password_change_url = password_change_url
    if mfa_url:
        creds.mfa_url = mfa_url

    asyncio.run(_run_scan(cfg))


async def _run_scan(cfg):
    from arjun.core.engine import ScanEngine
    from arjun.checks.headers.checker import HeaderChecker
    from arjun.checks.auth.checker import AuthChecker
    from arjun.checks.wordpress.checker import WordPressChecker
    from arjun.analysis.brain import AnalysisBrain
    from arjun.llm.router import LLMRouter
    from arjun.tools.executor import ToolExecutor
    from arjun.tools.nuclei_validator import NucleiValidator
    from arjun.recon.fuzzer import Recon
    from arjun.db.store import ScanStore
    from arjun.reporting.generator import ReportGenerator

    engine = ScanEngine(cfg, console)

    # Wire all components
    engine.set_header_checker(HeaderChecker(cfg))
    engine.set_auth_checker(AuthChecker(cfg))
    engine.set_wp_checker(WordPressChecker(cfg, console))
    engine.set_recon(Recon(console))

    llm_router = LLMRouter(cfg, console)

    # Check LLM health
    any_llm_task = any([
        cfg.llm.tasks.recon_advisor,
        cfg.llm.tasks.request_planner,
        cfg.llm.tasks.confidence_scorer,
        cfg.llm.tasks.manual_advisor,
    ])
    if any_llm_task:
        llm_ok = await llm_router.health_check()
        if llm_ok:
            console.print(f"  LLM: [green]connected[/green] ({cfg.llm.active_provider})")
        else:
            console.print(
                f"  LLM: [yellow]unavailable[/yellow] — falling back to rules"
            )

    brain = AnalysisBrain(cfg, llm_router, console)
    engine.set_llm_brain(brain)

    tool_executor = ToolExecutor(cfg, console)
    engine.set_tool_executor(tool_executor)

    # Show available tools
    available_tools = tool_executor.list_available()
    installed = [t["name"] for t in available_tools if t["installed"]]
    missing = [t["name"] for t in available_tools if not t["installed"]]
    console.print(f"  Tools installed: [green]{', '.join(installed) if installed else 'none'}[/green]")
    if missing:
        console.print(f"  Tools missing: [yellow]{', '.join(missing)}[/yellow]")

    engine.set_nuclei_validator(NucleiValidator(cfg, tool_executor, console))

    # Proxy status
    if cfg.proxy.enabled:
        console.print(f"  Proxy: [green]{cfg.proxy.url}[/green] (Burp)")
    else:
        console.print("  Proxy: [yellow]disabled[/yellow]")

    # Run scan
    result = await engine.run()

    # Save to DB
    store = ScanStore()
    scan_id = store.save_scan(result)
    console.print(f"\n  Scan saved to DB: ID [cyan]{scan_id}[/cyan]")

    # Generate report
    reporter = ReportGenerator(cfg)
    report_path = reporter.generate(result)
    console.print(f"  Report: [cyan]{report_path}[/cyan]")

    await llm_router.close()


@app.command()
def tools():
    """List available external security tools."""
    from arjun.core.config import load_config
    from arjun.tools.executor import ToolExecutor

    cfg = load_config()
    executor = ToolExecutor(cfg, console)
    available = executor.list_available()

    console.print("\n[bold cyan]Available Tools[/bold cyan]\n")
    for t in available:
        status = "[green]+ installed[/green]" if t["installed"] else "[red]x not found[/red]"
        req = " [yellow](required)[/yellow]" if t["required"] else ""
        console.print(f"  {t['name']:15s} {status}{req}  ({t['binary']})")


@app.command()
def server(
    host: str = typer.Option("127.0.0.1", "--host", "-h"),
    port: int = typer.Option(8888, "--port", "-p"),
    browser: bool = typer.Option(False, "--browser", "-b", help="Open web dashboard in browser"),
    burp: bool = typer.Option(False, "--burp", help="Show Burp extension setup instructions"),
):
    """Start the ARJUN API server (use --browser for web UI, --burp for Burp extension)."""
    banner()
    import uvicorn

    url = f"http://{host}:{port}"
    console.print(f"  [bold red]Zero - Dimension[/bold red] API server starting on [cyan]{url}[/cyan]")
    console.print(f"  Web Dashboard: [cyan]{url}[/cyan]")
    console.print(f"  API Docs: [cyan]{url}/docs[/cyan]")
    console.print()

    if burp:
        console.print("[bold yellow]  Burp Suite Setup:[/bold yellow]")
        console.print("    1. Burp > Extensions > Add > Python")
        console.print("    2. Select: burp_extension/arjun_burp.py")
        console.print("    3. Go to the ARJUN tab in Burp")
        console.print()

    if browser:
        import webbrowser
        import threading

        def open_browser():
            import time
            time.sleep(1.5)
            webbrowser.open(url)

        threading.Thread(target=open_browser, daemon=True).start()
        console.print("  [green]Opening browser...[/green]")

    if not browser and not burp:
        console.print("  [dim]Tip: use --browser to open web UI, or --burp for Burp setup[/dim]")

    console.print()
    uvicorn.run("arjun.api.server:app", host=host, port=port, reload=False)


@app.command()
def history(limit: int = typer.Option(20, "--limit", "-n")):
    """Show scan history."""
    from arjun.db.store import ScanStore
    store = ScanStore()
    scans = store.list_scans(limit)

    if not scans:
        console.print("  No scans found.")
        return

    from rich.table import Table
    table = Table(title="Scan History")
    table.add_column("ID", width=6)
    table.add_column("Target", min_width=30)
    table.add_column("Status", width=12)
    table.add_column("Findings", width=10)
    table.add_column("Date", width=20)

    for s in scans:
        table.add_row(
            str(s["id"]),
            s["target"],
            s["status"],
            str(s["findings_count"]),
            s["start_time"],
        )

    console.print(table)


if __name__ == "__main__":
    app()
