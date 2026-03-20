"""
session.py — interactive session manager.

Provides a Rich-powered live dashboard showing the swarm's
progress, and a simple REPL for human-in-the-loop overrides.

Run via:  python session.py --target 10.10.x.x --platform thm
"""

import asyncio
import json
import sys
from pathlib import Path
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box
import typer

console = Console()
app = typer.Typer()


def build_dashboard(mem_path: str) -> Panel:
    """Build a Rich panel from the latest session memory."""
    try:
        with open(mem_path) as f:
            mem = json.load(f)
    except FileNotFoundError:
        return Panel("[dim]Waiting for swarm to start...[/dim]", title="CTF Swarm Dashboard")
    except json.JSONDecodeError:
        return Panel("[yellow]Reading memory...[/yellow]", title="CTF Swarm Dashboard")

    # Status table
    status = Table(box=box.SIMPLE, show_header=False, padding=(0, 1))
    status.add_column("Key", style="bold cyan", width=18)
    status.add_column("Value")

    status.add_row("Target", mem.get("target_ip", "?"))
    status.add_row("Platform", mem.get("platform", "?").upper())
    status.add_row("Box", mem.get("box_name", "?"))
    status.add_row("OS Guess", mem.get("os_guess", "unknown"))
    status.add_row("Open Ports", str(len(mem.get("open_ports", []))))
    status.add_row("Web Paths", str(len(mem.get("web_paths", []))))

    shell_color = "green" if mem.get("user_shell") else "red"
    root_color  = "green" if mem.get("root_shell") else "red"
    user_flag_color = "green" if mem.get("user_flag") else "red"
    root_flag_color = "green" if mem.get("root_flag") else "red"

    status.add_row("User Shell",  f"[{shell_color}]{mem.get('user_shell') or 'NONE'}[/{shell_color}]")
    status.add_row("Root Shell",  f"[{root_color}]{mem.get('root_shell') or 'NONE'}[/{root_color}]")
    status.add_row("User Flag",   f"[{user_flag_color}]{mem.get('user_flag') or 'NOT FOUND'}[/{user_flag_color}]")
    status.add_row("Root Flag",   f"[{root_flag_color}]{mem.get('root_flag') or 'NOT FOUND'}[/{root_flag_color}]")
    status.add_row("Exploit",     mem.get("successful_exploit") or "—")
    status.add_row("PrivEsc",     mem.get("privesc_vector") or "—")

    # Recent events
    events = mem.get("events", [])[-8:]
    event_lines = []
    for e in events:
        t = e["time"][11:19]
        agent = e["agent"]
        event = e["event"]
        detail = e["detail"][:60]
        color = {
            "recon": "cyan", "exploit": "red", "privesc": "yellow",
            "flag": "green", "orchestrator": "magenta",
        }.get(agent, "white")
        event_lines.append(f"[{color}][{t}] {agent}[/{color}] › {event}: {detail}")

    event_text = "\n".join(event_lines) or "[dim]No events yet[/dim]"

    # Ports table
    port_rows = []
    for p in mem.get("open_ports", [])[:10]:
        port_rows.append(f"{p['port']}/{p['protocol']}  {p['service']}  {p.get('version','')[:30]}")
    ports_text = "\n".join(port_rows) or "[dim]None yet[/dim]"

    # Creds
    creds = mem.get("creds", [])
    creds_text = "\n".join(f"{c['user']}:{c['password']} ({c['source']})" for c in creds) or "[dim]None[/dim]"

    layout = f"""[bold]Status[/bold]
{status}

[bold]Open Ports[/bold]
{ports_text}

[bold]Credentials Found[/bold]
{creds_text}

[bold]Recent Events[/bold]
{event_text}
"""
    return Panel(layout, title="[bold cyan]CTF Swarm Dashboard[/bold cyan]", border_style="cyan")


@app.command()
def watch(
    mem_path: str = typer.Option("./memory/session.json", "--mem", "-m", help="Path to session memory file"),
    refresh: float = typer.Option(3.0, "--refresh", "-r", help="Refresh interval in seconds"),
):
    """Watch the swarm's progress in real time."""
    console.print("[bold cyan]CTF Swarm — Live Dashboard[/bold cyan]  (Ctrl+C to exit)")
    try:
        with Live(build_dashboard(mem_path), refresh_per_second=1/refresh, screen=False) as live:
            while True:
                asyncio.get_event_loop().run_until_complete(asyncio.sleep(refresh))
                live.update(build_dashboard(mem_path))
    except KeyboardInterrupt:
        console.print("\n[dim]Exiting dashboard.[/dim]")


@app.command()
def inject(
    mem_path: str = typer.Option("./memory/session.json", "--mem", "-m"),
    field: str = typer.Argument(..., help="Memory field to set, e.g. user_shell"),
    value: str = typer.Argument(..., help="Value to set"),
):
    """
    Manually inject a value into swarm memory.

    Examples:
        python session.py inject user_shell ssh
        python session.py inject user_flag "THM{example_flag}"
        python session.py inject os_guess Linux
    """
    try:
        with open(mem_path) as f:
            mem = json.load(f)
    except FileNotFoundError:
        console.print(f"[red]Memory file not found: {mem_path}[/red]")
        raise typer.Exit(1)

    mem[field] = value
    with open(mem_path, "w") as f:
        json.dump(mem, f, indent=2)
    console.print(f"[green]Injected {field} = {value!r} into {mem_path}[/green]")


@app.command()
def summary(
    mem_path: str = typer.Option("./memory/session.json", "--mem", "-m"),
):
    """Print a one-shot summary of the current session."""
    console.print(build_dashboard(mem_path))


if __name__ == "__main__":
    app()
