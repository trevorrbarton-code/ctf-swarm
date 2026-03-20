#!/usr/bin/env python3
"""
setup_check.py — pre-flight check before running the swarm.

Verifies: Ollama, all tools, VPN, Python deps.
"""

import subprocess
import sys
import shutil
import asyncio
import httpx
from rich.console import Console
from rich.table import Table
from rich import box

console = Console()

REQUIRED_TOOLS = [
    ("nmap",          "sudo apt install nmap"),
    ("gobuster",      "sudo apt install gobuster"),
    ("ffuf",          "sudo apt install ffuf"),
    ("whatweb",       "sudo apt install whatweb"),
    ("nikto",         "sudo apt install nikto"),
    ("searchsploit",  "sudo apt install exploitdb"),
    ("hydra",         "sudo apt install hydra"),
    ("john",          "sudo apt install john"),
    ("hashcat",       "sudo apt install hashcat"),
    ("nc",            "sudo apt install netcat-openbsd"),
    ("curl",          "sudo apt install curl"),
    ("msfconsole",    "sudo apt install metasploit-framework"),
    ("msfvenom",      "sudo apt install metasploit-framework"),
    ("python3",       "pre-installed"),
]

REQUIRED_PYTHON = [
    "httpx", "asyncio", "yaml", "rich", "typer", "aiofiles", "jinja2",
]

OPTIONAL_TOOLS = [
    ("burpsuite",     "https://portswigger.net/burp/communitydownload"),
    ("sqlmap",        "sudo apt install sqlmap"),
    ("linpeas",       "wget https://github.com/carlospolop/PEASS-ng/releases/latest/download/linpeas.sh -O /opt/linpeas/linpeas.sh"),
    ("enum4linux",    "sudo apt install enum4linux"),
    ("smbclient",     "sudo apt install smbclient"),
    ("impacket",      "pip install impacket"),
]


def check_tool(name: str) -> tuple[bool, str]:
    path = shutil.which(name)
    if path:
        try:
            result = subprocess.run([name, "--version"], capture_output=True, timeout=5)
            return True, path
        except Exception:
            return True, path  # tool exists even if --version fails
    return False, ""


def check_python_pkg(pkg: str) -> bool:
    try:
        __import__(pkg.replace("-", "_"))
        return True
    except ImportError:
        return False


async def check_ollama(host: str = "http://localhost:11434", model: str = "qwen2.5:7b") -> tuple[bool, str]:
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.get(f"{host}/api/tags")
            r.raise_for_status()
            models = [m["name"] for m in r.json().get("models", [])]
            if any(model in m for m in models):
                return True, f"Ready — {model} loaded"
            else:
                available = ", ".join(models) or "none"
                return False, f"Ollama running but {model} not pulled. Available: {available}"
    except httpx.ConnectError:
        return False, "Ollama not running — start with: ollama serve"
    except Exception as e:
        return False, str(e)


def check_vpn(interface: str = "tun0") -> tuple[bool, str]:
    try:
        result = subprocess.run(
            ["ip", "-4", "addr", "show", interface],
            capture_output=True, text=True, timeout=5,
        )
        import re
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", result.stdout)
        if m:
            return True, f"Connected — {m.group(1)}"
        return False, f"{interface} exists but has no IP"
    except Exception:
        return False, f"Interface {interface} not found — connect VPN first"


def main():
    console.rule("[bold cyan]CTF Swarm — Pre-flight Check[/bold cyan]")

    all_ok = True

    # ── Ollama ────────────────────────────────────────────────────────────────
    console.print("\n[bold]Ollama[/bold]")
    ok, msg = asyncio.run(check_ollama())
    status = "[green]✓[/green]" if ok else "[red]✗[/red]"
    console.print(f"  {status}  Ollama ({msg})")
    if not ok:
        all_ok = False

    # ── VPN ───────────────────────────────────────────────────────────────────
    console.print("\n[bold]VPN[/bold]")
    ok, msg = check_vpn()
    status = "[green]✓[/green]" if ok else "[yellow]![/yellow]"
    console.print(f"  {status}  tun0 ({msg})")

    # ── Required Tools ────────────────────────────────────────────────────────
    console.print("\n[bold]Required Tools[/bold]")
    tool_table = Table(box=box.SIMPLE, show_header=True, header_style="bold")
    tool_table.add_column("Tool", width=16)
    tool_table.add_column("Status", width=8)
    tool_table.add_column("Path / Install")

    for tool, install in REQUIRED_TOOLS:
        found, path = check_tool(tool)
        if found:
            tool_table.add_row(tool, "[green]✓[/green]", path)
        else:
            tool_table.add_row(tool, "[red]✗[/red]", install)
            all_ok = False

    console.print(tool_table)

    # ── Optional Tools ────────────────────────────────────────────────────────
    console.print("\n[bold]Optional Tools[/bold]")
    opt_table = Table(box=box.SIMPLE, show_header=False)
    opt_table.add_column("Tool", width=16)
    opt_table.add_column("Status", width=8)
    opt_table.add_column("Install")

    for tool, install in OPTIONAL_TOOLS:
        found, path = check_tool(tool)
        status = "[green]✓[/green]" if found else "[dim]–[/dim]"
        opt_table.add_row(tool, status, install if not found else path)

    console.print(opt_table)

    # ── Python Packages ───────────────────────────────────────────────────────
    console.print("\n[bold]Python Packages[/bold]")
    py_table = Table(box=box.SIMPLE, show_header=False)
    py_table.add_column("Package", width=16)
    py_table.add_column("Status")

    for pkg in REQUIRED_PYTHON:
        ok = check_python_pkg(pkg)
        py_table.add_row(pkg, "[green]✓[/green]" if ok else "[red]✗ pip install " + pkg + "[/red]")
        if not ok:
            all_ok = False

    console.print(py_table)

    # ── Skill DB ──────────────────────────────────────────────────────────────
    console.print("\n[bold]Skill Database[/bold]")
    from pathlib import Path
    db_path = Path("./skills/db/skills")
    if db_path.exists():
        skill_count = len([d for d in db_path.iterdir() if d.is_dir()])
        console.print(f"  [green]✓[/green]  {skill_count} skill folders found at {db_path}")
    else:
        console.print(
            f"  [yellow]![/yellow]  Skill DB not found at {db_path}\n"
            f"       Run: git clone https://github.com/mukul975/Anthropic-Cybersecurity-Skills skills/db"
        )

    # ── Final verdict ─────────────────────────────────────────────────────────
    console.print()
    if all_ok:
        console.rule("[bold green]All checks passed — ready to swarm![/bold green]")
        console.print("\nExample:\n  [bold]python main.py --target 10.10.x.x --platform thm --room simple-ctf[/bold]\n")
    else:
        console.rule("[bold yellow]Some checks failed — install missing tools before running[/bold yellow]")
        sys.exit(1)


if __name__ == "__main__":
    main()
