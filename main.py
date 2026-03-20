#!/usr/bin/env python3
"""
main.py — CTF Agent Swarm entry point.

Usage:
    python main.py --target 10.10.x.x --platform thm --room simple-ctf
    python main.py --target 10.129.x.x --platform htb --box BoardLight
    python main.py --target 10.10.x.x --platform thm --resume ./memory/session.json
"""

import asyncio
import sys
import os
import typer
import yaml
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from datetime import datetime

# Local imports
from agents.ollama_client import OllamaClient
from memory.memory import SwarmMemory
from agents import recon_agent, exploit_agent, privesc_agent, flag_agent
from agents import orchestrator, reporter

console = Console()
app = typer.Typer(help="CTF Agent Swarm — Qwen2.5 7B + Ollama")


def load_config(config_path: str = "config/config.yaml") -> dict:
    with open(config_path) as f:
        cfg = yaml.safe_load(f)
    return cfg


async def run_swarm(
    target: str,
    platform: str,
    box_name: str,
    config: dict,
    resume_path: str = "",
):
    console.print(Panel(
        f"[bold cyan]CTF AGENT SWARM[/bold cyan]\n"
        f"Target: [bold]{target}[/bold]  |  Platform: [bold]{platform.upper()}[/bold]  |  Box: [bold]{box_name or 'unknown'}[/bold]\n"
        f"Model: [bold]{config['ollama']['model']}[/bold] via Ollama",
        border_style="cyan",
    ))

    # ── Initialise LLM client ─────────────────────────────────────────────────
    llm = OllamaClient(
        host=config["ollama"]["host"],
        model=config["ollama"]["model"],
        timeout=config["ollama"]["timeout"],
        max_tokens=config["ollama"]["max_tokens"],
        temperature=config["ollama"]["temperature"],
    )

    # Health check
    console.print("[dim]Checking Ollama...[/dim]")
    healthy = await llm.health()
    if not healthy:
        console.print(
            f"[bold red]ERROR:[/bold red] Ollama not reachable at {config['ollama']['host']}\n"
            f"Run: [bold]ollama serve[/bold]  then  [bold]ollama pull {config['ollama']['model']}[/bold]"
        )
        sys.exit(1)
    console.print(f"[green]✓ Ollama ready ({config['ollama']['model']})[/green]")

    # ── Load or init memory ───────────────────────────────────────────────────
    mem_path = config["swarm"]["memory_file"]
    Path(mem_path).parent.mkdir(parents=True, exist_ok=True)

    if resume_path and Path(resume_path).exists():
        mem = SwarmMemory.load(resume_path)
        console.print(f"[yellow]Resuming session from {resume_path}[/yellow]")
    else:
        mem = SwarmMemory(
            target_ip=target,
            platform=platform,
            box_name=box_name,
        )

    # Inject platform into config for agents to read
    config["platform"] = platform

    # ── Orchestrator: initial plan ────────────────────────────────────────────
    plan = await orchestrator.initial_plan(target, platform, llm, box_name)
    console.print(f"[magenta]Initial plan:[/magenta] {plan.get('tactical_notes', '')[:200]}")

    # ── Phase loop ────────────────────────────────────────────────────────────
    phase_order = ["recon", "exploit", "privesc", "flag"]
    current_phase_idx = 0
    max_retries = 2

    while current_phase_idx < len(phase_order):
        phase = phase_order[current_phase_idx]

        # Skip phases already completed
        if _phase_done(phase, mem):
            console.print(f"[dim]Skipping {phase} — already completed[/dim]")
            current_phase_idx += 1
            continue

        retries = 0
        while retries <= max_retries:
            console.print(f"\n[bold]{'='*60}[/bold]")
            console.print(f"[bold]Phase: {phase.upper()}  (attempt {retries+1}/{max_retries+1})[/bold]")
            console.print(f"[bold]{'='*60}[/bold]")

            # Run the phase agent
            if phase == "recon":
                mem = await recon_agent.run(target, mem, llm, config)
                phase_result = f"Found {len(mem.open_ports)} ports, {len(mem.web_paths)} web paths, OS: {mem.os_guess}"

            elif phase == "exploit":
                mem = await exploit_agent.run(target, mem, llm, config)
                phase_result = f"User shell: {mem.user_shell or 'none'}, exploit: {mem.successful_exploit or 'none'}"

            elif phase == "privesc":
                mem = await privesc_agent.run(target, mem, llm, config)
                phase_result = f"Root shell: {mem.root_shell or 'none'}, vector: {mem.privesc_vector or 'none'}"

            elif phase == "flag":
                mem = await flag_agent.run(target, mem, llm, config)
                phase_result = f"User flag: {mem.user_flag or 'none'}, Root flag: {mem.root_flag or 'none'}"

            # Save memory after every phase
            await mem.save(mem_path)

            # Orchestrator decision
            decision = await orchestrator.plan(mem, llm, phase, phase_result)
            console.print(f"\n[magenta]Orchestrator decision:[/magenta] {decision.get('decision')} → {decision.get('next_phase')}")

            if decision.get("decision") == "retry" and retries < max_retries:
                console.print(f"[yellow]Orchestrator: retrying {phase}[/yellow]")
                retries += 1
                continue
            elif decision.get("decision") == "complete":
                current_phase_idx = len(phase_order)
                break
            else:
                # proceed or pivot
                next_phase = decision.get("next_phase", "")
                if next_phase in phase_order:
                    current_phase_idx = phase_order.index(next_phase)
                else:
                    current_phase_idx += 1
                break

        else:
            # Max retries exhausted
            console.print(f"[red]Max retries for {phase} exceeded. Moving on.[/red]")
            current_phase_idx += 1

    # ── Final report ──────────────────────────────────────────────────────────
    console.print("\n")
    console.rule("[bold green]SWARM COMPLETE[/bold green]")
    _print_summary(mem)

    report_path = await reporter.generate(mem, llm, config["swarm"]["report_dir"])
    await mem.save(mem_path)

    console.print(f"\n[bold green]Done.[/bold green]")
    console.print(f"  Report:  {report_path}")
    console.print(f"  Memory:  {mem_path}")


def _phase_done(phase: str, mem: SwarmMemory) -> bool:
    if phase == "recon":
        return len(mem.open_ports) > 0
    if phase == "exploit":
        return bool(mem.user_shell)
    if phase == "privesc":
        return bool(mem.root_shell)
    if phase == "flag":
        return bool(mem.user_flag) or bool(mem.root_flag)
    return False


def _print_summary(mem: SwarmMemory):
    table = Table(title="Swarm Results", border_style="green")
    table.add_column("Item", style="bold")
    table.add_column("Value")
    table.add_row("Target", mem.target_ip)
    table.add_row("Platform", mem.platform.upper())
    table.add_row("Open ports", str(len(mem.open_ports)))
    table.add_row("User shell", mem.user_shell or "[red]NONE[/red]")
    table.add_row("Root shell", mem.root_shell or "[red]NONE[/red]")
    table.add_row("User flag", mem.user_flag or "[red]NOT FOUND[/red]")
    table.add_row("Root flag", mem.root_flag or "[red]NOT FOUND[/red]")
    table.add_row("Exploit used", mem.successful_exploit or "—")
    table.add_row("PrivEsc vector", mem.privesc_vector or "—")
    console.print(table)


@app.command()
def main(
    target: str = typer.Option(..., "--target", "-t", help="Target IP address"),
    platform: str = typer.Option("thm", "--platform", "-p", help="thm or htb"),
    room: str = typer.Option("", "--room", help="TryHackMe room name"),
    box: str = typer.Option("", "--box", help="HackTheBox box name"),
    config_path: str = typer.Option("config/config.yaml", "--config", "-c"),
    resume: str = typer.Option("", "--resume", help="Path to a previous session.json to resume"),
):
    box_name = room or box or ""
    config = load_config(config_path)
    asyncio.run(run_swarm(target, platform.lower(), box_name, config, resume))


if __name__ == "__main__":
    app()
