"""
reporter.py — generates a structured Markdown CTF report
from the completed SwarmMemory session.
"""

import json
import asyncio
from datetime import datetime
from pathlib import Path
from rich.console import Console
from memory.memory import SwarmMemory
from agents.ollama_client import OllamaClient

console = Console()

REPORT_TEMPLATE = """# CTF Swarm Report
**Target:** {target}  
**Platform:** {platform}  
**Box:** {box_name}  
**Date:** {date}  
**Model:** Qwen2.5 7B (Ollama)

---

## Executive Summary
{summary}

---

## Flags Captured
| Type | Flag |
|------|------|
{flags_table}

---

## Attack Timeline
{timeline}

---

## Recon Findings

### Open Ports & Services
| Port | Protocol | Service | Version |
|------|----------|---------|---------|
{ports_table}

### Web Paths Discovered
{web_paths}

### Technology Stack
{tech_stack}

---

## Exploitation

**Successful Exploit:** `{exploit}`  
**Shell Type:** {shell_type}  

### Credentials Found
| Username | Password | Source |
|----------|----------|--------|
{creds_table}

---

## Privilege Escalation

**Vector:** {privesc_vector}  
**Root Shell:** {root_shell}

---

## Recommendations (Blue Team)
{recommendations}

---

## Raw Event Log
```
{event_log}
```
"""


async def generate(mem: SwarmMemory, llm: OllamaClient, output_dir: str = "./reports") -> str:
    """Generate a full Markdown report and return its file path."""
    console.print("[dim]Generating final report...[/dim]")

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{output_dir}/ctf_report_{mem.target_ip.replace('.', '_')}_{timestamp}.md"

    # ── LLM-written sections ──────────────────────────────────────────────────

    summary = await _llm_section(llm, mem,
        "Write a 3-4 sentence executive summary of this CTF attack.",
        "You are a professional penetration tester writing a concise report summary.")

    recommendations = await _llm_section(llm, mem,
        "List 5 specific security recommendations for the blue team based on the vulnerabilities exploited.",
        "You are a security consultant providing remediation advice. Be specific and actionable.")

    # ── Tables ────────────────────────────────────────────────────────────────

    flags_rows = []
    if mem.user_flag:
        flags_rows.append(f"| user | `{mem.user_flag}` |")
    if mem.root_flag:
        flags_rows.append(f"| root | `{mem.root_flag}` |")
    for f in mem.other_flags:
        flags_rows.append(f"| other | `{f}` |")
    if not flags_rows:
        flags_rows = ["| — | No flags captured |"]

    ports_rows = [
        f"| {p['port']} | {p['protocol']} | {p['service']} | {p['version'] or '—'} |"
        for p in mem.open_ports
    ] or ["| — | — | — | — |"]

    creds_rows = [
        f"| {c['user']} | {c['password']} | {c['source']} |"
        for c in mem.creds
    ] or ["| — | — | — |"]

    # ── Timeline ──────────────────────────────────────────────────────────────
    timeline_lines = []
    for e in mem.events:
        t = e["time"][11:19]
        timeline_lines.append(f"- `{t}` **{e['agent']}** › {e['event']}  \n  {e['detail'][:100]}")
    timeline = "\n".join(timeline_lines) or "_No events logged_"

    # ── Event log ─────────────────────────────────────────────────────────────
    event_log = "\n".join(
        f"[{e['time']}] [{e['agent']:10}] {e['event']}: {e['detail'][:120]}"
        for e in mem.events
    )

    # ── Render ────────────────────────────────────────────────────────────────
    report = REPORT_TEMPLATE.format(
        target=mem.target_ip,
        platform=mem.platform.upper(),
        box_name=mem.box_name or "Unknown",
        date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        summary=summary,
        flags_table="\n".join(flags_rows),
        timeline=timeline,
        ports_table="\n".join(ports_rows),
        web_paths="\n".join(f"- `{p}`" for p in mem.web_paths[:30]) or "_None found_",
        tech_stack=", ".join(mem.tech_stack) or "_Unknown_",
        exploit=mem.successful_exploit or "None",
        shell_type=mem.user_shell or "None",
        creds_table="\n".join(creds_rows),
        privesc_vector=mem.privesc_vector or "None",
        root_shell=mem.root_shell or "None",
        recommendations=recommendations,
        event_log=event_log[:5000],
    )

    with open(filename, "w") as f:
        f.write(report)

    console.print(f"[bold green]Report saved:[/bold green] {filename}")
    return filename


async def _llm_section(llm: OllamaClient, mem: SwarmMemory, prompt: str, system: str) -> str:
    try:
        return await llm.complete(
            f"{prompt}\n\nSession state:\n{mem.summary()}",
            system=system,
        )
    except Exception as e:
        return f"_Could not generate section: {e}_"
