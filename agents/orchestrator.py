"""
orchestrator.py — the master brain of the CTF swarm.

Plans attack phases, interprets inter-phase results,
and decides when to retry or pivot strategy.
"""

import re
import json
from rich.console import Console
from agents.ollama_client import OllamaClient
from memory.memory import SwarmMemory
from skills.skill_loader import load_skills_for_agent

console = Console()

SYSTEM_PROMPT = """You are the Orchestrator of an autonomous CTF-solving agent swarm.
You coordinate four specialist agents: Recon, Exploit, PrivEsc, and Flag.

Your job at each checkpoint:
1. Analyse what the current agent phase produced.
2. Decide whether to proceed to the next phase, retry the current one, or pivot.
3. Give tactical guidance to the next agent based on specific findings.

Output format (always valid JSON):
{{
  "assessment": "brief assessment of current state",
  "decision": "proceed|retry|pivot|complete",
  "next_phase": "recon|exploit|privesc|flag|done",
  "tactical_notes": "specific instructions for the next agent",
  "priority_targets": ["list", "of", "specific", "things", "to", "try"]
}}
"""


async def plan(mem: SwarmMemory, llm: OllamaClient, current_phase: str, phase_result: str) -> dict:
    """
    Called after each phase completes.
    Returns orchestrator decision dict.
    """
    prompt = f"""
Phase just completed: {current_phase}

Session state:
{mem.summary()}

Phase result summary:
{phase_result[:1500]}

Recent events:
{_recent_events(mem, 10)}

Should we proceed to the next phase, retry, or pivot?
What specific tactical guidance should we give the next agent?
"""
    skills = load_skills_for_agent("orchestrator", "./skills/db/skills/cybersecurity")
    system = SYSTEM_PROMPT + f"\n\nYour methodology skills:\n{skills[:1500]}"

    response = await llm.complete(prompt, system=system)
    console.print(f"\n[bold magenta]Orchestrator[/bold magenta]:\n{response[:600]}")

    try:
        json_match = re.search(r"\{[\s\S]*\}", response)
        if json_match:
            return json.loads(json_match.group())
    except json.JSONDecodeError:
        pass

    # Fallback: simple phase progression
    phase_order = ["recon", "exploit", "privesc", "flag", "done"]
    idx = phase_order.index(current_phase) if current_phase in phase_order else 0
    next_phase = phase_order[min(idx + 1, len(phase_order) - 1)]
    return {
        "assessment": "Could not parse orchestrator response",
        "decision": "proceed",
        "next_phase": next_phase,
        "tactical_notes": "",
        "priority_targets": [],
    }


async def initial_plan(target: str, platform: str, llm: OllamaClient, box_name: str = "") -> dict:
    """Generate an initial attack plan before recon starts."""
    prompt = f"""
We are about to attack a {platform.upper()} CTF machine.
Target IP: {target}
Box name: {box_name or 'unknown'}

Create an initial attack plan. What should recon focus on first?
What are the most likely attack vectors for this type of machine?
"""
    response = await llm.complete(prompt, system=SYSTEM_PROMPT)
    console.print(f"\n[bold magenta]Orchestrator — Initial Plan[/bold magenta]:\n{response[:800]}")

    try:
        json_match = re.search(r"\{[\s\S]*\}", response)
        if json_match:
            return json.loads(json_match.group())
    except Exception:
        pass

    return {
        "assessment": "Starting fresh CTF attack",
        "decision": "proceed",
        "next_phase": "recon",
        "tactical_notes": "Run quick nmap scan first, then full scan in parallel with web enumeration.",
        "priority_targets": [target],
    }


def _recent_events(mem: SwarmMemory, n: int = 10) -> str:
    events = mem.events[-n:]
    return "\n".join(
        f"[{e['time'][11:19]}] {e['agent']}: {e['event']} — {e['detail'][:80]}"
        for e in events
    )
