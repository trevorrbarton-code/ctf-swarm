"""
flag_agent.py — Phase 4 of the CTF swarm.

Searches for flags on the compromised machine and submits
them to the TryHackMe or HackTheBox API.
"""

import re
import json
import httpx
import os
from rich.console import Console
from agents.ollama_client import OllamaClient
from memory.memory import SwarmMemory
from tools import tool_runner as tools

console = Console()

# Platform flag patterns
FLAG_PATTERNS = {
    "thm": re.compile(r"THM\{[^}]+\}"),
    "htb": re.compile(r"HTB\{[^}]+\}"),
    "generic": re.compile(r"(?:flag|FLAG)\{[^}]+\}"),
}

# Standard flag file locations
FLAG_LOCATIONS = [
    "/home/*/user.txt",
    "/root/root.txt",
    "/home/*/Desktop/user.txt",
    "C:\\Users\\*\\Desktop\\user.txt",
    "C:\\Users\\Administrator\\Desktop\\root.txt",
    "/var/www/html/flag.txt",
    "/tmp/flag.txt",
    "/flag.txt",
    "/root/proof.txt",
]


async def run(target: str, mem: SwarmMemory, llm: OllamaClient, config: dict) -> SwarmMemory:
    console.rule("[bold green]FLAG AGENT[/bold green]")
    mem.log("flag", "started")

    platform = config.get("platform", "thm")
    pattern = FLAG_PATTERNS.get(platform, FLAG_PATTERNS["generic"])

    # ── Phase 1: search known locations ──────────────────────────────────────
    console.print("[dim]Searching standard flag locations...[/dim]")

    for location in FLAG_LOCATIONS:
        # Expand glob patterns
        glob_cmd = f"cat {location} 2>/dev/null"
        output = await tools._run(["bash", "-c", glob_cmd], timeout=10)
        flag = _extract_flag(output, pattern)
        if flag:
            _store_flag(flag, location, mem, platform)

    # ── Phase 2: filesystem grep ──────────────────────────────────────────────
    if not mem.user_flag or not mem.root_flag:
        console.print("[dim]Grepping filesystem for flag patterns...[/dim]")
        grep_pattern = "|".join(["THM{", "HTB{", "flag{", "FLAG{"])
        grep_out = await tools._run(
            ["bash", "-c",
             f"grep -r --include='*.txt' -l -E '{grep_pattern}' / 2>/dev/null | head -20"],
            timeout=60,
        )
        for flag_file in grep_out.splitlines():
            flag_file = flag_file.strip()
            if flag_file:
                content = await tools.cat_file(flag_file)
                flag = _extract_flag(content, pattern)
                if flag:
                    _store_flag(flag, flag_file, mem, platform)

    # ── Phase 3: LLM-guided search for tricky flags ───────────────────────────
    if not mem.user_flag or not mem.root_flag:
        console.print("[dim]Asking LLM for creative flag search strategies...[/dim]")
        system = """You are the Flag Agent. Your job is to find CTF flags.
Output a list of bash commands to run to locate flags.
Format: JSON list of strings, e.g. ["cat /home/user/user.txt", "find / -name 'flag*' 2>/dev/null"]
Only output the JSON list."""

        state = mem.summary()
        prompt = f"We have a {mem.os_guess} machine. State:\n{state}\n\nSuggest 5 bash commands to find remaining flags."
        response = await llm.complete(prompt, system=system)

        try:
            cmds = json.loads(re.search(r"\[[\s\S]*\]", response).group())
            for cmd in cmds[:8]:
                output = await tools._run(["bash", "-c", cmd], timeout=15)
                flag = _extract_flag(output, pattern)
                if flag:
                    _store_flag(flag, cmd, mem, platform)
        except Exception:
            pass

    # ── Phase 4: Submit flags ─────────────────────────────────────────────────
    flags_found = []
    if mem.user_flag:
        flags_found.append(("user", mem.user_flag))
        console.print(f"[bold green]USER FLAG:[/bold green] {mem.user_flag}")
    if mem.root_flag:
        flags_found.append(("root", mem.root_flag))
        console.print(f"[bold green]ROOT FLAG:[/bold green] {mem.root_flag}")
    for f in mem.other_flags:
        flags_found.append(("other", f))
        console.print(f"[bold green]OTHER FLAG:[/bold green] {f}")

    if flags_found:
        await _submit_flags(flags_found, platform, config, mem)
    else:
        console.print("[red]Flag agent: no flags found[/red]")
        mem.log("flag", "NOT_FOUND")

    return mem


def _extract_flag(text: str, pattern: re.Pattern) -> str:
    match = pattern.search(text)
    return match.group(0) if match else ""


def _store_flag(flag: str, source: str, mem: SwarmMemory, platform: str):
    """Store flag in the right memory slot."""
    # Heuristic: flags from /root/ or admin paths are root flags
    if any(x in source.lower() for x in ["/root", "administrator", "root.txt", "proof.txt"]):
        if not mem.root_flag:
            mem.root_flag = flag
            mem.log("flag", "ROOT_FLAG_FOUND", f"{flag} from {source}")
            console.print(f"[bold green]ROOT FLAG:[/bold green] {flag}")
    else:
        if not mem.user_flag:
            mem.user_flag = flag
            mem.log("flag", "USER_FLAG_FOUND", f"{flag} from {source}")
            console.print(f"[bold green]USER FLAG:[/bold green] {flag}")
        elif flag != mem.user_flag and flag != mem.root_flag:
            if flag not in mem.other_flags:
                mem.other_flags.append(flag)
                mem.log("flag", "OTHER_FLAG_FOUND", f"{flag} from {source}")


async def _submit_flags(flags: list[tuple], platform: str, config: dict, mem: SwarmMemory):
    """Submit flags to the platform API."""
    platform_cfg = config["platforms"].get(platform, {})
    api_token = (
        os.environ.get("THM_API_TOKEN", "") if platform == "thm"
        else os.environ.get("HTB_API_TOKEN", "")
    ) or platform_cfg.get("api_token", "")

    if not api_token:
        console.print("[yellow]No API token set — print flags for manual submission:[/yellow]")
        for flag_type, flag_val in flags:
            console.print(f"  [{flag_type.upper()}] {flag_val}")
        return

    submit_url = platform_cfg.get("submit_url", "")
    if not submit_url:
        return

    async with httpx.AsyncClient(timeout=30) as client:
        for flag_type, flag_val in flags:
            try:
                if platform == "thm":
                    payload = {"answer": flag_val}
                    headers = {"Authorization": f"Bearer {api_token}"}
                    resp = await client.post(submit_url, json=payload, headers=headers)
                elif platform == "htb":
                    payload = {"flag": flag_val, "difficulty": 5}
                    headers = {"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"}
                    resp = await client.post(submit_url, json=payload, headers=headers)
                else:
                    continue

                if resp.status_code == 200:
                    console.print(f"[bold green]✓ Submitted {flag_type} flag successfully[/bold green]")
                    mem.log("flag", f"{flag_type}_submitted", flag_val)
                else:
                    console.print(f"[yellow]Submit returned {resp.status_code}: {resp.text[:200]}[/yellow]")
            except Exception as e:
                console.print(f"[red]Flag submission error: {e}[/red]")
