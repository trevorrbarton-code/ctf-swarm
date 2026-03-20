"""
recon_agent.py — Phase 1 of the CTF swarm.
"""
import re
from rich.console import Console
from agents.ollama_client import OllamaClient
from agents.json_coerce import coerce_agent_response
from memory.memory import SwarmMemory
from tools import tool_runner as tools
from skills.skill_loader import load_skills_for_agent

console = Console()

VALID_ACTIONS = [
    "run_nmap_quick", "run_nmap_full", "run_nmap_udp",
    "run_gobuster", "run_ffuf", "run_whatweb", "run_nikto",
    "run_curl", "run_gobuster_vhost", "done",
]

SYSTEM_PROMPT_TEMPLATE = """You are the Recon Agent in an autonomous CTF-solving swarm targeting {platform} machines.
Your ONLY job is reconnaissance. Do not attempt exploitation.

## Session State
{state}

## STRICT OUTPUT RULE
You MUST respond with ONLY a raw JSON object. No markdown. No prose. No fences.

Valid actions: {actions}

JSON format:
{{"reasoning":"why","action":"run_nmap_quick","args":{{"target":"{target}"}},"findings":""}}

Examples:
{{"reasoning":"start with port scan","action":"run_nmap_quick","args":{{"target":"{target}"}},"findings":""}}
{{"reasoning":"port 80 open, enumerate dirs","action":"run_gobuster","args":{{"url":"http://{target}"}},"findings":"port 80 open"}}
{{"reasoning":"enough data collected","action":"done","args":{{}},"findings":"ports 22,80; apache 2.4"}}
"""


def _norm(raw: str) -> str:
    a = raw.lower().strip()
    nmap_aliases = {
        "nmap", "nmap_scan", "nmap_quick", "port_scan", "portscan",
        "network_scan", "scan", "service_scan", "run_scan", "run_nmap",
        "nmap_service_scan", "nmap_version_scan", "nmap_comprehensive",
        "comprehensive_scan", "host_scan", "intense_scan", "aggressive_scan",
        "run_nmap_scan", "nmap_intense", "nmap_aggressive", "port_scanning",
        "nmap_default", "nmap_basic",
    }
    gobuster_aliases = {
        "gobuster", "gobuster_scan", "directory_scan", "dir_scan",
        "directory_bruteforce", "dir_brute", "web_dir_scan", "run_gobuster",
        "dirb", "dirbuster", "directory_enumeration", "web_enumeration",
        "web_scan", "path_scan", "run_dirb", "manual_web_path_enum",
        "web_path_enum", "path_enumeration", "directory_listing",
        "web_directory_scan", "enumerate_dirs", "dir_enumeration",
        "web_dirs", "enumerate_web_paths", "web_path_scan",
        "http_dir_scan", "web_directory_enumeration",
    }
    nikto_aliases = {
        "nikto", "nikto_scan", "run_nikto_scan", "vuln_scan", "run_nikto",
        "vulnerability_scan", "web_vuln_scan", "http_scan",
        "web_vulnerability_scan", "nikto_web_scan", "web_security_scan",
    }
    done_aliases = {
        "done", "complete", "finish", "finished", "stop", "end",
        "reconnaissance_complete", "recon_complete", "proceed",
        "recon_done", "move_to_exploit",
    }
    if a in nmap_aliases:    return "run_nmap_quick"
    if a == "nmap_full" or "full_scan" in a or "all_port" in a: return "run_nmap_full"
    if "udp" in a:           return "run_nmap_udp"
    if a in gobuster_aliases: return "run_gobuster"
    if "ffuf" in a or "fuzz" in a: return "run_ffuf"
    if "whatweb" in a or "fingerprint" in a or "tech_detect" in a: return "run_whatweb"
    if a in nikto_aliases:   return "run_nikto"
    if "curl" in a or "http_get" in a or "fetch" in a: return "run_curl"
    if "vhost" in a or "subdomain" in a: return "run_gobuster_vhost"
    if a in done_aliases:    return "done"
    return raw


async def run(target: str, mem: SwarmMemory, llm: OllamaClient, config: dict) -> SwarmMemory:
    console.rule("[bold cyan]RECON AGENT[/bold cyan]")
    mem.log("recon", "started", f"target={target}")

    skills = load_skills_for_agent("recon", config["skills"]["db_path"])
    platform = config.get("platform", "CTF")
    history = []

    ran = set()   # track which actions have already run

    for i in range(12):
        # Auto-advance: if we have HTTP ports and haven't gobustered yet, do it now
        if mem.open_ports and "run_gobuster" not in ran:
            web_ports = [p for p in mem.open_ports if p["service"] in
                         ("http", "https", "ssl/http", "http-proxy", "http-alt", "ssl/https")]
            if not web_ports:
                # Also check by port number
                web_ports = [p for p in mem.open_ports if p["port"] in (80, 443, 8080, 8443, 8000)]
            if web_ports:
                port = web_ports[0]["port"]
                scheme = "https" if port in (443, 8443) else "http"
                url = f"{scheme}://{target}" if port in (80, 443) else f"{scheme}://{target}:{port}"
                console.print(f"[dim]  auto-advance: gobuster on {url}[/dim]")
                tool_output = await tools.gobuster_dir(url)
                mem.web_paths.extend([p for p in re.findall(r"(/[\w./%-]+)", tool_output) if p not in mem.web_paths])
                ran.add("run_gobuster")
                history.append({"role": "user", "content": f"gobuster output on {url}:\n{tool_output[:2000]}\n\nAlready ran: {', '.join(ran)}. What next?"})
                mem.log("recon", "run_gobuster_auto", tool_output[:300])
                continue

        # Build a compact state summary for the prompt
        ports_str = ", ".join(f"{p['port']}/{p['service']}" for p in mem.open_ports) or "none yet"
        paths_str = ", ".join(mem.web_paths[:8]) or "none yet"
        ran_str   = ", ".join(ran) or "nothing yet"

        system = SYSTEM_PROMPT_TEMPLATE.format(
            platform=platform,
            state=mem.summary(),
            target=target,
            actions=", ".join(VALID_ACTIONS),
        )
        user_msg = (
            f"Iteration {i+1}/12. Target: {target}\n"
            f"Open ports: {ports_str}\n"
            f"Web paths:  {paths_str}\n"
            f"Already ran: {ran_str}\n\n"
            f"DO NOT repeat an action already in 'Already ran'. Choose the NEXT logical step.\n"
            f"Output ONLY raw JSON:\n"
            f'{{"reasoning":"...","action":"run_gobuster","args":{{"url":"http://{target}"}},"findings":""}}'
        )
        # Keep history lean — only last 4 exchanges to avoid context overflow
        if len(history) > 8:
            history = history[-8:]

        history.append({"role": "user", "content": user_msg})
        response = await llm.chat(history, system=system)
        history.append({"role": "assistant", "content": response})

        console.print(f"\n[cyan]Recon Agent[/cyan] (iter {i+1}):\n{response[:300]}")

        obj = coerce_agent_response(response, VALID_ACTIONS, "run_nmap_quick", {"target": target})
        raw = obj.get("action", "run_nmap_quick")
        action = _norm(raw)

        # If LLM is repeating an already-run action, force the next useful one
        if action in ran and action != "done":
            not_ran = [a for a in ["run_nmap_quick","run_gobuster","run_whatweb","run_nikto","done"] if a not in ran]
            action = not_ran[0] if not_ran else "done"
            console.print(f"[yellow]  repeat detected — forcing: {action}[/yellow]")

        if raw != action:
            console.print(f"[dim]  alias: {raw!r} → {action}[/dim]")
        console.print(f"[dim]  → {action}[/dim]")

        if obj.get("findings"):
            mem.log("recon", action, obj["findings"][:400])

        tool_output = ""

        if action == "done":
            console.print("[green]Recon done[/green]")
            break
        elif action == "run_nmap_quick":
            tool_output = await tools.nmap_quick(target)
            _parse_nmap(tool_output, mem)
        elif action == "run_nmap_full":
            tool_output = await tools.nmap_full(target, timeout=config["swarm"]["recon_timeout"])
            _parse_nmap(tool_output, mem)
        elif action == "run_nmap_udp":
            tool_output = await tools.nmap_udp(target)
            _parse_nmap(tool_output, mem)
        elif action == "run_gobuster":
            url = obj.get("args", {}).get("url", f"http://{target}")
            wl  = obj.get("args", {}).get("wordlist", "/usr/share/wordlists/dirb/common.txt")
            tool_output = await tools.gobuster_dir(url, wl)
            mem.web_paths.extend([p for p in re.findall(r"(/[\w./%-]+)", tool_output) if p not in mem.web_paths])
        elif action == "run_ffuf":
            url = obj.get("args", {}).get("url", f"http://{target}")
            tool_output = await tools.ffuf_dir(url)
        elif action == "run_whatweb":
            url = obj.get("args", {}).get("url", f"http://{target}")
            tool_output = await tools.whatweb(url)
            mem.tech_stack.extend([t.strip() for t in re.findall(r"\[([A-Za-z][^\[\]]+?)\]", tool_output) if t.strip() not in mem.tech_stack])
        elif action == "run_nikto":
            url = obj.get("args", {}).get("url", f"http://{target}")
            tool_output = await tools.nikto(url)
        elif action == "run_curl":
            url = obj.get("args", {}).get("url", f"http://{target}")
            tool_output = await tools.curl_get(url)
        elif action == "run_gobuster_vhost":
            url = obj.get("args", {}).get("url", f"http://{target}")
            tool_output = await tools.gobuster_vhost(url, target)
        else:
            console.print(f"[yellow]  unknown '{action}' — fallback[/yellow]")
            if i % 3 == 0:
                tool_output = await tools.nmap_quick(target); _parse_nmap(tool_output, mem)
            elif i % 3 == 1:
                tool_output = await tools.gobuster_dir(f"http://{target}")
            else:
                tool_output = await tools.whatweb(f"http://{target}")

        ran.add(action)

        if tool_output:
            # Feed back only a tight summary to keep context window small
            summary = f"Output of {action} (truncated):\n{tool_output[:1500]}"
            history.append({"role": "user", "content": f"{summary}\n\nAlready ran: {', '.join(ran)}. Choose NEXT action."})
            mem.log("recon", f"{action}_output", tool_output[:300])

    mem.log("recon", "completed", mem.summary())
    console.print(f"[green]Recon complete.[/green] {len(mem.open_ports)} ports, {len(mem.web_paths)} web paths.")
    return mem


def _parse_nmap(out: str, mem: SwarmMemory):
    # Pattern 1: standard nmap output  "22/tcp   open  ssh     OpenSSH 7.6"
    p1 = re.compile(r"(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)")
    # Pattern 2: sometimes no version   "80/tcp open  http"
    matched = 0
    for m in p1.finditer(out):
        mem.add_port(int(m.group(1)), m.group(2), m.group(3), m.group(4).strip())
        matched += 1

    if matched == 0:
        # Fallback: grab any "PORT STATE SERVICE" lines
        for m in re.finditer(r"(\d+)/(tcp|udp)\s+\S+\s+(\S+)", out):
            mem.add_port(int(m.group(1)), m.group(2), m.group(3), "")
            matched += 1

    console.print(f"[dim]  nmap parsed {matched} open ports → {[p['port'] for p in mem.open_ports]}[/dim]")

    om = re.search(r"OS details: (.+)", out)
    if om: mem.os_guess = om.group(1).strip()
    elif re.search(r"Linux", out, re.I): mem.os_guess = "Linux"
    elif re.search(r"Windows", out, re.I): mem.os_guess = "Windows"
