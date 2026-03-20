import re, json
from typing import Optional
from rich.console import Console
console = Console()

def extract_json(text):
    cleaned = re.sub(r"```(?:json)?\s*", "", text).strip()
    cleaned = re.sub(r"```\s*$", "", cleaned, flags=re.MULTILINE).strip()
    start = cleaned.find("{")
    if start != -1:
        depth = 0
        for i, ch in enumerate(cleaned[start:], start):
            if ch == "{": depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    candidate = cleaned[start:i+1]
                    try: return json.loads(candidate)
                    except: pass
                    fixed = _fix_json(candidate)
                    if fixed: return fixed
                    break
    return _extract_kv(text)

def _fix_json(text):
    text = re.sub(r"'([^']*?)'", r'""', text)
    text = re.sub(r",\s*([}\]])", r"\1", text)
    text = re.sub(r"(\{|,)\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:", r'\1"\2":', text)
    try: return json.loads(text)
    except: return None

def _extract_kv(text):
    result = {}
    m = re.search(r'["\']?action["\']?\s*[=:]\s*["\']([a-z_]+)["\']}', text, re.IGNORECASE)
    if m: result["action"] = m.group(1)
    if "action" in result:
        result.setdefault("args", {}); result.setdefault("findings", "")
        return result
    return None

def coerce_agent_response(response, valid_actions, default_action, default_args=None):
    obj = extract_json(response)
    if obj and obj.get("action") in valid_actions: return obj
    inferred = _infer_action(response, valid_actions)
    if inferred:
        return {"action": inferred, "args": default_args or {}, "reasoning": response[:200], "findings": ""}
    return {"action": default_action, "args": default_args or {}, "reasoning": response[:200], "findings": ""}

def _infer_action(text, valid_actions):
    t = text.lower()
    kws = {"nmap": ["run_nmap_quick"], "gobuster": ["run_gobuster"], "ffuf": ["run_ffuf"],
           "whatweb": ["run_whatweb"], "nikto": ["run_nikto"], "curl": ["run_curl","manual_curl"],
           "searchsploit": ["searchsploit"], "hydra": ["brute_force_ssh"],
           "metasploit": ["run_msf_module"], "linpeas": ["run_linpeas"],
           "sudo": ["check_sudo","exploit_sudo"], "suid": ["find_suid","exploit_suid"],
           "done": ["done"], "complete": ["done"], "finished": ["done"]}
    for kw, actions in kws.items():
        if kw in t:
            for a in actions:
                if a in valid_actions: return a
    return None
