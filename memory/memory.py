"""
memory.py — shared session state for the swarm.

All agents read from and write to this single object.
It tracks: open ports, services, credentials found,
shells obtained, flags captured, and the full event log.
"""

import json
import asyncio
import aiofiles
from dataclasses import dataclass, field, asdict
from typing import Optional
from datetime import datetime


@dataclass
class SwarmMemory:
    # Target info
    target_ip: str = ""
    platform: str = ""          # "thm" or "htb"
    box_name: str = ""

    # Recon findings
    open_ports: list[dict] = field(default_factory=list)   # [{port, protocol, service, version}]
    web_paths: list[str] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    tech_stack: list[str] = field(default_factory=list)
    os_guess: str = ""

    # Credentials & secrets
    creds: list[dict] = field(default_factory=list)        # [{user, password, source}]
    hashes: list[dict] = field(default_factory=list)       # [{hash, type, cracked}]
    ssh_keys: list[str] = field(default_factory=list)

    # Shells & access
    user_shell: Optional[str] = None      # "nc", "ssh", "meterpreter"
    root_shell: Optional[str] = None
    lhost: str = ""
    lport: int = 4444

    # Flags
    user_flag: Optional[str] = None
    root_flag: Optional[str] = None
    other_flags: list[str] = field(default_factory=list)

    # Exploit tracking
    tried_exploits: list[str] = field(default_factory=list)
    successful_exploit: Optional[str] = None
    privesc_vector: Optional[str] = None

    # Event log (ordered)
    events: list[dict] = field(default_factory=list)

    def log(self, agent: str, event: str, detail: str = ""):
        self.events.append({
            "time": datetime.now().isoformat(),
            "agent": agent,
            "event": event,
            "detail": detail,
        })

    def add_port(self, port: int, protocol: str, service: str, version: str = ""):
        entry = {"port": port, "protocol": protocol, "service": service, "version": version}
        if entry not in self.open_ports:
            self.open_ports.append(entry)

    def add_cred(self, user: str, password: str, source: str = ""):
        entry = {"user": user, "password": password, "source": source}
        if entry not in self.creds:
            self.creds.append(entry)

    def add_hash(self, hash_val: str, hash_type: str, cracked: str = ""):
        entry = {"hash": hash_val, "type": hash_type, "cracked": cracked}
        if entry not in self.hashes:
            self.hashes.append(entry)

    def summary(self) -> str:
        """Compact text summary injected into agent prompts."""
        lines = [
            f"Target: {self.target_ip} ({self.platform} / {self.box_name})",
            f"OS guess: {self.os_guess or 'unknown'}",
            f"Open ports: {', '.join(str(p['port']) + '/' + p['service'] for p in self.open_ports) or 'none found yet'}",
            f"Web paths found: {len(self.web_paths)}",
            f"Tech stack: {', '.join(self.tech_stack) or 'unknown'}",
            f"Credentials: {len(self.creds)} found",
            f"User shell: {'YES — ' + self.user_shell if self.user_shell else 'NO'}",
            f"Root shell: {'YES — ' + self.root_shell if self.root_shell else 'NO'}",
            f"User flag: {self.user_flag or 'NOT CAPTURED'}",
            f"Root flag: {self.root_flag or 'NOT CAPTURED'}",
            f"Tried exploits: {', '.join(self.tried_exploits) or 'none'}",
        ]
        return "\n".join(lines)

    async def save(self, path: str):
        async with aiofiles.open(path, "w") as f:
            await f.write(json.dumps(asdict(self), indent=2))

    @classmethod
    def load(cls, path: str) -> "SwarmMemory":
        try:
            with open(path) as f:
                data = json.load(f)
            return cls(**data)
        except FileNotFoundError:
            return cls()
