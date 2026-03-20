# CTF Agent Swarm — Qwen2.5 7B + Ollama

Autonomous CTF-solving agent swarm for TryHackMe and HackTheBox.
Powered by Qwen2.5 7B running locally via Ollama.

## Architecture

```
Orchestrator (Qwen2.5 7B)
    └── Skill Router  ←── skills/ (SKILL.md files from Anthropic-Cybersecurity-Skills)
         ├── Recon Agent        → nmap, gobuster, whatweb, ffuf
         ├── Exploit Agent      → searchsploit, metasploit, custom PoC
         ├── PrivEsc Agent      → linpeas, winpeas, sudo checks, SUID
         └── Flag Agent         → grep, find, flag submission API
              └── Aggregator → final report
```

## Setup

### 1. Install Ollama + pull model
```bash
curl https://ollama.ai/install.sh | sh
ollama pull qwen2.5:7b
ollama serve   # runs on localhost:11434
```

### 2. Install Python deps
```bash
pip install -r requirements.txt
```

### 3. Connect VPN
```bash
# TryHackMe
sudo openvpn ~/Downloads/tryhackme.ovpn

# HackTheBox
sudo openvpn ~/Downloads/hackthebox.ovpn
```

### 4. Clone skill database
```bash
git clone https://github.com/mukul975/Anthropic-Cybersecurity-Skills.git skills/db
```

### 5. Run against a CTF box
```bash
# TryHackMe
python main.py --target 10.10.x.x --platform thm --room simple-ctf

# HackTheBox
python main.py --target 10.129.x.x --platform htb --box BoardLight
```

## Config
Edit `config/config.yaml` to set:
- Ollama host/port
- Tool paths
- VPN interface
- Platform API tokens (optional — for auto-submit)

## Safety
This swarm is designed for **authorised CTF platforms only**.
Never point it at systems you do not have permission to test.
