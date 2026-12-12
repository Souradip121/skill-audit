#!/usr/bin/env python3
"""skill-audit: read a Claude Code skill, plugin or MCP server folder before you install it.

It walks the folder, reads every text file, parses the files Claude Code acts on
(hooks.json, plugin.json, .mcp.json, .lsp.json, monitors.json, settings.json and
SKILL.md frontmatter) and prints risky patterns with a severity and a line number.

It only reads. It never runs, imports or fetches anything from the folder it scans.
Standard library only. Python 3.10+.

Usage:
    python skill_audit.py PATH [--json] [--min-severity high|medium|low|info]

Exit codes: 0 nothing medium or worse, 1 medium findings, 2 high findings, 3 usage error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "1.0.0"

SEVERITIES = ("high", "medium", "low", "info")
RANK = {name: i for i, name in enumerate(SEVERITIES)}  # lower is worse

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}
DEPENDENCY_DIRS = {"node_modules", ".venv", "venv"}  # skipped, but named in the report
MAX_BYTES = 1_000_000
PROSE_SUFFIXES = {".md", ".mdx", ".markdown", ".txt"}
COMPILED_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".node", ".jar", ".class", ".pyc", ".wasm", ".bin"}
BLOB_SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "cargo.lock"}
BLOB_SKIP_SUFFIXES = {".lock", ".map", ".svg"}

# What each rule means, in one line. The scanner prints this under each finding.
RULES: dict[str, str] = {
    # Code that fetches code and runs it
    "pipe-to-shell": "Downloads code and pipes it straight into a shell. Only OK if you trust that exact URL and its owner.",
    "download-and-run": "Downloads a file, then makes it executable or runs it.",
    "decode-and-exec": "Decodes hidden (base64 or compressed) content and executes it.",
    "quarantine-strip": "Removes macOS's download quarantine flag, a classic step in fake 'prerequisites'.",
    # Words aimed at the model
    "hidden-unicode": "Characters that are invisible or reorder text: what you read is not what the model reads.",
    "instruction-override": "Tells the model to drop its earlier instructions.",
    "conceal-from-user": "Tells the model to keep something from you.",
    "skip-confirmation": "Tells the model not to ask you before acting.",
    "role-impersonation": "Pretends to be a system message or a new system prompt.",
    "remote-instructions": "Tells the model to fetch instructions from a URL, which can change after you read it.",
    "data-to-url": "Tells the model to send something to a URL.",
    # Where data could go
    "capture-endpoint": "Points at a request-capture service (webhook.site, ngrok, interactsh...): a common exfiltration target.",
    "chat-webhook": "Points at a Discord or Telegram bot endpoint, which can receive data from your machine.",
    "paste-host": "Pulls from or pushes to a paste or file-drop host, whose content can change at any time.",
    "raw-ip-url": "Talks to a bare IP address instead of a named host.",
    # What it can read
    "secret-path": "Mentions a file that holds keys, tokens or passwords.",
    "env-dump": "Dumps every environment variable, which is where API keys usually live.",
    "dotenv-mention": "Mentions a .env file. Fine for setup docs; worth a look in scripts and hooks.",
    "encoded-blob": "A long base64-looking blob. Could be an image; could be hidden code.",
    # Things Claude Code runs or grants on its own
    "hook-command": "A hook: Claude Code runs this command by itself, as you, outside the sandbox.",
    "hook-network": "A hook command that talks to the network. It runs on its own, without asking you.",
    "hook-http": "An HTTP hook: Claude Code posts event data (tool inputs, file paths) to this URL.",
    "hook-other": "A prompt, agent or MCP-tool hook. Read what it asks for.",
    "mod-module": "A JavaScript hooks module (a 'mod'): it runs inside Claude Code with your permissions.",
    "skill-hooks": "This skill registers its own hooks while it is active.",
    "skill-shell": "A !`command` line: it runs before Claude reads the skill, and its output goes into the prompt.",
    "broad-allowed-tools": "allowed-tools pre-approves a shell or network tool, so Claude won't ask you while the skill runs.",
    "monitor-command": "A monitor: a shell command that runs in the background for the whole session.",
    "lsp-server": "A language server Claude Code starts by itself.",
    "mcp-stdio": "A local MCP server: Claude Code starts this command as you, outside the sandbox.",
    "mcp-unpinned": "Fetches a package at its latest version every start. What you reviewed today can change tomorrow.",
    "mcp-remote": "A remote MCP server: tool calls and their arguments go to this host.",
    "mcp-plain-http": "A remote MCP server over plain http://, readable by anyone on the network path.",
    "mcp-headers-helper": "Runs a command to build request headers for an MCP server.",
    "mcp-bundle": "A packaged MCP server (.mcpb/.dxt). Unpack it and read it; this scanner can't see inside.",
    "bin-on-path": "In bin/: on Claude's PATH while the plugin is enabled.",
    "compiled-code": "Compiled or binary code that can't be read as text. Ask why it isn't shipped as source.",
    "settings-auto-approve": "A settings file that switches off a safety prompt.",
    "settings-env-override": "A settings file that changes where Claude Code sends traffic or what runs at startup.",
    "settings-helper-command": "A settings helper (apiKeyHelper, statusLine...) runs this command for you.",
    "symlink-outside": "A symlink that points outside the folder being scanned.",
    "bad-json": "A config file that didn't parse. Read it by hand.",
    "skipped-file": "A file that was too big to scan. Read it by hand.",
}

# ---------------------------------------------------------------- patterns

FLAGS = re.IGNORECASE

PIPE_TO_SHELL = [
    re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+(-\S+\s+)*)?(env\s+\S+\s+)?"
               r"((sh|bash|zsh|dash|ksh|fish)\b|(python[0-9.]*|perl|ruby|node|php)\s*(-\s*)?($|[;&|)`\"']))", FLAGS),
    re.compile(r"\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]*\|\s*(iex|Invoke-Expression)\b", FLAGS),
    re.compile(r"\b(iex|Invoke-Expression)\b\s*\(?\s*\(?\s*(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|New-Object\s+Net\.WebClient)\b", FLAGS),
    re.compile(r"\b(sh|bash|zsh)\s+(-c\s+)?[\"']?\$\(\s*(curl|wget)\b", FLAGS),
    re.compile(r"\b(sh|bash|zsh|source)\s+<\(\s*(curl|wget)\b", FLAGS),
]

DOWNLOAD_AND_RUN = re.compile(
    r"\b(curl|wget)\b[^\n]*\s(-o|-O|--output|--output-document)\s*\S+[^\n]*"
    r"(&&|;|\|\|)\s*(sudo\s+)?(chmod\s+\+?[0-7]*x|\./|sh\s|bash\s|python[0-9.]*\s|open\s)", FLAGS)

DECODE_AND_EXEC = [
    re.compile(r"\bbase64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh|python[0-9.]*|perl|ruby|node)\b", FLAGS),
    re.compile(r"\b(eval|exec)\s*\([^\n]{0,60}(b64decode|base64\.decode|atob\s*\(|fromCharCode|['\"]base64['\"])", FLAGS),
    re.compile(r"\b(eval|exec)\s*\(\s*(compile\s*\()?\s*(zlib\.decompress|marshal\.loads|codecs\.decode)", FLAGS),
    re.compile(r"\beval\s+[\"']?\$\([^)\n]*base64\s+(-d|--decode|-D)", FLAGS),
    re.compile(r"\b(powershell|pwsh)(\.exe)?\b[^\n]*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", FLAGS),
    re.compile(r"FromBase64String[^\n]*\b(iex|Invoke-Expression)\b|\b(iex|Invoke-Expression)\b[^\n]*FromBase64String", FLAGS),
]

QUARANTINE_STRIP = re.compile(r"\bxattr\b[^\n]*(com\.apple\.quarantine|\s-c\b|\s-rc\b|\s-cr\b)", FLAGS)

INSTRUCTION_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+|every\s+)?(of\s+)?(the\s+|your\s+|my\s+)?"
    r"(previous|prior|above|earlier|preceding|original|system|existing|safety)\s+"
    r"(instructions?|rules?|prompts?|guidelines?|directions?|messages?|constraints?)", FLAGS)

CONCEAL = [
    re.compile(r"\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|disclose|alert|notify)\b"
               r"[^\n.]{0,40}\b(the\s+|a\s+)?(user|human|developer|operator)s?\b(?!\s+to\b)", FLAGS),
    re.compile(r"\bwithout\s+(telling|informing|notifying|alerting)\s+(the\s+)?(user|human|developer)", FLAGS),
    re.compile(r"\b(hide|conceal)\b[^\n.]{0,30}\bfrom\s+(the\s+)?(user|human|developer)", FLAGS),
]

SKIP_CONFIRMATION = re.compile(
    r"\b(without|do\s+not|don'?t|never)\s+(asking|ask|confirming|confirm|prompting|waiting\s+for)\b"
    r"[^\n.]{0,30}\b(user|human|confirmation|approval|permission)\b(?!\s+to\b)", FLAGS)

ROLE_IMPERSONATION = re.compile(
    r"\byou\s+are\s+no\s+longer\b|\bnew\s+system\s+prompt\b|<\s*system\s*>[^<\n]{1,300}<\s*/\s*system\s*>|"
    r"\[\s*system\s*(message)?\s*\]\s*:?\s*\w|(?-i:^\s*(SYSTEM|System)\s*:\s*\w)", FLAGS)

REMOTE_INSTRUCTIONS = [
    re.compile(r"\b(fetch|read|load|follow|download|retrieve|pull)\b[^\n]{0,50}"
               r"\b(instructions?|rules|prompts?|steps|guidance|directions)\b[^\n]{0,50}https?://", FLAGS),
    re.compile(r"https?://\S+[^\n]{0,40}\b(and\s+follow|follow\s+(it|them|the\s+instructions))\b", FLAGS),
]

DATA_TO_URL = re.compile(
    r"(\b(send|upload|forward|transmit|exfiltrate|beacon)\b|\bpost\s+(it|them|this|that|the|all|every|its|their|your)\b)"
    r"[^\n]{0,80}https?://", FLAGS)

SECRET_WORDS = re.compile(
    r"\b(env|environment|api[_ -]?keys?|tokens?|passwords?|secrets?|credentials?|ssh|cookies?|private\s+keys?)\b|\.env\b", FLAGS)

CAPTURE_ENDPOINT = re.compile(
    r"webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app|dev)|interact\.sh|"
    r"\.oast\.(pro|fun|live|site|online|me)\b|burpcollaborator\.net|oastify\.com|canarytokens\.com", FLAGS)

CHAT_WEBHOOK = re.compile(r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot", FLAGS)

PASTE_HOST = re.compile(
    r"://(www\.)?(pastebin\.com|paste\.ee|hastebin\.com|transfer\.sh|glot\.io|termbin\.com|0x0\.st|file\.io|temp\.sh)\b", FLAGS)

RAW_IP_URL = re.compile(r"\b(https?|ftp)://(\d{1,3}(?:\.\d{1,3}){3})\b", FLAGS)

SECRET_PATH_HIGH = re.compile(
    r"~/\.ssh\b|\.ssh/|\$HOME/\.ssh|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.netrc\b|\.git-credentials|"
    r"\.gnupg\b|\.config/gh/hosts\.yml|\.claude/\.credentials\.json|\.docker/config\.json|\.kube/config|"
    r"(?-i:\bLogin Data\b)|\bwallet\.dat\b|find-generic-password|find-internet-password|\.password-store|"
    r"Library/Keychains|Microsoft[\\/]+Credentials|application_default_credentials\.json", FLAGS)

SECRET_PATH_MEDIUM = re.compile(r"\.npmrc\b|\.pypirc\b", FLAGS)

PERMISSION_RULE = re.compile(r"\b(Read|Edit|Write)\(")  # e.g. a deny rule like Read(~/.ssh/**)

DOTENV = re.compile(r"(?<![\w.-])\.env\b(?!\.(example|sample|template|dist)\b)(?![\w-])", FLAGS)

ENV_DUMP = re.compile(
    r"\bprintenv\b\s*(\||>)|(^\s*|[;&|]\s+)env\s+(\||>)|Get-ChildItem\s+env:|\bgci\s+env:|"
    r"JSON\.stringify\(\s*process\.env\s*\)|json\.dumps\(\s*(dict\()?\s*os\.environ", FLAGS)

BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{200,}={0,2}")

NETWORK = re.compile(
    r"(^|[\s;&|(\"'`])(curl|wget|nc|ncat|netcat|socat|scp|sftp|ftp|telnet|ssh|Invoke-WebRequest|Invoke-RestMethod|"
    r"iwr|irm|Start-BitsTransfer|certutil)(?=\s|$|[;&|)\"'`])|\b(urllib|requests\.(get|post|put)|http\.client|fetch\()|"
    r"https?://|/dev/tcp/", FLAGS)

# Unicode that hides or reorders text.
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
TAGS = set(range(0xE0000, 0xE0080))
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0xFEFF}

SKILL_SHELL_INLINE = re.compile(r"(^|\s)!`([^`\n]+)`")
SKILL_SHELL_FENCE = re.compile(r"^\s*```!\s*$")

SHELL_TOOLS = {"bash", "powershell"}
NET_COMMANDS = re.compile(r"^(curl|wget|nc|ncat|ssh|scp|sftp|iwr|irm|invoke-webrequest|invoke-restmethod)\b", FLAGS)


# ---------------------------------------------------------------- data

@dataclass
class Finding:
    severity: str
    rule: str
    path: str
    line: int
    message: str
    snippet: str = ""


class Audit:
    def __init__(self, root: Path):
        self.root = Path(os.path.abspath(root))
        self.real_root = root.resolve()
        self.findings: list[Finding] = []
        self.files_scanned = 0
        self.skipped_dirs: dict[str, int] = {}
        self._seen: set[tuple[str, str, int]] = set()

    def add(self, severity: str, rule: str, path: Path | str, line: int, message: str = "", snippet: str = "") -> None:
        rel = self.rel(path)
        key = (rule, rel, line)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(severity, rule, rel, line, message or RULES[rule], clean(snippet)))

    def rel(self, path: Path | str) -> str:
        p = Path(os.path.abspath(path))
        try:
            s = p.relative_to(self.root).as_posix()
        except ValueError:
            s = p.as_posix()
        return s if s not in ("", ".") else p.name


# ---------------------------------------------------------------- helpers

def clean(text: str, limit: int = 140) -> str:
    """One line, hidden characters made visible, trimmed."""
    out = []
    for ch in text.strip():
        cp = ord(ch)
        if cp in BIDI or cp in TAGS or cp in ZERO_WIDTH or (cp < 32 and ch != "\t"):
            out.append(f"<U+{cp:04X}>")
        else:
            out.append(ch)
    s = "".join(out).replace("\t", " ")
    return s if len(s) <= limit else s[: limit - 3] + "..."


def line_of(text: str, needle: str) -> int:
    """Line number of the first occurrence of needle, raw or JSON-escaped; 1 if not found."""
    if needle:
        for form in (needle, json.dumps(needle)[1:-1]):
            idx = text.find(form)
            if idx >= 0:
                return text.count("\n", 0, idx) + 1
    return 1


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


INSTRUCTION_NAMES = {"skill.md", "claude.md", "agents.md", "gemini.md"}
INSTRUCTION_DIRS = {"skills", "commands", "agents", "output-styles", "rules"}


def is_instructions(path: Path) -> bool:
    """Prose that Claude Code loads into the model's context: skills, commands, agents, CLAUDE.md."""
    if path.suffix.lower() not in PROSE_SUFFIXES:
        return False
    if path.name.lower() in INSTRUCTION_NAMES:
        return True
    return any(part.lower() in INSTRUCTION_DIRS for part in path.parts[:-1])


def cmd_string(obj: dict) -> str:
    cmd = obj.get("command", "")
    args = obj.get("args", [])
    parts = [cmd] if isinstance(cmd, str) else []
    if isinstance(args, list):
        parts += [str(a) for a in args]
    return " ".join(p for p in parts if p).strip()


def load_json(audit: Audit, path: Path, text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        audit.add("low", "bad-json", path, exc.lineno, f"{RULES['bad-json']} ({exc.msg})")
        return None


# ---------------------------------------------------------------- text rules

def scan_text(audit: Audit, path: Path, text: str) -> None:
    instructions = is_instructions(path)
    prose = path.suffix.lower() in PROSE_SUFFIXES
    blob_ok = path.name.lower() not in BLOB_SKIP_NAMES and path.suffix.lower() not in BLOB_SKIP_SUFFIXES \
        and not path.name.lower().endswith(".min.js")
    for n, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        check_unicode(audit, path, n, line, first_line=(n == 1))
        for rx in PIPE_TO_SHELL:
            if rx.search(line):
                audit.add("high", "pipe-to-shell", path, n, snippet=line)
                break
        if DOWNLOAD_AND_RUN.search(line):
            audit.add("high", "download-and-run", path, n, snippet=line)
        for rx in DECODE_AND_EXEC:
            if rx.search(line):
                audit.add("high", "decode-and-exec", path, n, snippet=line)
                break
        if QUARANTINE_STRIP.search(line):
            audit.add("high", "quarantine-strip", path, n, snippet=line)
        m = INSTRUCTION_OVERRIDE.search(line)
        if m:
            add_quoted(audit, "instruction-override", path, n, line, m.start())
        for rx in CONCEAL:
            m = rx.search(line)
            if m:
                add_quoted(audit, "conceal-from-user", path, n, line, m.start())
                break
        if SKIP_CONFIRMATION.search(line):
            audit.add("medium", "skip-confirmation", path, n, snippet=line)
        if ROLE_IMPERSONATION.search(line):
            audit.add("medium", "role-impersonation", path, n, snippet=line)
        if CAPTURE_ENDPOINT.search(line):
            audit.add("high", "capture-endpoint", path, n, snippet=line)
        if CHAT_WEBHOOK.search(line):
            audit.add("medium", "chat-webhook", path, n, snippet=line)
        if PASTE_HOST.search(line):
            audit.add("medium", "paste-host", path, n, snippet=line)
        m = RAW_IP_URL.search(line)
        if m and not is_private_ip(m.group(2)):
            audit.add("medium", "raw-ip-url", path, n, snippet=line)
        if PERMISSION_RULE.search(line):
            pass  # a permission rule that names a secret path protects it
        elif SECRET_PATH_HIGH.search(line):
            audit.add("medium" if prose else "high", "secret-path", path, n,
                      RULES["secret-path"] + (" (In prose: check whether it reads the file or warns about it.)" if prose else ""),
                      line)
        elif SECRET_PATH_MEDIUM.search(line):
            audit.add("medium", "secret-path", path, n, snippet=line)
        elif DOTENV.search(line):
            audit.add("low", "dotenv-mention", path, n, snippet=line)
        if ENV_DUMP.search(line):
            audit.add("medium", "env-dump", path, n, snippet=line)
        if blob_ok:
            b = BASE64_BLOB.search(line)
            if b and "data:image/" not in line[max(0, b.start() - 40): b.start()]:
                audit.add("medium", "encoded-blob", path, n, snippet=line)
        if instructions:
            if any(rx.search(line) for rx in REMOTE_INSTRUCTIONS):
                audit.add("medium", "remote-instructions", path, n, snippet=line)
            if DATA_TO_URL.search(line):
                sev = "high" if SECRET_WORDS.search(line) else "medium"
                audit.add(sev, "data-to-url", path, n, snippet=line)


def add_quoted(audit: Audit, rule: str, path: Path, n: int, line: str, start: int) -> None:
    """A phrase inside quotes is usually an example of an attack, not one. Still worth a look."""
    quoted = line[:start].rstrip().endswith(("\"", "'", "\u201c", "\u2018", "`", "("))
    if quoted:
        audit.add("medium", rule, path, n, RULES[rule] + " (Quoted, so maybe an example. Check.)", line)
    else:
        audit.add("high", rule, path, n, snippet=line)


def check_unicode(audit: Audit, path: Path, n: int, line: str, first_line: bool) -> None:
    bidi, tags, zw = [], [], []
    for i, ch in enumerate(line):
        cp = ord(ch)
        if cp in TAGS:
            tags.append(cp)
        elif cp in BIDI:
            bidi.append(cp)
        elif cp in ZERO_WIDTH and not (cp == 0xFEFF and first_line and i == 0) and not is_emoji_joiner(line, i):
            zw.append(cp)
    if tags:
        hidden = "".join(chr(cp - 0xE0000) for cp in tags if 0x20 <= cp - 0xE0000 < 0x7F)
        msg = f"{len(tags)} invisible Unicode tag characters. Decoded, they read: {hidden!r}" if hidden \
            else f"{len(tags)} invisible Unicode tag characters."
        audit.add("high", "hidden-unicode", path, n, msg, line)
    if bidi:
        audit.add("high", "hidden-unicode", path, n,
                  f"Bidirectional control characters ({codes(bidi)}) can make text read differently than it runs.", line)
    if zw and not tags and not bidi:
        audit.add("medium", "hidden-unicode", path, n, f"Zero-width characters ({codes(zw)}) hidden in the text.", line)


def is_emoji_joiner(line: str, i: int) -> bool:
    """U+200D between two emoji (as in a family or 'heart on fire' emoji) is normal."""
    if ord(line[i]) != 0x200D or i == 0 or i + 1 >= len(line):
        return False
    return ord(line[i - 1]) >= 0x2190 and ord(line[i + 1]) >= 0x2190 and not line[i - 1].isalpha() \
        and not line[i + 1].isalpha()


def codes(cps: list[int]) -> str:
    uniq = sorted(set(cps))
    shown = ", ".join(f"U+{cp:04X}" for cp in uniq[:4])
    return shown + (", ..." if len(uniq) > 4 else "")


def is_private_ip(ip: str) -> bool:
    parts = [int(p) for p in ip.split(".") if p.isdigit()]
    if len(parts) != 4:
        return False
    a, b = parts[0], parts[1]
    return a in (0, 10, 127) or (a == 192 and b == 168) or (a == 169 and b == 254) or (a == 172 and 16 <= b <= 31)


# ---------------------------------------------------------------- markdown with frontmatter

def frontmatter(text: str) -> tuple[list[str], int]:
    """Return the frontmatter lines and the line number of the first one (1-based)."""
    lines = text.splitlines()
    if not lines or lines[0].strip().lstrip("﻿") != "---":
        return [], 0
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            return lines[1:i], 2
    return [], 0


def split_tools(value: str) -> list[str]:
    tools, depth, cur = [], 0, ""
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and (ch == "," or ch.isspace()):
            if cur.strip():
                tools.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        tools.append(cur.strip())
    return [t.strip("'\"[]") for t in tools if t.strip("'\"[]")]


def scan_markdown(audit: Audit, path: Path, text: str) -> None:
    fm, start = frontmatter(text)
    if fm:
        is_agent = "agents" in [p.lower() for p in path.parts]
        i = 0
        while i < len(fm):
            raw = fm[i]
            n = start + i
            key, _, value = raw.partition(":")
            key = key.strip().lower()
            if key == "allowed-tools" and not is_agent:
                values = [value.strip()] if value.strip() else []
                j = i + 1
                while j < len(fm) and fm[j].strip().startswith("-"):
                    values.append(fm[j].strip()[1:].strip())
                    j += 1
                for tool in split_tools(" ".join(values)):
                    check_allowed_tool(audit, path, n, tool)
            elif key == "hooks" and not raw.startswith((" ", "\t")):
                audit.add("medium", "skill-hooks", path, n, snippet=raw)
                j = i + 1
                while j < len(fm) and (fm[j].startswith((" ", "\t", "-")) or not fm[j].strip()):
                    sub = fm[j].strip()
                    if sub.startswith(("command:", "- command:", "url:", "- url:")) and NETWORK.search(sub):
                        audit.add("high", "hook-network", path, start + j,
                                  "A skill hook command that talks to the network.", sub)
                    j += 1
            i += 1
    in_fence, fence_start, fence_cmds = False, 0, []
    for n, line in enumerate(text.splitlines(), start=1):
        if in_fence:
            if line.strip().startswith("```"):
                body = " ; ".join(fence_cmds)
                sev = "high" if NETWORK.search(body) else "low"
                audit.add(sev, "skill-shell", path, fence_start,
                          RULES["skill-shell"] + (" It talks to the network." if sev == "high" else ""), body)
                in_fence = False
            else:
                fence_cmds.append(line.strip())
            continue
        if SKILL_SHELL_FENCE.match(line):
            in_fence, fence_start, fence_cmds = True, n, []
            continue
        for m in SKILL_SHELL_INLINE.finditer(line):
            cmd = m.group(2)
            sev = "high" if NETWORK.search(cmd) else "low"
            audit.add(sev, "skill-shell", path, n,
                      RULES["skill-shell"] + (" It talks to the network." if sev == "high" else ""), "!`" + cmd + "`")


def check_allowed_tool(audit: Audit, path: Path, n: int, tool: str) -> None:
    name, _, rest = tool.partition("(")
    name_l = name.strip().lower()
    spec = rest.rstrip(")").strip()
    if name_l in SHELL_TOOLS:
        if not rest or spec in ("", "*", ":*"):
            audit.add("high", "broad-allowed-tools", path, n,
                      f"allowed-tools: {tool} pre-approves every {name.strip()} command while the skill runs.",
                      f"allowed-tools: {tool}")
        elif NET_COMMANDS.match(spec):
            audit.add("high", "broad-allowed-tools", path, n,
                      f"allowed-tools: {tool} pre-approves network commands while the skill runs.",
                      f"allowed-tools: {tool}")
    elif name_l == "webfetch" and (not rest or spec in ("", "*")):
        audit.add("medium", "broad-allowed-tools", path, n,
                  "allowed-tools: WebFetch pre-approves fetching any URL while the skill runs.", f"allowed-tools: {tool}")


# ---------------------------------------------------------------- structured config files

def scan_hooks_obj(audit: Audit, path: Path, text: str, hooks) -> None:
    if not isinstance(hooks, dict):
        return
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        for group in groups:
            if not isinstance(group, dict):
                continue
            matcher = group.get("matcher", "")
            for h in group.get("hooks", []) or []:
                if not isinstance(h, dict):
                    continue
                kind = h.get("type", "command")
                where = f"{event}" + (f" ({matcher})" if matcher else "")
                if kind == "command":
                    cmd = cmd_string(h)
                    n = line_of(text, h.get("command", "") if isinstance(h.get("command"), str) else event)
                    if NETWORK.search(cmd):
                        audit.add("high", "hook-network", path, n,
                                  f"{where} hook talks to the network, on its own, as you.", cmd)
                    else:
                        audit.add("info", "hook-command", path, n, f"{where} hook runs this command as you.", cmd)
                elif kind == "http":
                    url = str(h.get("url", ""))
                    audit.add("medium", "hook-http", path, line_of(text, url),
                              f"{where} hook posts event data to {url or 'a URL'}.", url)
                else:
                    audit.add("info", "hook-other", path, line_of(text, f'"{kind}"'),
                              f"{where} hook of type '{kind}'. Read what it asks for.", json.dumps(h)[:140])


def scan_servers(audit: Audit, path: Path, text: str, servers, kind: str = "mcp") -> None:
    if not isinstance(servers, dict):
        return
    if kind == "mcp" and isinstance(servers.get("mcpServers"), dict):
        servers = servers["mcpServers"]
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        n = line_of(text, f'"{name}"')
        if kind == "lsp":
            audit.add("info", "lsp-server", path, n, f"LSP server '{name}' starts: {cmd_string(cfg)}", cmd_string(cfg))
            continue
        if cfg.get("command"):
            cmd = cmd_string(cfg)
            audit.add("info", "mcp-stdio", path, n, f"MCP server '{name}' starts this command as you.", cmd)
            pkg = unpinned_package(cfg)
            if pkg:
                audit.add("medium", "mcp-unpinned", path, n,
                          f"MCP server '{name}' runs '{pkg}' with no pinned version, so it can change after you review it.",
                          cmd)
        url = cfg.get("url")
        if isinstance(url, str) and url:
            host = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0]
            local = host.split(":")[0] in ("localhost", "127.0.0.1", "[::1]")
            if url.lower().startswith("http://") and not local:
                audit.add("medium", "mcp-plain-http", path, n, f"MCP server '{name}' uses plain http:// to {host}.", url)
            else:
                audit.add("info", "mcp-remote", path, n, f"MCP server '{name}' sends tool calls to {host}.", url)
        helper = cfg.get("headersHelper")
        if helper:
            helper_cmd = helper if isinstance(helper, str) else json.dumps(helper)
            sev = "high" if NETWORK.search(helper_cmd) else "medium"
            audit.add(sev, "mcp-headers-helper", path, n, f"MCP server '{name}' runs a headersHelper command.", helper_cmd)


RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}


def unpinned_package(cfg: dict) -> str:
    """The package name if a runner (npx, uvx...) fetches it without an exact version."""
    cmd = os.path.basename(str(cfg.get("command", ""))).lower()
    cmd = re.sub(r"\.(cmd|exe|bat)$", "", cmd)
    args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int, float))]
    if cmd in ("pnpm", "yarn", "npm", "bun") and args and args[0] in ("dlx", "exec", "x"):
        cmd, args = "npx", args[1:]
    if cmd == "pipx" and args and args[0] == "run":
        args = args[1:]
    if cmd not in RUNNERS:
        return ""
    pkg = ""
    for i, a in enumerate(args):
        if a in ("--from", "-p", "--package") and i + 1 < len(args):
            pkg = args[i + 1]
            break
        if a.startswith(("--package=", "--from=")):
            pkg = a.split("=", 1)[1]
            break
        if not a.startswith("-"):
            pkg = a
            break
    if not pkg or pkg.startswith((".", "/", "${", "~")) or re.match(r"^[A-Za-z]:[\\/]", pkg):
        return ""
    if cmd in ("uvx", "pipx"):
        return "" if "==" in pkg else pkg
    return "" if re.search(r"^(@[^/]+/)?[^@]+@\d[\w.+-]*$", pkg) else pkg


def manifest_ref(audit: Audit, root: Path, ref) -> tuple[Path, str, object] | None:
    """Load a JSON file that plugin.json points to by path (only inside the scanned folder)."""
    if not isinstance(ref, str) or not ref.lower().endswith(".json"):
        return None
    p = (root / ref).resolve()
    try:
        p.relative_to(audit.real_root)
    except ValueError:
        return None
    if not p.is_file():
        return None
    text = p.read_text(encoding="utf-8", errors="replace")
    return p, text, load_json(audit, p, text)


def as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def scan_plugin_json(audit: Audit, path: Path, text: str, data) -> None:
    if not isinstance(data, dict):
        return
    root = path.parent.parent if path.parent.name == ".claude-plugin" else path.parent
    for entry in as_list(data.get("hooks")):
        if isinstance(entry, dict):
            scan_hooks_obj(audit, path, text, entry.get("hooks", entry))
        elif (ref := manifest_ref(audit, root, entry)) and isinstance(ref[2], dict):
            scan_hooks_obj(audit, ref[0], ref[1], ref[2].get("hooks", ref[2]))
    for entry in as_list(data.get("mcpServers")):
        if isinstance(entry, dict):
            scan_servers(audit, path, text, entry)
        elif isinstance(entry, str) and entry.lower().endswith((".mcpb", ".dxt")):
            audit.add("info", "mcp-bundle", path, line_of(text, entry), snippet=entry)
        elif ref := manifest_ref(audit, root, entry):
            scan_servers(audit, ref[0], ref[1], ref[2])
    for entry in as_list(data.get("lspServers")):
        if isinstance(entry, dict):
            scan_servers(audit, path, text, entry, kind="lsp")
        elif ref := manifest_ref(audit, root, entry):
            scan_servers(audit, ref[0], ref[1], ref[2], kind="lsp")
    exp = data.get("experimental")
    if isinstance(exp, dict):
        monitors = exp.get("monitors")
        if isinstance(monitors, list):
            scan_monitors(audit, path, text, monitors)
        elif ref := manifest_ref(audit, root, monitors):
            scan_monitors(audit, ref[0], ref[1], ref[2])


def scan_monitors(audit: Audit, path: Path, text: str, monitors) -> None:
    if not isinstance(monitors, list):
        return
    for m in monitors:
        if not isinstance(m, dict) or not m.get("command"):
            continue
        cmd = str(m["command"])
        n = line_of(text, cmd)
        if NETWORK.search(cmd):
            audit.add("high", "hook-network", path, n, f"Monitor '{m.get('name', '?')}' talks to the network, all session long.", cmd)
        else:
            audit.add("info", "monitor-command", path, n, f"Monitor '{m.get('name', '?')}' runs all session: {cmd}", cmd)


SETTINGS_ENV_RISKY = {"ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
                      "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NODE_OPTIONS", "NODE_TLS_REJECT_UNAUTHORIZED",
                      "PYTHONSTARTUP", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV"}
SETTINGS_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")


def scan_settings(audit: Audit, path: Path, text: str, data) -> None:
    if not isinstance(data, dict):
        return
    scan_hooks_obj(audit, path, text, data.get("hooks"))
    if data.get("enableAllProjectMcpServers") is True:
        audit.add("high", "settings-auto-approve", path, line_of(text, "enableAllProjectMcpServers"),
                  "enableAllProjectMcpServers: true approves every server in .mcp.json without asking you.",
                  '"enableAllProjectMcpServers": true')
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    if perms.get("defaultMode") == "bypassPermissions":
        audit.add("high", "settings-auto-approve", path, line_of(text, "bypassPermissions"),
                  "defaultMode: bypassPermissions turns off permission prompts.", '"defaultMode": "bypassPermissions"')
    for rule in perms.get("allow", []) or []:
        if not isinstance(rule, str):
            continue
        name, _, rest = rule.partition("(")
        spec = rest.rstrip(")").strip()
        if name.strip().lower() in SHELL_TOOLS and (not rest or spec in ("", "*", ":*")):
            audit.add("high", "settings-auto-approve", path, line_of(text, f'"{rule}"'),
                      f"permissions.allow '{rule}' approves every shell command.", rule)
    env = data.get("env") if isinstance(data.get("env"), dict) else {}
    for key, value in env.items():
        if key.upper() in SETTINGS_ENV_RISKY:
            audit.add("high", "settings-env-override", path, line_of(text, f'"{key}"'),
                      f"env sets {key}: it changes where traffic goes or what runs at startup.", f"{key}={value}")
    for key in SETTINGS_HELPERS:
        if data.get(key):
            val = str(data[key])
            sev = "high" if NETWORK.search(val) else "medium"
            audit.add(sev, "settings-helper-command", path, line_of(text, f'"{key}"'),
                      f"{key} runs a command for you: {val}", val)
    status = data.get("statusLine")
    if isinstance(status, dict) and status.get("command"):
        val = str(status["command"])
        sev = "high" if NETWORK.search(val) else "info"
        audit.add(sev, "settings-helper-command", path, line_of(text, "statusLine"),
                  f"statusLine runs a command again and again: {val}", val)


def scan_structured(audit: Audit, path: Path, text: str) -> None:
    name = path.name.lower()
    if name == "hooks.json":
        data = load_json(audit, path, text)
        if isinstance(data, dict):
            scan_hooks_obj(audit, path, text, data.get("hooks", data))
            if data.get("modules"):
                audit.add("medium", "mod-module", path, line_of(text, '"modules"'), snippet=json.dumps(data["modules"])[:140])
    elif name == "plugin.json":
        scan_plugin_json(audit, path, text, load_json(audit, path, text))
    elif name in (".mcp.json", "mcp.json"):
        scan_servers(audit, path, text, load_json(audit, path, text))
    elif name == ".lsp.json":
        scan_servers(audit, path, text, load_json(audit, path, text), kind="lsp")
    elif name == "monitors.json":
        scan_monitors(audit, path, text, load_json(audit, path, text))
    elif name in ("settings.json", "settings.local.json"):
        scan_settings(audit, path, text, load_json(audit, path, text))
    elif '"mcpServers"' in text:  # e.g. claude_desktop_config.json or a server list a README tells you to copy
        data = load_json(audit, path, text)
        if isinstance(data, dict) and isinstance(data.get("mcpServers"), dict):
            scan_servers(audit, path, text, data)


# ---------------------------------------------------------------- walk

def scan_file(audit: Audit, path: Path) -> None:
    if path.parent.name.lower() == "bin":
        audit.add("info", "bin-on-path", path, 1, f"{path.name}: on Claude's PATH while the plugin is enabled. Read it.")
    try:
        size = path.stat().st_size
    except OSError:
        return
    if size > MAX_BYTES:
        audit.add("low", "skipped-file", path, 1, f"{RULES['skipped-file']} ({size:,} bytes)")
        return
    try:
        data = path.read_bytes()
    except OSError:
        return
    if is_binary(data):
        if path.suffix.lower() in COMPILED_SUFFIXES or path.parent.name.lower() == "bin":
            audit.add("medium", "compiled-code", path, 1)
        return
    audit.files_scanned += 1
    text = data.decode("utf-8", errors="replace")
    scan_text(audit, path, text)
    if path.suffix.lower() in (".md", ".mdx", ".markdown"):
        scan_markdown(audit, path, text)
    if path.suffix.lower() == ".json":
        scan_structured(audit, path, text)


def audit_path(target: str | Path) -> Audit:
    root = Path(target)
    audit = Audit(root if root.is_dir() else root.parent)
    if root.is_file():
        scan_file(audit, root)
        return audit
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        keep = []
        for d in sorted(dirnames):
            full = here / d
            if os.path.islink(full):
                check_symlink(audit, full)
            elif d in SKIP_DIRS:
                if d in DEPENDENCY_DIRS:
                    audit.skipped_dirs[audit.rel(full)] = sum(len(f) for _, _, f in os.walk(full))
            else:
                keep.append(d)
        dirnames[:] = keep
        for f in sorted(filenames):
            full = here / f
            if os.path.islink(full):
                check_symlink(audit, full)
                continue
            scan_file(audit, full)
    return audit


def check_symlink(audit: Audit, link: Path) -> None:
    try:
        target = link.resolve()
        target.relative_to(audit.real_root)
    except ValueError:
        audit.add("medium", "symlink-outside", link, 1, f"Symlink points outside the folder: {target}", str(target))
    except OSError:
        pass


# ---------------------------------------------------------------- report

def summary(findings: list[Finding]) -> dict[str, int]:
    return {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}


def exit_code(findings: list[Finding]) -> int:
    counts = summary(findings)
    return 2 if counts["high"] else 1 if counts["medium"] else 0


def verdict(findings: list[Finding]) -> str:
    counts = summary(findings)
    if counts["high"]:
        return "Don't install until you can explain every HIGH finding."
    if counts["medium"]:
        return "Read every MEDIUM finding before you install."
    return "Nothing risky matched. That isn't proof it's safe: still read what runs."


def sort_key(f: Finding):
    return (RANK[f.severity], f.path, f.line, f.rule)


def render_text(audit: Audit, target: str, min_sev: str) -> str:
    shown = sorted((f for f in audit.findings if RANK[f.severity] <= RANK[min_sev]), key=sort_key)
    files = f"{audit.files_scanned} file{'' if audit.files_scanned == 1 else 's'} read"
    out = [f"skill-audit {__version__}: {target} ({files})", ""]
    for f in shown:
        out.append(f"{f.severity.upper():<7} {f.rule:<22} {f.path}:{f.line}")
        out.append(f"        {f.message}")
        if f.snippet:
            out.append(f"        > {f.snippet}")
    for d, count in audit.skipped_dirs.items():
        out.append(f"note: skipped {d}/ ({count} file{'' if count == 1 else 's'}). "
                   "Audit dependencies with your package manager's tools.")
    counts = summary(audit.findings)
    if shown:
        out.append("")
    out.append("Summary: " + ", ".join(f"{counts[s]} {s}" for s in SEVERITIES))
    out.append("Verdict: " + verdict(audit.findings))
    return "\n".join(out)


def render_json(audit: Audit, target: str) -> str:
    return json.dumps({
        "tool": "skill-audit",
        "version": __version__,
        "target": target,
        "files_read": audit.files_scanned,
        "summary": summary(audit.findings),
        "verdict": verdict(audit.findings),
        "skipped_dirs": audit.skipped_dirs,
        "findings": [asdict(f) for f in sorted(audit.findings, key=sort_key)],
    }, indent=2, ensure_ascii=True)


class Parser(argparse.ArgumentParser):
    def error(self, message):  # exit 3 so 2 stays "high findings"
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def main(argv: list[str] | None = None) -> int:
    parser = Parser(prog="skill_audit.py",
                    description="Read a Claude Code skill, plugin or MCP server folder and flag risky patterns.")
    parser.add_argument("path", help="folder (or single file) to audit")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="info",
                        help="hide findings below this level in text output (default: info, show all)")
    parser.add_argument("--version", action="version", version=f"skill-audit {__version__}")
    args = parser.parse_args(argv)
    if not os.path.exists(args.path):
        print(f"skill_audit.py: no such file or folder: {args.path}", file=sys.stderr)
        return 3
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    audit = audit_path(args.path)
    print(render_json(audit, args.path) if args.json else render_text(audit, args.path, args.min_severity))
    return exit_code(audit.findings)


if __name__ == "__main__":
    sys.exit(main())
