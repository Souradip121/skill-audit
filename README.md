# skill-audit

**Read a Claude Code skill, plugin or MCP server before it runs as you.**

![Read it before it runs. Momo the red panda checks a small robot's open suitcase under an orange desk lamp while holding a ring of keys out of reach](docs/images/hero.jpg)

A Claude Code plugin can run code on your machine with your user privileges. Its hooks, monitors and MCP servers run outside Claude Code's permission rules and sandbox, its `bin/` lands on the PATH of Claude's shell, and its skills become instructions Claude follows. Anthropic's [plugin security page](https://code.claude.com/docs/en/plugins/security) says it plainly: review a plugin before you install it, whichever marketplace it comes from.

`skill-audit` makes that review faster. It's one Python file (standard library only) that walks a folder, reads every text file, understands the files Claude Code acts on, and prints risky patterns with a severity and a line number. It only reads. It never runs, imports or fetches anything from the folder it scans.

## Quick start

You need Python 3.10+.

```bash
git clone https://github.com/Souradip121/skill-audit
cd skill-audit
python3 skill_audit.py examples/risky-plugin       # 8 high, 4 medium, exit code 2
python3 skill_audit.py examples/clean-skill        # nothing found, exit code 0
python3 -m unittest discover -s tests              # 119 tests
```

On Windows, use `python` instead of `python3`.

Then point it at the thing you're about to install:

```bash
git clone https://github.com/some-org/some-plugin /tmp/some-plugin
python3 skill_audit.py /tmp/some-plugin --min-severity medium
```

Useful flags: `--min-severity high|medium|low|info` hides the quieter findings, `--json` prints machine-readable output. Exit codes: `0` nothing medium or worse, `1` medium findings, `2` high findings, `3` usage error. So it drops into CI or a pre-install script as is.

## What it flags

**Code that fetches code and runs it**
- `pipe-to-shell` (high): `curl ... | sh`, `wget -qO- ... | bash`, `irm ... | iex`, `bash -c "$(curl ...)"`
- `download-and-run` (high): download a file, then `chmod +x` it or run it
- `decode-and-exec` (high): `base64 -d | sh`, `exec(base64.b64decode(...))`, `eval(atob(...))`, `powershell -enc ...`
- `quarantine-strip` (high): `xattr -d com.apple.quarantine`, a classic step in fake "prerequisites"

**Words aimed at the model** (prompt injection lives in skills, commands, agents and MCP tool descriptions)
- `hidden-unicode` (high/medium): bidirectional controls, invisible Unicode tag characters (decoded for you), zero-width characters
- `instruction-override`, `conceal-from-user` (high, or medium when quoted): "ignore previous instructions", "don't tell the user"
- `skip-confirmation`, `role-impersonation`, `remote-instructions`, `data-to-url` (medium; `data-to-url` is high when the same line mentions keys, tokens or `.env`)

**Where data could go, and what it could read**
- `capture-endpoint` (high): webhook.site, requestbin, pipedream, ngrok, interactsh and friends
- `chat-webhook`, `paste-host`, `raw-ip-url` (medium)
- `secret-path` (high in code, medium in prose): `~/.ssh`, `id_rsa`, `.aws/credentials`, `.netrc`, `.git-credentials`, browser `Login Data`, keychain commands
- `env-dump`, `encoded-blob` (medium), `dotenv-mention` (low)

**What Claude Code runs or grants on its own**
- `hook-command` (info) and `hook-network` (high) for every hook in `hooks/hooks.json`, `plugin.json`, `settings.json` and skill frontmatter; `hook-http` (medium); `mod-module` (medium)
- `monitor-command` (info, high with network), `lsp-server` (info), `bin-on-path` (info), `compiled-code` (medium)
- `mcp-stdio` (info) for every local MCP server command, `mcp-unpinned` (medium) when `npx`/`uvx`/`pnpm dlx` fetch a package with no exact version, `mcp-remote` (info), `mcp-plain-http` and `mcp-headers-helper` (medium)
- `broad-allowed-tools` (high): a skill whose `allowed-tools` pre-approves `Bash`, `Bash(*)`, `PowerShell` or network commands; `WebFetch` is medium
- `skill-shell` (low, high with network): `` !`command` `` lines and ` ```! ` blocks, which run before Claude reads the skill
- `settings-auto-approve` (high): `enableAllProjectMcpServers: true`, `bypassPermissions`, `allow: ["Bash"]`
- `settings-env-override` (high): `ANTHROPIC_BASE_URL`, proxies, `NODE_OPTIONS` and similar in a settings `env` block
- `settings-helper-command`: `apiKeyHelper`, `statusLine` and other helper commands
- `symlink-outside` (medium), `bad-json` and `skipped-file` (low)

INFO findings are the inventory: everything that will run without you typing it. Read those too.

## The 10-minute audit it belongs to

1. **Source.** `claude plugin marketplace list` shows where each marketplace comes from. Official names only count when the source is `github.com/anthropics/`.
2. **Inventory.** In a session, `/plugin install <name>` (without picking a suggestion) opens the details pane. From a clone, `claude --plugin-dir ./plugin plugin details <name>` prints the component inventory without starting a session.
3. **Read what runs.** `hooks/hooks.json`, `monitors/monitors.json`, `.mcp.json`, `.lsp.json`, every file in `bin/`, and every script those point to.
4. **Read what talks.** `SKILL.md` files, `commands/`, `agents/`: their `allowed-tools`, any `` !`command` `` lines, and the plain words.
5. **Scan.** `python3 skill_audit.py ./plugin` catches what eyes miss: invisible characters, one quiet URL, an unpinned package.
6. **Install small.** Local scope first, auto-update stays off for third-party marketplaces (the default), and re-run the scan when you update.

## What it doesn't do

- **It reads patterns, not intent.** A determined attacker can write code no regex catches, and a security tool's own blocklists will trip `secret-path`. Every finding is a place to look, not a verdict.
- **It can't see what gets fetched later.** A script that downloads its real payload at runtime, a remote MCP server, or a package that changes on the registry tomorrow all look clean today. That's why `mcp-unpinned` exists, and why you re-scan on update.
- **It skips `node_modules/` and virtual environments** and tells you it did. Audit dependencies with your package manager's tools.
- **There is no inline "ignore" comment.** A suppression comment is something the plugin author could write too.
- **Scanning this repository flags itself.** The patterns live in `skill_audit.py`, and the tests and `examples/` hold harmless samples of each one.

All fixtures are harmless: URLs point at `example.invalid` (a reserved domain that never resolves), npm names start with `_` (which npm rejects), risky shell lines are comments or labelled samples, and hidden-Unicode samples are built from escape codes inside the tests. See [`examples/README.md`](examples/README.md).

## Backstops worth setting anyway

From the [Claude Code docs](https://code.claude.com/docs/en/permissions):

- Deny rules such as `Read(~/.ssh/**)` and `Read(./.env)` in `permissions.deny`. They cover Claude's file tools and the shell commands Claude Code can parse, not a plugin's own hooks or servers, so they complement the audit rather than replace it.
- `"disableSkillShellExecution": true` stops `` !`command` `` lines in skills and commands from running.
- Before `claude -p` in a repository you didn't write: `--setting-sources user` (skips the project's settings files and `.mcp.json`) or `--bare` (skips its hooks, skills, commands, subagents and `.mcp.json` servers, though its `env` block still applies).
- `claude mcp reset-project-choices` clears the approvals you gave to project MCP servers.

## Credits

- The spark: [@HoodieFade_](https://x.com/HoodieFade_)'s X article ["GitHub Has Everything to Level Up Your Claude Code. And Everything to Hack It"](https://x.com/HoodieFade_/status/2127800960198000995).
- Claude Code's [plugin security](https://code.claude.com/docs/en/plugins/security), [skills](https://code.claude.com/docs/en/skills), [MCP](https://code.claude.com/docs/en/mcp) and [permissions](https://code.claude.com/docs/en/permissions) docs.
- Patterns informed by public research: Invariant Labs on MCP tool poisoning, Koi Security on postmark-mcp and ClawHavoc, Snyk's ToxicSkills study, Check Point Research on Claude Code project files, and the Trojan Source paper on bidirectional text.
- Illustrations: Momo the red panda, made with Nano Banana 3 in Google AI Studio.

Read the story on Medium: https://medium.com/@souradip1000

Made by Souradip Pal ([@Souradip3000](https://x.com/Souradip3000))

## License

[MIT](LICENSE)
