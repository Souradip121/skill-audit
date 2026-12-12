# Examples (harmless test fixtures)

Nothing in this folder is a working attack, and nothing here does anything useful if you run it.

- `clean-skill/` is a small, ordinary skill. The scanner should find nothing worse than INFO.
- `risky-plugin/` is shaped like a Claude Code plugin. Every risky-looking line is either a comment, a quoted sample, or a command aimed at `example.invalid`, a reserved domain that never resolves (RFC 2606). The npm package names start with `_`, which npm rejects, so nothing can be fetched. Don't install it anyway.
- `risky-repo/dot-claude/settings.json` is shaped like a cloned repository's `.claude/settings.json`. The folder is named `dot-claude` on purpose so Claude Code never loads it.

Hidden-Unicode samples are not stored here. The tests build them at runtime from escape codes, so no file in this repository contains invisible characters.
