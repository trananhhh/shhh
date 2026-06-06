# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/); this project uses [SemVer](https://semver.org/).

## [0.1.0] - 2026-06-06

### Added
- Initial release.
- Detection for OpenAI / Anthropic / Stripe / AWS / GitHub / Google / Slack keys,
  JWTs, `Bearer` tokens, remote DB connection-string passwords, and PEM private keys.
- Catch-all layer: `env-secret` (sensitive `KEY=value` assignments) and
  `maybe-secret` (keyword-cued high-entropy tokens), tuned to exclude UUIDs, git
  SHAs, message IDs, kebab slugs, versions, domains, paths and base64 image blobs.
- JSON-aware, idempotent, in-place redaction with reversible placeholders.
- `backup-*.tar.gz` of affected files + AES-256-encrypted reverse-map; `restore` command.
- Skips files modified within N minutes (default 5) to avoid clobbering live sessions.
- Interactive wizard plus `scan` / `redact` / `restore` subcommands.
- Cross-platform store discovery for Claude Code, Codex, opencode and Gemini CLI.
- Optional `rich` UI with a zero-dependency stdlib fallback.
- One-command `install.sh` and `pipx`-installable package.
