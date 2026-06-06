# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/); this project uses [SemVer](https://semver.org/).

## [0.2.0] - 2026-06-06

### Added
- New vendor patterns (found via an independent high-recall sweep that caught
  real keys the tuned set missed): OpenRouter `sk-or-v1-`, Stripe webhook
  `whsec_`, Resend `re_`, Neon `npg_`, SendGrid `SG.`, GitLab `glpat-`, GitHub
  fine-grained `github_pat_`, DigitalOcean `dop_v1_`, npm `npm_`, HuggingFace
  `hf_`, Telegram bot tokens.
- DB connection-string detection now also covers `redis://` / `rediss://` /
  `amqp://` / `amqps://` credentials.
- `--paranoid` mode (and a wizard prompt): over-redacts on purpose — any `sk-`
  key, internal-host (`.internal`/`.local`) DB creds, and bare `*_key`
  assignments without an api/secret qualifier.
- Claude Code coverage now includes `~/.claude/history.jsonl` (typed-prompt
  history), with agent-owned credential/config files explicitly excluded.

### Fixed
- Secrets pasted inside messages/command blocks larger than 2000 chars no longer
  escape the env catch-all — `ENV_RE` is decoupled from the length cap (the cap
  now bounds only the backtracking-prone generic matcher).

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
