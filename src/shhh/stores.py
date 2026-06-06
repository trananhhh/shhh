"""Discovery of AI coding-agent transcript stores, cross-platform.

A "store" is a directory tree of JSON/JSONL transcripts written by an agent CLI.
We deliberately exclude credential/config files (auth.json, config.toml, ...) and
cache/binary dirs so we never touch a tool's own secrets or break its install.
"""
from __future__ import annotations

import os
from pathlib import Path

HOME = Path.home()


def _data_home() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg)
    if os.name == "nt" and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"])
    return HOME / ".local" / "share"


# store id -> candidate roots (first existing ones are used)
STORE_ROOTS = {
    "claude": [HOME / ".claude" / "projects"],
    "codex": [HOME / ".codex" / "sessions"],
    "opencode": [_data_home() / "opencode" / "storage",
                 HOME / ".local" / "share" / "opencode" / "storage"],
    "gemini": [HOME / ".gemini"],
}
# Individual conversation-bearing files outside the main roots. Kept explicit so
# we never sweep a store root that also holds the agent's own credential/config.
STORE_FILES = {
    "claude": [HOME / ".claude" / "history.jsonl"],  # typed-prompt history
}
STORE_LABELS = {
    "claude": "Claude Code",
    "codex": "Codex CLI",
    "opencode": "opencode",
    "gemini": "Gemini CLI",
}

EXCLUDE_DIRS = {
    "node_modules", "bin", "cache", ".git", "shell_snapshots", "vendor",
    "vendor_imports", "updater", "plugins", "skills", "config", "models_cache",
    "antigravity-browser-profile", "antigravity-backup", "antigravity-ide",
}
EXCLUDE_NAMES = {
    "auth.json", "config.toml", "config.json", "installation_id", "version.json",
    "models_cache.json", "chrome-native-hosts.json", "chrome-native-hosts-v2.json",
    # Agent-owned credential/config/state — redacting these breaks the tool.
    ".credentials.json", "settings.json", "settings.local.json",
    "mcp-proxy-config.json", "mcp-needs-auth-cache.json", "daemon-auth-status.json",
    "daemon.status.json", "metadata.json", "stats-cache.json",
    "gh-pr-status-cache.json", ".last-update-result.json", ".ck.json",
    ".superclaude-metadata.json",
}
INCLUDE_EXT = {".jsonl", ".json"}

ALL_STORES = list(STORE_ROOTS.keys())


def roots_for(store: str):
    seen = []
    for r in STORE_ROOTS.get(store, []):
        if r.exists() and r not in seen:
            seen.append(r)
    return seen


def available_stores():
    """Return [(store_id, label, file_count)] for stores present on this machine."""
    out = []
    for sid in ALL_STORES:
        n = sum(1 for _ in iter_files([sid]))
        if n:
            out.append((sid, STORE_LABELS[sid], n))
    return out


def iter_files(stores):
    """Yield (store_id, Path) for every includable transcript file in `stores`."""
    for sid in stores:
        for root in roots_for(sid):
            for p in root.rglob("*"):
                if not p.is_file() or p.suffix not in INCLUDE_EXT:
                    continue
                if p.name in EXCLUDE_NAMES:
                    continue
                if any(part in EXCLUDE_DIRS for part in p.parts):
                    continue
                yield sid, p
        for f in STORE_FILES.get(sid, []):
            if f.exists() and f.is_file() and f.name not in EXCLUDE_NAMES:
                yield sid, f
