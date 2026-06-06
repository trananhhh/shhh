"""Tiny console layer. Uses `rich` if installed, else falls back to ANSI + input()."""
from __future__ import annotations

import sys

try:
    from rich.console import Console as _RichConsole
    from rich.panel import Panel
    from rich.prompt import Confirm, Prompt
    from rich.table import Table
    _RICH = True
except Exception:  # pragma: no cover - exercised only when rich is absent
    _RICH = False

_C = _RichConsole() if _RICH else None
_ANSI = {"cyan": "\033[36m", "green": "\033[32m", "yellow": "\033[33m",
         "red": "\033[31m", "dim": "\033[2m", "bold": "\033[1m", "reset": "\033[0m"}
_TTY = sys.stdout.isatty()


def _c(text, color):
    if _TTY and color in _ANSI:
        return "%s%s%s" % (_ANSI[color], text, _ANSI["reset"])
    return text


def info(msg):
    _C.print(msg) if _RICH else print(msg)


def good(msg):
    _C.print("[green]%s[/green]" % msg) if _RICH else print(_c(msg, "green"))


def warn(msg):
    _C.print("[yellow]%s[/yellow]" % msg) if _RICH else print(_c(msg, "yellow"))


def err(msg):
    _C.print("[red]%s[/red]" % msg) if _RICH else print(_c(msg, "red"), file=sys.stderr)


def rule(title=""):
    if _RICH:
        _C.rule(title)
    else:
        print(_c("── %s " % title + "─" * max(0, 50 - len(title)), "dim"))


def banner(version):
    art = "  shhh  v%s" % version
    sub = "  scrub secrets from your AI coding-agent transcripts"
    if _RICH:
        _C.print(Panel.fit("[bold cyan]%s[/bold cyan]\n[dim]%s[/dim]" % (art, sub)))
    else:
        print(_c(art, "bold"))
        print(_c(sub, "dim"))


def table(title, headers, rows):
    if _RICH:
        t = Table(title=title)
        for h in headers:
            t.add_column(str(h))
        for r in rows:
            t.add_row(*[str(x) for x in r])
        _C.print(t)
        return
    print(_c(title, "bold"))
    widths = [max(len(str(headers[i])), max((len(str(r[i])) for r in rows), default=0))
              for i in range(len(headers))]
    line = "  ".join(str(headers[i]).ljust(widths[i]) for i in range(len(headers)))
    print(_c(line, "cyan"))
    for r in rows:
        print("  ".join(str(r[i]).ljust(widths[i]) for i in range(len(r))))


def confirm(prompt, default=False):
    if _RICH:
        return Confirm.ask(prompt, default=default)
    suffix = " [Y/n] " if default else " [y/N] "
    try:
        ans = input(prompt + suffix).strip().lower()
    except EOFError:
        return default
    if not ans:
        return default
    return ans in ("y", "yes")


def ask_text(prompt, default=None):
    if _RICH:
        return Prompt.ask(prompt, default=default)
    try:
        ans = input("%s%s: " % (prompt, (" [%s]" % default) if default else "")).strip()
    except EOFError:
        ans = ""
    return ans or default


def ask_multi(prompt, options):
    """options: list of (key, label). Returns list of selected keys. Default = all."""
    info(prompt)
    for i, (_, label) in enumerate(options, 1):
        info("  %d) %s" % (i, label))
    raw = ask_text("Select (comma numbers, 'a'=all, empty=all)", default="a")
    if raw in ("a", "all", "", None):
        return [k for k, _ in options]
    picked = []
    for tok in str(raw).replace(" ", "").split(","):
        if tok.isdigit() and 1 <= int(tok) <= len(options):
            picked.append(options[int(tok) - 1][0])
    return picked or [k for k, _ in options]
