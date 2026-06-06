# Contributing

Thanks for helping make `shhh` better. The two highest-value contributions
are **new secret patterns** and **false-positive fixes** — both must come with tests.

## Dev setup

```bash
git clone https://github.com/trananhhh/shhh && cd shhh
pip install -e ".[dev]"
pytest -q
```

No network or real credentials are needed. Tests use synthetic secrets only.

## Project layout

```
src/shhh/
  patterns.py   # regexes + classification predicates (the detection IP)
  redactor.py   # redact_string + per-category replacement
  engine.py     # file walking, scan/redact/restore orchestration
  stores.py     # cross-platform transcript-store discovery + excludes
  crypto.py     # AES-256 encrypted reverse-map (openssl)
  report.py     # masked reports (never emit secret values)
  console.py    # rich-optional console
  cli.py        # argparse + interactive wizard
tests/          # synthetic-secret detection + round-trip tests
```

## Adding a pattern

1. Add it to `PATTERNS` in `patterns.py` (specific → generic order). Anchor the left
   boundary with `(?<![A-Za-z0-9])` so it doesn't match mid-word.
2. If the value isn't the whole match (e.g. only a password inside a URL), special-case
   it in `redactor._repl`.
3. Add a positive test **and** a false-positive test in `tests/test_patterns.py`.

## Rules

- **Never commit real secrets** — not in code, tests, fixtures or examples.
- Reports and logs must never print secret *values* (only category, fingerprint, length, path).
- Keep it dependency-free at runtime (`rich` stays optional).
- Run `pytest -q` before opening a PR. New behaviour ⇒ new test.

## Reporting false positives / negatives

Open an issue with a **synthetic** example (a made-up token of the same shape) and
what you expected. Don't paste a real secret.
