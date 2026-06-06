"""Engine round-trip tests: JSON validity, idempotency, backup/restore."""
import json
import time

import pytest

from shhh import engine, stores

SECRETS = {
    "anthropic": "sk-ant-" + "A" * 40,
    "openai": "sk-" + "C" * 40,
    "db": "postgres://admin:S3cretPw99@prod.example.com:5432/app",
    "env": "RESEND_API_KEY=re_FAKEexample0000FAKEexample00",
}


def _make_jsonl(path):
    lines = [
        {"role": "user", "content": "here is my key %s" % SECRETS["anthropic"]},
        {"role": "assistant", "content": "noted", "meta": {"db": SECRETS["db"]}},
        {"role": "user", "content": "and %s plus %s" % (SECRETS["openai"], SECRETS["env"])},
        {"role": "user", "content": "uuid 550e8400-e29b-41d4-a716-446655440000 is safe"},
    ]
    path.write_text("\n".join(json.dumps(o) for o in lines) + "\n", encoding="utf-8")
    return len(lines)


def _scan_file(path):
    g, sm = engine.new_stats(), {}
    engine.process_file("claude", path, False, g, sm, "s", 0, True)
    return sum(v for k, v in g.items() if not k.startswith("_")), sm


def test_round_trip_valid_and_idempotent(tmp_path):
    f = tmp_path / "session.jsonl"
    n = _make_jsonl(f)
    original = f.read_text(encoding="utf-8")

    hits_before, _ = _scan_file(f)
    assert hits_before >= 4

    g, sm = engine.new_stats(), {}
    engine.process_file("claude", f, True, g, sm, "s", 0, True)
    new = f.read_text(encoding="utf-8")

    out_lines = [ln for ln in new.splitlines() if ln.strip()]
    assert len(out_lines) == n
    for ln in out_lines:
        json.loads(ln)  # still valid JSON

    for raw_secret in (SECRETS["anthropic"], SECRETS["openai"], "S3cretPw99",
                       "re_FAKEexample0000FAKEexample00"):
        assert raw_secret not in new
    assert "550e8400-e29b-41d4-a716-446655440000" in new  # uuid preserved

    residual, _ = _scan_file(f)
    assert residual == 0  # no real miss, no placeholder re-match
    assert new != original


def test_skip_recent(tmp_path):
    f = tmp_path / "active.jsonl"
    _make_jsonl(f)
    g, sm = engine.new_stats(), {}
    changed = engine.process_file("claude", f, True, g, sm, "s", 5, True)
    assert changed is False
    assert g["_skipped_recent"] == 1


def test_backup_and_restore(tmp_path, monkeypatch):
    home = tmp_path / "home"
    store = home / ".claude" / "projects" / "proj"
    store.mkdir(parents=True)
    f = store / "s.jsonl"
    _make_jsonl(f)
    original = f.read_text(encoding="utf-8")

    monkeypatch.setattr(engine, "HOME", home)
    monkeypatch.setattr(stores, "HOME", home)
    monkeypatch.setattr(stores, "STORE_ROOTS", {"claude": [store.parent]})

    out = tmp_path / "out"
    res = engine.redact(["claude"], generic=True, skip_recent_min=0, outdir=out,
                        passphrase="pw")
    assert not res["empty"]
    assert res["backup"].exists()
    assert SECRETS["anthropic"] not in f.read_text(encoding="utf-8")

    engine.restore(res["backup"])
    assert f.read_text(encoding="utf-8") == original


def test_no_generic_skips_catch_all(tmp_path):
    f = tmp_path / "s.jsonl"
    # A prefix-less env secret: caught ONLY by the catch-all layer, not by any
    # high-confidence vendor pattern. (A value like re_… would now hit the
    # resend-key vendor rule and be redacted regardless of `generic`.)
    f.write_text(json.dumps({"c": "MY_API_KEY=Pl4inSecretValueNoPrefix01"}) + "\n",
                 encoding="utf-8")
    g, sm = engine.new_stats(), {}
    engine.process_file("claude", f, True, g, sm, "s", 0, generic=False)
    # env-secret is part of the catch-all layer -> untouched when generic=False
    assert "Pl4inSecretValueNoPrefix01" in f.read_text(encoding="utf-8")
