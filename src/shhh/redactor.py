"""String-level redaction: turn detected secrets into reversible placeholders.

`redact_string` is the single entry point. It is JSON-safe (operates on already
parsed string values), idempotent (placeholders never re-match), and records every
hit into `smap` (fingerprint -> {category, secret, count}) for the encrypted map.
"""
from __future__ import annotations

from . import patterns as P
from .patterns import (
    ENV_RE, GENERIC_RE, KW_CUE_RE, MARKERS, PARANOID_PATTERNS, PATTERNS,
    PLACEHOLDER_TAG, SAMPLE_JWTS, entropy, env_key_ok, fingerprint, generic_ok,
    is_local_db, non_secret_val,
)


def _ph(cat: str, fp: str) -> str:
    return "%s%s:%s»" % (PLACEHOLDER_TAG, cat, fp)


def _hit(cat, secret, fstats, smap, salt, meta):
    fp = fingerprint(secret, salt)
    if fp not in smap:
        smap[fp] = {"category": cat, "secret": secret, "count": 0}
        if meta is not None and len(meta["samples"]) < 5000:
            meta["samples"].append((cat, fp, len(secret), meta["path"]))
    smap[fp]["count"] += 1
    fstats[cat] = fstats.get(cat, 0) + 1
    return fp


def _repl(m, cat, fstats, smap, salt, meta, paranoid=False):
    val = m.group(0)
    if cat == "jwt" and val in SAMPLE_JWTS:
        return val
    if cat == "db-url":
        pw = m.group("pw")
        if PLACEHOLDER_TAG in pw or is_local_db(m.group("user"), pw, m.group("host"), paranoid):
            return val
        fp = _hit("db-password", pw, fstats, smap, salt, meta)
        return val.replace(":" + pw + "@", ":" + _ph("db-password", fp) + "@", 1)
    if cat == "bearer":
        tok = m.group("tok")
        if PLACEHOLDER_TAG in tok:
            return val
        fp = _hit("bearer", tok, fstats, smap, salt, meta)
        return val[:len(val) - len(tok)] + _ph("bearer", fp)
    fp = _hit(cat, val, fstats, smap, salt, meta)
    return _ph(cat, fp)


def _env_repl(m, fstats, smap, salt, meta, paranoid=False):
    g, val = m.group(0), m.group("val")
    if PLACEHOLDER_TAG in val or non_secret_val(val) or not env_key_ok(m.group("key"), paranoid):
        return g
    fp = _hit("env-secret", val, fstats, smap, salt, meta)
    vs, ve = m.start("val") - m.start(0), m.end("val") - m.start(0)
    return g[:vs] + _ph("env-secret", fp) + g[ve:]


def _generic_repl(m, s, fstats, smap, salt, meta):
    tok = m.group(1)
    ctx = s[max(0, m.start(1) - 40):m.start(1)]
    if not generic_ok(tok, bool(KW_CUE_RE.search(ctx))):
        return m.group(0)
    fp = _hit("maybe-secret", tok, fstats, smap, salt, meta)
    return m.group(0).replace(tok, _ph("maybe-secret", fp), 1)


def redact_string(s, fstats, smap, salt, meta=None, generic=True, paranoid=False):
    """Redact every secret in `s`. Returns the redacted string (== s if clean)."""
    if not s or len(s) < 6:
        return s
    if any(mk in s for mk in MARKERS):
        for cat, rx in PATTERNS:
            s = rx.sub(lambda m, c=cat: _repl(m, c, fstats, smap, salt, meta, paranoid), s)
    if paranoid:
        for cat, rx in PARANOID_PATTERNS:
            s = rx.sub(lambda m, c=cat: _repl(m, c, fstats, smap, salt, meta, paranoid), s)
    if generic:
        # ENV_RE is anchored to key=value, so it stays cheap even on long blocks;
        # a secret pasted inside a >2000-char message must not escape it.
        if "=" in s or ":" in s:
            s = ENV_RE.sub(lambda m: _env_repl(m, fstats, smap, salt, meta, paranoid), s)
        # GENERIC_RE is backtracking-prone; cap it to bound worst-case cost.
        if len(s) <= 2000:
            cur = s
            s = GENERIC_RE.sub(lambda m: _generic_repl(m, cur, fstats, smap, salt, meta), cur)
    return s
