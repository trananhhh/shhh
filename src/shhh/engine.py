"""Scan / redact / restore orchestration over discovered transcript stores."""
from __future__ import annotations

import json
import os
import secrets as pysecrets
import tarfile
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from . import crypto, stores
from .redactor import redact_string

HOME = Path.home()


def default_outdir() -> Path:
    return Path(os.environ.get("SHHH_HOME") or (HOME / ".shhh"))


def new_stats():
    g = defaultdict(int)
    g["_file_hits"] = []
    g["_store_files"] = defaultdict(int)
    g["_samples"] = []
    return g


def _walk(obj, fn):
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_walk(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: _walk(v, fn) for k, v in obj.items()}
    return obj


def process_file(store, path, apply, gstats, smap, salt, skip_recent_min=0,
                 generic=True, paranoid=False):
    """Scan (apply=False) or redact-in-place (apply=True) one file. Returns changed?"""
    if apply and skip_recent_min and (time.time() - path.stat().st_mtime) < skip_recent_min * 60:
        gstats["_skipped_recent"] += 1
        return False
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        gstats["_unreadable"] += 1
        return False
    fstats: dict = defaultdict(int)
    changed = False
    meta = {"path": str(path), "samples": gstats["_samples"]}

    def fn(s):
        nonlocal changed
        r = redact_string(s, fstats, smap, salt, meta, generic, paranoid)
        if r != s:
            changed = True
        return r

    if path.suffix == ".jsonl":
        out = []
        for line in raw.splitlines():
            if not line.strip():
                out.append(line)
                continue
            try:
                obj = json.loads(line)
                out.append(json.dumps(_walk(obj, fn), ensure_ascii=False, separators=(",", ":")))
            except Exception:
                out.append(fn(line))
        new = "\n".join(out) + ("\n" if raw.endswith("\n") else "")
    else:
        try:
            obj = json.loads(raw)
            new = json.dumps(_walk(obj, fn), ensure_ascii=False, separators=(",", ":"))
        except Exception:
            new = fn(raw)

    for k, v in fstats.items():
        gstats[k] += v
    if changed:
        gstats["_files_with_secrets"] += 1
        gstats["_store_files"][store] += 1
        gstats["_file_hits"].append((str(path), sum(fstats.values())))
        if apply:
            path.write_text(new, encoding="utf-8")
    return changed


def scan(store_ids, generic=True, paranoid=False):
    salt = pysecrets.token_hex(8)
    gstats, smap = new_stats(), {}
    for store, path in stores.iter_files(store_ids):
        process_file(store, path, False, gstats, smap, salt, 0, generic, paranoid)
    return {"stats": gstats, "smap": smap, "salt": salt, "stores": store_ids}


def _backup(file_paths, outdir, ts):
    bk = outdir / ("backup-%s.tar.gz" % ts)
    with tarfile.open(bk, "w:gz") as tar:
        for p in file_paths:
            try:
                arc = str(Path(p).relative_to(HOME))
            except ValueError:
                arc = str(Path(p)).lstrip("/")
            tar.add(p, arcname=arc)
    os.chmod(bk, 0o600)
    return bk


def redact(store_ids, generic=True, skip_recent_min=5, outdir=None, passphrase=None,
           paranoid=False):
    outdir = Path(outdir or default_outdir())
    outdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    salt = pysecrets.token_hex(8)

    # Pass 1: discover files containing secrets (read-only) so we can back them up.
    scout, sm0 = new_stats(), {}
    targets = []
    for store, path in stores.iter_files(store_ids):
        if process_file(store, path, False, scout, sm0, salt, 0, generic, paranoid):
            targets.append(str(path))
    if not targets:
        return {"empty": True, "stats": scout, "smap": {}, "stores": store_ids}

    bk = _backup(targets, outdir, ts)

    # Pass 2: redact in place.
    gstats, smap = new_stats(), {}
    for store, path in stores.iter_files(store_ids):
        process_file(store, path, True, gstats, smap, salt, skip_recent_min, generic, paranoid)

    enc, passfile = crypto.encrypt_map(smap, salt, ts, outdir, passphrase)
    return {
        "empty": False, "ts": ts, "stats": gstats, "smap": smap, "stores": store_ids,
        "backup": bk, "map": enc, "passfile": passfile, "outdir": outdir,
    }


def restore(backup_path):
    bk = Path(backup_path)
    if not bk.exists():
        raise FileNotFoundError("backup not found: %s" % bk)
    with tarfile.open(bk, "r:gz") as tar:
        try:
            tar.extractall(path=HOME, filter="data")  # py3.12+
        except TypeError:
            tar.extractall(path=HOME)
    return bk
