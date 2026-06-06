"""Build human and machine reports from scan/redact results — never leaks values."""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from .stores import STORE_LABELS

HOME = Path.home()


def _tilde(p: str) -> str:
    return p.replace(str(HOME), "~")


def category_rows(stats, smap):
    """[(category, occurrences, unique)] sorted by category."""
    uniq = defaultdict(int)
    for e in smap.values():
        uniq[e["category"]] += 1
    cats = sorted(k for k in stats if not k.startswith("_"))
    return [(c, stats[c], uniq[c]) for c in cats]


def totals(stats, smap):
    rows = category_rows(stats, smap)
    return sum(r[1] for r in rows), len(smap)


def text_report(result, mode):
    stats, smap, store_ids = result["stats"], result["smap"], result["stores"]
    rows = category_rows(stats, smap)
    occ, uniq = totals(stats, smap)
    L = []
    L.append("=" * 64)
    L.append("shhh  %s report  %s" % (mode, datetime.now().isoformat(timespec="seconds")))
    L.append("stores: %s" % ", ".join(STORE_LABELS.get(s, s) for s in store_ids))
    L.append("=" * 64)
    L.append("%-18s %12s %12s" % ("category", "occurrences", "unique"))
    L.append("-" * 44)
    for c, o, u in rows:
        L.append("%-18s %12d %12d" % (c, o, u))
    L.append("-" * 44)
    L.append("%-18s %12d %12d" % ("TOTAL", occ, uniq))
    L.append("")
    L.append("files containing secrets : %d" % stats.get("_files_with_secrets", 0))
    for s in store_ids:
        n = stats["_store_files"].get(s, 0)
        if n:
            L.append("  %-12s : %d files" % (STORE_LABELS.get(s, s), n))
    if stats.get("_skipped_recent"):
        L.append("skipped (recently modified): %d" % stats["_skipped_recent"])
    L.append("")
    L.append("Top files by hit count (paths only, no secret values):")
    for path, n in sorted(stats["_file_hits"], key=lambda x: -x[1])[:15]:
        L.append("  %4d  %s" % (n, _tilde(path)))
    L.append("")
    L.append("Masked samples per category (fp | len | file):")
    seen: dict = defaultdict(int)
    for cat, fp, ln, path in stats["_samples"]:
        if seen[cat] < 6:
            seen[cat] += 1
            L.append("  %-14s %-8s len=%-4d %s" % (cat, fp, ln, _tilde(path)))
    return "\n".join(L)


def masked_json(result):
    stats, smap, store_ids = result["stats"], result["smap"], result["stores"]
    return {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "stores": store_ids,
        "by_category": {c: o for c, o, _ in category_rows(stats, smap)},
        "unique_fingerprints": [
            {"fp": fp, "category": e["category"], "count": e["count"]}
            for fp, e in sorted(smap.items())],
        "files": [{"path": _tilde(p), "hits": n}
                  for p, n in sorted(stats["_file_hits"], key=lambda x: -x[1])],
    }


def write_reports(result, outdir, mode):
    outdir = Path(outdir)
    outdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    ts = result.get("ts") or datetime.now().strftime("%Y%m%d-%H%M%S")
    txt = text_report(result, mode)
    (outdir / ("report-%s.txt" % ts)).write_text(txt, encoding="utf-8")
    (outdir / ("report-%s.json" % ts)).write_text(
        json.dumps(masked_json(result), ensure_ascii=False, indent=2), encoding="utf-8")
    return txt
