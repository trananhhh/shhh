"""Command-line interface: interactive wizard + scriptable subcommands."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, console as c, engine, report
from .stores import ALL_STORES, STORE_LABELS, available_stores

HOME = Path.home()


def _render(result, mode, outdir):
    rows = report.category_rows(result["stats"], result["smap"])
    if not rows:
        c.warn("No secrets detected. Nothing to do.")
        return
    occ, uniq = report.totals(result["stats"], result["smap"])
    c.table("Detected secrets", ["category", "occurrences", "unique"], rows)
    c.good("TOTAL: %d occurrences across %d unique secrets in %d files"
           % (occ, uniq, result["stats"].get("_files_with_secrets", 0)))
    if result["stats"].get("_skipped_recent"):
        c.warn("Skipped %d recently-modified file(s) (active sessions)."
               % result["stats"]["_skipped_recent"])
    txt = report.write_reports(result, outdir, mode)
    saved = sorted(Path(outdir).glob("report-*.txt"))[-1]
    c.info("Full report (masked, no values): %s" % str(saved).replace(str(HOME), "~"))
    return txt


def _pick_stores(arg):
    if arg:
        want = [s.strip() for s in arg.split(",") if s.strip() in ALL_STORES]
        return want or ALL_STORES
    return ALL_STORES


def cmd_scan(args):
    stores = _pick_stores(args.stores)
    c.info("Scanning %s ..." % ", ".join(STORE_LABELS[s] for s in stores))
    result = engine.scan(stores, generic=not args.no_generic,
                         paranoid=getattr(args, "paranoid", False))
    _render(result, "scan", args.out or engine.default_outdir())
    return 0


def cmd_redact(args):
    stores = _pick_stores(args.stores)
    if not args.yes:
        pre = engine.scan(stores, generic=not args.no_generic,
                          paranoid=getattr(args, "paranoid", False))
        occ, uniq = report.totals(pre["stats"], pre["smap"])
        if not uniq:
            c.warn("No secrets detected. Nothing to redact.")
            return 0
        _render(pre, "scan", args.out or engine.default_outdir())
        if not c.confirm("Redact %d secrets in place now? (backup + reversible)" % uniq,
                         default=False):
            c.warn("Aborted. No files changed.")
            return 1
    return _do_redact(stores, args)


def _do_redact(stores, args):
    c.info("Backing up and redacting ...")
    result = engine.redact(stores, generic=not args.no_generic,
                           skip_recent_min=args.skip_recent_minutes,
                           outdir=args.out or engine.default_outdir(),
                           paranoid=getattr(args, "paranoid", False))
    if result.get("empty"):
        c.warn("No secrets detected. Nothing to redact.")
        return 0
    _render(result, "redact", result["outdir"])
    c.rule("done")
    c.good("Backup       : %s" % str(result["backup"]).replace(str(HOME), "~"))
    c.good("Encrypted map: %s" % str(result["map"]).replace(str(HOME), "~"))
    if result.get("passfile"):
        c.warn("Map passphrase (move offline!): %s"
               % str(result["passfile"]).replace(str(HOME), "~"))
    c.info("Restore anytime: shhh restore --backup %s"
           % str(result["backup"]).replace(str(HOME), "~"))
    c.warn("Tip: close other agent sessions and re-run `shhh redact` right before "
           "uploading to catch files skipped as recently-modified.")
    return 0


def cmd_restore(args):
    if not args.backup:
        c.err("restore needs --backup <file>")
        return 2
    if not args.yes and not c.confirm(
            "Restore originals from backup (overwrites current transcripts)?", default=False):
        c.warn("Aborted.")
        return 1
    bk = engine.restore(args.backup)
    c.good("Restored from %s" % str(bk).replace(str(HOME), "~"))
    return 0


def wizard(args):
    c.banner(__version__)
    found = available_stores()
    if not found:
        c.warn("No AI coding-agent transcript stores found on this machine.")
        return 0
    c.table("Transcript stores found", ["store", "files"],
            [(label, n) for _, label, n in found])
    options = [(sid, "%s (%d files)" % (label, n)) for sid, label, n in found]
    chosen = c.ask_multi("\nWhich stores to scan?", options)
    generic = c.confirm("Enable the catch-all layer (env vars + labelled secrets)?",
                        default=True)
    paranoid = c.confirm("Paranoid mode? (over-redact: any sk- key, internal-host DBs, "
                         "bare *_key envs — safest, more false positives)", default=False)
    c.info("\nScanning %s ..." % ", ".join(STORE_LABELS[s] for s in chosen))
    result = engine.scan(chosen, generic=generic, paranoid=paranoid)
    occ, uniq = report.totals(result["stats"], result["smap"])
    if not uniq:
        c.good("\nClean! No secrets detected.")
        return 0
    _render(result, "scan", engine.default_outdir())
    c.rule()
    if not c.confirm("\nRedact these %d secrets in place? (backup taken first, reversible)"
                     % uniq, default=False):
        c.warn("Stopped at scan. No files changed. Run `shhh redact` when ready.")
        return 0
    ns = argparse.Namespace(stores=",".join(chosen), no_generic=not generic,
                            skip_recent_minutes=5, out=None, yes=True, paranoid=paranoid)
    return _do_redact(chosen, ns)


def build_parser():
    p = argparse.ArgumentParser(
        prog="shhh", description="Scrub secrets from AI coding-agent transcripts.")
    p.add_argument("--version", action="version", version="shhh %s" % __version__)
    sub = p.add_subparsers(dest="cmd")

    def common(sp):
        sp.add_argument("--stores", help="comma list: %s (default: all)" % ",".join(ALL_STORES))
        sp.add_argument("--no-generic", action="store_true",
                        help="high-confidence vendor patterns only (skip catch-all)")
        sp.add_argument("--paranoid", action="store_true",
                        help="over-redact: any sk- key, internal-host DBs, bare *_key envs")
        sp.add_argument("--out", type=Path, help="output dir (default: ~/.shhh)")

    s = sub.add_parser("scan", help="read-only: detect and report, change nothing")
    common(s)
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("redact", help="back up then redact secrets in place")
    common(r)
    r.add_argument("--yes", action="store_true", help="skip confirmation")
    r.add_argument("--skip-recent-minutes", type=int, default=5,
                   help="skip files modified within N minutes (active sessions)")
    r.set_defaults(func=cmd_redact)

    rs = sub.add_parser("restore", help="restore originals from a backup tarball")
    rs.add_argument("--backup", required=False, help="path to backup-*.tar.gz")
    rs.add_argument("--yes", action="store_true", help="skip confirmation")
    rs.set_defaults(func=cmd_restore)
    return p


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "cmd", None):
        return wizard(args)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        c.warn("\nInterrupted.")
        return 130
    except (FileNotFoundError, ValueError) as e:
        c.err(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
