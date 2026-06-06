"""Encrypted reverse-map (fingerprint -> original secret).

The map lets you recover a specific secret from a placeholder. It is encrypted with
AES-256-CBC via the system `openssl`. If you don't supply a passphrase one is
generated and written to a 0600 file next to the map (move it offline for real
security — or just rely on the plaintext backup tarball and delete the map).
"""
from __future__ import annotations

import json
import os
import secrets as pysecrets
import shutil
import subprocess
from pathlib import Path


def openssl_available() -> bool:
    return shutil.which("openssl") is not None


def encrypt_map(smap, salt, ts, outdir, passphrase=None):
    """Write secrets-map-<ts>.json.enc. Returns (enc_path, passfile_or_None).

    Falls back to a plaintext .json (0600) if openssl is missing, so the map is
    never silently lost.
    """
    outdir = Path(outdir)
    payload = {"salt": salt, "generated": ts, "entries": smap}
    raw = json.dumps(payload, ensure_ascii=False)

    if not openssl_available():
        plain = outdir / ("secrets-map-%s.json" % ts)
        plain.write_text(raw, encoding="utf-8")
        os.chmod(plain, 0o600)
        return plain, None

    passfile = None
    if not passphrase:
        passphrase = pysecrets.token_urlsafe(24)
        passfile = outdir / (".map-pass-%s.txt" % ts)
        passfile.write_text(passphrase + "\n", encoding="utf-8")
        os.chmod(passfile, 0o600)

    tmp = outdir / ("map-%s.plain.json" % ts)
    enc = outdir / ("secrets-map-%s.json.enc" % ts)
    tmp.write_text(raw, encoding="utf-8")
    try:
        subprocess.run(
            ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt",
             "-in", str(tmp), "-out", str(enc), "-pass", "env:SHHH_MAP_PASSPHRASE"],
            check=True, env={**os.environ, "SHHH_MAP_PASSPHRASE": passphrase})
    finally:
        tmp.unlink(missing_ok=True)
    os.chmod(enc, 0o600)
    return enc, passfile


def decrypt_map(enc_path, passphrase):
    """Decrypt and return the map payload dict. Raises on bad passphrase."""
    enc_path = Path(enc_path)
    if enc_path.suffix == ".json":  # plaintext fallback
        return json.loads(enc_path.read_text(encoding="utf-8"))
    out = subprocess.run(
        ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2",
         "-in", str(enc_path), "-pass", "env:SHHH_MAP_PASSPHRASE"],
        check=True, capture_output=True,
        env={**os.environ, "SHHH_MAP_PASSPHRASE": passphrase})
    return json.loads(out.stdout.decode("utf-8"))
