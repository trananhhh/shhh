"""Secret-detection patterns and classification predicates.

Pure, stateless detection logic. Two layers:

1. High-confidence vendor patterns (PATTERNS) — gated cheaply by MARKERS.
2. A catch-all layer (env assignments + keyword-cued entropy tokens) tuned to be
   thorough without drowning in the content hashes, UUIDs, git SHAs and kebab IDs
   that pervade AI-agent transcripts.

The tuning here is the valuable part: every exclusion below was added to kill a
verified class of false positive (see tests/test_patterns.py).
"""
from __future__ import annotations

import hashlib
import math
import re

PLACEHOLDER_TAG = "«REDACTED:"

# Cheap substrings that gate the expensive prefix-regex pass.
MARKERS = ("sk-", "sk_", "rk_", "eyJ", "AKIA", "AIza", "xox", "gh", "://", "earer",
           "PRIVATE KEY", "whsec_", "re_", "SG.", "glpat-", "dop_", "npm_", "hf_",
           ":AA", "github_pat", "npg_")

LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "db", "postgres", "mysql", "mongo"}
SAMPLE_JWTS = {
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6"
    "IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
}

# Left boundary: a real key/token follows a delimiter (" : = whitespace) or start,
# never an alphanumeric. Kills "sk-" embedded mid-base64/hash (e.g. "subtask-...").
_LB = r"(?<![A-Za-z0-9])"

# (category, compiled regex). Order matters: specific before generic.
PATTERNS = [
    ("private-key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("anthropic-key", re.compile(_LB + r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai-proj-key", re.compile(_LB + r"sk-proj-[A-Za-z0-9_-]{20,}")),
    # OpenRouter keys carry hyphens (sk-or-v1-…) that break the sk-[alnum]{32,}
    # rule, so they slipped through. Specific rule, placed before openai-key.
    ("openrouter-key", re.compile(_LB + r"sk-or-v1-[A-Za-z0-9]{20,}")),
    ("stripe-key", re.compile(_LB + r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}")),
    ("stripe-webhook", re.compile(_LB + r"whsec_[A-Za-z0-9]{20,}")),
    ("openai-key", re.compile(_LB + r"sk-[A-Za-z0-9]{32,}")),
    ("aws-akid", re.compile(_LB + r"AKIA[0-9A-Z]{16}")),
    ("github-pat", re.compile(_LB + r"github_pat_[A-Za-z0-9_]{20,}")),
    ("github-token", re.compile(_LB + r"gh[posru]_[A-Za-z0-9]{30,}")),
    ("gitlab-pat", re.compile(_LB + r"glpat-[A-Za-z0-9_-]{20,}")),
    ("google-api-key", re.compile(_LB + r"AIza[0-9A-Za-z_-]{35}")),
    ("slack-token", re.compile(_LB + r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("sendgrid-key", re.compile(_LB + r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
    ("digitalocean-token", re.compile(_LB + r"dop_v1_[a-f0-9]{64}")),
    ("npm-token", re.compile(_LB + r"npm_[A-Za-z0-9]{36}")),
    ("huggingface-token", re.compile(_LB + r"hf_[A-Za-z0-9]{30,}")),
    ("resend-key", re.compile(_LB + r"re_[A-Za-z0-9]{20,}")),
    ("neon-db-key", re.compile(_LB + r"npg_[A-Za-z0-9]{12,}")),
    ("telegram-bot-token", re.compile(_LB + r"\d{8,10}:AA[A-Za-z0-9_-]{32,}")),
    ("jwt", re.compile(_LB + r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}")),
    ("db-url", re.compile(
        r"(?P<scheme>postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?|amqps?)://"
        r"(?P<user>[^:/@\s]+):(?P<pw>[^@/\s]+)@(?P<host>[^/:\s]+)")),
    ("bearer", re.compile(r"(?i)bearer\s+(?P<tok>[A-Za-z0-9._-]{24,})")),
]

# Applied ONLY in paranoid mode: a catch-all for any sk- secret whose specific
# rule we don't have yet (sk-svcacct-, future vendors). Over-redacts on purpose.
PARANOID_PATTERNS = [
    ("api-key-generic", re.compile(_LB + r"sk-[A-Za-z0-9][A-Za-z0-9_-]{18,}")),
]

# --- Catch-all layer ---------------------------------------------------------
SECRET_KW = (r"(?:API[_-]?KEY|APIKEY|KEY|SECRET|TOKEN|PASS(?:WORD|WD)?|PWD|AUTH|"
             r"CRED(?:ENTIAL)?S?|DSN|PRIVATE|ACCESS|CLIENT[_-]?SECRET|WEBHOOK|"
             r"SESSION|COOKIE|SIGNING|SALT|BEARER)")
ENV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:export\s+)?"
    r"(?P<key>[A-Za-z][A-Za-z0-9_]*?" + SECRET_KW + r"[A-Za-z0-9_]*)"
    r"\s*[:=]\s*(?P<q>[`'\"]?)(?P<val>[^\s`'\"]{6,400})(?P=q)")
# A standalone candidate token, bounded so it is not a path / slash-base64 fragment.
GENERIC_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])([A-Za-z0-9][A-Za-z0-9_\-.+~]{23,127})(?![A-Za-z0-9_./\\-])")

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
HEX_RE = re.compile(r"[0-9a-fA-F]+\Z")
DOMAIN_RE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\Z")
VERSION_RE = re.compile(r"v?\d+(?:\.\d+){1,3}[A-Za-z0-9.\-]*\Z")
# A genuine secret cue positioned right before the token: "<word> [:=] ['\"`] <TOKEN>".
KW_CUE_RE = re.compile(
    r"(?i)(?<![a-z])"
    r"(secret|api[_-]?key|access[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|"
    r"refresh[_-]?token|id[_-]?token|token|password|passwd|pwd|authorization|auth|bearer|"
    r"credentials?|client[_-]?secret|private[_-]?key|signing[_-]?key|webhook[_-]?secret)"
    r"(?![a-z])['\"`]?\s*[:=]?\s*['\"`]?\s*$")

# Object/message identifiers that are NOT secrets (skip to avoid drowning in noise).
SKIP_ID_PREFIXES = (
    "msg_", "toolu_", "call_", "run_", "asst_", "chatcmpl_", "cmpl_", "evt_", "req_",
    "resp_", "sess_", "ses_", "session_", "user_", "org_", "team_", "file_", "thread_",
    "step_", "node_", "span_", "trace_", "conv_", "gen_", "tool_", "fc_", "ent_",
    "acct_", "cus_", "sub_", "prod_", "price_", "txn_", "rcpt_", "item_", "evt-")
NON_SECRET_LITERALS = {
    "true", "false", "null", "none", "nil", "undefined", "na", "n/a", "example",
    "changeme", "redacted", "placeholder", "localhost", "disabled", "enabled", "off", "on"}

# Words that mark a key NAME as a secret on their own.
STRONG_WORDS = {
    "secret", "password", "passwd", "pwd", "passphrase", "token", "credential",
    "credentials", "apikey", "dsn", "bearer", "cookie", "salt"}
# "key" is ambiguous (apiKey=secret; queryKey/storageKey=not). Count it only when
# paired with a qualifier below — excludes query/storage/cache/idempotency/public keys.
KEY_QUALIFIERS = {
    "api", "secret", "private", "access", "encryption", "encrypt", "enc", "signing",
    "sign", "client", "master", "app", "root", "service", "svc", "auth", "session"}
NON_SECRET_QUALIFIERS = {"public", "pub"}


def fingerprint(secret: str, salt: str) -> str:
    """Salted, truncated hash. Stable within a run; not reversible from placeholder."""
    return hashlib.sha256((salt + secret).encode("utf-8", "replace")).hexdigest()[:8]


def is_local_db(user: str, pw: str, host: str, paranoid: bool = False) -> bool:
    h = host.lower()
    if h in LOCAL_HOSTS:
        return True
    # In paranoid mode, internal hostnames with real creds are still creds —
    # don't grant them a free pass on the .local/.internal suffix.
    if not paranoid and (h.endswith(".local") or h.endswith(".internal")):
        return True
    return user == pw == "test"


def entropy(t: str) -> float:
    n = len(t)
    if not n:
        return 0.0
    freq: dict = {}
    for c in t:
        freq[c] = freq.get(c, 0) + 1
    return -sum((v / n) * math.log2(v / n) for v in freq.values())


def generic_ok(tok: str, near_kw: bool) -> bool:
    """Decide whether a bare entropy token is secret-like. Keyword-cue gated."""
    if PLACEHOLDER_TAG in tok or UUID_RE.match(tok) or tok.isdigit():
        return False
    if HEX_RE.match(tok) and len(tok) >= 16:          # git sha / md5 / sha256 / hex id
        return False
    if not (any(c.isalpha() for c in tok) and any(c.isdigit() for c in tok)):
        return False
    if tok.lower().startswith(SKIP_ID_PREFIXES):
        return False
    if DOMAIN_RE.match(tok) and "_" not in tok:       # api.example.com
        return False
    if tok.count(".") >= 3 or ".." in tok or VERSION_RE.match(tok):
        return False
    # Fire ONLY on a real secret cue right before the token: a standalone/wrapped
    # entropy matcher drowns in content hashes, IDs, kebab slugs and base64url.
    return bool(near_kw)


def non_secret_val(v: str) -> bool:
    low = v.lower()
    if low in NON_SECRET_LITERALS or PLACEHOLDER_TAG in v:
        return True
    if v[0] in "${%<>" or (v[0] == "$" and len(v) < 40) or v.endswith(">"):
        return True
    if v.isdigit() or VERSION_RE.match(v):
        return True
    if "your_" in low or "_here" in low or "xxxx" in low or "example" in low:
        return True
    return len(v) < 8


def split_ident(k: str) -> list:
    parts = []
    for p in re.split(r"[_\-\s]+", k):
        parts += re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z0-9]+|[A-Z]+|\d+", p)
    return [w.lower() for w in parts if w]


def env_key_ok(key: str, paranoid: bool = False) -> bool:
    parts = split_ident(key)
    if any(p in NON_SECRET_QUALIFIERS for p in parts):
        return False
    if any(p in STRONG_WORDS for p in parts):
        return True
    if "key" in parts and any(p in KEY_QUALIFIERS for p in parts):
        return True
    # Paranoid: a bare "*_key"/"*Key" assignment (no public/pub qualifier) is
    # treated as a secret even without an api/secret/private qualifier.
    return paranoid and "key" in parts
