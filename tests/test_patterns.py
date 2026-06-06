"""Detection tests. All "secrets" below are synthetic — never real credentials."""
import pytest

from shhh.patterns import env_key_ok, generic_ok, split_ident
from shhh.redactor import redact_string


def red(s, generic=True):
    fstats, smap = {}, {}
    out = redact_string(s, fstats, smap, "test-salt", None, generic)
    cats = {e["category"] for e in smap.values()}
    return out, cats


# ---- high-confidence vendor patterns ----------------------------------------
@pytest.mark.parametrize("secret, category", [
    ("sk-ant-" + "A" * 40, "anthropic-key"),
    ("sk-proj-" + "B" * 40, "openai-proj-key"),
    ("sk-" + "C" * 40, "openai-key"),
    ("sk_live_" + "D" * 30, "stripe-key"),
    ("AKIA" + "Q1Z2" * 4, "aws-akid"),
    ("ghp_" + "e" * 36, "github-token"),
    ("AIza" + "f" * 35, "google-api-key"),
    ("xoxb-" + "0" * 12 + "-" + "A" * 12, "slack-token"),
])
def test_vendor_patterns_match(secret, category):
    out, cats = red('the key is "%s" ok' % secret)
    assert category in cats
    assert secret not in out
    assert "«REDACTED:%s" % category in out


def test_jwt_matches_but_sample_is_skipped():
    sample = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6"
              "IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
    _, cats = red(sample)
    assert cats == set()  # well-known demo token is intentionally ignored

    real = "eyJhbGciOiJIUzI1NiJ9.eyJ1IjoiYWJjZGVmZ2hpamsifQ.s3cretSignature_value123"
    out, cats = red(real)
    assert "jwt" in cats and "«REDACTED:jwt" in out


def test_remote_db_redacted_local_db_kept():
    remote = "postgres://admin:S3cretPw99@prod.example.com:5432/app"
    out, cats = red(remote)
    assert "db-password" in cats and "S3cretPw99" not in out

    local = "postgres://test:test@localhost:5432/app"
    out2, cats2 = red(local)
    assert cats2 == set() and out2 == local


# ---- catch-all: env assignments ---------------------------------------------
@pytest.mark.parametrize("key", [
    "OPENAI_API_KEY", "RESEND_API_KEY", "JWT_SECRET", "DB_PASSWORD",
    "apiKey", "authToken", "client_secret", "ENCRYPTION_KEY",
])
def test_env_secret_keys_redacted(key):
    out, cats = red('%s=Sup3rSecretValue_abc123' % key)
    assert "env-secret" in cats and "Sup3rSecretValue_abc123" not in out


@pytest.mark.parametrize("key", [
    "queryKey", "storageKey", "idempotency_key", "JWT_PUBLIC_KEY",
    "cacheKey", "monkey", "keyboard_layout",
])
def test_non_secret_env_keys_ignored(key):
    out, cats = red('%s=somePlainValue_abc123' % key)
    assert cats == set() and out.count("«REDACTED") == 0


def test_split_ident_and_env_key_ok():
    assert split_ident("OPENAI_API_KEY") == ["openai", "api", "key"]
    assert split_ident("apiKey") == ["api", "key"]
    assert env_key_ok("OPENAI_API_KEY") and env_key_ok("apiKey")
    assert not env_key_ok("queryKey") and not env_key_ok("JWT_PUBLIC_KEY")


# ---- catch-all: keyword-cued entropy token ----------------------------------
def test_maybe_secret_requires_cue():
    cued = 'authorization: ABcd1234EFgh5678IJkl9012MNop'
    out, cats = red(cued)
    assert "maybe-secret" in cats

    bare = 'the build id ABcd1234EFgh5678IJkl9012MNop ran'
    out2, cats2 = red(bare)
    assert "maybe-secret" not in cats2  # no secret cue nearby -> ignored


@pytest.mark.parametrize("token", [
    "550e8400-e29b-41d4-a716-446655440000",            # uuid
    "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",        # 40-hex git sha
    "msg_01ABCDEFghijklmnopqrstuvwx",                  # message id
    "api.internal.example.com.cluster",                # dotted host-ish
])
def test_generic_excludes_ids(token):
    assert not generic_ok(token, near_kw=True)


def test_subtask_slug_not_an_openai_key():
    # "sk-" embedded mid-word must not be flagged as an OpenAI key.
    out, cats = red("subtask-0123456789abcdef0123456789abcdef0123")
    assert "openai-key" not in cats
