#!/usr/bin/env bash
# shhh one-command installer.
#
#   curl -fsSL https://raw.githubusercontent.com/trananhhh/shhh/main/install.sh | bash
#
# What it does (no root, no virtualenv pollution):
#   1. Verifies python3 (>=3.8) and git.
#   2. Clones (or updates) the repo into ~/.shhh/app.
#   3. Installs a `shhh` (and `shhh`) launcher into ~/.local/bin.
#   4. Optionally installs `rich` for prettier output if pip is available.
#
# Honors: SHHH_REPO (git url), SHHH_REF (branch/tag), SHHH_PREFIX (bin dir).
set -euo pipefail

REPO="${SHHH_REPO:-https://github.com/trananhhh/shhh.git}"
REF="${SHHH_REF:-main}"
APP_DIR="${HOME}/.shhh/app"
BIN_DIR="${SHHH_PREFIX:-${HOME}/.local/bin}"

say()  { printf '\033[36m%s\033[0m\n' "$*"; }
ok()   { printf '\033[32m%s\033[0m\n' "$*"; }
warn() { printf '\033[33m%s\033[0m\n' "$*"; }
die()  { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

command -v git >/dev/null 2>&1 || die "git is required."
PY="$(command -v python3 || true)"
[ -n "$PY" ] || die "python3 (>=3.8) is required."
"$PY" - <<'EOF' || exit 1
import sys
raise SystemExit(0 if sys.version_info >= (3, 8) else "python >= 3.8 required")
EOF

say "Installing shhh from ${REPO}@${REF}"
mkdir -p "$(dirname "$APP_DIR")" "$BIN_DIR"
if [ -d "$APP_DIR/.git" ]; then
  git -C "$APP_DIR" fetch --quiet origin "$REF"
  git -C "$APP_DIR" checkout --quiet "$REF"
  git -C "$APP_DIR" reset --hard --quiet "origin/${REF}" 2>/dev/null || true
else
  rm -rf "$APP_DIR"
  git clone --quiet --depth 1 --branch "$REF" "$REPO" "$APP_DIR" \
    || git clone --quiet --depth 1 "$REPO" "$APP_DIR"
fi

# Best-effort: install rich for nicer UI (tool still works without it).
if "$PY" -m pip --version >/dev/null 2>&1; then
  "$PY" -m pip install --quiet --user "rich>=13" >/dev/null 2>&1 \
    && ok "Installed optional dependency: rich" \
    || warn "Skipped rich (pip unavailable or offline) — plain output will be used."
fi

LAUNCHER="${BIN_DIR}/shhh"
cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
exec "${PY}" -c 'import sys; sys.path.insert(0, "${APP_DIR}/src"); from shhh.cli import main; sys.exit(main())' "\$@"
EOF
chmod +x "$LAUNCHER"
ok "Installed launcher: ${LAUNCHER}"

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) warn "Add ${BIN_DIR} to your PATH:  export PATH=\"${BIN_DIR}:\$PATH\"" ;;
esac

ok "Done. Run:  shhh"
