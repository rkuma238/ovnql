#!/usr/bin/env bash
# ovnql installer: creates a virtual environment and installs ovnql into it.
#
#   ./install.sh                 install pure-Python ovnql into ./.venv (zero third-party deps)
#   ./install.sh --sql           also install duckdb & numpy for `sql` and all 40+ views
#   ./install.sh --dev           also install duckdb, numpy, pytest, pandas, mcp
#   ./install.sh --venv DIR      use another virtual environment directory
#   ./install.sh --no-venv       install into the current Python environment
#   ./install.sh --editable      editable install (for development)
#   ./install.sh --auto-ontology also install the NVIDIA Auto Ontology extras (duckdb, pandas)
#   ./install.sh --uninstall     remove ovnql from the chosen environment
#   ./install.sh --dry-run       print what would be done
#
# Pure-Python mode requires Python 3.10+ only (no pip/network needed: `python3 -m ovnql`).
# Adding --sql, --dev, or --auto-ontology requires pip access to a package index.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$HERE/.venv"
USE_VENV=1
EXTRAS=()
EDITABLE=0
UNINSTALL=0
DRY=0
PYTHON="${PYTHON:-}"

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY" = 1 ]; then printf '+ %s\n' "$*"; else "$@"; fi; }

usage() { sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --sql)            EXTRAS+=("sql") ;;
    --dev)            EXTRAS+=("dev") ;;
    --auto-ontology)  EXTRAS+=("auto-ontology") ;;
    --editable|-e)    EDITABLE=1 ;;
    --no-venv)        USE_VENV=0 ;;
    --venv)           [ $# -ge 2 ] || die "--venv needs a directory"; VENV="$2"; shift ;;
    --uninstall)      UNINSTALL=1 ;;
    --dry-run)        DRY=1 ;;
    -h|--help)        usage; exit 0 ;;
    *)                usage >&2; die "unknown option: $1" ;;
  esac
  shift
done

# ---- find a suitable Python -------------------------------------------------
pick_python() {
  local c
  for c in "$PYTHON" python3.13 python3.12 python3.11 python3.10 python3 python; do
    [ -n "$c" ] || continue
    command -v "$c" >/dev/null 2>&1 || continue
    if "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
      command -v "$c"
      return 0
    fi
  done
  return 1
}

BASE_PY="$(pick_python)" || die "Python 3.10 or newer is required. Install it, or set PYTHON=/path/to/python3."
say "Using $("$BASE_PY" --version 2>&1) ($BASE_PY)"

# ---- environment ------------------------------------------------------------
if [ "$USE_VENV" = 1 ]; then
  if [ ! -x "$VENV/bin/python" ]; then
    if [ "$UNINSTALL" = 1 ]; then die "no virtual environment at $VENV"; fi
    say "Creating virtual environment in $VENV"
    run "$BASE_PY" -m venv "$VENV" || die "could not create a virtual environment (on Debian/Ubuntu: apt install python3-venv)"
  fi
  PY="$VENV/bin/python"
  BIN="$VENV/bin"
else
  PY="$BASE_PY"
  BIN="$(dirname "$BASE_PY")"
fi

if [ "$UNINSTALL" = 1 ]; then
  say "Removing ovnql"
  run "$PY" -m pip uninstall -y ovnql
  exit 0
fi

# ---- install ----------------------------------------------------------------
TARGET="$HERE"
if [ ${#EXTRAS[@]} -gt 0 ]; then
  TARGET="$HERE[$(IFS=,; echo "${EXTRAS[*]}")]"
fi

if [ "$USE_VENV" = 1 ] && [ ${#EXTRAS[@]} -gt 0 ]; then  # only upgrade pip when fetching external packages
  say "Upgrading pip"
  run "$PY" -m pip install --quiet --upgrade pip
fi

say "Installing ovnql${EXTRAS[*]:+ with extras: ${EXTRAS[*]}}"
if [ ${#EXTRAS[@]} -eq 0 ]; then
  # Zero-dependency pure-Python install (works offline too)
  if [ "$EDITABLE" = 1 ]; then
    run "$PY" -m pip install --no-deps --no-build-isolation -e "$TARGET" || run "$PY" -m pip install --no-deps -e "$TARGET"
  else
    run "$PY" -m pip install --no-deps --no-build-isolation "$TARGET" || run "$PY" -m pip install --no-deps "$TARGET"
  fi
else
  if [ "$EDITABLE" = 1 ]; then
    run "$PY" -m pip install -e "$TARGET"
  else
    run "$PY" -m pip install "$TARGET"
  fi
fi

# ---- verify -----------------------------------------------------------------
if [ "$DRY" = 0 ]; then
  say "Verifying with the bundled demo snapshot"
  if "$BIN/ovnql" --demo show sw >/dev/null 2>&1 || "$PY" -m ovnql --demo show sw >/dev/null 2>&1; then
    echo "ovnql works."
  else
    die "installed, but 'ovnql --demo show sw' failed. Run it by hand to see the error."
  fi
fi

ACTIVATE=""
if [ "$USE_VENV" = 1 ]; then
  ACTIVATE="    source \"$VENV/bin/activate\""$'\n'
fi
cat <<EOF

Done.

  Run now:
${ACTIVATE}    ovnql --demo show sw                              # bundled demo, no OVN needed
    ovnql --nb tcp:HOST:6641 --sb tcp:HOST:6642       # live OVN
    ovnql --nb nb.dump --sb sb.dump                   # ovsdb-client dump files (OVN or OVN-IC)

  See README.md for all commands.
EOF
