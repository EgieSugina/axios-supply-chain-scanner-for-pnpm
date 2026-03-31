#!/bin/bash
# ============================================================================
# Axios Supply Chain Attack — Detection Script (macOS/Linux) — pnpm edition
# Multi-project scanner: runs checks across all subdirectories
# ============================================================================
# Checks if your system was affected by the axios@1.14.1 / axios@0.30.4
# supply chain attack that dropped a cross-platform RAT via plain-crypto-js.
#
# Usage:
#   ./check-pnpm.sh               # scan all subdirs in current directory
#   ./check-pnpm.sh /path/to/dir  # scan all subdirs in given directory
#
# Source: StepSecurity, Socket.dev, GitHub Issue #10604
# ============================================================================

ROOT_DIR="${1:-.}"
GLOBAL_FOUND=0
PNPM_STORE=$(pnpm store path 2>/dev/null)

# Collect all subdirectories that look like Node projects
PROJECTS=()
while IFS= read -r dir; do
  if [ -f "$dir/package.json" ]; then
    PROJECTS+=("$dir")
  fi
done < <(find "$ROOT_DIR" -mindepth 1 -maxdepth 1 -type d | sort)

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║     Axios Supply Chain Attack — Multi-Project Detection      ║"
echo "║                      (pnpm edition)                         ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""
echo "  Scan root : $ROOT_DIR"
echo "  pnpm store: ${PNPM_STORE:-not found}"
echo "  Projects  : ${#PROJECTS[@]} found"
echo ""
echo "  ── Versi terdeteksi di perangkat ──"
echo "    OS        : $(uname -s) $(uname -r) ($(uname -m))"
if command -v node &> /dev/null; then
  echo "    Node.js   : $(node --version)"
else
  echo "    Node.js   : (tidak terpasang / tidak di PATH)"
fi
if command -v pnpm &> /dev/null; then
  echo "    pnpm      : $(pnpm --version)"
else
  echo "    pnpm      : (tidak terpasang / tidak di PATH)"
fi
echo ""

if [ ${#PROJECTS[@]} -eq 0 ]; then
  echo "  No Node.js projects (package.json) found in $ROOT_DIR"
  exit 0
fi

# ── Global checks (run once, not per project) ────────────────────────────────

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  GLOBAL CHECKS"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Global: pnpm store scan
echo ""
echo "[G1] Checking pnpm global store for malicious package..."
if [ -n "$PNPM_STORE" ]; then
  STORE_HIT=$(find "$PNPM_STORE" -name "plain-crypto-js" -maxdepth 5 2>/dev/null | head -3)
  if [ -n "$STORE_HIT" ]; then
    echo "  !! AFFECTED: plain-crypto-js found in pnpm store"
    echo "  $STORE_HIT"
    GLOBAL_FOUND=1
  else
    echo "  OK: plain-crypto-js not in pnpm store"
  fi
else
  echo "  SKIP: pnpm store path not found"
fi

# Global: RAT artifacts
echo ""
echo "[G2] Checking for RAT artifacts on disk..."
if [ "$(uname)" = "Darwin" ] && [ -f "/Library/Caches/com.apple.act.mond" ]; then
  echo "  !! CRITICAL: macOS RAT found at /Library/Caches/com.apple.act.mond"
  ls -la "/Library/Caches/com.apple.act.mond"
  GLOBAL_FOUND=1
elif [ -f "/tmp/ld.py" ]; then
  echo "  !! CRITICAL: Linux RAT found at /tmp/ld.py"
  ls -la "/tmp/ld.py"
  GLOBAL_FOUND=1
else
  echo "  OK: No RAT artifacts found"
fi

# Global: C2 network connections
echo ""
echo "[G3] Checking for C2 network connections..."
C2_CHECK=$(netstat -an 2>/dev/null | grep "142.11.206.73" || ss -tn 2>/dev/null | grep "142.11.206.73")
if [ -n "$C2_CHECK" ]; then
  echo "  !! CRITICAL: Active connection to C2 server (142.11.206.73)"
  echo "  $C2_CHECK"
  GLOBAL_FOUND=1
else
  echo "  OK: No active C2 connections"
fi
DNS_CHECK=$(grep -r "sfrclak.com" /var/log/ 2>/dev/null | head -3)
if [ -n "$DNS_CHECK" ]; then
  echo "  !! WARNING: DNS queries to sfrclak.com found in logs"
  GLOBAL_FOUND=1
fi

# ── Per-project checks ───────────────────────────────────────────────────────

PROJECT_RESULTS=()

for PROJECT_DIR in "${PROJECTS[@]}"; do
  PROJECT_NAME=$(basename "$PROJECT_DIR")
  PROJECT_FOUND=0

  echo ""
  echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  echo "  PROJECT: $PROJECT_NAME"
  echo "  PATH   : $PROJECT_DIR"
  echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

  # Check 1: installed axios version
  echo ""
  echo "  [1/4] Checking installed axios version..."
  if command -v pnpm &> /dev/null; then
    # Versi yang terpasang (direct deps dulu, lalu tree dangkal bila perlu)
    AXIOS_DETECTED=$(pnpm list axios --dir "$PROJECT_DIR" --depth 0 2>/dev/null | grep -oE 'axios@[0-9][^[:space:]|)]*' | head -1 | sed 's/^axios@//')
    if [ -z "$AXIOS_DETECTED" ]; then
      AXIOS_DETECTED=$(pnpm list axios --dir "$PROJECT_DIR" --depth 3 2>/dev/null | grep -oE 'axios@[0-9][^[:space:]|)]*' | head -1 | sed 's/^axios@//')
    fi
    if [ -n "$AXIOS_DETECTED" ]; then
      echo "    Terdeteksi  : axios@${AXIOS_DETECTED}"
    else
      echo "    Terdeteksi  : axios tidak terdaftar (belum install / bukan dependency langsung terlihat)"
    fi
    AXIOS_VER=$(pnpm list axios --dir "$PROJECT_DIR" 2>/dev/null | grep -oE "1\.14\.1|0\.30\.4")
    if [ -n "$AXIOS_VER" ]; then
      echo "    !! AFFECTED: axios@${AXIOS_VER} found"
      PROJECT_FOUND=1
    else
      echo "    OK: No compromised axios version installed"
    fi
  else
    echo "    SKIP: pnpm not found"
  fi

  # Check 2: lockfile
  echo ""
  echo "  [2/4] Checking lockfile for compromised versions..."
  LOCKFILE=""
  if   [ -f "$PROJECT_DIR/pnpm-lock.yaml" ];   then LOCKFILE="$PROJECT_DIR/pnpm-lock.yaml"
  elif [ -f "$PROJECT_DIR/package-lock.json" ]; then LOCKFILE="$PROJECT_DIR/package-lock.json"
  elif [ -f "$PROJECT_DIR/yarn.lock" ];          then LOCKFILE="$PROJECT_DIR/yarn.lock"
  fi

  if [ -n "$LOCKFILE" ]; then
    LOCK_HIT=$(grep -E "1\.14\.1|0\.30\.4" "$LOCKFILE" | head -3)
    if [ -n "$LOCK_HIT" ]; then
      echo "    !! AFFECTED: Compromised version in $(basename "$LOCKFILE")"
      echo "    $LOCK_HIT"
      PROJECT_FOUND=1
    else
      echo "    OK: $(basename "$LOCKFILE") is clean"
    fi
  else
    echo "    SKIP: No lockfile found"
  fi

  # Check 3: git history
  echo ""
  echo "  [3/4] Checking git history for plain-crypto-js..."
  if [ -d "$PROJECT_DIR/.git" ]; then
    GIT_HIT=$(git -C "$PROJECT_DIR" log -p -- pnpm-lock.yaml package-lock.json yarn.lock 2>/dev/null \
              | grep -E "plain-crypto-js" | head -3)
    if [ -n "$GIT_HIT" ]; then
      echo "    !! WARNING: plain-crypto-js appeared in lockfile history"
      echo "    $GIT_HIT"
      PROJECT_FOUND=1
    else
      echo "    OK: No trace in git history"
    fi
  else
    echo "    SKIP: Not a git repository"
  fi

  # Check 4: node_modules/plain-crypto-js
  echo ""
  echo "  [4/4] Checking node_modules for malicious package..."
  if [ -d "$PROJECT_DIR/node_modules/plain-crypto-js" ]; then
    echo "    !! AFFECTED: node_modules/plain-crypto-js/ EXISTS"
    PROJECT_FOUND=1
  else
    echo "    OK: plain-crypto-js not in node_modules"
  fi

  # Per-project result
  echo ""
  if [ $PROJECT_FOUND -eq 1 ]; then
    echo "  >> RESULT: !! POTENTIAL COMPROMISE"
    PROJECT_RESULTS+=("COMPROMISED : $PROJECT_NAME")
    GLOBAL_FOUND=1
  else
    echo "  >> RESULT: OK CLEAN"
    PROJECT_RESULTS+=("CLEAN       : $PROJECT_NAME")
  fi
done

# ── Final summary ─────────────────────────────────────────────────────────────

echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║                      SCAN SUMMARY                           ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""
for RESULT in "${PROJECT_RESULTS[@]}"; do
  echo "  $RESULT"
done
echo ""

if [ $GLOBAL_FOUND -eq 1 ]; then
  echo "  !! POTENTIAL COMPROMISE DETECTED"
  echo ""
  echo "  Immediate actions:"
  echo "  1. Pin axios to 1.14.0 or 0.30.3"
  echo "  2. For each affected project:"
  echo "       rm -rf node_modules && pnpm install --frozen-lockfile"
  echo "  3. Clean global pnpm store:"
  echo "       pnpm store prune"
  echo "  4. Rotate ALL credentials (npm tokens, AWS, SSH, API keys)"
  echo "  5. Block sfrclak.com and 142.11.206.73 at firewall"
  echo "  6. If RAT artifacts found: FULL SYSTEM REBUILD"
  echo ""
  echo "  Ref: https://github.com/axios/axios/issues/10604"
else
  echo "  ALL CLEAR -- No indicators of compromise found"
  echo ""
  echo "  Preventive steps:"
  echo "  - Pin axios: pnpm add axios@1.14.0 --save-exact"
  echo "  - Use --frozen-lockfile in CI/CD"
  echo "  - Set ignore-scripts=true in .npmrc"
fi
echo ""
echo "══════════════════════════════════════════════════════════════"
