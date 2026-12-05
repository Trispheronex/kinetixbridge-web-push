#!/usr/bin/env sh
# KinetixBridge POSIX Reproducible Verification Script (v1.3.3)
# Usage: curl -fsSL https://kinetixbridge.com/verify.sh | sh
set -eu
ORIGIN="${KINETIX_ORIGIN:-https://kinetixbridge.com}"
echo "[AUDIT] Running KinetixBridge Open Verification Suite against $ORIGIN ..."
curl -fsSL "$ORIGIN/verify.py" | python3 - --origin "$ORIGIN"
