#!/bin/bash
# Rebased Installer Bootstrap
# Download/review this short script, then run it.
# It fetches install-latest.sh from two independent sources, compares them byte-for-byte,
# and (if they match) executes it. Full signature/hash verification happens there.
# The idea is that this script is convenient and  maximally readable for audit, while
# install-latest.sh comparison provides at least a modicum of security.
# Manual install still highly recommended: https://zsubmesh.net/downloads

set -euo pipefail

SCRIPT_URL1="https://zsubmesh.net/downloads/rebased/install-latest.sh"
SCRIPT_URL2="https://codeberg.org/zsub/rebased/raw/branch/zigify/install-latest.sh"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}🔐 Rebased Installer Bootstrap${NC}"
echo ""
echo "   This short script checks install-latest.sh from two sources."
echo "   If they match, it runs install-latest.sh (which verifies the build securely)."
echo ""
echo "   Press Ctrl-C to abort/review, or Enter to continue..."
read -r

# Temporary directory
TMPDIR=$(mktemp -d)
cd "$TMPDIR"
trap 'cd /; rm -rf "$TMPDIR"' EXIT

echo ""
echo "📥 Downloading install-latest.sh from two sources..."
curl -fsSL "$SCRIPT_URL1" -o install-latest-1.sh || {
    echo -e "${RED}❌ Primary download failed${NC}";
    exit 1;
}
curl -fsSL "$SCRIPT_URL2" -o install-latest-2.sh || {
    echo -e "${RED}❌ Secondary download failed${NC}";
    exit 1;
}

echo "🔍 Comparing both versions..."
if ! diff -q install-latest-1.sh install-latest-2.sh >/dev/null; then
    echo -e "${RED}❌ ERROR: Scripts from the two sources do not match!${NC}"
    echo "   Possible compromise of one source. Aborting."
    exit 1
fi

echo -e "${GREEN}✓ Sources match — proceeding safely${NC}"

mv install-latest-1.sh install-latest.sh
rm install-latest-2.sh

echo ""
echo "▶️ Executing install-latest.sh (full verification inside)..."
echo ""

bash install-latest.sh "$@"
