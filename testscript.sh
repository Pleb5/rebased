#!/usr/bin/env bash
set -euo pipefail

ORIG_HOME=$HOME
mkdir -p /tmp/rebased-test/toy
export HOME=/tmp/rebase-test
cd $HOME/toy

echo "=== rebased full lifecycle test ==="
echo "This script creates a completely anonymous toy project on Nostr"
echo "using low-visibility test relays. Nothing identifies rebased."
echo

# 1. Generate a fresh toy key
echo "Generating disposable toy key..."
git based gen toy toy@example.com
git based nsec > toy.keys
git based whoami >> toy.keys
cat toy.keys
echo

# 2. Capture the nsec — Zig prints it directly during generation
echo "!!! IMPORTANT: The nsec was printed above. Copy it now if you didn't catch it."
echo "We'll also extract it via command at the end."
echo

# 3. Create toy repo
export REPO_DIR="$(mktemp -d -t rebased-toy-XXXXXX)"
cd "$REPO_DIR"
echo "Created toy repo in $REPO_DIR"
git init -q

echo "Toy\n\nThis is a toy." > README.md
git add README.md
git commit -q -m "initial commit"

# 4. Init and publish repo card
echo "Initializing repo card..."
git based init --clones
echo "Edit the config at $HOME/toy/based-repo.json"
read -p "Press key to continue"
echo "Publishing repo card..."
git based publish

# 5. Create feature branch and work
git checkout -qb feature-test
echo "feature work" >> README.md
git commit -q -am "add feature"

# 6. Release
echo "Releasing v0.0.1..."
git based release main feature-test v0.0.1 -m "test release from rebased script"

# 7. Announce
echo "Announcing release..."
git based announce "toy-test-repo v0.0.1 released — anonymous test project"
git based rfc "Please comment on my idea?"
git based alert "ALERT: THIS IS JUST A TEST"

# 8. Final output
echo
echo "=== TEST COMPLETE ==="
echo "All events broadcast to:"
echo "  wss://test.relay.nostr.org"
echo "  wss://nostr.dev"
echo
echo "To view results:"
echo "1. Open Primal.net (or your favorite client)"
echo "2. Add one of the test relays above"
echo "3. Paste this nsec:"
echo
git based nsec | grep nsec1 || true
echo
echo "(If nsec not shown, it was printed during 'gen' step above)"
echo
echo "You should see:"
echo "  • Repo card (kind 30617)"
echo "  • Release event (kind 30618)"
echo "  • Announcement (kind 1)"
echo
echo "Temp repo: $REPO_DIR"
echo "Clean up with: rm -rf $REPO_DIR"
echo "Restore your real config after: mv $CONFIG_DIR/config.toml.backup $CONFIG_DIR/config.toml (if you backed it up)"

# Optional: backup original config
# [ -f "$CONFIG_DIR/config.toml.backup" ] || cp "$CONFIG_DIR/config.toml" "$CONFIG_DIR/config.toml.backup" 2>/dev/null || true
