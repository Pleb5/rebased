from pathlib import Path
import sys
import os
import tomllib
import tomli_w

VERSION = "0.2.0"
BASED_DIR = Path.home() / ".based"
CONFIG_PATH = BASED_DIR / "config.toml"
ALLOWED_FILE = Path.home() / ".based" / "allowed"
ALLOWED_FILE.parent.mkdir(exist_ok=True)
REPO_CARD_PATH = Path("based-repo.json")
BROADCASTS_DIR = Path("broadcasts")


# Default write relays
DEFAULT_WRITE_RELAYS = [
    "wss://relay.damus.io",  # Very popular, fast, high connectivity
    "wss://nos.lol",  # Reliable, broad coverage
    "wss://relay.nostr.bg",  # Top performer on nostr.watch rankings
    "wss://nostr.mom",  # Often in top lists, good global reach
    "wss://relay.snort.social",  # Solid, used by Snort client
    "wss://nostr.oxtr.dev",  # Consistent uptime
]


DEFAULT_BLOSSOM_ENDPOINTS = [
    "https://blossom.primal.net/media",  # Primary public, strips metadata
    # "https://blossom.primal.netupload",  # Fallback old path
    "https://blossom.nostr.build/upload",  # May be restricted
]

try:
    old_umask = os.umask(0)
    try:
        BASED_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    finally:
        os.umask(old_umask)

    BASED_DIR.chmod(0o700)

    actual_mode = BASED_DIR.stat().st_mode & 0o777
    if actual_mode != 0o700:
        print(
            f"rebased: CRITICAL — permissions of {BASED_DIR} are {oct(actual_mode)}\n"
            "Expected: 0o700 (drwx------)\n"
            "This is a security risk — refusing to continue.\n"
            "Fix manually:   chmod 700 ~/.based",
            file=sys.stderr,
        )
        sys.exit(1)

except Exception as e:
    print(f"rebased: Failed to prepare {BASED_DIR}: {e}", file=sys.stderr)
    sys.exit(1)

# Create default config.toml if missing
if not CONFIG_PATH.exists():
    default_config = {
        "relays": {
            "write": DEFAULT_WRITE_RELAYS.copy(),
        },
        "blossom": {
            "endpoints": DEFAULT_BLOSSOM_ENDPOINTS.copy(),
        },
    }
    try:
        CONFIG_PATH.write_text(tomli_w.dumps(default_config))
        CONFIG_PATH.chmod(0o600)
    except Exception as e:
        print(
            f"rebased: Failed to write default config to {CONFIG_PATH}: {e}",
            file=sys.stderr,
        )
        sys.exit(1)

# Load config — if broken, print error and exit
try:
    with open(CONFIG_PATH, "rb") as f:
        CONFIG = tomllib.load(f)
except tomllib.TOMLDecodeError as e:
    print(f"rebased: Invalid TOML in {CONFIG_PATH}: {e}", file=sys.stderr)
    sys.exit(1)
except Exception as e:
    print(f"rebased: Failed to read config from {CONFIG_PATH}: {e}", file=sys.stderr)
    sys.exit(1)

CARD = {
    "name": "",
    "description": "This is a BASED project",
    "clone": [],
    "web": [],
    "relays": CONFIG["relays"]["write"],
    "maintainers": [],
    "hashtags": [],
}
