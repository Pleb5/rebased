# rebased — unify dev cryptography with your npub

**Make Building (Nostr) Based Again**

`git based` subcommand makes git, ssh and minisign Nostr-native and npub-based.

Unify your workflow — all driven by your Nostr identity(ies).

**Npub-based cryptographic unity**:

- Generate npub/nsec pairs (e.g. project keys) + claim your presence on Nostr
- Sign git commits and tags with your active npub
- SSH auth (clone, push, pull, ssh) via a drop-in ssh-agent replacement
- Minisign-compatible build signing, verification back to your npub
- Full dev life-cycle cryptography powered by your nsec

**Secure agent isolates your keys**:

- Key access requires an nsec encryption PIN — PIN cached in agent
- More sensitive ops re-prompt (get nsec or delete key)
- Keys stored encrypted on disk in `~/.based`; easy switching
- All sensitive key material and operations isolated in the agent process
- Agent can be run split on Qubes, for further isolation
- Secrets decrypted only into mlock()’ed memory and zeroed immediately after use
- Sensitive user io (pin/nsec) are direct to user tty from your agent
- Secure, carefully crafted Zig 0.14 with zero deps, std lib only
- Tiny 1.8M binary means small attack surface

**Based Release**

- Linear release support—NO MERGE—will refuse if branch not ff on master.

**Nostr Broadcasts**

- Profile (kind 0)
- Repo card (kind 30617) — from `based-repo.json` 
- Release (kind 30618) — from signed git tags
- Announcement / alert / RFC (kind 1)

**Source**: https://codeberg.org/zsub/rebased

**Downloads**: https://zsubmesh.net/downloads

Convenient `install.sh` available, easy manual install recommended

``` bash
# Setup, Env Toggle turns rebased on and off
eval "$(git based config-shell)" # Set up shell env, can go in your .bashrc
bebased                          # Start agent and wrap commands
gowoke                           # Have your normie env back

# Key management
git based gen <name> <email>     # Generate new keypair
git based add <name> <email>     # Securely import existing nsec
git based del <name>             # Delete a key
git based switch                 # List keys
git based switch <name>          # Switch to an existing key
git based whoami [--with-nsec]   # All fields, useful for backup
git based keyname                # Print active keyname
git based email                  # Print active email
git based sshpub                 # Print active ssh pubkey
git based npub                   # Print active npub
git based nsec                   # Print active nsec (agent -> tty)
git based npub | qrencode -t ANSI256 -o -
git based nsec | qrencode -t ANSI256 -o -
                                 # CAUTION: Exposes key to receiving device
                                 # What other cameras can see your screen?
git based nip05                  # Generate a NIP05 with instructions. ✅
git based profile \
  [--username "user"] \          # Defaults to name 
  [--display-name "Name"] \
  [--about "Bio text\nwith newlines"] \
  [--picture https://...] \
  [--banner https://...] \
  [--nip05 you@domain.com] \     # ✅
  [--lud16 you@getalby.com] \    # ⚡
  [--website https://yoursite.com]
                                 # Publish rich kind 0 metadata (replaceable)

# Project setup
git based init [--clones] [--all-remotes] [--git]
                                 # Create based-repo.json (optionally populate clone URLs)
								 # --git inits repo with master, not main
# Edit based-repo.json: name, description, web links, hashtags, maintainers, etc.
git based publish                # Publish/update repo card on Nostr (kind 30617, replaceable)

# Daily use
git commit -m "fix bug"          # Automatically signed with active key
git tag -s v2.1.0 -m "Release"   # Automatically signed with active key

git based release <base> <branch> <version> [-m "notes"] [--skip-sig-check]
                                 # Linear-only release: signs tag, broadcasts kind 30618
ssh/git/scp/rsync/...            # Authenticates through the agent

# Build signing and verification
git based minisign-pubkey > minisign.pub
                                 # Get your pub key to publish
git based minisign-sign <build> -t "project v0.1.0" 
                                 # Generates .minisign sig with embedded npub sig
git based minisign-verify <build> <pubkey>
                                 # Verifies minisign and Schnorr from npub

# Repository communication (all kind 1, linked to repo via "a" tag)
git based announce "Your message here" \
  [-t tag1] [-t tag2] \          # Add hashtags
  [-m npub1...] [-m npub2...] \  # Mention users
  [-r event_id] \                # Reply/thread
  [--alt "short summary"]        # Accessibility / client preview

git based alert "URGENT: Security fix needed" \
  [-t critical] [-m npub1...]    # Urgent alert (auto-adds t:alert)

git based rfc "Title of Proposal" ["Optional body text"]
                                 # RFC/proposal (auto-adds t:rfc)
git based broadcast <broadcasts/event.json>
                                 # Re-broadcast any previously saved event

# Utilities
git based gittr                  # Open the active npub on gittr.space
git based blossom                # Send artifacts to blossom
```

Relays and other settings can be set in ~/.based/config.toml

Add collaborators to ~/.based/allowed for commit/tag sig checks

**Security**: Secure secrets in pure Zig, encrypted-at-rest, zero-copy.

``` zig
// Security protections by platform:
//
// Linux (full protection):
//   - mlock: Prevents swapping secrets to disk
//   - MADV_DONTDUMP: Excludes secrets from core dumps
//   - MADV_WIPEONFORK: Zeros secrets in child processes after fork()
//   - Explicit zeroing on deinit
//   - ChaCha20-Poly1305 encryption at rest
//
// macOS (strong protection with limitations):
//   - mlock: Prevents swapping secrets to disk
//   - setrlimit(RLIMIT_CORE, 0): Disables core dumps entirely for the process
//   - MADV_ZERO_WIRED_PAGES: Zeros wired pages on deallocation
//   - Explicit zeroing on deinit
//   - ChaCha20-Poly1305 encryption at rest
//   - NOTE: Secrets will cross fork() boundaries (no MADV_WIPEONFORK equivalent)
//
// Other platforms (minimal protection):
//   - Explicit zeroing on deinit
//   - ChaCha20-Poly1305 encryption at rest
//   - WARNING: No mlock, secrets can be swapped to disk
//   - WARNING: Secrets may appear in core dumps
```

**Blast Radius & Attack Surface**

Giving your npubs the power of git signing, SSH auth, build verification and Nostr 
identity is very useful — but it dramatically increases the impact ("blast radius") 
of any compromise.

If a single nsec is exposed across many apps, copied to multiple devices, or used 
heavily in hot environments, a leak could compromise:

- Your entire git history & tags (signed commits/tags)
- SSH access to all repos/servers
- Build artifact trust
- Your primary Nostr presence

The forthcoming **cold root identity model** (CRIM) (currently being 
prototyped/explored in the community) allows keeping a true root nsec in 
cold/offline storage while deriving or authorizing short-lived "epoch" or delegated 
keys for daily use. 

We plan to add CRIM compatibility as soon as support for it matures.

Until then: Rebased makes switching npubs while you work easy, so use 
dedicated/project-specific npubs where possible, minimize nsec handling, and treat 
this tool as **high-trust environment only**. 

**Status + WARNING**: 

Currently a one-shot weekend project and needs audit. At your own risk.

That means **backup you nsecs** before you make them important, because this
is still experimental software. You've been warned.

Things should harden up pretty fast, because we are dogfooding this for our
own work, but that will take a little time.

**Goal**: Lower friction, higher security, unified Nostr dev at key layer.

**Future**: *

- Support for @GHOST's "cold root identity model" (straightforward
- Frostr-style multi-sig coordination over Nostr for release + build signing?
- WoT supply chain verification for minisign verify?
- More Gittr integration (make all the gittr feature come to life)
- Bake Gittr features (zap splits, workflow) back into the repo card maybe (NIP?)
- Harvest and compile comments/reposts/etc. feedback from broadcasts
- Integrate ngit/git-remote-nostr for PR/Issue and nostr/blossom `nostr://` resolver
  (Or hashtree resolver, which I just noticed.)
- Build automation signals
- Audits? (WoT grounded? Multi-sig? NIP?) 
- Beacons and canaries (not sure what I mean by beacons)
- Yubi support (probably just integrate zsub as backend by then)

 * PRs welcome, especially around baking gittr client features into the card.

MIT License — https://codeberg.org/zsub/rebased

Thanks to Vitalii Hordii (vitalnodo) for his helpful Zig BIP340 example.
