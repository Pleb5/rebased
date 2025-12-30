import base64
import json
import os
import shutil
import subprocess
import sys
from typing import Optional, List
from pathlib import Path

import click

from rebased.based import BASED, Based, BasedError
from rebased.config import (
    VERSION,
    CONFIG,
    BASED_DIR,
    ALLOWED_FILE,
    CARD,
    REPO_CARD_PATH,
)
from rebased import nostr

if "git-based" in sys.argv[0]:
    sys.argv[0] = "git based"  # make the help banner pretty


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=VERSION, prog_name="git based")
def main():
    """git based — linear-history Nostr-native git"""
    pass


def key_exists(name):
    key_path = BASED_DIR / f"{name}.dat"
    return key_path.exists()


def unlink_key(name):
    key_path = BASED_DIR / f"{name}.dat"
    key_path.unlink(missing_ok=True)


def get_active(soft=False) -> Optional[str]:
    if active := os.environ.get("BASED_ACTIVE"):
        return active
    elif soft:
        return None
    click.echo("No active key found. NOT BASED!")
    click.echo("\nGet started:")
    click.echo("  git based gen default    # generate a new keypair")
    sys.exit(1)


def signer():
    """Custom SSH signer for git — handle -f input and optional -O output."""
    if len(sys.argv) > 7 and Path(sys.argv[-1]).exists():
        payload_path = Path(sys.argv[-1])
        output_path = Path(sys.argv[-1] + ".sig")
        if not payload_path or not payload_path.exists():
            print("rebased: No valid payload file specified (-f)", file=sys.stderr)
            sys.exit(1)

        name = get_active()
        key_path = BASED_DIR / f"{name}.dat"

        if not key_exists(name):
            print(f"rebased: Active key '{name}' missing.", file=sys.stderr)
            sys.exit(1)

        try:
            payload = payload_path.read_bytes()
            print("Enter PIN: ", end="", flush=True)  # Because Git eats stderr
            with BASED(name) as ks:
                signature = ks.ssh_sign(payload, namespace="git")
            print()
            # If Git specified an output file, write there; else stdout
            if output_path:
                output_path.write_bytes(signature)
            else:
                sys.stdout.buffer.write(signature)
                sys.stdout.buffer.flush()

            sys.exit(0)

        except BasedError as e:
            print(f"rebased: Signing failed — wrong PIN? ({e})", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            print(f"rebased: Unexpected error: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        # Verification or other call — fall back to ssh-keygen
        ssh_keygen = subprocess.run(["ssh-keygen"] + sys.argv[1:], capture_output=True)
        if ssh_keygen.stdout:
            sys.stdout.buffer.write(ssh_keygen.stdout)
        if ssh_keygen.stderr:
            sys.stderr.buffer.write(ssh_keygen.stderr)
        sys.exit(ssh_keygen.returncode)


BASH_PROFILE_SHELL_COMMAND = """
# ----------- BEGIN BASED CONFIG -----------
gowoke() {
    if [ -n "$SSH_AUTH_SOCK_ORIG" ] && [ -S "$SSH_AUTH_SOCK_ORIG" ]; then
        export SSH_AUTH_SOCK="$SSH_AUTH_SOCK_ORIG"
    fi
    unset SSH_AUTH_SOCK_ORIG
    unset -f git ssh scp sftp rsync 2>/dev/null
    unset BASED_ACTIVE BASED_SHELL_SETUP
}
update_based_agent() {
    # Only call if BASED_ACTIVE is set and non-empty
    [[ -n "$BASED_ACTIVE" ]] \
        && based-agent tty-update "$(tty)" "$BASED_ACTIVE" 2>/dev/null
}
bebased() {
    git() {
        local cmd="${1:-}"  # safer default
        if [[ "$cmd" == "based" ]]; then
            command git-based "${@:2}"
            local status=$?
            if [[ $status -eq 0 && ( "${2:-}" == "gen" \
                     || "${2:-}" == "add" \
                     || "${2:-}" == "switch" ) ]]; then
                if [[ -n $3 ]]; then
                  export BASED_ACTIVE="$3"
                  echo "Active key set to: $BASED_ACTIVE"
                fi
            fi
            update_based_agent
            return $status
        else
            update_based_agent
            command git "$@"
            return $?
        fi
    }
    for cmd in ssh scp sftp rsync; do
        eval "$cmd() { update_based_agent; command $cmd \"\$@\"; }"
    done
    : "${SSH_AUTH_SOCK_ORIG:=$SSH_AUTH_SOCK}"
    eval "$(based-agent)"  # Initial env setup from agent
    export BASED_SHELL_SETUP="TRUE"
}
# ------------ END BASED CONFIG ------------
"""


@main.command()
def config_shell():
    """Output shell config."""
    click.echo(BASH_PROFILE_SHELL_COMMAND.strip())


def check_shell_setup():
    """Check if the git-based wrapper is installed and guide the user if not."""
    if os.environ.get("BASED_SHELL_SETUP") == "TRUE":
        return  # Already set up in this shell — silent

    click.echo("For seamless key switching (recommended):")
    click.echo("Add this to your ~/.bashrc, ~/.zshrc, or shell rc file:")
    click.echo("\n  eval $(git based config-shell)\n")
    click.echo("This wrapper automatically sets BASED_ACTIVE on switch/gen/add.")


def ensure_allowed_file(name, ssh_pubkey):
    """Ensure that the entry is in the ~/.based/allowed."""
    existing_lines = []
    if ALLOWED_FILE.exists():
        existing_lines = ALLOWED_FILE.read_text().splitlines()

    desired_line = f'{name} namespaces="git" {ssh_pubkey}'

    if desired_line not in existing_lines:
        with ALLOWED_FILE.open("a") as f:
            f.write(desired_line + "\n")
            ALLOWED_FILE.chmod(0o600)
        click.echo(f"Added key to allowed signers: {ALLOWED_FILE}")


def configure_git(name, email, ssh_pubkey):
    """Configure git for the current active."""
    if not inside_repo(soft=True):
        click.echo("Not configuring git. Not in repo.")
        return
    signer_path = shutil.which("based-signer")
    if not signer_path:
        click.echo(
            "Warning: 'based-signer' not found in PATH. Git not configured.",
        )
    else:
        git_settings = [
            ["user.name", name],
            ["user.email", email],
            ["gpg.format", "ssh"],
            ["gpg.ssh.program", signer_path],
            ["user.signingKey", ssh_pubkey],
            ["commit.gpgsign", "true"],
            ["tag.gpgsign", "true"],
            ["gpg.ssh.allowedSignersFile", "~/.based/allowed"],
        ]
        try:
            for k, v in git_settings:
                subprocess.run(["git", "config", k, v], check=True)
            click.echo("Git configured for signing.")
        except subprocess.CalledProcessError as e:
            click.echo(f"Warning: Failed to configure git: {e}")


def _activate_key(name: str):
    """Set the given key name as active and fully configure git signing."""
    check_shell_setup()

    if not key_exists(name):
        click.echo(f"Error: Key '{name}' not found")
        raise click.Abort()

    # Load the key to get the public key string
    with BASED(name) as ks:
        npub = ks.npub()
        email = ks.get_email()
        ssh_pubkey = ks.get_ssh_pubkey()
        ssh_type = ssh_pubkey.split()[0]
        ssh_b64 = ssh_pubkey.split()[1]
        # Errors handled at top level

    ensure_allowed_file(name, ssh_pubkey)
    configure_git(name, email, ssh_pubkey)

    os.environ["BASED_ACTIVE"] = name
    click.echo(f"name: {name}")
    click.echo(f"email: {email}")
    click.echo(f"npub: {npub}")
    click.echo(f"SSH:  {ssh_pubkey}")


@main.command()
@click.argument("name")
@click.argument("email")
def gen(name: str, email: str):
    """Generate a new keypair and set it as active.

    You will be prompted twice for your PIN:
    - First: to create and encrypt the key
    - Second: to immediately verify it was entered correctly

    If the second entry doesn't match, the key file is deleted.
    """
    if key_exists(name):
        click.echo(f"Error: Key named '{name}' already exists.")
        raise click.Abort()

    click.echo(f"Generating new keypair: {name}")
    click.echo("You will be prompted for a PIN to protect this key.")

    # Phase 1: Create the key — Zig prompts for PIN once
    try:
        with BASED(name) as ks:
            ks.generate()
            ks.set_email(email)
            ks.write()
    except BasedError as e:
        click.echo(f"\nKey generation failed: {e}")
        unlink_key()
        raise click.Abort()

    click.echo("Verify PIN...")

    # Phase 2: Re-open to force second PIN entry and verify
    try:
        _activate_key(name)
    except BasedError:
        click.echo("\nPIN verification failed — the two entries did not match.")
        click.echo("Key file has been deleted for security.")
        unlink_key(name)
        raise click.Abort()
    # Success — activate key and configure signing

    click.echo("\nKey generated and encrypted successfully!")
    click.echo("\nNext steps:")
    click.echo("   git based whoami          # confirm your active npub")
    click.echo("   git based init            # set up your project repo card")
    click.echo("   git based publish         # broadcast your repo to Nostr")


def get_my(field):
    name = get_active()
    if not key_exists(name):
        click.echo(f"Error: Active key '{name}' is missing (file not found).")
        click.echo("Run 'git based gen' or 'git based switch' to set one up.")
        raise click.Abort()

    if field == "name":
        click.echo(name)
        return

    try:
        with BASED(name) as ks:
            if field == "npub":
                value = ks.npub()
            elif field == "email":
                value = ks.get_email()
            elif field == "sshpub":
                value = ks.get_ssh_pubkey()
            else:
                click.echo(f"rebased: Unknown field: {field}", err=True)
                raise click.Abort()
            click.echo(value)
            return

    except BasedError as e:
        click.echo(f"rebased: Failed to open key '{name}': {e}", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
    except Exception as e:
        click.echo(f"rebased: Unexpected error loading key: {e}", err=True)

    raise click.Abort()


@main.command()
@click.option(
    "--with-nsec",
    is_flag=True,
    help="Include the nsec in the outpub (for backup)",
)
def whoami(with_nsec: Optional[bool] = False):
    """Output key info."""
    name = get_active()
    if not key_exists(name):
        click.echo(f"Error: Active key '{name}' is missing (file not found).")
        click.echo("Run 'git based gen' or 'git based switch' to set one up.")
        raise click.Abort()

    try:
        with BASED(name) as ks:
            click.echo("keyname: ", nl=False)
            get_my("name")
            click.echo("email: ", nl=False)
            get_my("email")
            click.echo("ssh pubkey: ", nl=False)
            get_my("sshpub")
            click.echo("npub: ", nl=False)
            get_my("npub")
            if with_nsec:
                click.echo("nsec: ", nl=False)
                ks.nsec()  # Zig outputs nsec
            return

    except BasedError as e:
        click.echo(f"rebased: Failed to open key '{name}': {e}", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
    except Exception as e:
        click.echo(f"rebased: Unexpected error loading key: {e}", err=True)


@main.command()
def keyname():
    """Output the active name."""
    return get_my("name")


@main.command()
def email():
    """Output the active email."""
    return get_my("email")


@main.command()
def sshpub():
    """Output the active ssh pubkey."""
    return get_my("sshpub")


@main.command()
def npub():
    """Output the active npub."""
    return get_my("npub")


@main.command()
def nsec():
    """Output the active nsec. (Not touched by Python.)"""
    name = get_active()
    if not key_exists(name):
        click.echo(f"Error: Active key '{name}' is missing (file not found).")
        click.echo("Run 'git based gen' or 'git based switch' to set one up.")
        return
    try:
        with BASED(name) as ks:
            ks.nsec()  # Zig outputs nsec
    except BasedError as e:
        click.echo(f"\nExport failed: {e}")
        raise click.Abort()


@main.command()
@click.argument("name")
@click.argument("email")
def add(name: str, email: str):
    """Add an existing nsec as a new encrypted key and switch to it.

    The nsec and encryption PIN will be prompted securely (no input visible,
    no shell history).
    """
    if key_exists(name):
        click.echo(f"Error: Key named '{name}' already exists.")
        click.echo("Choose a different name or use 'git based switch'.")
        raise click.Abort()

    click.echo(f"Importing new key: {name}")
    click.echo("You will be securely prompted for:")
    click.echo("   1. Your nsec")
    click.echo("   2. A new PIN (twice, for creation and verification)")

    # Phase 1: Create store and import nsec
    try:
        with BASED(name) as ks:
            ks.set_nsec()  # Zig prompts for nsec
            ks.set_email(email)
            ks.write()
    except BasedError as e:
        click.echo(f"\nImport failed: {e}")
        unlink_key(name)
        raise click.Abort()

    click.echo("\nKey imported and encrypted.")
    click.echo("Verifying your PIN (second entry)...")

    # Phase 2: Re-open to verify PIN matches
    try:
        _activate_key(name)
    except BasedError:
        click.echo("\nPIN verification failed — entries did not match.")
        click.echo("Key file deleted for security.")
        unlink_key(name)
        raise click.Abort()

    click.echo("\nNext steps:")
    click.echo("   git based whoami          # confirm active key")
    click.echo("   git based claim           # optional: publish kind 0 metadata")


@main.command()
@click.argument("name", required=False)
def switch(name: Optional[str] = None):
    """Switch to a different key, or list keys."""
    keys = [p.stem for p in BASED_DIR.glob("*.dat")]
    if not keys:
        click.echo("No keys found")
        raise click.Abort()

    if name:
        if name not in keys:
            click.echo(f"Error: Key '{name}' not found.")
            click.echo("Available keys: " + ", ".join(keys))
            raise click.Abort()
        chosen = name
    else:
        for k in keys:
            click.echo(k)
        sys.exit(0)
    try:
        _activate_key(chosen)
    except BasedError as e:
        click.echo(f"rebased: Failed to open key '{name}': {e}", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
        return
    except Exception as e:
        click.echo(f"rebased: Unexpected error loading key: {e}", err=True)
        return


def check_file_size(file_path: Path, max_mb: int, description: str):
    size_mb = file_path.stat().st_size / (1024 * 1024)
    if size_mb > max_mb:
        raise RuntimeError(
            f"{description} is too large ({size_mb:.1f} MB). "
            f"Max recommended: {max_mb} MB. "
            "Resize/compress and try again."
        )


@main.command()
@click.option("--username", help="Override the default name from active key")
@click.option("--display-name", help="Display name (can include emojis/spaces)")
@click.option("--about", default="", help="Short bio/about text (supports newlines)")
@click.option(
    "--picture",
    "-p",
    help="Profile picture file (Uploaded to nostr.build)",
)
@click.option(
    "--banner",
    "-b",
    help="Banner/header image file (uploaded to nostr.build)",
)
@click.option("--nip05", help="NIP-05 address (e.g. you@domain.com)")
@click.option("--lud16", help="Lightning address for zaps")
@click.option("--website", help="Personal website URL")
def profile(
    username: Optional[str],
    display_name: Optional[str],
    about: str,
    picture: Optional[str],
    banner: Optional[str],
    nip05: Optional[str],
    lud16: Optional[str],
    website: Optional[str],
):
    """Broadcast your profile."""
    name = get_active()
    username = username or name
    click.echo("Publishing profile...")
    try:
        with BASED(name) as _:
            result = nostr.profile(
                name=username,
                display_name=display_name,
                about=about,
                picture=picture,
                banner=banner,
                nip05=nip05,
                lud16=lud16,
                website=website,
            )
    except RuntimeError as e:
        click.echo(f"Profile update failed:\n{e}", err=True)
        raise click.Abort()

    click.echo("Profile broadcast complete!")
    check_result(result)


@main.command()
@click.option(
    "--domain", "-d", required=True, help="Your domain (e.g. example.com or zsub.dev)"
)
@click.option(
    "--username",
    "-u",
    default="",
    help="Optional subdomain/username (e.g. 'zsub' for zsub.example.com)",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(writable=True),
    help="Write _nostr.json to this directory",
)
@click.option(
    "--relays",
    "-r",
    multiple=True,
    help="Add extra relays to advertise (in addition to your config)",
)
def nip05(domain: str, username: str, output: Optional[str], relays: tuple[str, ...]):
    """Generate NIP-05 verification file and DNS instructions."""
    name = get_active()
    click.echo(f"Generating NIP-05 setup for key: {name}")
    try:
        with BASED(name) as ks:
            npub = ks.npub()
    except BasedError as e:
        click.echo("Failed to open key.", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
        raise click.Abort()

    npub = nostr.npub_to_hex(npub)

    # Build the identifier
    if username:
        identifier = f"{username}@{domain}"
        well_known_url = f"https://{domain}/.well-known/nostr.json"
    else:
        identifier = f"@{domain}"
        well_known_url = f"https://{domain}/.well-known/nostr.json"

    # Relays: start with config, add CLI overrides
    relay_list = list(CONFIG["relays"]["write"])
    if relays:
        relay_list.extend(relays)

    nostr_json = {
        "names": {username or name: npub},  # "_" is the default name if no username
        "relays": {npub: relay_list},
    }

    json_content = json.dumps(nostr_json, indent=2)

    click.echo("\n" + "=" * 60)
    click.echo("NIP-05 VERIFICATION SETUP")
    click.echo("=" * 60)
    click.echo(f"→ Your NIP-05 address: {identifier}")
    click.echo(f"→ Verification URL: {well_known_url}")
    click.echo("\n1. Create this file at the above URL:\n")
    click.echo(json_content)
    click.echo("\n")

    if output:
        output_path = Path(output)
        output_path.write_text(json_content + "\n")
        click.echo(f"✓ Wrote NIP05 to {output_path}")
    else:
        click.echo("   (Use --output /path/to/webroot to write the file automatically)")

    click.echo("\n2. Common hosting instructions:\n")
    click.echo("   • Cloudflare: Add a page rule or upload to Workers Sites")
    click.echo("   • Vercel/Netlify: Place _nostr.json in /public/.well-known/nostr/")
    click.echo("   • GitHub Pages: Commit to repo in /.well-known/nostr/nip05")
    click.echo(
        "   • Nginx/Apache: Serve from /.well-known/nostr/nip05 with application/json"
    )
    click.echo("\n3. Wait 5–60 minutes for propagation, then refresh in clients.")
    click.echo("   The ✅ checkmark should appear next to your name!\n")


def get_euc() -> Optional[str]:
    """Return the EUC hash from the first root commit listed by git."""
    try:
        output = subprocess.check_output(
            ["git", "rev-list", "--max-parents=0", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        lines = output.splitlines()
        if lines:
            return lines[0]  # First line = first root commit
        return None
    except subprocess.CalledProcessError:
        return None  # No commits or not a git repo


def repo_tags(with_address: bool = False) -> List[List[str]]:
    """Return base tags for repo-scoped events: "a" address + hashtags from based-repo.json."""
    if not REPO_CARD_PATH.exists():
        raise RuntimeError("No based-repo.json found — run 'git based init' first")

    card = json.loads(REPO_CARD_PATH.read_text())
    repo_id = card.get("name", Path.cwd().name).lower().replace(" ", "-").strip("-")

    tags = []
    if with_address:
        try:
            with BASED(get_active()) as ks:
                pubkey = nostr.npub_to_hex(ks.npub())
        except BasedError as e:
            raise RuntimeError(f"Failed to load key for repo address (wrong PIN?): {e}")

        tags.append(["a", f"30617:{pubkey}:{repo_id}"])
    for hashtag in card.get("hashtags", []):
        tags.append(["t", hashtag])

    return tags


def inside_repo(soft=False):
    try:
        subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            check=True,
            capture_output=True,
        )
        return True
    except subprocess.CalledProcessError:
        if soft:
            return False
        click.echo("Error: This command must be run inside a git repository.")
        raise click.Abort()


def card_exists():
    return REPO_CARD_PATH.exists()


@main.command()
@click.option("--name", help="Project name (defaults to directory name)")
@click.option("--description", help="Project description (prompted if not provided)")
@click.option("--origins", is_flag=True, help="Automatically add origin clone URLs")
@click.option("--all-remotes", is_flag=True, help="Add all remotes (use with caution)")
@click.option(
    "--git",
    is_flag=True,
    help="Initialize a git repo with 'master' branch if none exists",
)
def init(
    name: Optional[str] = None,
    description: Optional[str] = None,
    origins: bool = False,
    all_remotes: bool = False,
    git: bool = False,
):
    """Initialize a new based repo by creating based-repo.json."""
    name = get_active()
    with BASED(name) as ks:
        npub = ks.npub()
        email = ks.get_email()
        ssh_pubkey = ks.get_ssh_pubkey()

    if git and not inside_repo(soft=True):
        # Not a git repo — create one with master branch
        click.echo("No git repo found — initializing with 'master' branch")
        subprocess.run(["git", "init", "-b", "master"], check=True)
        # Create initial commit if completely empty
        try:
            subprocess.run(
                ["git", "status", "--porcelain"], check=True, capture_output=True
            )
            # If no files, add a placeholder commit
            if not subprocess.check_output(["git", "status", "--porcelain"]).strip():
                configure_git()
                Path(".gitignore").write_text("# Generated by rebased\n")
                subprocess.run(["git", "add", ".gitignore"], check=True)
                subprocess.run(["git", "commit", "-m", "Initial commit"], check=True)
        except Exception:
            pass

    inside_repo()
    configure_git(name, email, ssh_pubkey)
    if card_exists():
        click.echo(f"{REPO_CARD_PATH} already exists.")
        click.echo("Edit it manually or remove it and re-run 'git based init'.")
        raise click.Abort()

    card = json.loads(json.dumps(CARD))  # deep copy via serialization
    euc = get_euc()
    if euc:
        card["euc"] = euc

    # Set name
    card["name"] = name or Path.cwd().name
    # Set description — prompt if not provided
    if description is None:
        description = click.prompt(
            "Project description",
            default=card.get("description", "Edit this description"),
        )
    card["description"] = description

    # Update clone URLs from actual git remotes
    clone_urls = []
    if origins or all_remotes:
        try:
            remotes_output = subprocess.run(
                ["git", "remote"], capture_output=True, text=True, check=True
            )
            remotes = remotes_output.stdout.strip().splitlines()
            if all_remotes:
                targets = remotes
            else:
                targets = [r for r in remotes if r == "origin"] or remotes[
                    :1
                ]  # fallback to first
            for remote in targets:
                if remote:
                    url = subprocess.run(
                        ["git", "remote", "get-url", remote],
                        capture_output=True,
                        text=True,
                        check=True,
                    ).stdout.strip()
                    clone_urls.append(url)
        except Exception:
            pass  # no remotes → keep whatever was in template (likely empty)

    card["clone"] = clone_urls

    REPO_CARD_PATH.write_text(json.dumps(card, indent=2) + "\n")

    click.echo(f"Created {REPO_CARD_PATH}")
    click.echo("\nEdit it to customize description, relays, etc.")
    click.echo("Then publish with:")
    click.echo("  git based publish")


def check_result(result, publish=False):
    click.echo(f"Broadcast complete: {result.succeeded}/{result.tried} relays accepted")
    click.echo(f"Event saved to: {result.path}")
    if publish:
        if result.succeeded == result.tried:
            click.echo("\nRepository card broadcast successfully!")
            click.echo("Your repo is now discoverable on Nostr.")
        else:
            click.echo("\nPartial success — some relays failed.")
            click.echo("You can republish anytime with 'git based publish'")
            click.echo(f"or rebroadcast manually: git based broadcast {result.path}")
    else:
        if result.succeeded == result.tried:
            click.echo("\nEvent successfully!")
        else:
            click.echo("\nPartial success — some relays failed.")
            click.echo("You can rebroadcast with:")
            click.echo(f"  git based broadcast {result.path}")


@main.command()
def publish():
    """Broadcast this repository's card on Nostr (kind 30617)."""
    inside_repo()
    if not card_exists():
        click.echo("Repo card not found.")
        raise click.Abort()
    click.echo("Publishing repository card to Nostr...")
    try:
        with BASED(get_active()) as _:
            check_result(nostr.publish_repo_card(), publish=True)
    except BasedError as e:
        click.echo("Failed to open key.", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
        raise click.Abort()


@main.command()
@click.argument("message")
@click.option(
    "--tag", "-t", multiple=True, help="Add a hashtag (e.g. -t release -t nostr)"
)
@click.option(
    "--mention",
    "-m",
    multiple=True,
    help="Mention an npub or hex pubkey (e.g. -m npub1... )",
)
@click.option(
    "--reply-to",
    "-r",
    help="Reply to a specific event ID (adds 'e' tag)",
)
@click.option(
    "--alt",
    help="Alt text summary for accessibility/clients",
)
@click.option(
    "--attach",
    "-a",
    help="Attach an image (uploaded to nostr.build)",
)
def announce(
    message: str,
    tag: tuple[str, ...],
    mention: tuple[str, ...],
    reply_to: Optional[str],
    alt: Optional[str],
    attach: Optional[str],
):
    """Broadcast a general announcement from this repository (kind 1)."""
    inside_repo()
    click.echo("Announcing...")
    try:
        with BASED(get_active()) as _:
            tags = repo_tags()
            if attach:
                tags.append(["attach", attach])
                if alt:
                    tags.append(["alt", alt])
            # Hashtags
            for t in tag:
                tags.append(["t", t.lstrip("#")])  # strip leading # if user adds it

            # Mentions ("p" tags)
            for m in mention:
                # Accept npub or raw hex — convert npub if needed
                if m.startswith("npub1"):
                    try:
                        hex_key = npub_to_hex(m)
                    except ValueError:
                        click.echo(f"Invalid npub for mention: {m}", err=True)
                        raise click.Abort()
                else:
                    hex_key = m  # assume hex
                tags.append(["p", hex_key])

            # Reply threading
            if reply_to:
                tags.append(["e", reply_to])

            # Alt text (NIP-31)
            if alt:
                tags.append(["alt", alt])

            check_result(nostr.announce(message, tags))
    except BasedError as e:
        click.echo("Failed to open key.", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
        raise click.Abort()


@main.command()
@click.argument("message")
def alert(message: str):
    """Broadcast an alert from this repository (kind 1 with 'alert' tag)."""
    inside_repo()
    click.echo("Sending alert...")
    try:
        with BASED(get_active()) as _:
            tags = repo_tags()
            check_result(nostr.alert(message, tags))
    except BasedError as e:
        click.echo("Failed to open key.", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
        raise click.Abort()


@main.command()
@click.argument("title")
@click.argument("body", required=False, default=None)
def rfc(title: str, body: Optional[str]):
    """Broadcast an RFC/proposal (kind 1 with 'rfc' tag)."""
    inside_repo()
    click.echo("Posting RFC...")
    body = body or ""  # normalize None to empty string
    try:
        with BASED(get_active()) as _:
            tags = repo_tags()
            check_result(nostr.rfc(title, body, tags))
    except BasedError as e:
        click.echo("Failed to open key.", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
        raise click.Abort()


###########
# Linear release support
##############


def check_branch_exists(base, branch):
    for ref in [base, branch]:
        try:
            subprocess.run(
                ["git", "rev-parse", "--verify", ref], check=True, capture_output=True
            )
        except subprocess.CalledProcessError:
            click.echo(f"Error: Branch '{ref}' not found.")
            raise click.Abort()


def check_linear(base, branch):
    try:
        merge_base = subprocess.run(
            ["git", "merge-base", base, branch],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

        base_tip = subprocess.run(
            ["git", "rev-parse", base], capture_output=True, text=True, check=True
        ).stdout.strip()

        if merge_base != base_tip:
            click.echo(f"Error: '{branch}' is not rebased on top of '{base}'.")
            click.echo("Rebase your branch first:")
            click.echo(f"  git checkout {branch}")
            click.echo(f"  git rebase {base}")
            raise click.Abort()

        # Check if branch is ahead
        branch_tip = subprocess.run(
            ["git", "rev-parse", branch], capture_output=True, text=True, check=True
        ).stdout.strip()

        if base_tip == branch_tip:
            click.echo(f"Nothing to release — '{branch}' is already at '{base}'.")
            raise click.Abort()

    except subprocess.CalledProcessError as e:
        click.echo(f"Git error during check: {e}")
        raise click.Abort()


def check_sigs(base, branch):
    # Verify all new commits are signed and verifiable
    click.echo("Verifying commit signatures on new commits...")
    try:
        # Get list of commits on branch but not on base
        commits = (
            subprocess.run(
                ["git", "log", f"{base}..{branch}", "--format=%H"],
                capture_output=True,
                text=True,
                check=True,
            )
            .stdout.strip()
            .splitlines()
        )

        if not commits:
            click.echo("No new commits — nothing to verify.")
        else:
            # Reverse to chronological order (oldest first)
            commits.reverse()

            unsigned = []
            for commit in commits:
                verify_result = subprocess.run(
                    ["git", "verify-commit", commit],
                    capture_output=True,
                    text=True,
                )
                if verify_result.returncode != 0:
                    # Extract short hash for readability
                    short = subprocess.run(
                        ["git", "rev-parse", "--short", commit],
                        capture_output=True,
                        text=True,
                        check=True,
                    ).stdout.strip()
                    reason = (
                        verify_result.stderr.strip().splitlines()[-1]
                        if verify_result.stderr
                        else "verification failed"
                    )
                    unsigned.append(f"{short}: {reason}")

            if unsigned:
                click.echo(
                    "Error: The following commits are not properly signed or verifiable:"
                )
                for line in unsigned:
                    click.echo(f"  • {line}")
                click.echo("\nAll commits must be signed with a trusted key.")
                click.echo(
                    "Fix with rebase + amend + resign, or use 'git based release"
                    " --no-verify-sigs' to skip (not recommended)."
                )
                raise click.Abort()
            else:
                click.echo(f"All {len(commits)} new commits are properly signed.")
    except subprocess.CalledProcessError as e:
        click.echo(f"Failed to verify commits: {e}")
        raise click.Abort()


def fast_forward_merge(base, branch):
    try:
        subprocess.run(["git", "checkout", base], check=True)
        subprocess.run(["git", "merge", "--ff-only", branch], check=True)
    except subprocess.CalledProcessError:
        click.echo("Fast-forward failed. Your history may not be linear.")
        raise click.Abort()


def tag_signed(version, notes):
    tag_message = notes or version
    try:
        subprocess.run(["git", "tag", "-s", version, "-m", tag_message], check=True)
        click.echo(f"Signed tag {version} created")
    except subprocess.CalledProcessError as e:
        click.echo("Failed to create signed tag. Is signing configured?")
        raise click.Abort()


@main.command()
@click.argument("base")
@click.argument("branch")
@click.argument("version")
@click.option("--notes", "-m", help="Release notes (multi-line OK)")
@click.option(
    "--skip-sig-check",
    is_flag=True,
    help="Skip commit signature verification (for emergency, not recommended)",
)
def release(
    base: str,
    branch: str,
    version: str,
    notes: str = "",
    skip_sig_check: bool = False,
):
    """Linear-only release: fast-forward base, tag, and broadcast to Nostr."""
    inside_repo()
    check_branch_exists(base, branch)
    check_linear(base, branch)
    if not skip_sig_check:
        check_sigs(base, branch)

    click.echo(f"Releasing {version} from {branch} → {base}")

    fast_forward_merge(base, branch)
    tag_signed(version, notes)

    # Broadcast release event
    click.echo("Broadcasting release to Nostr...")
    try:
        with BASED(get_active()) as _:
            check_result(nostr.release(version, notes, repo_tags(with_address=True)))
    except BasedError as e:
        click.echo("Failed to open key.", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
        raise click.Abort()

    click.echo(f"\nRelease {version} complete!")
    click.echo(f"  • {base} fast-forwarded")
    click.echo(f"  • Signed tag created")
    click.echo(f"  • Announced on Nostr (kind 30618)")


@main.command()
@click.argument("filepath", type=click.Path(exists=True, dir_okay=False, readable=True))
def broadcast(filepath: str):
    """Rebroadcast a previously saved event."""
    path = Path(filepath)
    if not path.is_file():
        click.echo(f"Error: {path} is not a file.")
        raise click.Abort()

    click.echo(f"Rebroadcasting {path}...")
    result = nostr.rebroadcast(path)

    click.echo(
        f"Rebroadcast complete: {result.succeeded}/{result.tried} relays accepted"
    )
    if result.succeeded == result.tried:
        click.echo("\nEvent rebroadcast successfully!")
    else:
        click.echo("\nPartial success — some relays failed.")


@main.command()
def gittr():
    """Open your active profile on Gittr.space."""
    try:
        with BASED(get_active()) as ks:
            npub = ks.npub()
    except BasedError as e:
        click.echo("Failed to decrypt key — wrong PIN?")
        click.echo("Try again with the correct PIN.")
        raise click.Abort()

    url = f"https://gittr.space/{npub}"
    click.echo(f"Opening {url}")

    try:
        if sys.platform == "darwin":
            subprocess.run(["open", url], check=False)
        elif sys.platform == "win32":
            subprocess.run(["start", "", url], shell=True, check=False)
        else:
            subprocess.run(["xdg-open", url], check=False)
    except Exception:
        click.echo(
            "Could not open browser automatically — visit the URL above manually."
        )


@main.command()
@click.argument("file", type=click.Path(exists=True, dir_okay=False))
def blossom(file: str):
    """Upload a file to Blossom and print the decentralized hash URL."""
    name = get_active()
    if not name:
        click.echo("No active key — run 'git based switch' or generate one first.")
        raise click.Abort()

    file_path = Path(file)
    size_mb = file_path.stat().st_size / (1024 * 1024)

    click.echo(f"Uploading {file_path.name} ({size_mb:.2f} MB) via Blossom...")

    try:
        with BASED(get_active()) as _:
            url = nostr.upload_to_blossom(file_path)
    except BasedError as e:
        click.echo("Failed to open key.", err=True)
        click.echo("This is usually due to an incorrect PIN.", err=True)
        raise click.Abort()
    except RuntimeError as e:
        click.echo(f"\n✗ Upload failed: {e}", err=True)
        raise click.Abort()

    click.echo("\n✓ Success! File is now decentralized and immutable.")
    click.echo(f"   URL: {url}")
    click.echo(f"   Hash: {url.split('/')[-1]}")
    click.echo("\nCopy the URL above — it works forever, anywhere.")


@main.command()
def minisign_pubkey():
    """Print the minisign-compatible public key for the active key."""
    name = get_active()
    try:
        with BASED(name) as ks:
            pubkey = ks.minisign_pubkey()
        click.echo(pubkey)
        click.echo("\nShare this publicly for release verification:", err=True)
        click.echo("  minisign -P <this-output>", err=True)

    except BasedError as e:
        click.echo(f"Failed to load key (wrong PIN?): {e}", err=True)
        raise click.Abort()


@main.command()
@click.argument("file", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--tag",
    "-t",
    type=click.Path(),
    help="Write signature to file instead of <file>.minisig",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Write signature to file instead of <file>.minisig",
)
def minisign_sign(file: str, tag: Optional[str] = None, output: Optional[str] = None):
    """Sign a file with minisign-compatible signature using the active key."""
    name = get_active()
    path = Path(file)
    try:
        with BASED(name) as ks:
            signature = ks.minisign_sign(path, tag or "based")
    except BasedError as e:
        click.echo(f"Failed to load key (wrong PIN?): {e}", err=True)
        raise click.Abort()
    except RuntimeError as e:
        click.echo(f"Signing failed: {e}", err=True)
        raise click.Abort()

    sig_path = Path(output) if output else path.with_suffix(path.suffix + ".minisig")
    sig_path.write_text(signature)

    click.echo(f"Signed {path}")
    click.echo(f"Signature written to: {sig_path}")

    # Parse and display the trusted comment to show npub and nostr sig
    lines = signature.strip().split("\n")
    for line in lines:
        if line.startswith("trusted comment:"):
            trusted = line[len("trusted comment:") :].strip()
            # Extract npub and nostr_sig for display
            parts = trusted.split("\t")
            npub = None
            for part in parts:
                if part.startswith("npub:"):
                    npub = part[5:]
                    break
            if npub:
                click.echo(f"Nostr identity: {npub}")
            break


@main.command()
@click.argument(
    "file",
    type=click.Path(exists=True, dir_okay=False),
)
@click.argument(
    "pubkey",
    type=click.Path(exists=True, dir_okay=False),
)
def minisign_verify(file: str, pubkey: str):
    """Verify a minisign-compatible signature on a file."""
    path = Path(file)
    sig_path = path.with_name(path.name + ".minisig")
    pubkey_path = Path(pubkey)

    if not sig_path.exists():
        click.echo(f"Signature file not found: {sig_path}", err=True)
        raise click.Abort()

    signature_str = sig_path.read_text()
    pubkey_str = pubkey_path.read_text()

    try:
        result, comment = Based.minisign_verify(pubkey_str, path, signature_str)
    except BasedError as e:
        click.echo(f"Verification failed: {e}", err=True)
        raise click.Abort()
    except Exception as e:
        click.echo(f"Error during verification: {e}", err=True)
        raise click.Abort()

    if result:
        click.echo(f"✓ Valid signature on {path}")

        # Parse and display trusted comment fields
        parts = comment.split("\t")
        for part in parts:
            if part.startswith("timestamp:"):
                timestamp = int(part.split(":")[1])
                from datetime import datetime

                dt = datetime.fromtimestamp(timestamp)
                click.echo(f"  Signed: {dt.strftime('%Y-%m-%d %H:%M:%S')}")
            elif part.startswith("file:"):
                filename = part.split(":", 1)[1]
                click.echo(f"  File: {filename}")
            elif part.startswith("tag:"):
                tag = part.split(":", 1)[1]
                click.echo(f"  Tag: {tag}")
            elif part.startswith("npub:"):
                npub = part.split(":", 1)[1]
                click.echo(f"  Nostr identity: {npub}")
            elif part.startswith("nostr_sig:"):
                click.echo(f"  ✓ Nostr signature verified")
    else:
        click.echo(f"✗ Invalid or corrupted signature on {path}", err=True)
        sys.exit(1)
