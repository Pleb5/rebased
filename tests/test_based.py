import pytest
import os
import tempfile
import subprocess
from contextlib import contextmanager

from rebased.based import Based, BasedError


TEST_PIN = "testpin345"
TEMP_DIR = tempfile.gettempdir()
TEST_FILE = os.path.join(TEMP_DIR, "test_based_roundtrip.based")
TEST_PAYLOAD = b"test message for verification"


@pytest.fixture(scope="function")
def clean_test_file():
    if os.path.exists(TEST_FILE):
        os.remove(TEST_FILE)
    Based.testing_pin = TEST_PIN
    yield
    Based.testing_pin = None
    if os.path.exists(TEST_FILE):
        os.remove(TEST_FILE)


def test_full_lifecycle_and_persistence(clean_test_file):
    """Realistic full lifecycle:

    generate key, set email, sign, ssh-sign, persist, reload, verify consistency.
    """
    # Create and populate
    store = Based(TEST_FILE)
    store.generate()

    npub_original = store.npub()
    ssh_pub_original = store.get_ssh_pubkey()

    assert npub_original.startswith("npub1")
    assert ssh_pub_original.startswith("ssh-ed25519 ")

    store.set_email("alice@based.dev")
    assert store.get_email() == "alice@based.dev"

    # Schnorr sign (Nostr-style)
    message = b"\x00" * 32
    sig1 = store.sign(message)
    assert len(sig1) == 64

    # SSH sign with git namespace (realistic for Git commits)
    ssh_sig_git = store.ssh_sign(message, namespace="git")
    assert b"-----BEGIN SSH SIGNATURE-----" in ssh_sig_git
    assert b"-----END SSH SIGNATURE-----" in ssh_sig_git

    # SSH sign with custom namespace
    ssh_sig_file = store.ssh_sign(TEST_PAYLOAD, namespace="file")
    store.close()

    store2 = Based(TEST_FILE)
    assert store2.npub() == npub_original
    assert store2.get_ssh_pubkey() == ssh_pub_original
    assert store2.get_email() == "alice@based.dev"

    sig2 = store2.sign(message)
    assert len(sig2) == 64

    ssh_sig_file2 = store2.ssh_sign(TEST_PAYLOAD, namespace="file")
    assert ssh_sig_file2 == ssh_sig_file  # deterministic — correct!
    store2.close()


def test_ssh_signature_verification_with_ssh_keygen(clean_test_file):
    store = Based(TEST_FILE)
    store.generate()
    pubkey_line = store.get_ssh_pubkey()
    payload = TEST_PAYLOAD
    signature = store.ssh_sign(payload, namespace="file")
    store.close()

    with tempfile.TemporaryDirectory() as tmpdir:
        allowed_file = os.path.join(tmpdir, "allowed")
        sig_file = os.path.join(tmpdir, "sig")

        identity = "test-user@based"
        with open(allowed_file, "w") as f:
            f.write(f'{identity} namespaces="file" {pubkey_line}\n')

        with open(sig_file, "wb") as f:
            f.write(signature)

        cmd = [
            "ssh-keygen",
            "-Y",
            "verify",
            "-f",
            allowed_file,
            "-I",
            identity,
            "-n",
            "file",
            "-s",
            sig_file,
        ]

        result = subprocess.run(cmd, input=payload, capture_output=True)

        assert result.returncode == 0, f"Verification failed: {result.stderr.decode()}"
        assert "Good" in result.stdout.decode()


def test_wrong_pin_rejected(clean_test_file):
    store = Based(TEST_FILE)
    store.generate()
    store.close()
    Based.testing_pin = "wrong"
    with pytest.raises(BasedError):
        badstore = Based(TEST_FILE)
        badstore.npub()  # this will trigger unlock → decrypt fail → error
    Based.testing_pin = TEST_PIN


def test_email_roundtrip_and_empty_state(clean_test_file):
    """Email defaults to empty, can be set/overwritten, persists correctly."""
    store = Based(TEST_FILE)
    store.generate()
    assert store.get_email() == ""

    store.set_email("temp@example.com")
    assert store.get_email() == "temp@example.com"

    store.set_email("")  # clear it
    assert store.get_email() == ""

    store.set_email("final@based.dev")
    store.close()

    store2 = Based(TEST_FILE)
    assert store2.get_email() == "final@based.dev"
    store2.close()
