import os
import pytest
import json
from pathlib import Path
from unittest.mock import patch
from contextlib import contextmanager

from rebased import based, nostr

TESTUSER = "testuser"
FAKE_RESPONSE = [
    type("Resp", (), {"relay": "wss://repo.test", "success": True, "message": "OK"}),
    type("Resp", (), {"relay": "wss://global.test", "success": True, "message": "OK"}),
]


@pytest.fixture(scope="function")
def mock_nostr(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("rebased.nostr.BASED_DIR", tmp_path / ".based")
    repo_dir = tmp_path / "toy-repo"
    repo_dir.mkdir()
    monkeypatch.setattr("rebased.nostr.REPO_CARD_PATH", repo_dir / "based-repo.json")
    monkeypatch.setattr("rebased.nostr.BROADCASTS_DIR", repo_dir / "broadcasts")

    os.environ["BASED_ACTIVE"] = TESTUSER
    key_path = nostr.BASED_DIR / f"{TESTUSER}.dat"
    based.Based.testing_pin = "testpin123"
    ks = based.Based(str(key_path))
    ks.generate()

    @contextmanager
    def based_again(*a, **kw):
        yield ks

    based_og = based.BASED
    nostr.BASED = based_again

    original_cwd = Path.cwd()
    os.chdir(repo_dir)
    (repo_dir / "based-repo.json").write_text(
        json.dumps(
            {
                "name": "toy-repo",
                "description": "test",
                "clone": [],
                "relays": ["wss://repo.test"],
            },
            indent=2,
        )
        + "\n"
    )

    with patch("rebased.nostr.NostrBroadcaster._broadcast") as mock:
        mock.return_value = FAKE_RESPONSE
        yield

    # Cleanup
    os.chdir(original_cwd)
    based.Based.testing_pin = None
    nostr.BASED = based_og


def test_full_nostr_lifecycle(mock_nostr):
    result = nostr.publish_repo_card()
    assert isinstance(result, nostr.BroadcastResult)
    assert result.path.exists()
    assert result.succeeded == 2
    event = json.loads(result.path.read_text())
    assert nostr.verify_event(event), "Event signature verification failed"

    event = json.loads(result.path.read_text())
    assert event["kind"] == 30617

    result = nostr.announce("Test announcement", [])
    assert result.path.exists()

    result = nostr.alert("URGENT", [])
    assert result.path.exists()

    result = nostr.rfc("Test RFC", "", [])
    assert result.path.exists()

    result = nostr.release("v1.0.0", "Test release", [])
    assert result.path.exists()

    result2 = nostr.rebroadcast(result.path)
    assert result2.succeeded == 2
