import json
import time
import asyncio
from dataclasses import dataclass
from pathlib import Path
import base64
import hashlib
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime

from bech32 import bech32_decode, convertbits
import requests
import websockets
from websockets.exceptions import ConnectionClosed


from rebased.config import (
    CONFIG,
    REPO_CARD_PATH,
    BROADCASTS_DIR,
    BASED_DIR,
)
from rebased.based import BASED, Based, BasedError


def upload_to_blossom(file_path: Path, endpoints: Optional[List[str]] = None) -> str:
    """Upload to Blossom using full endpoints from config."""
    endpoints = endpoints or CONFIG["blossom"]["endpoints"]

    file_bytes = file_path.read_bytes()
    sha256 = hashlib.sha256(file_bytes).hexdigest()

    for endpoint in endpoints:
        auth_tags = [
            ["u", endpoint],
            ["method", "PUT"],
            ["payload", sha256],
        ]

        auth_event = create_event(
            kind=27235,
            content="",
            tags=auth_tags,
            created_at=int(time.time()),
        )

        auth_b64 = base64.b64encode(jsonize(**auth_event).encode()).decode()
        headers = {
            "Authorization": f"Nostr {auth_b64}",
            "Content-Type": "application/octet-stream",
        }

        auth_b64 = base64.b64encode(json.dumps(auth_event).encode()).decode()
        headers = {
            "Authorization": f"Nostr {auth_b64}",
            "Content-Type": "application/octet-stream",
        }

        try:
            response = requests.put(
                endpoint, data=file_bytes, headers=headers, timeout=90
            )
            response.raise_for_status()
            result = response.json() if response.content else {}

            if result.get("sha256") == sha256 or result.get("success"):
                base_server = "/".join(endpoint.split("/")[:3])
                return f"{base_server}/{sha256}"
        except requests.HTTPError as e:
            print(
                f"Failed {endpoint} (PUT): {e.response.status_code} {e.response.reason}",
            )
            continue
        except requests.RequestException as e:
            print(f"Network error on {endpoint}: {e}")
            continue

    raise RuntimeError("All Blossom upload endpoints failed.")


def get_active() -> str:
    if active := os.environ.get("BASED_ACTIVE"):
        return active
    raise RuntimeError("No active key set — run 'git based whoami' or generate one")


def active_key_path() -> Path:
    """Return the path to the active key file."""
    name = get_active()
    return BASED_DIR / f"{name}.dat"


def npub_to_hex(npub: str) -> str:
    hrp, data = bech32_decode(npub)
    if hrp != "npub" or data is None:
        raise ValueError("Invalid npub")
    decoded = convertbits(data, 5, 8, False)
    if decoded is None or len(decoded) != 32:
        raise ValueError("Invalid npub length")
    return bytes(decoded).hex()


def create_event(
    kind: int,
    content: str,
    tags: Optional[List[List[str]]] = None,
    created_at: Optional[int] = None,
) -> Dict[str, Any]:
    """Create and sign a Nostr event."""
    created_at = created_at or int(time.time())
    tags = tags or []
    try:
        with BASED() as ks:
            npub = ks.npub()
            pubkey = npub_to_hex(npub)
            event = {
                "id": "",
                "pubkey": pubkey,
                "created_at": created_at,
                "kind": kind,
                "tags": tags,
                "content": content,
                "sig": "",
            }
            serialized = json.dumps(
                [0, pubkey, created_at, kind, tags, content],
                separators=(",", ":"),
                ensure_ascii=False,
            )
            event_id_hash = hashlib.sha256(
                serialized.encode("utf-8")
            ).digest()  # 32-byte hash
            event["id"] = event_id_hash.hex()
            sig_bytes = ks.sign(event_id_hash)  # sign the 32-byte hash
            event["sig"] = sig_bytes.hex()

    except BasedError as e:
        raise RuntimeError(f"Failed to load active key (wrong PIN?): {e}")

    return event


def get_event_hash(event: Dict[str, Any]) -> bytes:
    """Return the 32-byte message hash for a Nostr event (used for id and signing)."""
    serialized = json.dumps(
        [
            0,
            event["pubkey"],
            event["created_at"],
            event["kind"],
            event["tags"],
            event["content"],
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).digest()


def verify_bip340(pubkey_hex: str, msg_hash: bytes, sig_hex: str) -> bool:
    pubkey = bytes.fromhex(pubkey_hex)
    sig = bytes.fromhex(sig_hex)
    return Based.verify_bip340(pubkey, msg_hash, sig)


def verify_event(event: Dict[str, Any]) -> bool:
    try:
        required = ("id", "pubkey", "sig", "created_at", "kind", "tags", "content")
        if not all(k in event for k in required):
            return False

        if len(event["id"]) != 64 or len(event["sig"]) != 128:
            return False

        msg_hash = get_event_hash(event)
        if event["id"] != msg_hash.hex():
            return False
        return verify_bip340(event["pubkey"], msg_hash, event["sig"])

    except Exception as e:
        print(e)
        return False


def save_event(event: Dict[str, Any], description: str) -> Path:
    BROADCASTS_DIR.mkdir(exist_ok=True)

    ts = time.strftime("%Y-%m-%dT%H-%M-%SZ", time.gmtime(event["created_at"]))
    # Allow alphanumerics, dash, underscore, and dot
    safe_desc = "".join(
        c if c.isalnum() or c in "-_." else "-" for c in description.lower()
    )
    safe_desc = safe_desc.strip("-")
    base_name = f"{ts}-{safe_desc}.json"
    path = BROADCASTS_DIR / base_name

    counter = 1
    original = path
    while path.exists():
        path = original.with_name(f"{ts}-{safe_desc}-{counter}.json")
        counter += 1

    path.write_text(json.dumps(event, indent=2) + "\n")
    return path


def load_event(filepath: Path) -> Dict[str, Any]:
    """Load a previously saved event from file."""
    return json.loads(filepath.read_text())


@dataclass
class RelayResponse:
    relay: str
    sttaus: str
    event_id: str
    success: bool
    message: str = ""


class NostrBroadcaster:
    def __init__(self, relays: Optional[List[str]] = None):
        self.relays = relays or CONFIG["relays"]["write"]

    async def _send_to_relay(self, relay: str, event: Dict[str, Any]) -> RelayResponse:
        try:
            async with websockets.connect(
                relay, ping_interval=20, ping_timeout=20
            ) as ws:
                await ws.send(json.dumps(["EVENT", event]))
                response = await asyncio.wait_for(ws.recv(), timeout=10.0)
                resp = json.loads(response)
                if len(resp) < 4 or not resp[2]:
                    print(relay)
                    print(resp)
                if len(resp) < 4:
                    return RelayResponse(relay, "BAD", event["id"], False, "Malformed")
                else:
                    return RelayResponse(relay, resp[0], resp[1], resp[2], resp[3])
        except ConnectionClosed as e:
            return RelayResponse(relay, event["id"], False, f"Connection closed: {e}")
        except asyncio.TimeoutError:
            return RelayResponse(relay, event["id"], False, "Timeout")
        except Exception as e:
            return RelayResponse(relay, event["id"], False, str(e))

    async def _broadcast(self, event: Dict[str, Any]) -> List[RelayResponse]:
        """Broadcast an event to all configured relays concurrently."""
        tasks = [self._send_to_relay(relay, event) for relay in self.relays]
        results = await asyncio.gather(*tasks)
        return results

    def broadcast(self, event: Dict[str, Any]) -> Tuple[int, int]:
        results = asyncio.run(self._broadcast(event))
        success_count = sum(1 for r in results if r.success)
        return len(self.relays), success_count


def get_broadcaster() -> NostrBroadcaster:
    """Return a broadcaster using repo-specific relays if available."""
    from rebased.config import CONFIG

    repo_relays = []
    if REPO_CARD_PATH.exists():
        try:
            card = json.loads(REPO_CARD_PATH.read_text())
            repo_relays = card.get("relays", [])
        except Exception:
            pass  # malformed → ignore

    relays = repo_relays or CONFIG["relays"]["write"]
    return NostrBroadcaster(relays=relays)


def jsonize(**fields) -> str:
    return json.dumps(fields, separators=(",", ":"), ensure_ascii=False)


@dataclass
class BroadcastResult:
    path: Optional[str]
    tried: int
    succeeded: int


def profile(
    name: str,
    display_name: Optional[str] = None,
    about: str = "",
    picture: Optional[Path] = None,
    banner: Optional[Path] = None,
    nip05: Optional[str] = None,
    lud16: Optional[str] = None,
    website: Optional[str] = None,
) -> BroadcastResult:
    """Broadcast profile."""
    fields: Dict[str, Any] = {
        "name": name,
        "display_name": display_name or name,
        "about": about,
    }

    if nip05:
        fields["nip05"] = nip05
    if lud16:
        fields["lud16"] = lud16
    if website:
        fields["website"] = website

    # Maybe future auto blossom, no open servers now
    if picture:
        #    fields["picture"] = upload_to_blossom(picture_path)
        fields["picture"] = picture
    if banner:
        #    fields["banner"] = upload_to_blossom(banner_path)
        fields["banner"] = banner

    content = jsonize(**fields)
    event = create_event(kind=0, content=content)

    return BroadcastResult(
        save_event(event, "profile"),
        *get_broadcaster().broadcast(event),
    )


def announce(
    message: str,
    tags: List[List[str]],
) -> BroadcastResult:
    tags.extend([["t", "announce"], ["t", "nostr"], ["t", "git"]])
    event = create_event(kind=1, content=message, tags=tags)
    return BroadcastResult(
        save_event(event, "announce"), *get_broadcaster().broadcast(event)
    )


def alert(
    message: str,
    tags: List[List[str]],
) -> BroadcastResult:
    tags.extend([["t", "alert"], ["alt", "URGENT repo alert"]])
    event = create_event(kind=1, content=message, tags=tags)
    return BroadcastResult(
        save_event(event, "alert"), *get_broadcaster().broadcast(event)
    )


def rfc(
    title: str,
    body: str,
    tags: List[List[str]],
) -> BroadcastResult:
    content = f"RFC: {title}\n\n{body}" if body else f"RFC: {title}"
    tags.extend(
        [
            ["t", "rfc"],
            ["t", "proposal"],
            ["alt", f"RFC: {title}"],
        ]
    )
    event = create_event(kind=1, content=content, tags=tags)
    safe_title = "".join(
        c if c.isalnum() or c in "-_" else "-" for c in title.lower()
    ).strip("-")[:40]
    return BroadcastResult(
        save_event(event, f"rfc-{safe_title}"), *get_broadcaster().broadcast(event)
    )


def release(
    version: str,
    notes: str,
    tags: List[List[str]],
) -> BroadcastResult:
    content = version
    if notes:
        content += f"\n\n{notes}"
    tags.extend([["t", "release"], ["v", version]])
    event = create_event(kind=30618, content=content, tags=tags)
    return BroadcastResult(
        save_event(event, f"release-{version}"),
        *get_broadcaster().broadcast(event),
    )


def rebroadcast(filepath: Path) -> BroadcastResult:
    """Load a previously saved event and rebroadcast it."""
    return BroadcastResult(
        filepath,
        *get_broadcaster().broadcast(
            load_event(filepath),
        ),
    )


def publish_repo_card() -> BroadcastResult:
    card = json.loads(REPO_CARD_PATH.read_text())
    repo_id = card.get("name", "my-repo").lower().replace(" ", "-")
    tags = [
        ["d", repo_id],
        ["name", card.get("name", "")],
    ]
    if description := card.get("description"):
        tags.append(["description", description])
    for clone_url in card.get("clone", []):
        tags.append(["clone", clone_url])
    for web_url in card.get("web", []):  # new optional field in card
        tags.append(["web", web_url])
    for relay in card.get("relays", []):
        tags.append(["relay", relay])  # note: NIP uses "relay" singular
    # Optional enrichments (add to based-repo.json if desired)
    if maintainers := card.get("maintainers", []):  # list of npubs/hex
        for m in maintainers:
            tags.append(["maintainers", m])
    if hashtags := card.get("hashtags", []):
        for t in hashtags:
            tags.append(["t", t])
    # If you track forks/grouping, add earliest unique commit (root commit usually)
    if euc := card.get("euc"):
        tags.append(["r", euc, "euc"])

    content = ""  # or keep minimal JSON if you prefer
    event = create_event(kind=30617, content=content, tags=tags)
    return BroadcastResult(
        save_event(event, "repo-card"),
        *get_broadcaster().broadcast(event),
    )
