import os
import tempfile
import base64
import hashlib
from pathlib import Path
from contextlib import contextmanager
from typing import Dict, Optional

from cffi import FFI
from rebased.config import BASED_DIR


ffi = FFI()

ffi.cdef(
    """
// All outputs are written to caller-provided buffers.
// String outputs are null-terminated.
// Return value: number of bytes written (excluding null terminator), or 0 on error.

size_t based_open(const char* filename);
size_t based_generate(size_t handle);
size_t based_set_nsec(size_t handle);

size_t based_npub(size_t handle, char* out_buf, size_t out_buf_size);
size_t based_ssh_pubkey(size_t handle, char* out_buf, size_t out_buf_size);
size_t based_get_email(size_t handle, char* out_buf, size_t out_buf_size);

size_t based_sign(size_t handle,
                  const uint8_t* msg, size_t msg_len,
                  uint8_t* sig_out, size_t sig_out_size);          // fixed 64 bytes
bool based_verify_bip340(const uint8_t* pubkey,
                         const uint8_t* msg_hash,
                         const uint8_t* signature);    

    
size_t based_ssh_sign(size_t handle,
                      const uint8_t* payload, size_t payload_len,
                      const char* namespace,
                      uint8_t* out_packet, size_t out_packet_size);

size_t based_write(size_t handle);
size_t based_close(size_t handle);

bool is_error(void);
const char* based_last_error(void);
void based_clear_error(void);

size_t based_open_with_pin(const char* filename, const char* pin);
size_t based_set_email(size_t handle, const char* email);

size_t based_nsec(size_t handle);  // disabled – always NULL + error

size_t based_minisign_pubkey(size_t handle,
                             uint8_t* out_buf,
                             size_t out_buf_size);
size_t based_minisign_sign(size_t handle,
                           const uint8_t* hash, size_t hash_len,
                           const uint8_t* sha256_hash, size_t sha256_hash_len,
                           const char* filename,
                           const char* tag,
                           uint8_t* sig_out, size_t sig_out_len);
int based_minisign_verify(const uint8_t* pubkey,
                          const uint8_t* hash,
                          size_t hash_len,
                          const uint8_t* sha256_hash,
                          size_t sha256_hash_len,
                          const char* signature,
                          char* trusted_comment_buf,
                          size_t trusted_comment_buf_len);
    """
)

# Find the compiled shared library next to this Python file
lib_names = [
    "libbased.so",  # Linux
    "libbased.dylib",  # macOS
    "based.dll",  # Windows
]
_lib_path = None
for name in lib_names:
    candidate = Path(__file__).parent / name
    if candidate.exists():
        _lib_path = candidate
        break

if _lib_path is None:
    raise RuntimeError("Zig shared library not found alongside based.py")

_lib = ffi.dlopen(str(_lib_path))


class BasedError(RuntimeError):
    pass


def _check_error():
    """Raise a Python exception if the last C call set an error."""
    if _lib.is_error():
        err_ptr = _lib.based_last_error()
        msg = ffi.string(err_ptr).decode("utf-8")
        _lib.based_clear_error()
        raise BasedError(msg)


class Based:
    """
    Pythonic wrapper around the Zig key store.
    """

    # Reasonable buffer sizes – generous enough for all current uses
    _NPUB_BUF_SIZE = 64
    _SSH_PUBKEY_BUF_SIZE = 256
    _EMAIL_BUF_SIZE = 257
    _SIGN_BUF_SIZE = 64
    _SSH_SIGN_BUF_SIZE = 1024
    testing_pin = None

    def __init__(self, filename: str | os.PathLike):
        filename_c = str(filename).encode("utf-8")
        if self.testing_pin:
            self.handle = _lib.based_open_with_pin(
                filename_c, self.testing_pin.encode("utf-8")
            )
        else:
            self.handle = _lib.based_open(filename_c)
        if self.handle == 0:
            _check_error()
        self._closed = False

    def _ensure_open(self):
        if self._closed:
            raise BasedError("Based instance is already closed")

    # ------------------------------------------------------------------ #
    # Basic operations
    # ------------------------------------------------------------------ #
    def generate(self) -> None:
        self._ensure_open()
        if _lib.based_generate(self.handle) == 0:
            _check_error()

    def set_nsec(self) -> None:
        """Prompts for nsec on the C side – mainly for interactive use."""
        self._ensure_open()
        if _lib.based_set_nsec(self.handle) == 0:
            _check_error()

    def set_email(self, email: str) -> None:
        self._ensure_open()
        email_c = email.encode("utf-8")
        if _lib.based_set_email(self.handle, email_c) == 0:
            _check_error()

    def write(self) -> None:
        self._ensure_open()
        if _lib.based_write(self.handle) == 0:
            _check_error()

    def close(self) -> None:
        if not self._closed:
            if _lib.based_close(self.handle) == 0:
                _check_error()
            self._closed = True

    # ------------------------------------------------------------------ #
    # Getters (string)
    # ------------------------------------------------------------------ #
    def npub(self) -> str:
        self._ensure_open()
        buf = ffi.new("char[]", self._NPUB_BUF_SIZE)
        n = _lib.based_npub(self.handle, buf, len(buf))
        if n == 0:
            _check_error()
        return ffi.string(buf, n).decode("utf-8")

    def nsec(self) -> str:
        self._ensure_open()
        n = _lib.based_nsec(self.handle)
        if n == 0:
            _check_error()

    def get_ssh_pubkey(self):
        self._ensure_open()
        buf = ffi.new("char[]", self._SSH_PUBKEY_BUF_SIZE)
        n = _lib.based_ssh_pubkey(self.handle, buf, len(buf))
        if n == 0:
            _check_error()
        return ffi.string(buf, n).decode("utf-8")

    def get_email(self) -> str:
        self._ensure_open()
        buf = ffi.new("char[]", self._EMAIL_BUF_SIZE)
        n = _lib.based_get_email(self.handle, buf, len(buf))
        if n == 0:
            _check_error()
        return ffi.string(buf, n).decode("utf-8")

    def sign(self, msg: bytes) -> bytes:
        self._ensure_open()
        if len(msg) != 32:
            raise ValueError("Message should be 32 bytes for Nostr-style signing")

        msg_buf = ffi.from_buffer("uint8_t[]", msg)
        out_buf = ffi.new("uint8_t[]", self._SIGN_BUF_SIZE)

        n = _lib.based_sign(self.handle, msg_buf, len(msg), out_buf, len(out_buf))
        if n != 64:
            _check_error()
        return bytes(out_buf[0:64])  # ← explicit start

    @staticmethod
    def verify_bip340(pubkey: bytes, msg_hash: bytes, signature: bytes) -> bool:
        if len(pubkey) != 32 or len(msg_hash) != 32 or len(signature) != 64:
            return False

        return _lib.based_verify_bip340(pubkey, msg_hash, signature)

    def ssh_sign(self, payload: bytes, namespace: str = "git") -> bytes:
        """Create an armored SSH signature over payload."""
        self._ensure_open()
        payload_buf = ffi.from_buffer("uint8_t[]", payload)
        namespace_c = namespace.encode("utf-8")
        out_buf = ffi.new("uint8_t[]", self._SSH_SIGN_BUF_SIZE)

        n = _lib.based_ssh_sign(
            self.handle, payload_buf, len(payload), namespace_c, out_buf, len(out_buf)
        )
        if n == 0:
            _check_error()
        return bytes(out_buf[0:n])  # ← explicit start index

    def minisign_pubkey(self) -> str:
        """Return the minisign-compatible public key string for the active key."""
        self._ensure_open()
        buf = ffi.new("char[]", 256)  # minisign pubkey strings are short (~100 chars)
        n = _lib.based_minisign_pubkey(self.handle, buf, len(buf))
        if n == 0:
            _check_error()
        return ffi.string(buf, n).decode("utf-8")

    def minisign_sign(self, file_path: str | Path, tag: str) -> str:
        """Sign a file with minisign-compatible signature. Returns the signature string."""
        self._ensure_open()
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        # Read file and compute both hashes
        file_bytes = path.read_bytes()
        blake2b_hash = hashlib.blake2b(file_bytes, digest_size=64).digest()
        sha256_hash = hashlib.sha256(file_bytes).digest()

        # Get filename
        filename = path.name.encode("utf-8")

        # Allocate buffer for signature (increased size for npub + schnorr sig)
        sig_buf = ffi.new("uint8_t[]", 1024)

        n = _lib.based_minisign_sign(
            self.handle,
            blake2b_hash,
            len(blake2b_hash),
            sha256_hash,
            len(sha256_hash),
            filename,
            tag.encode("utf-8"),
            sig_buf,
            len(sig_buf),
        )

        if n == 0:
            _check_error()

        return ffi.string(sig_buf, n).decode("utf-8")

    @staticmethod
    def minisign_verify(
        pubkey: str, file_path: str | Path, signature: str
    ) -> tuple[bool, str]:
        """Verify a minisign-compatible signature on a file using a public key string.
        Returns:
            tuple[bool, str]: (verification_result, trusted_comment)
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        file_bytes = path.read_bytes()
        blake2b_hash = hashlib.blake2b(file_bytes, digest_size=64).digest()
        sha256_hash = hashlib.sha256(file_bytes).digest()

        # Parse multi-line minisign pubkey format
        # Format is: "untrusted comment: ...\nRWS<base64>"
        lines = pubkey.strip().split("\n")
        pubkey_line = None
        for line in lines:
            line = line.strip()
            if line.startswith("RW"):
                pubkey_line = line
                break
        if pubkey_line is None:
            raise ValueError("Invalid minisign public key format: no RWS line found")

        pubkey_b64 = pubkey_line
        try:
            raw_pubkey = base64.b64decode(pubkey_b64)
            if len(raw_pubkey) != 42:
                raise ValueError(
                    f"Invalid pubkey length: expected 42, was {len(raw_pubkey)}"
                )
        except Exception as e:
            raise ValueError(f"Failed to decode minisign pubkey: {e}")

        sig_c = signature.encode("utf-8")

        # Allocate buffer for trusted comment
        trusted_comment_buf = ffi.new("char[]", 1024)

        result = _lib.based_minisign_verify(
            raw_pubkey[10:42],  # Extract pubkey bytes (skip algorithm + key_id)
            blake2b_hash,
            len(blake2b_hash),
            sha256_hash,
            len(sha256_hash),
            sig_c,
            trusted_comment_buf,
            1024,
        )

        _check_error()

        if result >= 0:
            # Success - extract trusted comment
            trusted_comment = ffi.string(trusted_comment_buf).decode("utf-8")
            return (True, trusted_comment)
        elif result == -2:
            # Truncated but still verified
            trusted_comment = ffi.string(trusted_comment_buf).decode("utf-8")
            return (True, trusted_comment + " [truncated]")
        else:
            # Verification failed
            return (False, "")


_BASED_INSTANCES: Dict[str, Based] = {}
_default = []


@contextmanager
def BASED(name: Optional[str] = None):
    if name is None:
        if not _default:
            raise RuntimeError("No key enabled.")
        else:
            name = _default[-1]
    if name in _BASED_INSTANCES:
        yield _BASED_INSTANCES[name]
    else:
        key_file = BASED_DIR / f"{name}.dat"
        b = Based(key_file)  # PIN ENTRY
        try:
            _default.append(name)
            _BASED_INSTANCES[name] = b
            yield b
        finally:
            try:
                b.close()
            except Exception as ex:
                print(ex)
            _BASED_INSTANCES.pop(name)
            _default.pop()
