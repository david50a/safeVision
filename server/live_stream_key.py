import os
import base64
import hashlib
import hmac as _hmac
from pathlib import Path

KEY_FILE = Path(__file__).parent / ".stream.key"

def get_stream_key() -> bytes:
    """Master key. Server-side only — never send this to a client."""
    if not KEY_FILE.exists():
        key = os.urandom(32)
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return key
    with open(KEY_FILE, "rb") as f:
        return f.read()

def get_camera_key(camera_id: str) -> bytes:
    """Per-camera key: HKDF-SHA256(master, info='safevision-stream-v1|<camera_id>')."""
    master = get_stream_key()
    prk = _hmac.new(b"safevision-stream-v1", master, hashlib.sha256).digest()
    info = f"safevision-stream-v1|{camera_id}".encode()
    return _hmac.new(prk, info + b"\x01", hashlib.sha256).digest()

def get_base64_camera_key(camera_id: str) -> str:
    return base64.b64encode(get_camera_key(camera_id)).decode("utf-8")
