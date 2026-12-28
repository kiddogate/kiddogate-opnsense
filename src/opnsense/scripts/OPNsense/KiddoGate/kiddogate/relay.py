#!/usr/local/bin/python3
"""
KiddoGate Zero-Knowledge E2EE Outbound Relay Client & Pairing Manager (relay.py)

Zero extra FreeBSD/pip dependencies: uses Python stdlib (socket, ssl, select, struct)
plus OPNsense's preinstalled `cryptography` library (Ed25519, X25519, HKDF-SHA256,
ChaCha20-Poly1305).

Security guarantees:
- Remote Access is OFF by default (only connects when `remote_relay_enabled == "1"`).
- Zero open inbound WAN ports (outbound TLS 1.2+ / TLS 1.3 WebSocket to relay.kiddogate.com).
- End-to-End Encrypted: the cloud relay NEVER sees plaintext API requests or responses.
- Anti-replay: +/- 45s timestamp window + seen req_id cache + Ed25519 signature check.
- Least privilege: executes ONLY allowlisted KiddoGate app actions via local CLI bridge.
"""

import argparse
import base64
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import select
import socket
import ssl
import struct
import subprocess
import sys
import syslog
import threading
import time

_REPLAY_THREAD_LOCK = threading.Lock()
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

IDENTITY_PATH = "/var/db/kiddogate_relay_identity.json"
PAIRED_PHONES_PATH = "/var/db/kiddogate_paired_phones.json"
PAIRING_SESSION_PATH = "/var/db/kiddogate_pairing_session.json"
RELAY_STATUS_PATH = "/var/db/kiddogate_relay_status.json"
RELAY_LOCK_PATH = "/var/run/kiddogate_relay_store.lock"
DEFAULT_RELAY_URL = "wss://relay.kiddogate.com/v1/router/ws"
PHP_CLI_BIN = "/usr/local/bin/php"
API_PHP_PATH = "/usr/local/www/kiddogate/api.php"

HKDF_SALT = b"kiddogate-e2ee-v1"
MAX_REQUEST_SKEW_SEC = 45
PAIRING_TTL_SEC = 90

# Strict allowlist of KiddoGate actions permitted over the E2EE remote relay.
# Never exposes router SSH, WAN firewall rules, or unauthenticated admin endpoints.
ALLOWED_REMOTE_ACTIONS = {
    "bootstrap",
    "bootstrap_lite",
    "status",
    "pause",
    "homework",
    "quota",
    "resolve_request",
    "save_profile_policy",
    "save_schedule",
    "delete_schedule",
    "assign_device",
    "delete_device",
    "toggle_device",
    "relink_device",
    "merge_device_mac",
    "trust_mac",
    "save_general",
    "unlock_app",
    "allow_domain",
    "block_domain",
    "discover_devices",
    "clear_logs",
    "update_asn",
    "update_feeds",
    "register_push_token",
    "test_push",
    "get_push_prefs",
    "save_push_prefs",
}

DEFAULT_PUSH_PREFS: Dict[str, bool] = {
    "access_requests": True,
    "new_devices": True,
    "quotas": True,
    "blocked_attempts": True,
    "activity_started": False,
    "security_alerts": True,
}


def _log(msg: str) -> None:
    try:
        syslog.openlog("kiddogate-relay", syslog.LOG_PID, syslog.LOG_DAEMON)
        syslog.syslog(syslog.LOG_INFO, msg)
    except Exception:
        pass


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    clean = str(text or "").strip().replace("-", "+").replace("_", "/")
    pad = "=" * ((4 - len(clean) % 4) % 4)
    return base64.b64decode(clean + pad)


def _atomic_write_json(path: str, data: Any, mode: int = 0o600) -> None:
    parent = os.path.dirname(path) or "/var/db"
    os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    # Create temp file with restrictive permissions atomically at open() time (never 0644 under umask 022)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass
        raise
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read_json(path: str, default: Any) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def load_or_create_identity(path: str = IDENTITY_PATH) -> Dict[str, str]:
    """Load persistent router Ed25519 + X25519 identity or generate a fresh one."""
    os.makedirs(os.path.dirname(path) or "/var/db", exist_ok=True)
    existing = _read_json(path, None)
    if (
        isinstance(existing, dict)
        and existing.get("router_id")
        and existing.get("sign_priv_b64")
        and existing.get("box_priv_b64")
    ):
        return existing

    sign_priv = Ed25519PrivateKey.generate()
    sign_pub = sign_priv.public_key()
    box_priv = X25519PrivateKey.generate()
    box_pub = box_priv.public_key()

    ident = {
        "v": 1,
        "router_id": str(uuid.uuid4()),
        "sign_priv_b64": _b64e(
            sign_priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ),
        "sign_pub_b64": _b64e(
            sign_pub.public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        ),
        "box_priv_b64": _b64e(
            box_priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ),
        "box_pub_b64": _b64e(
            box_pub.public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        ),
        "created_at": int(time.time()),
    }
    _atomic_write_json(path, ident, mode=0o600)
    return ident


def derive_session_key(
    my_box_priv_b64: str, peer_box_pub_b64: str, router_id: str, phone_id: str
) -> bytes:
    """Derive 32-byte ChaCha20-Poly1305 key via X25519 + HKDF-SHA256."""
    priv = X25519PrivateKey.from_private_bytes(_b64d(my_box_priv_b64))
    pub = X25519PublicKey.from_public_bytes(_b64d(peer_box_pub_b64))
    shared = priv.exchange(pub)
    info = f"{router_id}:{phone_id}".encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=info,
    ).derive(shared)


def sign_ed25519(sign_priv_b64: str, message: str) -> str:
    priv = Ed25519PrivateKey.from_private_bytes(_b64d(sign_priv_b64))
    return _b64e(priv.sign(message.encode("utf-8")))


def verify_ed25519(sign_pub_b64: str, sig_b64: str, message: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(_b64d(sign_pub_b64))
        pub.verify(_b64d(sig_b64), message.encode("utf-8"))
        return True
    except Exception:
        return False


def encrypt_envelope(
    *,
    kind: str,
    router_id: str,
    phone_id: str,
    req_id: str,
    payload: Dict[str, Any],
    my_box_priv_b64: str,
    peer_box_pub_b64: str,
    my_sign_priv_b64: str,
    ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Build a signed + ChaCha20-Poly1305 encrypted envelope (`req` or `res`)."""
    now_ts = int(time.time()) if ts is None else int(ts)
    nonce = os.urandom(12)
    key = derive_session_key(my_box_priv_b64, peer_box_pub_b64, router_id, phone_id)
    aad = f"{router_id}:{phone_id}:{req_id}".encode("utf-8")
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    nonce_b64 = _b64e(nonce)
    ct_b64 = _b64e(ct)
    sign_msg = f"{kind}:1:{router_id}:{phone_id}:{req_id}:{now_ts}:{nonce_b64}:{ct_b64}"
    sig_b64 = sign_ed25519(my_sign_priv_b64, sign_msg)
    return {
        "v": 1,
        "router_id": router_id,
        "phone_id": phone_id,
        "req_id": req_id,
        "ts": now_ts,
        "nonce": nonce_b64,
        "ciphertext": ct_b64,
        "sig": sig_b64,
    }


def decrypt_envelope(
    *,
    kind: str,
    envelope: Dict[str, Any],
    my_box_priv_b64: str,
    peer_box_pub_b64: str,
    peer_sign_pub_b64: str,
    now_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify Ed25519 signature, check timestamp window, and decrypt ChaCha20-Poly1305 payload."""
    if int(envelope.get("v", 0)) != 1:
        raise ValueError("Unsupported envelope version")
    router_id = str(envelope.get("router_id") or "")
    phone_id = str(envelope.get("phone_id") or "")
    req_id = str(envelope.get("req_id") or "")
    ts = int(envelope.get("ts") or 0)
    nonce_b64 = str(envelope.get("nonce") or "")
    ct_b64 = str(envelope.get("ciphertext") or "")
    sig_b64 = str(envelope.get("sig") or "")

    cur = int(time.time()) if now_ts is None else int(now_ts)
    if abs(cur - ts) > MAX_REQUEST_SKEW_SEC:
        raise ValueError("Envelope timestamp outside replay window")

    sign_msg = f"{kind}:1:{router_id}:{phone_id}:{req_id}:{ts}:{nonce_b64}:{ct_b64}"
    if not verify_ed25519(peer_sign_pub_b64, sig_b64, sign_msg):
        raise ValueError("Invalid Ed25519 signature")

    key = derive_session_key(my_box_priv_b64, peer_box_pub_b64, router_id, phone_id)
    aad = f"{router_id}:{phone_id}:{req_id}".encode("utf-8")
    pt = ChaCha20Poly1305(key).decrypt(_b64d(nonce_b64), _b64d(ct_b64), aad)
    return json.loads(pt.decode("utf-8"))


# ---------------------------------------------------------------------------
# Pairing & Paired-Phone Management (LAN TOFU)
# ---------------------------------------------------------------------------

def create_pairing_session(
    lan_url: str,
    relay_url: str = DEFAULT_RELAY_URL,
    identity_path: str = IDENTITY_PATH,
    session_path: str = PAIRING_SESSION_PATH,
) -> Dict[str, Any]:
    """Generate a single-use 90-second QR code payload for pairing a parent phone on LAN."""
    ident = load_or_create_identity(identity_path)
    nonce = secrets.token_hex(32)
    now = int(time.time())
    expires_at = now + PAIRING_TTL_SEC
    fp = hashlib.sha256(_b64d(ident["sign_pub_b64"])).hexdigest()[:16]
    session = {
        "pairing_nonce": nonce,
        "created_at": now,
        "expires_at": expires_at,
        "used": False,
    }
    _atomic_write_json(session_path, session, mode=0o600)
    box_b64url = ident["box_pub_b64"].replace("+", "-").replace("/", "_").rstrip("=")
    return {
        "v": 2,
        "router_id": ident["router_id"],
        "router_sign_pub": ident["sign_pub_b64"],
        "router_box_pub": ident["box_pub_b64"],
        "pairing_nonce": nonce,
        "lan_url": lan_url,
        "relay_url": relay_url,
        "fp": fp,
        "short_uri": f"kiddogate://pair?u={lan_url}&n={nonce}&fp={fp}&b={box_b64url}",
        "expires_at": expires_at,
    }


def _derive_pairing_key(
    my_box_priv_b64: str,
    peer_box_pub_b64: str,
    pairing_nonce: str,
    phone_id: str,
) -> bytes:
    """Derive one-time 32-byte AEAD key for Encrypted LAN Pairing v2."""
    priv = X25519PrivateKey.from_private_bytes(_b64d(my_box_priv_b64))
    pub = X25519PublicKey.from_public_bytes(_b64d(peer_box_pub_b64))
    shared = priv.exchange(pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=pairing_nonce.encode("utf-8"),
        info=f"kiddogate-pair-v2:{phone_id}".encode("utf-8"),
    ).derive(shared)


def complete_pairing_v2(
    *,
    phone_id: str,
    phone_box_pub: str,
    nonce_b64: str,
    ciphertext_b64: str,
    relay_url: str = DEFAULT_RELAY_URL,
    identity_path: str = IDENTITY_PATH,
    session_path: str = PAIRING_SESSION_PATH,
    phones_path: str = PAIRED_PHONES_PATH,
    lock_path: str = RELAY_LOCK_PATH,
) -> Dict[str, Any]:
    """
    Decrypt & authenticate an Encrypted LAN Pairing v2 request.
    The 256-bit QR pairing_nonce is never sent in plaintext over LAN HTTP;
    failed/tampered probes fail AEAD verification without consuming the active session.
    """
    if len(_b64d(phone_box_pub)) != 32:
        raise ValueError("Invalid X25519 public key length")
    aead_nonce = _b64d(nonce_b64)
    if len(aead_nonce) != 12:
        raise ValueError("Invalid AEAD nonce length")
    ct = _b64d(ciphertext_b64)
    if len(ct) < 17:
        raise ValueError("Invalid ciphertext")
    uuid.UUID(phone_id)

    os.makedirs(os.path.dirname(lock_path) or "/var/run", exist_ok=True)
    with open(lock_path, "w") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        session = _read_json(session_path, {})
        now = int(time.time())
        expected = str(session.get("pairing_nonce") or "")
        if not expected or session.get("used") or int(session.get("expires_at") or 0) < now:
            raise ValueError("Pairing QR code is invalid or expired")

        ident = load_or_create_identity(identity_path)
        pair_key = _derive_pairing_key(ident["box_priv_b64"], phone_box_pub, expected, phone_id)
        aad = f"pair2:{phone_id}:{phone_box_pub}".encode("utf-8")
        try:
            pt = ChaCha20Poly1305(pair_key).decrypt(aead_nonce, ct, aad)
            inner = json.loads(pt.decode("utf-8"))
        except Exception:
            raise ValueError("Encrypted pairing authentication failed")

        if (
            not isinstance(inner, dict)
            or not secrets.compare_digest(expected, str(inner.get("pairing_nonce") or ""))
            or str(inner.get("phone_id") or "") != phone_id
            or str(inner.get("phone_box_pub") or "") != phone_box_pub
        ):
            raise ValueError("Pairing payload mismatch")

        phone_sign_pub = str(inner.get("phone_sign_pub") or "")
        if len(_b64d(phone_sign_pub)) != 32:
            raise ValueError("Invalid Ed25519 public key length")

        # Consume single-use nonce only AFTER full AEAD authentication succeeds
        session["used"] = True
        _atomic_write_json(session_path, session, mode=0o600)

        phones = _read_json(phones_path, {})
        if not isinstance(phones, dict):
            phones = {}

        clean_label = str(inner.get("label") or "Parent Phone").strip()[:48] or "Parent Phone"
        phones[phone_id] = {
            "phone_id": phone_id,
            "label": clean_label,
            "sign_pub_b64": phone_sign_pub,
            "box_pub_b64": phone_box_pub,
            "platform": str(inner.get("platform") or "")[:16],
            "push_token": str(inner.get("push_token") or "")[:256],
            "paired_at": now,
            "last_seen": now,
        }
        _atomic_write_json(phones_path, phones, mode=0o600)

    ack_msg = f"pair2-ack:{ident['router_id']}:{phone_id}:{phone_sign_pub}:{phone_box_pub}:{expected}:{relay_url}"
    pair_sig = sign_ed25519(ident["sign_priv_b64"], ack_msg)
    return {
        "result": "ok",
        "v": 2,
        "router_id": ident["router_id"],
        "router_sign_pub": ident["sign_pub_b64"],
        "router_box_pub": ident["box_pub_b64"],
        "relay_url": relay_url,
        "phone_id": phone_id,
        "pair_sig": pair_sig,
    }


def complete_pairing(
    *,
    pairing_nonce: str,
    phone_id: str,
    label: str,
    phone_sign_pub: str,
    phone_box_pub: str,
    platform: str = "",
    push_token: str = "",
    relay_url: str = DEFAULT_RELAY_URL,
    identity_path: str = IDENTITY_PATH,
    session_path: str = PAIRING_SESSION_PATH,
    phones_path: str = PAIRED_PHONES_PATH,
    lock_path: str = RELAY_LOCK_PATH,
) -> Dict[str, Any]:
    """Validate and consume single-use pairing nonce, registering the parent phone."""
    # Validate key lengths before acquiring lock
    if len(_b64d(phone_sign_pub)) != 32 or len(_b64d(phone_box_pub)) != 32:
        raise ValueError("Invalid Ed25519 or X25519 public key length")
    uuid.UUID(phone_id)

    os.makedirs(os.path.dirname(lock_path) or "/var/run", exist_ok=True)
    with open(lock_path, "w") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        session = _read_json(session_path, {})
        now = int(time.time())
        expected = str(session.get("pairing_nonce") or "")
        if (
            not expected
            or session.get("used")
            or int(session.get("expires_at") or 0) < now
            or not secrets.compare_digest(expected, str(pairing_nonce or ""))
        ):
            raise ValueError("Pairing QR code is invalid or expired")

        # Consume nonce immediately (single-use)
        session["used"] = True
        _atomic_write_json(session_path, session, mode=0o600)

        ident = load_or_create_identity(identity_path)
        phones = _read_json(phones_path, {})
        if not isinstance(phones, dict):
            phones = {}

        clean_label = str(label or "Parent Phone").strip()[:48] or "Parent Phone"
        phones[phone_id] = {
            "phone_id": phone_id,
            "label": clean_label,
            "sign_pub_b64": phone_sign_pub,
            "box_pub_b64": phone_box_pub,
            "platform": str(platform or "")[:16],
            "push_token": str(push_token or "")[:256],
            "paired_at": now,
            "last_seen": now,
        }
        _atomic_write_json(phones_path, phones, mode=0o600)

    return {
        "result": "ok",
        "router_id": ident["router_id"],
        "router_sign_pub": ident["sign_pub_b64"],
        "router_box_pub": ident["box_pub_b64"],
        "relay_url": relay_url,
        "phone_id": phone_id,
    }


def list_paired_phones(phones_path: str = PAIRED_PHONES_PATH) -> list:
    phones = _read_json(phones_path, {})
    if not isinstance(phones, dict):
        return []
    out = []
    for pid, p in phones.items():
        if isinstance(p, dict):
            out.append(
                {
                    "phone_id": pid,
                    "label": p.get("label", "Parent Phone"),
                    "platform": p.get("platform", ""),
                    "paired_at": p.get("paired_at", 0),
                    "last_seen": p.get("last_seen", 0),
                    "has_push": bool(str(p.get("push_token") or "").strip()),
                }
            )
    out.sort(key=lambda x: x.get("paired_at", 0), reverse=True)
    return out


def revoke_paired_phone(
    phone_id: str,
    phones_path: str = PAIRED_PHONES_PATH,
    lock_path: str = RELAY_LOCK_PATH,
) -> bool:
    os.makedirs(os.path.dirname(lock_path) or "/var/run", exist_ok=True)
    with open(lock_path, "w") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        phones = _read_json(phones_path, {})
        if isinstance(phones, dict) and phone_id in phones:
            del phones[phone_id]
            _atomic_write_json(phones_path, phones, mode=0o600)
            return True
    return False


# ---------------------------------------------------------------------------
# Zero-Dependency RFC 6455 TLS WebSocket Client
# ---------------------------------------------------------------------------

class SimpleWebSocketClient:
    """Minimal RFC 6455 WebSocket client over stdlib socket + ssl."""

    def __init__(self, url: str, headers: Dict[str, str], timeout: float = 15.0):
        self.url = url
        self.headers = headers
        self.timeout = timeout
        self.sock: Optional[socket.socket] = None

    def connect(self) -> None:
        parsed = urllib.parse.urlparse(self.url)
        if parsed.scheme != "wss":
            raise ValueError("Relay URL must use wss:// (encrypted TLS transport required)")
        host = parsed.hostname or ""
        if not host:
            raise ValueError("Relay URL missing hostname")
        port = parsed.port or 443
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        raw = socket.create_connection((host, port), timeout=self.timeout)
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        sock: socket.socket = ctx.wrap_socket(raw, server_hostname=host)
        sock.settimeout(self.timeout)

        ws_key = _b64e(os.urandom(16))
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}" + (f":{port}" if parsed.port else ""),
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
            "User-Agent: KiddoGate-OPNsense/3.3",
        ]
        for k, v in self.headers.items():
            req_lines.append(f"{k}: {v}")
        req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8")
        sock.sendall(req_bytes)

        # Read HTTP upgrade response headers
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise ConnectionError("Relay closed connection during handshake")
            buf += chunk
            if len(buf) > 16384:
                sock.close()
                raise ConnectionError("Handshake header too large")

        header_part = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        header_lines = header_part.splitlines()
        status_line = header_lines[0] if header_lines else ""
        if not status_line.startswith("HTTP/1.1 101"):
            sock.close()
            raise ConnectionError(f"WebSocket upgrade rejected: {status_line}")

        resp_headers: Dict[str, str] = {}
        for line in header_lines[1:]:
            if ":" in line:
                hk, hv = line.split(":", 1)
                resp_headers[hk.strip().lower()] = hv.strip()

        expected_accept = _b64e(
            hashlib.sha1(
                (ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
            ).digest()
        )
        if not hmac.compare_digest(resp_headers.get("sec-websocket-accept", ""), expected_accept):
            sock.close()
            raise ConnectionError("Invalid Sec-WebSocket-Accept header")
        if resp_headers.get("upgrade", "").lower() != "websocket" or "upgrade" not in resp_headers.get("connection", "").lower():
            sock.close()
            raise ConnectionError("Invalid WebSocket Upgrade/Connection headers")

        self.sock = sock

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if not self.sock:
            raise ConnectionError("WebSocket not connected")
        fin_op = 0x80 | (opcode & 0x0F)
        mask_key = os.urandom(4)
        length = len(payload)
        header = bytearray([fin_op])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def send_pong(self, data: bytes = b"") -> None:
        self._send_frame(0xA, data)

    def _recv_exact(self, n: int) -> bytes:
        assert self.sock is not None
        out = bytearray()
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("WebSocket EOF")
            out.extend(chunk)
        return bytes(out)

    def recv_text(self, wait_sec: float = 1.0) -> Optional[str]:
        """Wait up to `wait_sec` for a text frame. Returns None on poll timeout."""
        if not self.sock:
            raise ConnectionError("WebSocket not connected")
        r, _, _ = select.select([self.sock], [], [], wait_sec)
        if not r:
            return None

        b1, b2 = self._recv_exact(2)
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        if length > 512 * 1024:
            raise ConnectionError("Incoming frame exceeds 512 KB limit")

        mask_key = self._recv_exact(4) if masked else b""
        payload = self._recv_exact(length)
        if masked:
            payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

        if opcode == 0x8:  # Close
            raise ConnectionError("Relay sent close frame")
        if opcode == 0x9:  # Ping
            self.send_pong(payload)
            return None
        if opcode == 0xA:  # Pong
            return None
        if opcode == 0x1:  # Text
            return payload.decode("utf-8", errors="replace")
        return None

    def close(self) -> None:
        if self.sock:
            try:
                self._send_frame(0x8, b"")
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


# ---------------------------------------------------------------------------
# E2EE RPC Dispatcher & Persistent Relay Worker
# ---------------------------------------------------------------------------

_FAST_BOOTSTRAP_HOOK = None


def register_fast_bootstrap_hook(fn) -> None:
    """Register an in-memory bootstrap_lite provider from kiddogated.py (~15ms, zero PHP spawn)."""
    global _FAST_BOOTSTRAP_HOOK
    _FAST_BOOTSTRAP_HOOK = fn


def _envelope_fingerprint(envelope: Dict[str, Any]) -> str:
    raw = (
        f"{envelope.get('req_id') or ''}:{envelope.get('ts') or ''}:"
        f"{envelope.get('nonce') or ''}:{envelope.get('ciphertext') or ''}:"
        f"{envelope.get('sig') or ''}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _normalize_replay_entries(loaded: Any, now: float) -> Dict[str, Dict[str, Any]]:
    entries: Dict[str, Dict[str, Any]] = {}
    if not isinstance(loaded, dict):
        return entries
    for k, v in loaded.items():
        ks = str(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            ts = float(v)
            if now - ts <= 120:
                entries[ks] = {"ts": ts, "fp": "", "status": "done"}
        elif isinstance(v, dict):
            raw_ts = v.get("ts")
            if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
                ts = float(raw_ts)
                if now - ts <= 120:
                    rec: Dict[str, Any] = {
                        "ts": ts,
                        "fp": str(v.get("fp") or ""),
                        "status": str(v.get("status") or "done"),
                    }
                    if isinstance(v.get("resp"), dict):
                        rec["resp"] = v["resp"]
                    entries[ks] = rec
    return entries


_MAX_CACHED_RPC_RESPONSES = 64
_MAX_CACHED_RPC_RESP_BYTES = 16384


class RelayDispatcher:
    """Verifies, decrypts, executes allowlisted KiddoGate actions, and re-encrypts responses."""

    def __init__(
        self,
        identity_path: str = IDENTITY_PATH,
        phones_path: str = PAIRED_PHONES_PATH,
        action_executor=None,
        replay_path: Optional[str] = None,
    ):
        self.identity_path = identity_path
        self.phones_path = phones_path
        self.replay_path = replay_path or os.path.join(
            os.path.dirname(identity_path) or "/var/db", "kiddogate_replay_cache.json"
        )
        self.action_executor = action_executor or execute_local_api_action
        loaded_replay = _read_json(self.replay_path, {})
        now_init = time.time()
        norm = _normalize_replay_entries(loaded_replay, now_init)
        valid_pairs = [(k, float(v["ts"])) for k, v in norm.items()]
        # Bound startup load to newest 2,000 entries
        valid_pairs.sort(key=lambda kv: kv[1], reverse=True)
        self._seen_req_ids: Dict[str, float] = dict(valid_pairs[:2000])
        self.last_error: str = ""

    def _claim_or_get_cached(
        self, phone_id: str, req_id: str, env_fp: str
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        if not req_id or len(req_id) > 64:
            return ("reject", None)
        key = f"{phone_id}:{req_id}"
        lock_path = self.replay_path + ".lock"
        with _REPLAY_THREAD_LOCK:
            lock_fd = None
            try:
                os.makedirs(os.path.dirname(lock_path) or "/var/db", exist_ok=True)
                lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                loaded = _read_json(self.replay_path, {})
                now = time.time()
                seen = _normalize_replay_entries(loaded, now)
                if key in seen:
                    self._seen_req_ids = {k: float(v["ts"]) for k, v in seen.items()}
                    existing = seen[key]
                    if (
                        env_fp
                        and existing.get("fp") == env_fp
                        and existing.get("status") == "done"
                        and isinstance(existing.get("resp"), dict)
                    ):
                        return ("cached", existing["resp"])
                    return ("reject", None)
                if len(seen) >= 2000:
                    self._seen_req_ids = {k: float(v["ts"]) for k, v in seen.items()}
                    _log("Replay cache saturated (2000 unexpired entries); failing closed")
                    return ("reject", None)
                seen[key] = {"ts": now, "fp": env_fp, "status": "in_flight"}
                _atomic_write_json(self.replay_path, seen, mode=0o600)
                self._seen_req_ids = {k: float(v["ts"]) for k, v in seen.items()}
                return ("execute", None)
            except Exception as e:
                _log(f"Replay cache persistence failed (failing closed): {e}")
                return ("reject", None)
            finally:
                if lock_fd is not None:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    except Exception:
                        pass
                    try:
                        os.close(lock_fd)
                    except Exception:
                        pass

    def _store_cached_response(
        self, phone_id: str, req_id: str, env_fp: str, resp_env: Dict[str, Any]
    ) -> None:
        key = f"{phone_id}:{req_id}"
        lock_path = self.replay_path + ".lock"
        try:
            resp_size = len(json.dumps(resp_env, separators=(",", ":")))
        except Exception:
            resp_size = _MAX_CACHED_RPC_RESP_BYTES + 1
        with _REPLAY_THREAD_LOCK:
            lock_fd = None
            try:
                os.makedirs(os.path.dirname(lock_path) or "/var/db", exist_ok=True)
                lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                loaded = _read_json(self.replay_path, {})
                now = time.time()
                seen = _normalize_replay_entries(loaded, now)
                entry = seen.get(key) or {"ts": now, "fp": env_fp}
                entry["fp"] = env_fp
                entry["status"] = "done"
                if resp_size <= _MAX_CACHED_RPC_RESP_BYTES:
                    entry["resp"] = resp_env
                else:
                    entry.pop("resp", None)
                seen[key] = entry
                with_resp = [
                    (k, float(v["ts"]))
                    for k, v in seen.items()
                    if isinstance(v.get("resp"), dict)
                ]
                if len(with_resp) > _MAX_CACHED_RPC_RESPONSES:
                    with_resp.sort(key=lambda kv: kv[1], reverse=True)
                    for old_k, _ in with_resp[_MAX_CACHED_RPC_RESPONSES:]:
                        seen[old_k].pop("resp", None)
                _atomic_write_json(self.replay_path, seen, mode=0o600)
                self._seen_req_ids = {k: float(v["ts"]) for k, v in seen.items()}
            except Exception as e:
                _log(f"Failed caching RPC response for req_id={req_id}: {e}")
            finally:
                if lock_fd is not None:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    except Exception:
                        pass
                    try:
                        os.close(lock_fd)
                    except Exception:
                        pass

    def _check_and_record_replay(self, phone_id: str, req_id: str) -> bool:
        outcome, _ = self._claim_or_get_cached(phone_id, req_id, "")
        return outcome == "execute"

    def handle_rpc_envelope(self, envelope: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        self.last_error = ""
        if not isinstance(envelope, dict):
            self.last_error = "request_rejected"
            return None
        ident = load_or_create_identity(self.identity_path)
        phone_id = str(envelope.get("phone_id") or "")
        req_id = str(envelope.get("req_id") or "")
        if not req_id or len(req_id) > 64:
            self.last_error = "request_rejected"
            return None
        phones = _read_json(self.phones_path, {})
        phone = phones.get(phone_id) if isinstance(phones, dict) else None
        if not isinstance(phone, dict):
            _log(f"Rejected RPC from unknown/revoked phone_id={phone_id}")
            self.last_error = "phone_revoked"
            return None

        # Verify Ed25519 signature & decrypt BEFORE recording req_id (prevents replay-cache poisoning!)
        try:
            req_payload = decrypt_envelope(
                kind="req",
                envelope=envelope,
                my_box_priv_b64=ident["box_priv_b64"],
                peer_box_pub_b64=phone["box_pub_b64"],
                peer_sign_pub_b64=phone["sign_pub_b64"],
            )
        except Exception as e:
            _log(f"E2EE verification failed for phone_id={phone_id}: {e}")
            self.last_error = "request_rejected"
            return None

        env_fp = _envelope_fingerprint(envelope)
        outcome, cached_resp = self._claim_or_get_cached(phone_id, req_id, env_fp)
        if outcome == "cached" and cached_resp is not None:
            return cached_resp
        if outcome != "execute":
            _log(f"Rejected replayed req_id={req_id}")
            self.last_error = "request_rejected"
            return None

        # Update last_seen timestamp (throttled to once per 60s to avoid excess disk writes)
        now_int = int(time.time())
        if now_int - int(phone.get("last_seen") or 0) >= 60:
            try:
                phones[phone_id]["last_seen"] = now_int
                _atomic_write_json(self.phones_path, phones, mode=0o600)
            except Exception:
                pass

        action = str(req_payload.get("action") or "").strip()
        params = req_payload.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        if action not in ALLOWED_REMOTE_ACTIONS:
            resp_payload = {"result": "error", "message": f"Action not permitted remotely: {action}"}
        elif action == "register_push_token":
            resp_payload = self._save_push_token(phone_id, params)
        elif action == "get_push_prefs":
            resp_payload = self._get_push_prefs(phone_id)
        elif action == "save_push_prefs":
            resp_payload = self._save_push_prefs(phone_id, params)
        elif action == "test_push":
            resp_payload = send_encrypted_push_to_paired_phones(
                title="🔔 KiddoGate Test Alert",
                body="Encrypted push notifications are working!",
                event_type="test",
                target_phone_id=phone_id,
                sync_wait=True,
            )
        elif action in ("bootstrap_lite", "bootstrap") and _FAST_BOOTSTRAP_HOOK is not None:
            try:
                resp_payload = _FAST_BOOTSTRAP_HOOK(include_activity=(action == "bootstrap"))
            except Exception as exc:
                _log(f"Fast {action} fallback to PHP: {exc}")
                resp_payload = self.action_executor(action, params)
        else:
            resp_payload = self.action_executor(action, params)

        resp_env = encrypt_envelope(
            kind="res",
            router_id=ident["router_id"],
            phone_id=phone_id,
            req_id=req_id,
            payload=resp_payload,
            my_box_priv_b64=ident["box_priv_b64"],
            peer_box_pub_b64=phone["box_pub_b64"],
            my_sign_priv_b64=ident["sign_priv_b64"],
        )
        self._store_cached_response(phone_id, req_id, env_fp, resp_env)
        return resp_env

    def _save_push_token(self, phone_id: str, params: Dict[str, Any]) -> Dict[str, Any]:
        phones = _read_json(self.phones_path, {})
        if isinstance(phones, dict) and phone_id in phones:
            phones[phone_id]["push_token"] = str(params.get("push_token") or "")[:256]
            phones[phone_id]["platform"] = str(params.get("platform") or "")[:16]
            phones[phone_id]["last_seen"] = int(time.time())
            _atomic_write_json(self.phones_path, phones, mode=0o600)
            return {"result": "ok"}
        return {"result": "error", "message": "Phone not found"}

    def _get_push_prefs(self, phone_id: str) -> Dict[str, Any]:
        phones = _read_json(self.phones_path, {})
        if isinstance(phones, dict) and phone_id in phones:
            saved = phones[phone_id].get("push_prefs")
            merged = dict(DEFAULT_PUSH_PREFS)
            if isinstance(saved, dict):
                for k in DEFAULT_PUSH_PREFS:
                    if k in saved:
                        merged[k] = bool(saved[k])
            return {"result": "ok", "prefs": merged}
        return {"result": "error", "message": "Phone not found"}

    def _save_push_prefs(self, phone_id: str, params: Dict[str, Any]) -> Dict[str, Any]:
        phones = _read_json(self.phones_path, {})
        if isinstance(phones, dict) and phone_id in phones:
            raw_prefs = params.get("prefs") if isinstance(params.get("prefs"), dict) else params
            cur = dict(DEFAULT_PUSH_PREFS)
            existing = phones[phone_id].get("push_prefs")
            if isinstance(existing, dict):
                for k in DEFAULT_PUSH_PREFS:
                    if k in existing:
                        cur[k] = bool(existing[k])
            for k in DEFAULT_PUSH_PREFS:
                if k in raw_prefs:
                    cur[k] = bool(raw_prefs[k])
            phones[phone_id]["push_prefs"] = cur
            phones[phone_id]["last_seen"] = int(time.time())
            _atomic_write_json(self.phones_path, phones, mode=0o600)
            return {"result": "ok", "prefs": cur}
        return {"result": "error", "message": "Phone not found"}


def _ws_to_push_http_url(ws_url: str) -> str:
    clean = (ws_url or DEFAULT_RELAY_URL).strip()
    if not clean.startswith("wss://"):
        raise ValueError("Push relay URL must use wss:// (HTTPS transport required)")
    base = "https://" + clean[6:]
    if base.endswith("/v1/router/ws"):
        base = base[: -len("/v1/router/ws")]
    return base.rstrip("/") + "/v1/push"


def send_encrypted_push_to_paired_phones(
    title: str,
    body: str,
    event_type: str = "alert",
    extra: Optional[Dict[str, Any]] = None,
    relay_ws_url: str = DEFAULT_RELAY_URL,
    target_phone_id: str = "",
    sync_wait: bool = False,
) -> Dict[str, Any]:
    """Encrypt a push alert per paired phone and dispatch via relay.kiddogate.com/v1/push."""
    phones = _read_json(PAIRED_PHONES_PATH, {})
    if not isinstance(phones, dict) or not phones:
        return {"result": "skipped", "reason": "No paired phones"}

    targets = []
    for pid, p in phones.items():
        if not isinstance(p, dict):
            continue
        if target_phone_id and pid != target_phone_id:
            continue
        tok = str(p.get("push_token") or "").strip()
        if not tok:
            continue
        if event_type != "test" and event_type in DEFAULT_PUSH_PREFS:
            saved_p = p.get("push_prefs")
            enabled = DEFAULT_PUSH_PREFS[event_type]
            if isinstance(saved_p, dict) and event_type in saved_p:
                enabled = bool(saved_p[event_type])
            if not enabled:
                continue
        targets.append((pid, p, tok))

    if not targets:
        return {"result": "skipped", "reason": "No push tokens registered yet"}

    ident = load_or_create_identity()
    push_url = _ws_to_push_http_url(relay_ws_url)

    def _deliver() -> Dict[str, Any]:
        sent = 0
        last_err = ""
        for pid, p, tok in targets:
            try:
                now_ts = int(time.time())
                nonce = os.urandom(12)
                nonce_b64 = _b64e(nonce)
                key = derive_session_key(
                    ident["box_priv_b64"], p["box_pub_b64"], ident["router_id"], pid
                )
                aad = f"push:{ident['router_id']}:{pid}:{now_ts}".encode("utf-8")
                pt_obj = {
                    "title": str(title)[:100],
                    "body": str(body)[:300],
                    "event_type": str(event_type)[:32],
                    "ts": now_ts,
                }
                if isinstance(extra, dict):
                    pt_obj.update(extra)
                ct = ChaCha20Poly1305(key).encrypt(
                    nonce, json.dumps(pt_obj, separators=(",", ":")).encode("utf-8"), aad
                )
                ct_b64 = _b64e(ct)
                plat = str(p.get("platform") or "ios").strip().lower()
                tok_clean = str(tok).strip()
                ev_clean = str(event_type or "").strip().lower()
                ct_hash = hashlib.sha256(ct_b64.encode("utf-8")).hexdigest()
                sig_b64 = sign_ed25519(
                    ident["sign_priv_b64"],
                    f"push:{ident['router_id']}:{pid}:{now_ts}:{nonce_b64}",
                )
                relay_sig_b64 = sign_ed25519(
                    ident["sign_priv_b64"],
                    f"push2:{ident['router_id']}:{pid}:{plat}:{tok_clean}:{ev_clean}:{now_ts}:{nonce_b64}:{ct_hash}",
                )
                req_body = json.dumps(
                    {
                        "v": 1,
                        "router_id": ident["router_id"],
                        "phone_id": pid,
                        "platform": plat,
                        "push_token": tok_clean,
                        "ts": now_ts,
                        "nonce": nonce_b64,
                        "ciphertext": ct_b64,
                        "sig": sig_b64,
                        "relay_sig": relay_sig_b64,
                        "event_type": ev_clean,
                    }
                ).encode("utf-8")
                req = urllib.request.Request(
                    push_url,
                    data=req_body,
                    headers={
                        "Content-Type": "application/json",
                        "User-Agent": "KiddoGate-OPNsense/3.3",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=8) as resp:
                    if 200 <= resp.status < 300:
                        sent += 1
            except Exception as exc:
                last_err = str(exc)
                _log(f"Encrypted push delivery failed for {pid}: {exc}")
        return {"result": "ok" if sent > 0 else "error", "sent": sent, "message": last_err}

    if sync_wait:
        return _deliver()
    threading.Thread(target=_deliver, name="kiddogate-push", daemon=True).start()
    return {"result": "queued", "targets": len(targets)}


def execute_local_api_action(action: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """Execute an allowlisted KiddoGate action via local PHP CLI bridge (no network/TLS hops)."""
    if action not in ALLOWED_REMOTE_ACTIONS:
        return {"result": "error", "message": "Forbidden action"}
    try:
        env = os.environ.copy()
        env["KIDDOGATE_RELAY_BRIDGE"] = "1"
        payload = json.dumps({"action": action, "params": params})
        res = subprocess.run(
            [PHP_CLI_BIN, API_PHP_PATH],
            input=payload,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            check=False,
        )
        out = (res.stdout or "").strip()
        if not out:
            return {"result": "error", "message": res.stderr.strip() or "Empty API response"}
        return json.loads(out)
    except Exception as e:
        return {"result": "error", "message": f"Local API bridge error: {e}"}


class RelayClientThread(threading.Thread):
    """Background daemon thread maintaining the outbound E2EE WebSocket to Cloudflare."""

    def __init__(self, get_config_fn, stop_event: threading.Event):
        super().__init__(name="kiddogate-relay", daemon=True)
        self.get_config_fn = get_config_fn
        self.stop_event = stop_event
        self.dispatcher = RelayDispatcher()

    def _write_status(self, connected: bool, relay_url: str, last_error: str = "") -> None:
        try:
            ident = load_or_create_identity()
            _atomic_write_json(
                RELAY_STATUS_PATH,
                {
                    "connected": connected,
                    "router_id": ident["router_id"],
                    "relay_url": relay_url,
                    "last_error": last_error[:200],
                    "updated_at": int(time.time()),
                },
                mode=0o644,
            )
        except Exception:
            pass

    def run(self) -> None:
        backoff = 2.0
        while not self.stop_event.is_set():
            enabled, relay_url = self.get_config_fn()
            relay_url = (relay_url or DEFAULT_RELAY_URL).strip()
            if not enabled:
                self._write_status(False, relay_url, "")
                self.stop_event.wait(5.0)
                backoff = 2.0
                continue

            ws: Optional[SimpleWebSocketClient] = None
            try:
                ident = load_or_create_identity()
                ts = int(time.time())
                sig = sign_ed25519(ident["sign_priv_b64"], f"connect:{ident['router_id']}:{ts}")
                headers = {
                    "X-Router-Id": ident["router_id"],
                    "X-Router-Ts": str(ts),
                    "X-Router-Pub": ident["sign_pub_b64"],
                    "X-Router-Sig": sig,
                }
                ws = SimpleWebSocketClient(relay_url, headers)
                ws.connect()
                _log(f"Connected to KiddoGate E2EE relay ({relay_url})")
                self._write_status(True, relay_url, "")
                backoff = 2.0
                last_ping = time.time()

                while not self.stop_event.is_set():
                    still_enabled, new_url = self.get_config_fn()
                    if not still_enabled or (new_url or DEFAULT_RELAY_URL).strip() != relay_url:
                        break

                    msg = ws.recv_text(wait_sec=1.0)
                    now = time.time()
                    if now - last_ping >= 45.0:
                        ws.send_text("ping")
                        last_ping = now

                    if not msg or msg == "pong":
                        continue

                    try:
                        frame = json.loads(msg)
                    except Exception:
                        continue
                    if not isinstance(frame, dict):
                        continue

                    if frame.get("type") == "rpc" and isinstance(frame.get("envelope"), dict):
                        env_in = frame["envelope"]
                        resp_env = self.dispatcher.handle_rpc_envelope(env_in)
                        if resp_env:
                            ws.send_text(json.dumps({"type": "rpc_response", "response": resp_env}))
                        else:
                            ws.send_text(json.dumps({
                                "type": "rpc_error",
                                "req_id": str(env_in.get("req_id") or ""),
                                "phone_id": str(env_in.get("phone_id") or ""),
                                "error": self.dispatcher.last_error or "request_rejected",
                            }))
            except Exception as e:
                _log(f"Relay disconnected: {e} (retrying in {int(backoff)}s)")
                self._write_status(False, relay_url, str(e))
                self.stop_event.wait(backoff)
                backoff = min(60.0, backoff * 2.0)
            finally:
                if ws:
                    ws.close()
        self._write_status(False, DEFAULT_RELAY_URL, "")


def _cli_main() -> int:
    parser = argparse.ArgumentParser(description="KiddoGate E2EE Relay & Pairing CLI")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--create-pairing", action="store_true")
    parser.add_argument("--lan-url", default="")
    parser.add_argument("--relay-url", default=DEFAULT_RELAY_URL)
    parser.add_argument("--complete-pairing", action="store_true")
    parser.add_argument("--revoke", default="")
    args = parser.parse_args()

    try:
        if args.status:
            ident = load_or_create_identity()
            st = _read_json(RELAY_STATUS_PATH, {})
            print(
                json.dumps(
                    {
                        "result": "ok",
                        "router_id": ident["router_id"],
                        "connected": bool(st.get("connected", False)),
                        "relay_url": st.get("relay_url") or DEFAULT_RELAY_URL,
                        "last_error": st.get("last_error", ""),
                        "updated_at": st.get("updated_at", 0),
                        "paired_phones": list_paired_phones(),
                    }
                )
            )
            return 0

        if args.create_pairing:
            qr = create_pairing_session(lan_url=args.lan_url, relay_url=args.relay_url)
            print(json.dumps({"result": "ok", "pairing": qr}))
            return 0

        if args.complete_pairing:
            raw = sys.stdin.read()
            body = json.loads(raw or "{}")
            if int(body.get("v") or 0) != 2 or not body.get("ciphertext"):
                raise ValueError("Encrypted pairing v2 is required (please update the KiddoGate app to 1.0.2+)")
            out = complete_pairing_v2(
                phone_id=str(body.get("phone_id") or ""),
                phone_box_pub=str(body.get("phone_box_pub") or ""),
                nonce_b64=str(body.get("nonce") or ""),
                ciphertext_b64=str(body.get("ciphertext") or ""),
                relay_url=args.relay_url,
            )
            print(json.dumps(out))
            return 0

        if args.revoke:
            ok = revoke_paired_phone(args.revoke)
            print(json.dumps({"result": "ok" if ok else "not_found", "phone_id": args.revoke}))
            return 0

        parser.print_help()
        return 1
    except Exception as e:
        print(json.dumps({"result": "error", "message": str(e)}))
        return 1


if __name__ == "__main__":
    sys.exit(_cli_main())
