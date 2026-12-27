import base64
import hashlib
import hmac
import json
import secrets
import time
from uuid import uuid4

from .config import get_settings

_N = 2**14
_R = 8
_P = 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${base64.urlsafe_b64encode(salt).decode()}${base64.urlsafe_b64encode(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, n, r, p, salt_encoded, digest_encoded = stored.split("$")
        if algorithm != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(salt_encoded)
        expected = base64.urlsafe_b64decode(digest_encoded)
        actual = hashlib.scrypt(password.encode(), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def create_token(user_id: str, role: str) -> tuple[str, str, int]:
    expires_at = int(time.time()) + 8 * 60 * 60
    session_id = str(uuid4())
    payload = _encode(json.dumps({"sub": user_id, "role": role, "jti": session_id, "exp": expires_at}).encode())
    signature = hmac.new(get_settings().secret_key.encode(), payload.encode(), hashlib.sha256).digest()
    return f"{payload}.{_encode(signature)}", session_id, expires_at


def read_token(token: str) -> dict:
    try:
        payload, signature = token.split(".", 1)
        expected = hmac.new(get_settings().secret_key.encode(), payload.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _decode(signature)):
            raise ValueError("Invalid token signature")
        data = json.loads(_decode(payload))
        if int(data["exp"]) <= int(time.time()) or not data.get("jti"):
            raise ValueError("Token expired or missing session ID")
        return data
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid or expired token") from exc


def create_download_ticket(evidence_id: str, working_copy: bool, user_id: str, ttl_seconds: int = 120) -> tuple[str, int]:
    expires_at = int(time.time()) + ttl_seconds
    payload = _encode(json.dumps({
        "kind": "ev_dl",
        "ev": evidence_id,
        "wc": bool(working_copy),
        "sub": user_id,
        "exp": expires_at,
    }).encode())
    sig = hmac.new(get_settings().secret_key.encode(), payload.encode(), hashlib.sha256).digest()
    return f"{payload}.{_encode(sig)}", ttl_seconds


def read_download_ticket(ticket: str, expected_evidence_id: str, expected_working_copy: bool) -> dict:
    try:
        payload, sig = ticket.split(".", 1)
        expected = hmac.new(get_settings().secret_key.encode(), payload.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _decode(sig)):
            raise ValueError("Invalid ticket signature")
        data = json.loads(_decode(payload))
        if (
            data.get("kind") != "ev_dl"
            or int(data["exp"]) <= int(time.time())
            or data.get("ev") != expected_evidence_id
            or bool(data.get("wc")) != bool(expected_working_copy)
        ):
            raise ValueError("Ticket scope mismatch or expired")
        return data
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid or expired download ticket") from exc
