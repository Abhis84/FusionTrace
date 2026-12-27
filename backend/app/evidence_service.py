"""Chunked evidence I/O and tamper-evident custody helpers."""
import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .models import CustodyEvent, Evidence

CHUNK_SIZE = 1024 * 1024
ALLOWED = {
    ".raw": "disk_image", ".img": "disk_image", ".dd": "disk_image", ".001": "disk_image",
    ".e01": "e01_image", ".ex01": "e01_image", ".mem": "memory_dump", ".dmp": "memory_dump",
    ".lime": "memory_dump", ".vmem": "memory_dump", ".pcap": "pcap", ".pcapng": "pcapng",
    ".sqlite": "browser_database", ".sqlite3": "browser_database", ".db": "database_or_backup",
    ".ab": "android_backup", ".tar": "mobile_backup_or_archive", ".zip": "mobile_backup_or_archive",
    ".log": "log", ".txt": "text_file", ".json": "structured_file", ".xml": "structured_file",
    ".plist": "ios_backup_file", ".bin": "binary_file", ".dat": "binary_file", ".evtx": "system_log",
}


def safe_filename(value: str) -> str:
    # Normalize both POSIX and Windows separators, then keep only a display name.
    name = value.replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip().strip(".")
    if not name or name in {".", ".."}:
        raise HTTPException(422, "A safe filename is required")
    return name[:512]


def validate_extension(filename: str) -> str:
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED:
        raise HTTPException(415, f"Unsupported evidence file extension: {suffix or '(none)'}")
    return ALLOWED[suffix]


def validate_header(filename: str, head: bytes) -> str:
    suffix = Path(filename).suffix.lower()
    evidence_type = validate_extension(filename)
    if suffix in {".pcap", ".pcapng"}:
        pcap = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}
        valid = (suffix == ".pcap" and head[:4] in pcap) or (suffix == ".pcapng" and head[:4] == b"\x0a\x0d\x0d\x0a")
        if not valid:
            raise HTTPException(415, "File signature does not match the declared packet capture type")
    if suffix in {".sqlite", ".sqlite3", ".db"} and head and not head.startswith(b"SQLite format 3\x00"):
        # .db may be an Android/iOS backup component; retain it as a generic database/backup.
        if suffix != ".db":
            raise HTTPException(415, "File signature does not match a SQLite database")
    if suffix in {".e01", ".ex01"} and len(head) >= 4 and head[:4] not in {b"EVF\x09", b"EVF\x01"}:
        raise HTTPException(415, "File signature does not match an E01 image")
    return evidence_type


def storage_root() -> Path:
    path = Path(get_settings().storage_dir).expanduser().resolve()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def hash_file(path: Path) -> tuple[int, str, str]:
    sha256, sha512 = hashlib.sha256(), hashlib.sha512()
    size = 0
    with path.open("rb", buffering=0) as stream:
        while chunk := stream.read(CHUNK_SIZE):
            size += len(chunk)
            sha256.update(chunk)
            sha512.update(chunk)
    return size, sha256.hexdigest(), sha512.hexdigest()


def _utc_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def custody_event(db: Session, evidence: Evidence, user_id: str | None, action: str, metadata: dict | None = None) -> CustodyEvent:
    prior = db.scalar(select(CustodyEvent).where(CustodyEvent.evidence_id == evidence.id).order_by(CustodyEvent.created_at.desc(), CustodyEvent.id.desc()).limit(1))
    event = CustodyEvent(evidence_id=evidence.id, user_id=user_id, action=action, previous_event_id=prior.id if prior else None, event_metadata=metadata or {}, event_hash="")
    db.add(event)
    db.flush()
    payload = {"id": event.id, "evidence_id": evidence.id, "user_id": user_id, "action": action, "previous_event_id": event.previous_event_id, "event_metadata": event.event_metadata, "created_at": _utc_iso(event.created_at)}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    event.event_hash = hmac.new(get_settings().secret_key.encode(), canonical, hashlib.sha256).hexdigest()
    return event


def verify_custody(events: list[CustodyEvent]) -> bool:
    if not events:
        return True
    by_id = {event.id: event for event in events}
    roots = [event for event in events if event.previous_event_id is None]
    if len(roots) != 1 or len(by_id) != len(events):
        return False
    current = roots[0]
    visited: set[str] = set()
    key = get_settings().secret_key.encode()
    while current:
        if current.id in visited:
            return False
        visited.add(current.id)
        payload = {"id": current.id, "evidence_id": current.evidence_id, "user_id": current.user_id, "action": current.action, "previous_event_id": current.previous_event_id, "event_metadata": current.event_metadata, "created_at": _utc_iso(current.created_at)}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        digest = hmac.new(key, canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(digest, current.event_hash):
            return False
        children = [event for event in events if event.previous_event_id == current.id]
        if len(children) > 1:
            return False
        current = children[0] if children else None
    return len(visited) == len(events)
