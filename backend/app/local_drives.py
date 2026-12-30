"""Dynamic external drive discovery and consent-gated read-only in-place operations."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
from typing import Any

from .evidence_service import ALLOWED, hash_file
from .forensics.base import ArtifactRecord, detect_signature, normalize_utc

SUSPICIOUS_EXTS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".sh", ".elf"}
DOUBLE_EXT_RE = re.compile(r"\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt)\.(exe|scr|bat|cmd|ps1|vbs|js|hta)$", re.I)
TEMP_PATH_RE = re.compile(r"(^|/)(tmp|temp|appdata/local/temp|users/public|\.cache)/", re.I)

FORBIDDEN_ROOTS = (
    "/etc", "/proc", "/sys", "/boot", "/root", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var/run", "/var/lib/docker",
)

_lock = threading.Lock()
# Maps (user_id, resolved_root_str) -> grant metadata dict
_grants: dict[tuple[str, str], dict[str, Any]] = {}


def _is_forbidden_root(resolved: Path) -> bool:
    s = str(resolved)
    if s == "/":
        return True
    for bad in FORBIDDEN_ROOTS:
        if s == bad or s.startswith(bad + "/"):
            return True
    return False


def _is_external_candidate(dev: dict[str, Any], parent_tran: str | None = None) -> bool:
    tran = (dev.get("tran") or parent_tran or "").lower()
    mp = str(dev.get("mountpoint") or "")
    if mp in {"/", "/var", "/home", "/boot", "/boot/efi", "[SWAP]"}:
        return False
    if mp.startswith(("/media/", "/run/media/", "/mnt/")):
        return True
    if tran == "usb" or bool(dev.get("rm")) or bool(dev.get("hotplug")):
        return True
    return False


def discover_external_drives() -> list[dict[str, Any]]:
    """Discover USB/removable/external disks and partitions via lsblk (read-only, no sudo)."""
    lsblk = shutil.which("lsblk")
    if not lsblk:
        return []
    try:
        completed = subprocess.run(
            [lsblk, "-J", "-o", "NAME,PATH,SIZE,TYPE,MOUNTPOINT,FSTYPE,LABEL,MODEL,RM,TRAN,HOTPLUG"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return []
        data = json.loads(completed.stdout)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return []

    results: list[dict[str, Any]] = []
    for dev in data.get("blockdevices", []):
        if dev.get("type") == "loop":
            continue
        parent_tran = (dev.get("tran") or "").lower()
        parent_model = (dev.get("model") or "").strip()
        children = dev.get("children") or []
        disk_is_ext = _is_external_candidate(dev, parent_tran)
        child_items = []
        for ch in children:
            if not (_is_external_candidate(ch, parent_tran) or disk_is_ext):
                continue
            mp = ch.get("mountpoint")
            mp_str = str(mp) if mp and mp != "[SWAP]" else None
            path_str = str(ch.get("path") or f"/dev/{ch.get('name')}")
            child_items.append({
                "name": ch.get("name"),
                "path": path_str,
                "size": ch.get("size"),
                "type": ch.get("type"),
                "fstype": ch.get("fstype"),
                "label": ch.get("label"),
                "mountpoint": mp_str,
                "mounted": bool(mp_str),
                "readable": bool(os.access(mp_str, os.R_OK)) if mp_str else bool(os.access(path_str, os.R_OK)),
            })
        if disk_is_ext or child_items:
            mp = dev.get("mountpoint")
            mp_str = str(mp) if mp and mp != "[SWAP]" else None
            path_str = str(dev.get("path") or f"/dev/{dev.get('name')}")
            results.append({
                "name": dev.get("name"),
                "path": path_str,
                "size": dev.get("size"),
                "type": dev.get("type"),
                "model": parent_model or "External storage device",
                "transport": parent_tran or "unknown",
                "removable": bool(dev.get("rm")),
                "hotplug": bool(dev.get("hotplug")),
                "mountpoint": mp_str,
                "mounted": bool(mp_str),
                "readable": bool(os.access(mp_str, os.R_OK)) if mp_str else bool(os.access(path_str, os.R_OK)),
                "partitions": child_items,
            })
    return results


def grant_access(user_id: str, target_path: str, label: str = "") -> dict[str, Any]:
    resolved = Path(target_path).expanduser().resolve()
    if _is_forbidden_root(resolved):
        raise ValueError(f"Access to system directory '{resolved}' is forbidden.")
    if not resolved.exists():
        raise ValueError(f"Path does not exist: '{resolved}'. Ensure the external drive is mounted.")
    if not resolved.is_dir():
        raise ValueError(f"Path must be a mounted directory/folder: '{resolved}'.")
    if not os.access(resolved, os.R_OK):
        raise PermissionError(f"Read permission denied for '{resolved}'.")
    key = (user_id, str(resolved))
    meta = {
        "root_path": str(resolved),
        "label": label.strip() or resolved.name or str(resolved),
        "granted_at": datetime.now(timezone.utc).isoformat(),
        "mode": "read_only_in_place",
    }
    with _lock:
        _grants[key] = meta
    return meta


def revoke_access(user_id: str, target_path: str) -> bool:
    resolved = str(Path(target_path).expanduser().resolve())
    with _lock:
        return _grants.pop((user_id, resolved), None) is not None


def list_grants(user_id: str) -> list[dict[str, Any]]:
    with _lock:
        return [dict(v) for (uid, _), v in _grants.items() if uid == user_id]


def is_path_authorized(user_id: str | None, file_path: Path, allow_any_user: bool = False) -> bool:
    resolved = file_path.resolve()
    if _is_forbidden_root(resolved):
        return False
    with _lock:
        for (uid, root_str) in _grants:
            if not allow_any_user and uid != user_id:
                continue
            root = Path(root_str)
            if resolved == root or resolved.is_relative_to(root):
                return True
    return False


def browse_directory(user_id: str, root_path: str, subpath: str = "") -> dict[str, Any]:
    root = Path(root_path).expanduser().resolve()
    if not is_path_authorized(user_id, root):
        raise PermissionError("Access not granted for this drive/folder. Click 'Allow Access' first.")
    clean_sub = subpath.replace("\\", "/").lstrip("/")
    target = (root / clean_sub).resolve() if clean_sub else root
    if not (target == root or target.is_relative_to(root)):
        raise ValueError("Path traversal outside the granted drive is blocked.")
    if not target.is_dir():
        raise ValueError("Target is not a directory.")

    entries: list[dict[str, Any]] = []
    with os.scandir(target) as it:
        for entry in sorted(it, key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower())):
            if len(entries) >= 300:
                break
            try:
                if entry.is_symlink():
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                st = entry.stat(follow_symlinks=False)
                ext = Path(entry.name).suffix.lower() if not is_dir else ""
                resolved_entry = Path(entry.path).resolve()
                rel = resolved_entry.relative_to(root).as_posix()
                entries.append({
                    "name": entry.name,
                    "rel_path": rel,
                    "full_path": str(resolved_entry),
                    "is_dir": is_dir,
                    "size_bytes": 0 if is_dir else st.st_size,
                    "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                    "extension": ext,
                    "supported_evidence": ext in ALLOWED if not is_dir else False,
                })
            except (OSError, ValueError):
                continue
    rel_current = "" if target == root else target.relative_to(root).as_posix()
    return {"root_path": str(root), "current_subpath": rel_current, "entries": entries}


def hash_in_place(user_id: str, file_path: str) -> dict[str, Any]:
    target = Path(file_path).expanduser().resolve()
    if not is_path_authorized(user_id, target):
        raise PermissionError("Access not granted for this file path.")
    if not target.is_file():
        raise ValueError("Target path is not a regular file.")
    size, sha256, sha512 = hash_file(target)
    return {
        "full_path": str(target),
        "filename": target.name,
        "size_bytes": size,
        "sha256": sha256,
        "sha512": sha512,
        "uploaded": False,
    }


def _find_external_partition(device_path: str) -> dict[str, Any] | None:
    for drv in discover_external_drives():
        if drv.get("path") == device_path:
            return drv
        for part in drv.get("partitions", []):
            if part.get("path") == device_path:
                return part
    return None


def mount_external_partition(device_path: str) -> dict[str, Any]:
    """Mount a detected external/USB partition strictly read-only via udisksctl (no sudo)."""
    udisks = shutil.which("udisksctl")
    if not udisks:
        raise RuntimeError("udisksctl is not installed on this host.")
    part = _find_external_partition(device_path)
    if not part:
        raise ValueError(f"Device '{device_path}' is not a detected external/USB drive partition.")
    if part.get("mountpoint"):
        return {"device": device_path, "mountpoint": part["mountpoint"], "already_mounted": True, "read_only": True}

    completed = subprocess.run(
        [udisks, "mount", "-b", device_path, "-o", "ro", "--no-user-interaction"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    if completed.returncode != 0:
        err = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(f"Could not mount {device_path} read-only: {err[:300]}")
    # Re-query lsblk to get the authoritative mount point.
    refreshed = _find_external_partition(device_path)
    mp = refreshed.get("mountpoint") if refreshed else None
    if not mp:
        # Parse fallback from "Mounted /dev/sda2 at /media/user/LABEL."
        out = completed.stdout.strip().rstrip(".")
        if " at " in out:
            mp = out.split(" at ", 1)[1].strip()
    return {"device": device_path, "mountpoint": mp, "already_mounted": False, "read_only": True, "output": completed.stdout.strip()}


def _revoke_grants_under(mountpoint: str) -> int:
    mp = Path(mountpoint).resolve()
    removed = 0
    with _lock:
        for key in list(_grants):
            grant_root = Path(_grants[key]["root_path"]).resolve()
            if grant_root == mp or grant_root.is_relative_to(mp):
                del _grants[key]
                removed += 1
    return removed


def unmount_external_partition(device_path: str) -> dict[str, Any]:
    """Safely unmount a detected external/USB partition via udisksctl."""
    udisks = shutil.which("udisksctl")
    if not udisks:
        raise RuntimeError("udisksctl is not installed on this host.")
    part = _find_external_partition(device_path)
    if not part:
        raise ValueError(f"Device '{device_path}' is not a detected external/USB drive partition.")
    old_mp = part.get("mountpoint")
    if not old_mp:
        return {"device": device_path, "unmounted": True, "already_unmounted": True, "grants_revoked": 0}
    completed = subprocess.run(
        [udisks, "unmount", "-b", device_path, "--no-user-interaction"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    if completed.returncode != 0:
        err = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(f"Could not unmount {device_path}: {err[:300]}")
    revoked = _revoke_grants_under(str(old_mp))
    return {"device": device_path, "unmounted": True, "grants_revoked": revoked, "output": completed.stdout.strip()}


def scan_mounted_drive_forensics(
    user_id: str,
    root_path: str,
    case_id: str,
    evidence_id: str,
    max_files: int = 1000,
    max_hash_files: int = 80,
    max_hash_bytes: int = 2 * 1024 * 1024,
) -> dict[str, Any]:
    """Read-only in-place forensic scan of a mounted external drive (zero upload)."""
    root = Path(root_path).expanduser().resolve()
    if not is_path_authorized(user_id, root):
        raise PermissionError("Access not granted for this external drive. Click 'Allow Access' first.")
    if not root.is_dir():
        raise ValueError("Granted drive path is not a directory.")

    artifacts: list[ArtifactRecord] = []
    warnings: list[str] = []
    total_files = 0
    total_bytes = 0
    hashed_count = 0
    suspicious_count = 0
    ext_counts: dict[str, int] = {}

    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for fname in sorted(filenames):
            if total_files >= max_files:
                warnings.append(f"Reached max_files limit ({max_files}); remaining files were not scanned.")
                break
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            try:
                st = fpath.stat(follow_symlinks=False)
                if not fpath.is_file():
                    continue
                rel = fpath.resolve().relative_to(root).as_posix()
                size = st.st_size
                total_files += 1
                total_bytes += size
                ext = fpath.suffix.lower() or "(none)"
                ext_counts[ext] = ext_counts.get(ext, 0) + 1

                head = b""
                file_hash: str | None = None
                try:
                    with fpath.open("rb", buffering=0) as fh:
                        head = fh.read(64)
                        if hashed_count < max_hash_files and 0 < size <= max_hash_bytes:
                            h = hashlib.sha256()
                            h.update(head)
                            while chunk := fh.read(1024 * 1024):
                                h.update(chunk)
                            file_hash = h.hexdigest()
                            hashed_count += 1
                except OSError:
                    pass

                sig = detect_signature(head)
                reasons: list[str] = []
                if DOUBLE_EXT_RE.search(fname):
                    reasons.append("double_extension_masquerading")
                if ext in SUSPICIOUS_EXTS and TEMP_PATH_RE.search(rel):
                    reasons.append("executable_in_temp_or_cache")
                if sig in {"ELF executable", "PE/DOS executable"} and ext in {".pdf", ".jpg", ".jpeg", ".png", ".txt", ".doc", ".docx"}:
                    reasons.append("extension_signature_mismatch")
                if reasons:
                    suspicious_count += 1

                dt, orig_ts, norm_ts = normalize_utc(st.st_mtime, "unix")
                artifacts.append(ArtifactRecord(
                    artifact_type="file_entry",
                    source_type="disk",
                    timestamp=dt,
                    original_timestamp=orig_ts,
                    normalized_utc_timestamp=norm_ts,
                    file_path=rel,
                    hash_value=file_hash,
                    extraction_tool="fusiontrace_hdd_scanner",
                    extraction_method="in_place_readonly_walk",
                    source_reference=f"{evidence_id}:hdd:{rel}",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    raw_metadata={"size_bytes": size, "extension": ext, "signature": sig, "suspicious": bool(reasons), "suspicious_reasons": reasons, "uploaded": False},
                ))
                if reasons:
                    artifacts.append(ArtifactRecord(
                        artifact_type="suspicious_file",
                        source_type="disk",
                        timestamp=dt,
                        original_timestamp=orig_ts,
                        normalized_utc_timestamp=norm_ts,
                        file_path=rel,
                        hash_value=file_hash,
                        extraction_tool="fusiontrace_hdd_scanner",
                        extraction_method="heuristic_indicator",
                        source_reference=f"{evidence_id}:hdd:{rel}",
                        case_id=case_id,
                        evidence_id=evidence_id,
                        raw_metadata={"reasons": reasons, "signature": sig, "size_bytes": size, "uploaded": False},
                    ))
            except OSError:
                continue
        if total_files >= max_files:
            break

    top_exts = dict(sorted(ext_counts.items(), key=lambda x: x[1], reverse=True)[:12])
    return {
        "summary": {
            "files_scanned": total_files,
            "total_bytes": total_bytes,
            "files_hashed": hashed_count,
            "suspicious_files": suspicious_count,
            "top_extensions": top_exts,
            "total_artifacts": len(artifacts),
            "source_mode": "external_drive_readonly_no_upload",
        },
        "artifacts": artifacts,
        "warnings": warnings,
    }
