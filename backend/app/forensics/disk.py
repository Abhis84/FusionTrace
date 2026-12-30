"""Disk Forensics Engine backed by The Sleuth Kit (plus optional pytsk3 / libewf)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import zipfile

from .base import (
    ArtifactRecord,
    EngineResult,
    ForensicAdapter,
    ProgressCallback,
    detect_signature,
    get_binary_version,
    has_binary,
    has_python_module,
    normalize_utc,
    safe_run,
    sha256_bytes,
)

SUSPICIOUS_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".sh", ".elf"}
DOUBLE_EXT_RE = re.compile(r"\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt)\.(exe|scr|bat|cmd|ps1|vbs|js|hta)$", re.I)
TEMP_PATH_RE = re.compile(r"(^|/)(tmp|temp|appdata/local/temp|users/public|\.cache)/", re.I)


class DiskForensicsAdapter(ForensicAdapter):
    engine = "disk"
    display_name = "Disk Forensics"
    description = "Partition detection, filesystem metadata, directory traversal, deleted entries, hashing, and signature checks via The Sleuth Kit."
    supported_types = ("disk_image", "e01_image", "binary_file")
    install_hint = "Install sleuthkit (fls, mmls, fsstat, icat, ils, tsk_recover). For E01 images install ewf-tools / libewf and optionally pytsk3/pyewf."

    def check_dependencies(self) -> dict:
        bins = {name: bool(has_binary(name)) for name in ("mmls", "fsstat", "fls", "ils", "icat", "tsk_recover", "ewfinfo")}
        py_mods = {"pytsk3": has_python_module("pytsk3"), "pyewf": has_python_module("pyewf")}
        tsk_ready = bins["fls"] and bins["fsstat"] and bins["mmls"]
        ewf_ready = bins["ewfinfo"] or py_mods["pyewf"]
        version = get_binary_version("fls", "-V")
        missing = [k for k, v in bins.items() if not v and k != "ewfinfo"]
        optional_missing = [k for k, v in {**py_mods, "ewfinfo": bins["ewfinfo"]}.items() if not v]
        return {
            "engine": self.engine,
            "available": tsk_ready,
            "version": version,
            "tools": {**bins, **py_mods},
            "e01_supported": ewf_ready,
            "missing_required": missing,
            "missing_optional": optional_missing,
            "install_hint": self.install_hint,
        }

    def validate_input(self, evidence_type: str, filename: str, path: Path) -> None:
        if evidence_type not in self.supported_types:
            raise ValueError(f"Unsupported evidence type for disk engine: {evidence_type}")
        if not path.is_file():
            raise ValueError("Evidence file is missing on disk")
        if evidence_type == "e01_image" and not (has_binary("ewfinfo") or has_python_module("pyewf")):
            raise ValueError("E01 image analysis requires libewf/ewfinfo or pyewf, which are not installed on this host")

    def _parse_mmls(self, text: str) -> list[dict]:
        partitions: list[dict] = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith(("DOS", "GUID", "Units", "Slot", "Meta", "---")):
                continue
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            slot, _meta, start, end, length, desc = parts
            if not (start.isdigit() and end.isdigit() and length.isdigit()):
                continue
            if any(skip in desc.lower() for skip in ("unallocated", "primary table", "safety table", "gpt header", "partition table")):
                continue
            partitions.append({
                "slot": slot,
                "start_sector": int(start),
                "end_sector": int(end),
                "length_sectors": int(length),
                "description": desc.strip(),
            })
        return partitions

    def _parse_fsstat(self, text: str) -> dict:
        info: dict[str, str] = {}
        for line in text.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                key = key.strip()
                value = value.strip()
                if key in {"File System Type", "Volume Name", "Volume Serial Number", "Last Mount Time", "Last Write Time", "Block Size", "Sector Size", "Inode Count", "Block Count"}:
                    info[key] = value
        return info

    def _parse_bodyfile(self, text: str) -> list[dict]:
        """Parse TSK `fls -m / -r` bodyfile lines: MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime."""
        entries: list[dict] = []
        for raw_line in text.splitlines():
            parts = raw_line.split("|")
            if len(parts) < 11:
                continue
            _md5, name, inode, mode_as_string, uid, gid, size_str, atime, mtime, ctime, crtime = parts[:11]
            deleted = "(deleted)" in name or "(deleted-realloc)" in name
            clean_name = name.replace(" (deleted-realloc)", "").replace(" (deleted)", "").strip()
            if not clean_name or clean_name in {"/", "."}:
                continue
            is_dir = mode_as_string.startswith("d")
            try:
                size = int(size_str)
            except ValueError:
                size = 0
            entries.append({
                "name": clean_name,
                "inode": inode.strip(),
                "mode": mode_as_string.strip(),
                "uid": uid.strip(),
                "gid": gid.strip(),
                "size": size,
                "is_dir": is_dir,
                "deleted": deleted,
                "atime": atime.strip(),
                "mtime": mtime.strip(),
                "ctime": ctime.strip(),
                "crtime": crtime.strip(),
            })
        return entries

    def _is_suspicious(self, path_str: str, deleted: bool, signature: str | None) -> list[str]:
        reasons: list[str] = []
        name = Path(path_str).name
        suffix = Path(name).suffix.lower()
        if DOUBLE_EXT_RE.search(name):
            reasons.append("double_extension_masquerading")
        if suffix in SUSPICIOUS_EXTENSIONS and TEMP_PATH_RE.search(path_str):
            reasons.append("executable_in_temp_or_cache")
        if deleted and suffix in SUSPICIOUS_EXTENSIONS:
            reasons.append("deleted_executable")
        if signature:
            if signature in {"ELF executable", "PE/DOS executable"} and suffix in {".pdf", ".jpg", ".jpeg", ".png", ".txt", ".doc", ".docx"}:
                reasons.append("extension_signature_mismatch")
        return reasons

    def analyze(
        self,
        case_id: str,
        evidence_id: str,
        path: Path,
        evidence_type: str,
        filename: str,
        parameters: dict,
        progress: ProgressCallback | None = None,
    ) -> EngineResult:
        deps = self.check_dependencies()
        if not deps["available"]:
            raise RuntimeError(f"Disk forensics dependencies missing: {', '.join(deps['missing_required'])}. {self.install_hint}")

        max_files = int(parameters.get("max_files", 1000))
        max_hash_files = int(parameters.get("max_hash_files", 40))
        max_hash_bytes = int(parameters.get("max_hash_bytes", 2 * 1024 * 1024))
        artifacts: list[ArtifactRecord] = []
        warnings: list[str] = []
        raw: dict = {"evidence_filename": filename, "partitions": [], "filesystems": [], "unallocated_inode_count": 0}
        tool_name = "sleuthkit"

        if not deps["tools"]["pytsk3"]:
            warnings.append("pytsk3 not installed; using The Sleuth Kit CLI (mmls/fsstat/fls/icat) directly.")
        if evidence_type == "e01_image" and not deps["e01_supported"]:
            warnings.append("libewf/pyewf not installed; E01 support unavailable.")

        if evidence_type == "e01_image" and has_binary("ewfinfo"):
            if progress:
                progress(8, "Reading E01 metadata (ewfinfo)")
            ei_rc, ei_out, ei_err = safe_run(["ewfinfo", str(path)], timeout=60)
            ei_text = ei_out.decode("utf-8", errors="replace")
            raw["ewfinfo_stdout"] = ei_text[:12000]
            if ei_rc == 0:
                artifacts.append(ArtifactRecord(
                    artifact_type="e01_metadata",
                    source_type="disk",
                    file_path=filename,
                    extraction_tool="ewfinfo",
                    extraction_method="ewf_container_header",
                    source_reference=f"{evidence_id}:ewfinfo",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    raw_metadata={"ewfinfo": ei_text[:4000]},
                ))
            else:
                warnings.append(f"ewfinfo returned {ei_rc}: {ei_err.decode('utf-8', errors='replace')[:200]}")
            if has_binary("ewfverify"):
                ev_rc, ev_out, _ = safe_run(["ewfverify", str(path)], timeout=120)
                raw["ewfverify_rc"] = ev_rc
                raw["ewfverify_stdout"] = ev_out.decode("utf-8", errors="replace")[:4000]

        if progress:
            progress(10, "Detecting partitions (mmls)")
        rc, mmls_out, mmls_err = safe_run(["mmls", str(path)], timeout=60)
        mmls_text = mmls_out.decode("utf-8", errors="replace")
        partitions = self._parse_mmls(mmls_text) if rc == 0 else []
        raw["mmls_stdout"] = mmls_text[:20000]
        if rc != 0:
            raw["mmls_stderr"] = mmls_err.decode("utf-8", errors="replace")[:4000]

        targets = partitions if partitions else [{"slot": "raw", "start_sector": 0, "end_sector": 0, "length_sectors": 0, "description": "Unpartitioned filesystem / direct image"}]
        raw["partitions"] = partitions

        for part in partitions:
            artifacts.append(ArtifactRecord(
                artifact_type="disk_partition",
                source_type="disk",
                file_path=filename,
                extraction_tool="mmls",
                extraction_method="partition_table_scan",
                source_reference=f"{evidence_id}:slot={part['slot']}:offset={part['start_sector']}",
                case_id=case_id,
                evidence_id=evidence_id,
                raw_metadata=part,
            ))

        total_files = 0
        deleted_count = 0
        suspicious_count = 0
        hashed_count = 0
        carved_candidates = 0

        for idx, target in enumerate(targets):
            offset = target["start_sector"]
            pct = 20 + int((idx / max(len(targets), 1)) * 65)
            if progress:
                progress(pct, f"Inspecting filesystem at sector {offset} (fsstat/fls)")

            fs_args = ["fsstat", "-o", str(offset), str(path)] if offset > 0 else ["fsstat", str(path)]
            fs_rc, fs_out, fs_err = safe_run(fs_args, timeout=60)
            fs_text = fs_out.decode("utf-8", errors="replace")
            if fs_rc != 0:
                warnings.append(f"fsstat could not read offset {offset}: {fs_err.decode('utf-8', errors='replace').strip()[:200]}")
                continue
            fs_info = self._parse_fsstat(fs_text)
            raw["filesystems"].append({"offset": offset, "info": fs_info})
            artifacts.append(ArtifactRecord(
                artifact_type="filesystem_metadata",
                source_type="disk",
                file_path=filename,
                extraction_tool="fsstat",
                extraction_method="filesystem_superblock",
                source_reference=f"{evidence_id}:offset={offset}",
                case_id=case_id,
                evidence_id=evidence_id,
                raw_metadata={"offset": offset, **fs_info},
            ))

            # Unallocated inode check (honest indicator for recovery/carving availability).
            if has_binary("ils"):
                ils_args = ["ils", "-o", str(offset), str(path)] if offset > 0 else ["ils", str(path)]
                ils_rc, ils_out, _ = safe_run(ils_args, timeout=60)
                if ils_rc == 0:
                    unalloc_lines = [ln for ln in ils_out.decode("utf-8", errors="replace").splitlines() if ln and not ln.startswith(("class", "st_ino"))]
                    raw["unallocated_inode_count"] += len(unalloc_lines)
                    carved_candidates += len(unalloc_lines)

            fls_args = ["fls", "-r", "-m", "/", "-o", str(offset), str(path)] if offset > 0 else ["fls", "-r", "-m", "/", str(path)]
            fls_rc, fls_out, fls_err = safe_run(fls_args, timeout=120)
            fls_text = fls_out.decode("utf-8", errors="replace")
            if fls_rc != 0:
                warnings.append(f"fls failed at offset {offset}: {fls_err.decode('utf-8', errors='replace').strip()[:200]}")
                continue
            entries = self._parse_bodyfile(fls_text)
            raw.setdefault("fls_sample", []).extend(entries[:200])

            for entry in entries[:max_files]:
                total_files += 1
                if entry["deleted"]:
                    deleted_count += 1
                file_hash: str | None = None
                sig: str | None = None
                if (
                    not entry["is_dir"]
                    and entry["inode"]
                    and entry["inode"] != "0"
                    and hashed_count < max_hash_files
                    and 0 < entry["size"] <= max_hash_bytes
                ):
                    icat_args = ["icat", "-o", str(offset), str(path), entry["inode"]] if offset > 0 else ["icat", str(path), entry["inode"]]
                    ic_rc, ic_bytes, _ = safe_run(icat_args, timeout=30, max_bytes=max_hash_bytes)
                    if ic_rc == 0:
                        file_hash = sha256_bytes(ic_bytes)
                        sig = detect_signature(ic_bytes[:64])
                        hashed_count += 1

                reasons = self._is_suspicious(entry["name"], entry["deleted"], sig)
                if reasons:
                    suspicious_count += 1

                dt, orig_ts, norm_ts = normalize_utc(entry["mtime"], "unix")
                art_type = "deleted_file" if entry["deleted"] else ("directory" if entry["is_dir"] else "file_entry")
                artifacts.append(ArtifactRecord(
                    artifact_type=art_type,
                    source_type="disk",
                    timestamp=dt,
                    original_timestamp=orig_ts,
                    normalized_utc_timestamp=norm_ts,
                    file_path=entry["name"],
                    hash_value=file_hash,
                    extraction_tool=tool_name,
                    extraction_method="fls_bodyfile_icat",
                    source_reference=f"{evidence_id}:offset={offset}:inode={entry['inode']}",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    raw_metadata={
                        **entry,
                        "offset_sector": offset,
                        "signature": sig,
                        "suspicious": bool(reasons),
                        "suspicious_reasons": reasons,
                    },
                ))
                if reasons:
                    artifacts.append(ArtifactRecord(
                        artifact_type="suspicious_file",
                        source_type="disk",
                        timestamp=dt,
                        original_timestamp=orig_ts,
                        normalized_utc_timestamp=norm_ts,
                        file_path=entry["name"],
                        hash_value=file_hash,
                        extraction_tool=tool_name,
                        extraction_method="heuristic_indicator",
                        source_reference=f"{evidence_id}:offset={offset}:inode={entry['inode']}",
                        case_id=case_id,
                        evidence_id=evidence_id,
                        raw_metadata={"reasons": reasons, "signature": sig, "deleted": entry["deleted"]},
                    ))

        if progress:
            progress(95, "Finalizing disk forensics results")

        summary = {
            "partitions_found": len(partitions),
            "filesystems_parsed": len(raw["filesystems"]),
            "entries_extracted": total_files,
            "deleted_entries": deleted_count,
            "files_hashed": hashed_count,
            "suspicious_files": suspicious_count,
            "unallocated_inodes": carved_candidates,
            "total_artifacts": len(artifacts),
        }
        return EngineResult(
            summary=summary,
            artifacts=artifacts,
            raw_output=raw,
            warnings=warnings,
            tool_status=deps,
        )

    def recover_deleted_files(
        self,
        path: Path,
        evidence_id: str,
        out_zip_path: Path,
        offset: int | None = None,
        max_files: int = 200,
        max_bytes_per_file: int = 50 * 1024 * 1024,
    ) -> dict:
        """Recover unallocated/deleted files using tsk_recover into a read-only ZIP bundle."""
        if not has_binary("tsk_recover"):
            raise RuntimeError("tsk_recover (The Sleuth Kit) is not installed on this host.")
        if not path.is_file():
            raise ValueError("Disk image file is missing on disk")

        # Determine partition offsets when not explicitly specified.
        offsets: list[int]
        if offset is not None:
            offsets = [max(0, int(offset))]
        else:
            rc, mmls_out, _ = safe_run(["mmls", str(path)], timeout=60)
            parts = self._parse_mmls(mmls_out.decode("utf-8", errors="replace")) if rc == 0 else []
            offsets = [p["start_sector"] for p in parts] if parts else [0]

        recovered_files: list[dict] = []
        warnings: list[str] = []
        total_bytes = 0
        out_zip_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

        with tempfile.TemporaryDirectory() as tmp_dir, zipfile.ZipFile(out_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for off in offsets:
                if len(recovered_files) >= max_files:
                    warnings.append(f"Reached max_files cap ({max_files}); remaining files were skipped.")
                    break
                part_dir = Path(tmp_dir) / f"offset_{off}"
                part_dir.mkdir(parents=True, exist_ok=True)
                args = ["tsk_recover", "-o", str(off), str(path), str(part_dir)] if off > 0 else ["tsk_recover", str(path), str(part_dir)]
                rc, _, stderr = safe_run(args, timeout=180)
                if rc != 0:
                    warnings.append(f"tsk_recover at sector {off} returned {rc}: {stderr.decode('utf-8', errors='replace').strip()[:200]}")
                    continue

                for root_dir, _dirs, files in os.walk(part_dir, followlinks=False):
                    for fname in sorted(files):
                        if len(recovered_files) >= max_files:
                            break
                        fpath = Path(root_dir) / fname
                        if fpath.is_symlink() or not fpath.is_file():
                            continue
                        size = fpath.stat().st_size
                        if size > max_bytes_per_file:
                            warnings.append(f"Skipped {fname} ({size} bytes > {max_bytes_per_file} limit).")
                            continue
                        rel = fpath.relative_to(part_dir).as_posix()
                        arcname = f"offset_{off}/{rel}" if len(offsets) > 1 else rel
                        sha = hashlib.sha256()
                        head = bytearray()
                        with fpath.open("rb") as src:
                            while chunk := src.read(1024 * 1024):
                                if len(head) < 64:
                                    head.extend(chunk[: 64 - len(head)])
                                sha.update(chunk)
                        digest = sha.hexdigest()
                        sig = detect_signature(bytes(head))
                        zf.write(fpath, arcname=arcname)
                        total_bytes += size
                        recovered_files.append({
                            "name": arcname,
                            "offset_sector": off,
                            "size_bytes": size,
                            "sha256": digest,
                            "signature": sig,
                        })

            manifest = {
                "evidence_id": evidence_id,
                "tool": "tsk_recover",
                "mode": "unallocated_deleted_only",
                "offsets_scanned": offsets,
                "recovered_count": len(recovered_files),
                "total_bytes": total_bytes,
                "files": recovered_files,
                "warnings": warnings,
            }
            zf.writestr("recovery_manifest.json", json.dumps(manifest, indent=2))

        os.chmod(out_zip_path, 0o440)
        zip_sha = hashlib.sha256()
        with out_zip_path.open("rb") as zfh:
            while chunk := zfh.read(1024 * 1024):
                zip_sha.update(chunk)
        return {
            "recovered_count": len(recovered_files),
            "total_bytes": total_bytes,
            "zip_size_bytes": out_zip_path.stat().st_size,
            "zip_sha256": zip_sha.hexdigest(),
            "offsets_scanned": offsets,
            "files": recovered_files,
            "warnings": warnings,
        }
