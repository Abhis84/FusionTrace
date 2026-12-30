"""Network Forensics Engine backed by tshark/capinfos (plus optional Zeek / Scapy)."""
from __future__ import annotations

from collections import Counter
import hashlib
import os
from pathlib import Path
import re
import tempfile

from .base import (
    ArtifactRecord,
    EngineResult,
    ForensicAdapter,
    ProgressCallback,
    get_binary_version,
    has_binary,
    has_python_module,
    normalize_utc,
    safe_run,
)

SUSPICIOUS_PORTS = {4444, 5555, 6667, 1337, 31337, 8443, 9001}
SUSPICIOUS_UA_RE = re.compile(r"(curl|wget|python-requests|powershell|sqlmap|nmap|nikto|metasploit)", re.I)
VALID_KEYLOG_LABELS = frozenset({
    "CLIENT_RANDOM",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET",
    "EARLY_EXPORTER_SECRET",
    "CLIENT_EARLY_TRAFFIC_SECRET",
    "RSA",
})
HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{16,1024}$")
PEM_KEY_HEADER_RE = re.compile(r"-----BEGIN (RSA |ENCRYPTED )?PRIVATE KEY-----")


class NetworkForensicsAdapter(ForensicAdapter):
    engine = "network"
    display_name = "Network Forensics"
    description = "PCAP/PCAPNG packet metadata, IP/port/protocol analysis, DNS, HTTP, TLS SNI metadata, conversations, and suspicious indicators via tshark."
    supported_types = ("pcap", "pcapng")
    install_hint = "Install tshark (wireshark-cli). Optional: install zeek and scapy for extended protocol enrichment."

    def check_dependencies(self) -> dict:
        bins = {name: bool(has_binary(name)) for name in ("tshark", "capinfos", "zeek")}
        scapy_ok = has_python_module("scapy")
        version = get_binary_version("tshark", "--version")
        zeek_ver = get_binary_version("zeek", "--version") if bins["zeek"] else None
        scapy_ver = None
        if scapy_ok:
            try:
                import scapy
                scapy_ver = getattr(scapy, "__version__", "installed")
            except Exception:
                scapy_ver = "installed"
        return {
            "engine": self.engine,
            "available": bins["tshark"],
            "version": version,
            "tools": {**bins, "zeek": zeek_ver or bins["zeek"], "scapy": scapy_ver or scapy_ok},
            "missing_required": [] if bins["tshark"] else ["tshark"],
            "missing_optional": [k for k, v in {"capinfos": bins["capinfos"], "zeek": bins["zeek"], "scapy": scapy_ok}.items() if not v],
            "install_hint": self.install_hint,
        }

    def validate_input(self, evidence_type: str, filename: str, path: Path) -> None:
        if evidence_type not in self.supported_types:
            raise ValueError(f"Unsupported evidence type for network engine: {evidence_type}")
        if not path.is_file():
            raise ValueError("Packet capture file is missing on disk")
        with path.open("rb", buffering=0) as stream:
            head = stream.read(4)
        valid_pcap = head in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}
        valid_pcapng = head == b"\x0a\x0d\x0d\x0a"
        if not (valid_pcap or valid_pcapng):
            raise ValueError("File magic bytes do not match PCAP or PCAPNG")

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
            raise RuntimeError(f"tshark is not installed on this host. {self.install_hint}")

        max_packets = min(int(parameters.get("max_packets", 5000)), 50000)
        warnings: list[str] = []
        if not deps["tools"]["zeek"]:
            warnings.append("Zeek is not installed; protocol summaries were generated with tshark.")
        if not deps["tools"]["scapy"]:
            warnings.append("Scapy is not installed; packet extraction used tshark.")

        raw: dict = {"evidence_filename": filename, "encrypted_payload_decrypted": False, "capinfos": ""}
        if deps["tools"]["capinfos"] and progress:
            progress(10, "Reading capture metadata (capinfos)")
        if deps["tools"]["capinfos"]:
            ci_rc, ci_out, _ = safe_run(["capinfos", str(path)], timeout=30)
            if ci_rc == 0:
                raw["capinfos"] = ci_out.decode("utf-8", errors="replace")[:8000]

        if progress:
            progress(25, "Extracting packets and protocol metadata (tshark)")

        fields = [
            "frame.number", "frame.time_epoch", "ip.src", "ip.dst",
            "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport",
            "udp.srcport", "udp.dstport", "_ws.col.Protocol", "frame.len",
            "dns.qry.name", "dns.a", "http.request.method", "http.host",
            "http.request.uri", "http.user_agent", "http.response.code",
            "tls.handshake.extensions_server_name", "tls.handshake.version",
        ]
        argv = ["tshark", "-r", str(path), "-c", str(max_packets), "-T", "fields", "-E", "separator=\t", "-E", "quote=n"]
        for f in fields:
            argv.extend(["-e", f])

        rc, out, err = safe_run(argv, timeout=120)
        if rc != 0:
            raise RuntimeError(f"tshark failed: {err.decode('utf-8', errors='replace').strip()[:400]}")

        lines = [ln for ln in out.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        raw["packets_sampled"] = len(lines)
        src_ips: Counter[str] = Counter()
        dst_ips: Counter[str] = Counter()
        protocols: Counter[str] = Counter()
        ports: Counter[str] = Counter()
        conversations: Counter[tuple[str, str, str, str]] = Counter()
        dns_queries: Counter[str] = Counter()
        tls_seen = 0
        http_seen = 0
        suspicious_count = 0
        total_bytes = 0
        artifacts: list[ArtifactRecord] = []
        raw_rows: list[dict] = []

        if progress:
            progress(60, f"Analyzing {len(lines)} extracted packets")

        for line in lines:
            cols = line.split("\t")
            while len(cols) < len(fields):
                cols.append("")
            row = dict(zip(fields, cols))
            if len(raw_rows) < 300:
                raw_rows.append(row)

            frame_num = row["frame.number"]
            dt, orig_ts, norm_ts = normalize_utc(row["frame.time_epoch"], "unix")
            src = row["ip.src"] or row["ipv6.src"]
            dst = row["ip.dst"] or row["ipv6.dst"]
            sport = row["tcp.srcport"] or row["udp.srcport"]
            dport = row["tcp.dstport"] or row["udp.dstport"]
            proto = row["_ws.col.Protocol"] or "UNKNOWN"
            try:
                flen = int(row["frame.len"] or 0)
            except ValueError:
                flen = 0
            total_bytes += flen
            protocols[proto] += 1
            if src:
                src_ips[src] += 1
            if dst:
                dst_ips[dst] += 1
            if dport:
                ports[dport] += 1
            if src and dst:
                conversations[(src, dst, dport or "", proto)] += 1

            # DNS artifacts
            dns_name = row["dns.qry.name"].split(",")[0].strip() if row["dns.qry.name"] else ""
            if dns_name:
                dns_queries[dns_name] += 1
                artifacts.append(ArtifactRecord(
                    artifact_type="dns_query",
                    source_type="network",
                    timestamp=dt,
                    original_timestamp=orig_ts,
                    normalized_utc_timestamp=norm_ts,
                    ip_address=dst or src or None,
                    extraction_tool="tshark",
                    extraction_method="tshark_fields",
                    source_reference=f"{evidence_id}:frame={frame_num}",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    raw_metadata={"query": dns_name, "answer": row["dns.a"], "src_ip": src, "dst_ip": dst, "frame": frame_num},
                ))
                if len(dns_name) > 55 or dns_name.count(".") >= 6:
                    suspicious_count += 1
                    artifacts.append(ArtifactRecord(
                        artifact_type="suspicious_network",
                        source_type="network",
                        timestamp=dt,
                        original_timestamp=orig_ts,
                        normalized_utc_timestamp=norm_ts,
                        ip_address=dst or src or None,
                        extraction_tool="tshark",
                        extraction_method="dns_tunneling_heuristic",
                        source_reference=f"{evidence_id}:frame={frame_num}",
                        case_id=case_id,
                        evidence_id=evidence_id,
                        raw_metadata={"reason": "unusually_long_or_deep_dns_query", "query": dns_name, "length": len(dns_name)},
                    ))

            # HTTP metadata artifacts
            if row["http.request.method"] or row["http.response.code"]:
                http_seen += 1
                ua = row["http.user_agent"]
                artifacts.append(ArtifactRecord(
                    artifact_type="http_request" if row["http.request.method"] else "http_response",
                    source_type="network",
                    timestamp=dt,
                    original_timestamp=orig_ts,
                    normalized_utc_timestamp=norm_ts,
                    ip_address=dst or src or None,
                    extraction_tool="tshark",
                    extraction_method="tshark_fields",
                    source_reference=f"{evidence_id}:frame={frame_num}",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    raw_metadata={
                        "method": row["http.request.method"],
                        "host": row["http.host"],
                        "uri": row["http.request.uri"],
                        "user_agent": ua,
                        "status_code": row["http.response.code"],
                        "src_ip": src,
                        "dst_ip": dst,
                    },
                ))
                if ua and SUSPICIOUS_UA_RE.search(ua):
                    suspicious_count += 1
                    artifacts.append(ArtifactRecord(
                        artifact_type="suspicious_network",
                        source_type="network",
                        timestamp=dt,
                        original_timestamp=orig_ts,
                        normalized_utc_timestamp=norm_ts,
                        ip_address=dst or src or None,
                        extraction_tool="tshark",
                        extraction_method="http_user_agent_indicator",
                        source_reference=f"{evidence_id}:frame={frame_num}",
                        case_id=case_id,
                        evidence_id=evidence_id,
                        raw_metadata={"reason": "automated_or_tool_user_agent", "user_agent": ua, "host": row["http.host"]},
                    ))

            # TLS metadata (never claims decrypted payload)
            sni = row["tls.handshake.extensions_server_name"]
            if sni or row["tls.handshake.version"]:
                tls_seen += 1
                artifacts.append(ArtifactRecord(
                    artifact_type="tls_metadata",
                    source_type="network",
                    timestamp=dt,
                    original_timestamp=orig_ts,
                    normalized_utc_timestamp=norm_ts,
                    ip_address=dst or src or None,
                    extraction_tool="tshark",
                    extraction_method="tshark_fields",
                    source_reference=f"{evidence_id}:frame={frame_num}",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    raw_metadata={
                        "sni": sni,
                        "tls_version": row["tls.handshake.version"],
                        "src_ip": src,
                        "dst_ip": dst,
                        "encrypted_payload_decrypted": False,
                    },
                ))

            # Suspicious destination port indicator
            if dport.isdigit() and int(dport) in SUSPICIOUS_PORTS:
                suspicious_count += 1
                artifacts.append(ArtifactRecord(
                    artifact_type="suspicious_network",
                    source_type="network",
                    timestamp=dt,
                    original_timestamp=orig_ts,
                    normalized_utc_timestamp=norm_ts,
                    ip_address=dst or None,
                    extraction_tool="tshark",
                    extraction_method="suspicious_port_indicator",
                    source_reference=f"{evidence_id}:frame={frame_num}",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    raw_metadata={"reason": "non_standard_high_risk_port", "src_ip": src, "dst_ip": dst, "dst_port": int(dport), "src_port": sport},
                ))

        # Add aggregated network conversations
        for (src, dst, dport, proto), count in conversations.most_common(100):
            artifacts.append(ArtifactRecord(
                artifact_type="network_conversation",
                source_type="network",
                ip_address=dst,
                extraction_tool="tshark",
                extraction_method="conversation_aggregation",
                source_reference=f"{evidence_id}:conv={src}->{dst}:{dport}/{proto}",
                case_id=case_id,
                evidence_id=evidence_id,
                raw_metadata={"src_ip": src, "dst_ip": dst, "dst_port": dport, "protocol": proto, "packet_count": count},
            ))

        raw["sample_packets"] = raw_rows
        raw["top_src_ips"] = src_ips.most_common(20)
        raw["top_dst_ips"] = dst_ips.most_common(20)
        raw["protocols"] = protocols.most_common(20)
        raw["top_ports"] = ports.most_common(20)

        # Optional Scapy streaming enrichment (layer counts, TCP flags, ARP/ICMP, scan fan-out).
        scapy_enrichment: dict | None = None
        if deps["tools"]["scapy"]:
            if progress:
                progress(80, "Running Scapy packet-layer enrichment")
            try:
                from scapy.utils import PcapReader  # type: ignore
                from scapy.layers.inet import IP, TCP, UDP, ICMP  # type: ignore
                from scapy.layers.l2 import ARP  # type: ignore

                layer_counts: Counter[str] = Counter()
                tcp_flags: Counter[str] = Counter()
                syn_targets: dict[str, set[int]] = {}
                scapy_pkts = 0
                ttls: list[int] = []
                with PcapReader(str(path)) as reader:
                    for pkt in reader:
                        scapy_pkts += 1
                        if pkt.haslayer(IP):
                            layer_counts["IPv4"] += 1
                            if len(ttls) < 2000:
                                ttls.append(int(pkt[IP].ttl))
                        if pkt.haslayer(TCP):
                            layer_counts["TCP"] += 1
                            flags_str = str(pkt[TCP].flags)
                            tcp_flags[flags_str] += 1
                            if "S" in flags_str and "A" not in flags_str and pkt.haslayer(IP):
                                syn_targets.setdefault(pkt[IP].src, set()).add(int(pkt[TCP].dport))
                        if pkt.haslayer(UDP):
                            layer_counts["UDP"] += 1
                        if pkt.haslayer(ICMP):
                            layer_counts["ICMP"] += 1
                        if pkt.haslayer(ARP):
                            layer_counts["ARP"] += 1
                        if scapy_pkts >= max_packets:
                            break
                scan_suspects = {src: sorted(dports)[:20] for src, dports in syn_targets.items() if len(dports) >= 15}
                for src, dports in scan_suspects.items():
                    suspicious_count += 1
                    artifacts.append(ArtifactRecord(
                        artifact_type="suspicious_network",
                        source_type="network",
                        ip_address=src,
                        extraction_tool="scapy",
                        extraction_method="scapy_syn_fanout_indicator",
                        source_reference=f"{evidence_id}:scapy:syn_fanout={src}",
                        case_id=case_id,
                        evidence_id=evidence_id,
                        raw_metadata={"reason": "tcp_syn_port_scan_fanout", "src_ip": src, "unique_ports": len(dports), "sample_ports": dports},
                    ))
                scapy_enrichment = {
                    "packets_inspected": scapy_pkts,
                    "layer_counts": dict(layer_counts),
                    "tcp_flags": dict(tcp_flags.most_common(12)),
                    "ttl_min": min(ttls) if ttls else None,
                    "ttl_max": max(ttls) if ttls else None,
                    "syn_scan_suspects": scan_suspects,
                }
                raw["scapy_enrichment"] = scapy_enrichment
            except Exception as exc:
                warnings.append(f"Scapy enrichment skipped due to error: {exc}")

        # Optional Zeek enrichment executed safely inside a temporary directory.
        zeek_logs_parsed: dict[str, int] = {}
        if deps["tools"]["zeek"]:
            if progress:
                progress(90, "Running Zeek protocol enrichment")
            with tempfile.TemporaryDirectory() as zdir:
                z_rc, _, z_err = safe_run(["zeek", "-C", "-r", str(path)], timeout=120, cwd=zdir)
                if z_rc == 0:
                    for log_name in ("conn.log", "dns.log", "http.log", "ssl.log"):
                        log_path = Path(zdir) / log_name
                        if not log_path.is_file():
                            continue
                        rows_parsed = self._parse_zeek_log(log_path)
                        zeek_logs_parsed[log_name] = len(rows_parsed)
                        raw.setdefault("zeek_logs", {})[log_name] = rows_parsed[:100]
                        for idx, zrow in enumerate(rows_parsed[:200]):
                            dt, orig_ts, norm_ts = normalize_utc(zrow.get("ts"), "unix")
                            artifacts.append(ArtifactRecord(
                                artifact_type=f"zeek_{log_name.removesuffix('.log')}",
                                source_type="network",
                                timestamp=dt,
                                original_timestamp=orig_ts,
                                normalized_utc_timestamp=norm_ts,
                                ip_address=zrow.get("id.resp_h") or zrow.get("id.orig_h") or None,
                                extraction_tool="zeek",
                                extraction_method="zeek_log_parse",
                                source_reference=f"{evidence_id}:zeek:{log_name}:row={idx + 1}",
                                case_id=case_id,
                                evidence_id=evidence_id,
                                raw_metadata=zrow,
                            ))
                else:
                    warnings.append(f"Zeek returned exit code {z_rc}: {z_err.decode('utf-8', errors='replace')[:200]}")

        summary = {
            "packets_analyzed": len(lines),
            "total_bytes": total_bytes,
            "unique_src_ips": len(src_ips),
            "unique_dst_ips": len(dst_ips),
            "dns_queries": sum(dns_queries.values()),
            "http_events": http_seen,
            "tls_handshakes": tls_seen,
            "conversations": len(conversations),
            "suspicious_indicators": suspicious_count,
            "protocols": dict(protocols.most_common(10)),
            "encrypted_payload_decrypted": False,
            "scapy_enabled": scapy_enrichment is not None,
            "zeek_logs_parsed": zeek_logs_parsed,
            "total_artifacts": len(artifacts),
        }
        return EngineResult(
            summary=summary,
            artifacts=artifacts,
            raw_output=raw,
            warnings=warnings,
            tool_status=deps,
        )

    @staticmethod
    def _parse_zeek_log(log_path: Path) -> list[dict[str, str]]:
        fields: list[str] = []
        rows: list[dict[str, str]] = []
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("#fields\t"):
                fields = line.split("\t")[1:]
            elif line.startswith("#") or not line.strip() or not fields:
                continue
            else:
                cols = line.split("\t")
                rows.append({fields[i]: cols[i] if i < len(cols) else "" for i in range(len(fields))})
        return rows

    @staticmethod
    def _validate_keylog(text: str) -> list[str]:
        """Validate NSS SSLKEYLOGFILE format strictly and return accepted lines."""
        valid: list[str] = []
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 3 or parts[0] not in VALID_KEYLOG_LABELS:
                continue
            if HEX_TOKEN_RE.match(parts[1]) and HEX_TOKEN_RE.match(parts[2]):
                valid.append(" ".join(parts))
        if not valid:
            raise ValueError(
                "No valid NSS SSLKEYLOGFILE entries found. Expected lines such as "
                "'CLIENT_RANDOM <hex> <hex>' or 'CLIENT_TRAFFIC_SECRET_0 <hex> <hex>'."
            )
        return valid

    @staticmethod
    def _decode_hex_preview(hex_str: str, max_bytes: int = 4096) -> tuple[str, bool]:
        """Convert tshark colon-separated or plain hex bytes into a safe readable preview."""
        clean = hex_str.replace(":", "").replace(",", "").strip()
        if not clean:
            return "", False
        if len(clean) > max_bytes * 2:
            clean = clean[: max_bytes * 2]
        if len(clean) % 2 == 1:
            clean = clean[:-1]
        try:
            raw = bytes.fromhex(clean)
        except ValueError:
            return "", False
        printable = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
        if raw and (printable / len(raw)) >= 0.72:
            return raw.decode("utf-8", errors="replace"), True
        return raw[:256].hex(), False

    def extract_payloads(
        self,
        case_id: str,
        evidence_id: str,
        path: Path,
        keylog_text: str | None = None,
        rsa_key_bytes: bytes | None = None,
        rsa_password: str = "",
        max_packets: int = 5000,
        max_payloads: int = 120,
    ) -> dict:
        """
        Extract cleartext application payloads and decrypt TLS payloads ONLY when
        the investigator supplies authorized key material (SSLKEYLOGFILE or RSA private key).
        Key material is written only to a 0o600 temp file and deleted immediately.
        """
        deps = self.check_dependencies()
        if not deps["available"]:
            raise RuntimeError(f"tshark is not installed on this host. {self.install_hint}")

        cap = max(100, min(int(max_packets), 50000))
        validated_lines: list[str] = []
        key_fingerprints: dict[str, str] = {}
        key_mode = "none"
        warnings: list[str] = []

        if keylog_text and keylog_text.strip():
            validated_lines = self._validate_keylog(keylog_text)
            key_fingerprints["keylog_sha256"] = hashlib.sha256("\n".join(validated_lines).encode("utf-8")).hexdigest()[:16]
            key_fingerprints["keylog_entries"] = str(len(validated_lines))
            key_mode = "sslkeylogfile"

        if rsa_key_bytes:
            header_text = rsa_key_bytes[:1024].decode("utf-8", errors="ignore")
            if not PEM_KEY_HEADER_RE.search(header_text):
                raise ValueError("RSA key file must be a valid PEM private key ('-----BEGIN ... PRIVATE KEY-----').")
            if any(ch in rsa_password for ch in ('"', "\n", "\r", "\\")):
                raise ValueError("RSA key password contains unsupported control characters.")
            key_fingerprints["rsa_key_sha256"] = hashlib.sha256(rsa_key_bytes).hexdigest()[:16]
            key_mode = "sslkeylogfile+rsa_key" if validated_lines else "rsa_key"

        fields = [
            "frame.number", "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
            "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
            "_ws.col.Protocol", "_ws.col.Info",
            "tls.record.content_type", "tls.app_data_proto",
            "http.request.method", "http.host", "http.request.uri", "http.response.code",
            "http.content_type", "http.file_data",
            "http2.headers.method", "http2.headers.path", "http2.headers.status", "http2.data.data",
            "tcp.payload", "data.data",
        ]

        with tempfile.TemporaryDirectory() as key_dir:
            argv = ["tshark", "-r", str(path), "-c", str(cap)]
            if validated_lines:
                kpath = Path(key_dir) / "keys.log"
                kpath.write_text("\n".join(validated_lines) + "\n", encoding="utf-8")
                os.chmod(kpath, 0o600)
                argv.extend(["-o", f"tls.keylog_file:{kpath}"])
            if rsa_key_bytes:
                rpath = Path(key_dir) / "server.key"
                rpath.write_bytes(rsa_key_bytes)
                os.chmod(rpath, 0o600)
                argv.extend(["-o", f'uat:rsa_keys:"{rpath}","{rsa_password}"'])

            argv.extend(["-T", "fields", "-E", "separator=\t", "-E", "quote=n"])
            for f in fields:
                argv.extend(["-e", f])

            rc, out, err = safe_run(argv, timeout=120)
            if rc != 0:
                stderr_msg = err.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"tshark payload extraction failed: {stderr_msg[:350]}")

            # Collect reassembled decrypted TLS stream transcripts when key material is supplied.
            decrypted_streams: list[dict] = []
            if key_mode != "none":
                s_argv = ["tshark", "-r", str(path), "-c", str(cap)]
                if validated_lines:
                    s_argv.extend(["-o", f"tls.keylog_file:{Path(key_dir) / 'keys.log'}"])
                if rsa_key_bytes:
                    s_argv.extend(["-o", f'uat:rsa_keys:"{Path(key_dir) / "server.key"}","{rsa_password}"'])
                s_argv.extend(["-T", "fields", "-e", "tcp.stream", "-Y", "tls.record.content_type == 23 || http || http2"])
                st_rc, st_out, _ = safe_run(s_argv, timeout=60)
                stream_ids: list[str] = []
                if st_rc == 0:
                    seen: set[str] = set()
                    for tok in st_out.decode("utf-8", errors="replace").split():
                        if tok.isdigit() and tok not in seen:
                            seen.add(tok)
                            stream_ids.append(tok)
                            if len(stream_ids) >= 20:
                                break
                for sid in stream_ids:
                    f_argv = ["tshark", "-r", str(path), "-q"]
                    if validated_lines:
                        f_argv.extend(["-o", f"tls.keylog_file:{Path(key_dir) / 'keys.log'}"])
                    if rsa_key_bytes:
                        f_argv.extend(["-o", f'uat:rsa_keys:"{Path(key_dir) / "server.key"}","{rsa_password}"'])
                    f_argv.extend(["-z", f"follow,tls,ascii,{sid}"])
                    frc, fout, _ = safe_run(f_argv, timeout=30)
                    if frc != 0:
                        continue
                    text = fout.decode("utf-8", errors="replace")
                    marker = "==================================================================="
                    body = text.split(marker, 1)[-1].rsplit(marker, 1)[0].strip() if marker in text else ""
                    if body and len(body) > 0:
                        # Exclude headers-only empty stream summaries (tshark prints Node 0 / Node 1 lines).
                        lines_body = [ln for ln in body.splitlines() if ln.strip() and not ln.startswith(("Filter:", "Node 0:", "Node 1:"))]
                        if lines_body:
                            decrypted_streams.append({
                                "tcp_stream": int(sid),
                                "preview": "\n".join(lines_body)[:8192],
                                "byte_estimate": len("\n".join(lines_body).encode("utf-8", errors="ignore")),
                            })

        tls_frames = 0
        decrypted_count = 0
        cleartext_count = 0
        payload_items: list[dict] = []
        artifacts: list[ArtifactRecord] = []

        for line in out.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            cols = line.split("\t")
            while len(cols) < len(fields):
                cols.append("")
            row = dict(zip(fields, cols))
            frame_num = row["frame.number"]
            dt, orig_ts, norm_ts = normalize_utc(row["frame.time_epoch"], "unix")
            src = row["ip.src"] or row["ipv6.src"]
            dst = row["ip.dst"] or row["ipv6.dst"]
            sport = row["tcp.srcport"] or row["udp.srcport"]
            dport = row["tcp.dstport"] or row["udp.dstport"]
            proto = row["_ws.col.Protocol"] or "UNKNOWN"
            info = row["_ws.col.Info"] or ""

            has_tls_layer = bool(row["tls.record.content_type"] or row["tls.app_data_proto"] or proto.startswith(("TLS", "SSL")))
            if has_tls_layer:
                tls_frames += 1

            http_method = row["http.request.method"] or row["http2.headers.method"]
            http_uri = row["http.request.uri"] or row["http2.headers.path"]
            http_status = row["http.response.code"] or row["http2.headers.status"]
            http_body_hex = row["http.file_data"] or row["http2.data.data"]
            http_body_preview, body_is_text = self._decode_hex_preview(http_body_hex)

            # Determine whether this frame contains genuinely decrypted TLS application data.
            # NOTE: Wireshark sets `tls.app_data_proto` heuristically on port 443 even without a valid key,
            # so we require real decoded HTTP/HTTP2 headers or body bytes (or non-empty follow,tls stream).
            is_decrypted_tls = bool(
                key_mode != "none"
                and (http_method or http_status or http_body_preview)
                and (has_tls_layer or proto.startswith(("TLS", "SSL")) or bool(row["tls.record.content_type"]))
            )

            # Extract cleartext payloads (never labeled as decrypted TLS).
            cleartext_preview = ""
            cleartext_is_text = False
            if not has_tls_layer and not is_decrypted_tls:
                if http_body_preview:
                    cleartext_preview, cleartext_is_text = http_body_preview, body_is_text
                elif row["data.data"]:
                    cleartext_preview, cleartext_is_text = self._decode_hex_preview(row["data.data"])
                elif row["tcp.payload"] and proto in {"HTTP", "FTP", "SMTP", "TELNET", "TCP", "DATA", "JSON", "DNS"}:
                    cleartext_preview, cleartext_is_text = self._decode_hex_preview(row["tcp.payload"])

            if is_decrypted_tls and len(payload_items) < max_payloads:
                decrypted_count += 1
                summary_line = " ".join(p for p in (http_method, row["http.host"], http_uri, f"HTTP {http_status}" if http_status else "") if p).strip() or info
                preview = http_body_preview or summary_line
                entry = {
                    "frame": frame_num,
                    "timestamp": norm_ts,
                    "src": f"{src}:{sport}" if sport else src,
                    "dst": f"{dst}:{dport}" if dport else dst,
                    "protocol": proto,
                    "app_proto": row["tls.app_data_proto"] or proto,
                    "content_type": row["http.content_type"] or None,
                    "decrypted_with_key": True,
                    "is_text": body_is_text or bool(summary_line),
                    "summary": summary_line[:240],
                    "payload_preview": preview[:4096],
                }
                payload_items.append(entry)
                artifacts.append(ArtifactRecord(
                    artifact_type="decrypted_payload",
                    source_type="network",
                    timestamp=dt,
                    original_timestamp=orig_ts,
                    normalized_utc_timestamp=norm_ts,
                    ip_address=dst or src or None,
                    extraction_tool="tshark",
                    extraction_method=f"authorized_{key_mode}",
                    source_reference=f"{evidence_id}:frame={frame_num}:decrypted",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    raw_metadata={**entry, "key_fingerprints": key_fingerprints},
                ))
            elif (cleartext_preview or (not has_tls_layer and (http_method or http_status))) and len(payload_items) < max_payloads:
                if not (cleartext_is_text or http_method or http_status):
                    continue
                cleartext_count += 1
                summary_line = " ".join(p for p in (http_method, row["http.host"], http_uri, f"HTTP {http_status}" if http_status else "") if p).strip() or info
                entry = {
                    "frame": frame_num,
                    "timestamp": norm_ts,
                    "src": f"{src}:{sport}" if sport else src,
                    "dst": f"{dst}:{dport}" if dport else dst,
                    "protocol": proto,
                    "app_proto": proto,
                    "content_type": row["http.content_type"] or None,
                    "decrypted_with_key": False,
                    "is_text": cleartext_is_text or bool(summary_line),
                    "summary": summary_line[:240],
                    "payload_preview": (cleartext_preview or summary_line)[:4096],
                }
                payload_items.append(entry)
                artifacts.append(ArtifactRecord(
                    artifact_type="cleartext_payload",
                    source_type="network",
                    timestamp=dt,
                    original_timestamp=orig_ts,
                    normalized_utc_timestamp=norm_ts,
                    ip_address=dst or src or None,
                    extraction_tool="tshark",
                    extraction_method="cleartext_inspection",
                    source_reference=f"{evidence_id}:frame={frame_num}:cleartext",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    raw_metadata=entry,
                ))

        # Add reassembled decrypted stream artifacts when present.
        for stream in decrypted_streams:
            artifacts.append(ArtifactRecord(
                artifact_type="decrypted_payload",
                source_type="network",
                extraction_tool="tshark",
                extraction_method=f"follow_tls_stream_{key_mode}",
                source_reference=f"{evidence_id}:tls_stream={stream['tcp_stream']}",
                case_id=case_id,
                evidence_id=evidence_id,
                raw_metadata={
                    "tcp_stream": stream["tcp_stream"],
                    "decrypted_with_key": True,
                    "byte_estimate": stream["byte_estimate"],
                    "payload_preview": stream["preview"][:4096],
                    "key_fingerprints": key_fingerprints,
                },
            ))

        decrypted_any = decrypted_count > 0 or len(decrypted_streams) > 0
        if key_mode != "none":
            if decrypted_any:
                status = "decrypted"
            else:
                status = "key_no_match"
                warnings.append(
                    "Authorized key material was validated and passed to tshark, but no TLS frames matched it. "
                    "Verify the key log or RSA private key came from the same session as this capture."
                )
        elif tls_frames > 0 and cleartext_count == 0:
            status = "encrypted_no_key"
            warnings.append("Encrypted TLS traffic detected, and no authorized key was supplied. Payloads remain encrypted.")
        else:
            status = "cleartext_only"
            if tls_frames > 0:
                warnings.append("Cleartext payloads were extracted; encrypted TLS frames require an authorized SSLKEYLOGFILE or RSA private key.")

        return {
            "decryption_status": status,
            "encrypted_payload_decrypted": decrypted_any,
            "key_mode": key_mode,
            "key_fingerprints": key_fingerprints,
            "tls_frames_seen": tls_frames,
            "decrypted_frame_count": decrypted_count,
            "decrypted_streams_count": len(decrypted_streams),
            "cleartext_payload_count": cleartext_count,
            "payloads": payload_items,
            "decrypted_streams": decrypted_streams,
            "warnings": warnings,
            "artifacts": artifacts,
        }
