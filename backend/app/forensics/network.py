"""Network Forensics Engine backed by tshark/capinfos (plus optional Zeek / Scapy)."""
from __future__ import annotations

from collections import Counter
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
