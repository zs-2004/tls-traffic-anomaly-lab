"""Pure-Python libpcap parsing, minimal TCP reassembly and TLS ClientHello/JA3 parsing.

Only IPv4/TCP is supported.  The parser is deliberately dependency-free so the
demo can run without Npcap, Wireshark or Scapy.
"""
from __future__ import annotations

import hashlib
import socket
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# RFC 8701 GREASE values: 0x0A0A, 0x1A1A, ... 0xFAFA
GREASE_VALUES = {(i << 8) | i for i in range(0x0A, 0xFA + 1, 0x10)}
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_ACK = 0x10
TCP_PSH = 0x08
SMALL_PKT_BYTES = 100
DEFAULT_IDLE_TIMEOUT = 60.0
DEFAULT_MAX_PACKETS = 300_000
MAX_CAPTURE_RECORD = 16 * 1024 * 1024

TLS_VERSION_NAMES = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}


# ---------------------------------------------------------------------------
# TLS ClientHello parsing
# ---------------------------------------------------------------------------
def _u16(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        raise ValueError("truncated uint16")
    return struct.unpack_from("!H", data, offset)[0]


def parse_tls_client_hello(payload: bytes) -> Optional[dict[str, Any]]:
    """Parse a TLS ClientHello from a TCP payload.

    Returns a dict with ``tls_version``, ``tls_version_num``, ``cipher_count``,
    ``ext_count``, ``sni`` and the standard ``ja3`` MD5 string, or ``None``.
    Malformed input is handled as "not a ClientHello" instead of raising.
    """
    if not isinstance(payload, (bytes, bytearray)) or len(payload) < 9:
        return None
    try:
        if payload[0] != 0x16:  # TLS Handshake record
            return None
        record_len = _u16(payload, 3)
        if record_len <= 0 or 5 + record_len > len(payload):
            return None
        record = bytes(payload[5 : 5 + record_len])
        if len(record) < 4 or record[0] != 0x01:  # ClientHello
            return None
        hs_len = int.from_bytes(record[1:4], "big")
        if hs_len <= 0 or 4 + hs_len > len(record):
            return None
        body = record[4 : 4 + hs_len]
        if len(body) < 2 + 32 + 1 + 2 + 2:
            return None

        pos = 0
        client_version = _u16(body, pos)
        pos += 2
        pos += 32  # random
        if pos >= len(body):
            return None
        session_len = body[pos]
        pos += 1 + session_len
        if pos + 2 > len(body):
            return None
        cipher_len = _u16(body, pos)
        pos += 2
        if cipher_len % 2 or pos + cipher_len > len(body):
            return None
        ciphers: list[int] = []
        for offset in range(pos, pos + cipher_len, 2):
            ciphers.append(_u16(body, offset))
        pos += cipher_len
        if pos >= len(body):
            return None
        comp_len = body[pos]
        pos += 1 + comp_len
        if pos > len(body):
            return None

        extensions: list[tuple[int, bytes]] = []
        if pos + 2 <= len(body):
            ext_total = _u16(body, pos)
            pos += 2
            ext_end = min(len(body), pos + ext_total)
            while pos + 4 <= ext_end:
                ext_type = _u16(body, pos)
                ext_len = _u16(body, pos + 2)
                pos += 4
                if pos + ext_len > ext_end:
                    return None
                extensions.append((ext_type, body[pos : pos + ext_len]))
                pos += ext_len

        sni: Optional[str] = None
        supported_groups: list[int] = []
        point_formats: list[int] = []
        supported_versions: list[int] = []

        for ext_type, ext_data in extensions:
            if ext_type == 0x0000 and len(ext_data) >= 2:  # server_name
                list_len = _u16(ext_data, 0)
                q = 2
                end = min(len(ext_data), 2 + list_len)
                while q + 3 <= end:
                    name_type = ext_data[q]
                    name_len = _u16(ext_data, q + 1)
                    q += 3
                    if q + name_len > end:
                        break
                    if name_type == 0 and sni is None:
                        sni = ext_data[q : q + name_len].decode("ascii", "replace")
                    q += name_len
            elif ext_type == 0x000A and len(ext_data) >= 2:  # supported_groups
                g_len = _u16(ext_data, 0)
                end = min(len(ext_data), 2 + g_len)
                for offset in range(2, end - 1, 2):
                    supported_groups.append(_u16(ext_data, offset))
            elif ext_type == 0x000B and len(ext_data) >= 1:  # ec_point_formats
                f_len = ext_data[0]
                for value in ext_data[1 : 1 + f_len]:
                    point_formats.append(value)
            elif ext_type == 0x002B and len(ext_data) >= 1:  # supported_versions
                v_len = ext_data[0]
                end = min(len(ext_data), 1 + v_len)
                for offset in range(1, end - 1, 2):
                    supported_versions.append(_u16(ext_data, offset))

        if supported_versions and 0x0304 in supported_versions:
            display_version = "TLS 1.3"
        else:
            display_version = TLS_VERSION_NAMES.get(client_version, f"0x{client_version:04x}")

        ciphers_for_ja3 = [c for c in ciphers if c not in GREASE_VALUES]
        ext_for_ja3 = [t for t, _ in extensions if t not in GREASE_VALUES]
        groups_for_ja3 = [g for g in supported_groups if g not in GREASE_VALUES]
        formats_for_ja3 = list(point_formats)
        ja3_raw = ",".join(
            [
                str(client_version),
                "-".join(str(c) for c in ciphers_for_ja3),
                "-".join(str(e) for e in ext_for_ja3),
                "-".join(str(g) for g in groups_for_ja3),
                "-".join(str(f) for f in formats_for_ja3),
            ]
        )
        ja3 = hashlib.md5(ja3_raw.encode("ascii", "ignore")).hexdigest()

        return {
            "tls_version": display_version,
            "tls_version_num": client_version,
            "cipher_count": len(ciphers),
            "ext_count": len(extensions),
            "sni": sni,
            "ja3": ja3,
        }
    except (ValueError, IndexError, struct.error, UnicodeError):
        return None


def build_tls_client_hello(
    sni: str = "example.com",
    version: int = 0x0303,
    cipher_suites: Optional[list[int]] = None,
    groups: Optional[list[int]] = None,
    point_formats: Optional[list[int]] = None,
    include_sni: bool = True,
    supported_versions: Optional[list[int]] = None,
    extra_extensions: Optional[list[tuple[int, bytes]]] = None,
    grease: bool = False,
) -> bytes:
    """Build a syntactically valid TLS ClientHello record for tests and demos."""
    ciphers = list(cipher_suites or [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC030, 0xCCA8, 0xCCA9])
    groups = list(groups or [0x001D, 0x0017, 0x0018])
    point_formats = list(point_formats or [0])
    if supported_versions is None:
        supported_versions = [0x0304, 0x0303] if version >= 0x0303 else [version]
    if grease:
        ciphers.insert(0, 0x0A0A)
        groups.insert(0, 0x0A0A)
        extra_extensions = list(extra_extensions or []) + [(0x1A1A, b"\x00")]

    extensions: list[tuple[int, bytes]] = []
    if include_sni and sni:
        name = sni.encode("idna")[:255]
        sni_entry = b"\x00" + struct.pack("!H", len(name)) + name
        extensions.append((0x0000, struct.pack("!H", len(sni_entry)) + sni_entry))
    extensions.append((0x000A, struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups)))
    extensions.append((0x000B, bytes([len(point_formats)]) + bytes(point_formats)))
    sig_algs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    extensions.append((0x000D, struct.pack("!H", 2 * len(sig_algs)) + b"".join(struct.pack("!H", a) for a in sig_algs)))
    alpn = [b"h2", b"http/1.1"]
    alpn_data = b"".join(bytes([len(p)]) + p for p in alpn)
    extensions.append((0x0010, struct.pack("!H", len(alpn_data)) + alpn_data))
    if supported_versions:
        v_data = b"".join(struct.pack("!H", v) for v in supported_versions)
        extensions.append((0x002B, bytes([len(v_data)]) + v_data))
    extensions.extend(extra_extensions or [])

    ext_bytes = b"".join(struct.pack("!HH", t, len(d)) + d for t, d in extensions)
    body = (
        struct.pack("!H", version)
        + b"\x00" * 32  # deterministic random placeholder
        + b"\x00"  # empty session id
        + struct.pack("!H", 2 * len(ciphers))
        + b"".join(struct.pack("!H", c) for c in ciphers)
        + b"\x01\x00"  # compression methods: null
        + struct.pack("!H", len(ext_bytes))
        + ext_bytes
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16" + struct.pack("!H", version) + struct.pack("!H", len(handshake)) + handshake


def build_tls_app_data(payload_len: int) -> bytes:
    """Build a synthetic TLS application-data record (never executed as code)."""
    payload_len = max(1, int(payload_len))
    return b"\x17" + b"\x03\x03" + struct.pack("!H", payload_len) + (b"\x55" * payload_len)


# ---------------------------------------------------------------------------
# Packet construction helpers used by the demo generator
# ---------------------------------------------------------------------------
def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_tcp_packet(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    ip_id: int = 0,
    window: int = 64240,
) -> bytes:
    """Build an Ethernet/IPv4/TCP frame with valid IPv4 and TCP checksums."""
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)
    payload = bytes(payload)
    if len(payload) > 65535 - 40:
        raise ValueError("TCP payload too large")
    tcp_len = 20 + len(payload)
    ip_total = 20 + tcp_len

    tcp_header = struct.pack(
        "!HHIIBBHHH",
        int(src_port) & 0xFFFF,
        int(dst_port) & 0xFFFF,
        int(seq) & 0xFFFFFFFF,
        int(ack) & 0xFFFFFFFF,
        (5 << 4),
        int(flags) & 0xFF,
        int(window) & 0xFFFF,
        0,
        0,
    )
    pseudo = src + dst + struct.pack("!BBH", 0, 6, tcp_len)
    tcp_check = _checksum(pseudo + tcp_header + payload)
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        int(src_port) & 0xFFFF,
        int(dst_port) & 0xFFFF,
        int(seq) & 0xFFFFFFFF,
        int(ack) & 0xFFFFFFFF,
        (5 << 4),
        int(flags) & 0xFF,
        int(window) & 0xFFFF,
        tcp_check,
        0,
    )

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        int(ip_id) & 0xFFFF,
        0x4000,
        64,
        6,
        0,
        src,
        dst,
    )
    ip_check = _checksum(ip_header)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        int(ip_id) & 0xFFFF,
        0x4000,
        64,
        6,
        ip_check,
        src,
        dst,
    )

    eth = b"\x66\x77\x88\x99\xaa\xbb" + b"\x00\x11\x22\x33\x44\x55" + struct.pack("!H", 0x0800)
    return eth + ip_header + tcp_header + payload


def write_pcap_file(filepath: str | Path, packets: list[tuple[float, bytes]], linktype: int = 1) -> None:
    """Write packets ``[(unix_timestamp, raw_link_frame), ...]`` to a .pcap file."""
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, int(linktype)))
    for ts, raw in packets:
        raw = bytes(raw)
        sec = int(ts)
        usec = int(round((float(ts) - sec) * 1_000_000))
        if usec >= 1_000_000:
            sec += 1
            usec -= 1_000_000
        if usec < 0:
            usec = 0
        out.extend(struct.pack("<IIII", sec, usec, len(raw), len(raw)))
        out.extend(raw)
    path.write_bytes(bytes(out))


# ---------------------------------------------------------------------------
# PCAP reader and flow aggregation
# ---------------------------------------------------------------------------
@dataclass
class _FlowState:
    key: tuple[tuple[str, int], tuple[str, int]]
    first_ts: float
    last_ts: float
    first_src: tuple[str, int]
    packets: list[tuple[float, int, int, int]] = field(default_factory=list)  # ts, payload_len, dir_idx, flags
    segments: list[list[tuple[int, bytes]]] = field(default_factory=lambda: [[], []])
    client_endpoint: Optional[tuple[str, int]] = None
    closed: bool = False


def _extract_ip_packet(raw: bytes, linktype: int) -> Optional[bytes]:
    if linktype == 1:  # Ethernet
        if len(raw) < 14:
            return None
        etype = struct.unpack_from("!H", raw, 12)[0]
        offset = 14
        if etype == 0x8100:  # 802.1Q VLAN
            if len(raw) < 18:
                return None
            etype = struct.unpack_from("!H", raw, 16)[0]
            offset = 18
        if etype != 0x0800:
            return None
        return raw[offset:]
    if linktype == 0:  # BSD loopback / null
        if len(raw) < 4:
            return None
        return raw[4:]
    if linktype == 113:  # Linux cooked capture v1
        if len(raw) < 16:
            return None
        return raw[16:]
    if linktype == 101:  # raw IP
        return raw
    return None


def _parse_ipv4_tcp(ip_packet: bytes) -> Optional[dict[str, Any]]:
    if len(ip_packet) < 20:
        return None
    version = ip_packet[0] >> 4
    ihl = (ip_packet[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or len(ip_packet) < ihl + 20:
        return None
    total_len = struct.unpack_from("!H", ip_packet, 2)[0]
    if total_len < ihl + 20:
        return None
    if ip_packet[9] != 6:  # TCP only
        return None
    src_ip = socket.inet_ntoa(ip_packet[12:16])
    dst_ip = socket.inet_ntoa(ip_packet[16:20])
    tcp = ip_packet[ihl : min(len(ip_packet), total_len)]
    if len(tcp) < 20:
        return None
    src_port, dst_port = struct.unpack_from("!HH", tcp, 0)
    seq = struct.unpack_from("!I", tcp, 4)[0]
    ack = struct.unpack_from("!I", tcp, 8)[0]
    data_offset = (tcp[12] >> 4) * 4
    if data_offset < 20 or len(tcp) < data_offset:
        return None
    flags = tcp[13]
    payload = bytes(tcp[data_offset:])
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "payload": payload,
        "payload_len": len(payload),
    }


def _reassemble_client_hello_best_effort(segments: list[tuple[int, bytes]]) -> Optional[dict[str, Any]]:
    if not segments:
        return None
    ordered = sorted(segments, key=lambda item: item[0])
    expected: Optional[int] = None
    buffer = bytearray()
    for seq, data in ordered:
        if not data:
            continue
        if expected is None:
            expected = seq
        if seq > expected:
            break  # gap: cannot safely continue
        if seq < expected:
            overlap = expected - seq
            if overlap >= len(data):
                continue
            data = data[overlap:]
            seq = expected
        buffer.extend(data)
        expected = seq + len(data)
        parsed = parse_tls_client_hello(bytes(buffer))
        if parsed is not None:
            return parsed
    return None


def _flow_to_record(state: _FlowState, flow_id: str) -> dict[str, Any]:
    packets = sorted(state.packets, key=lambda item: item[0])
    a, b = state.key
    client = state.client_endpoint or state.first_src
    if client not in (a, b):
        client = state.first_src
    server = b if client == a else a
    client_dir = 0 if client == a else 1

    def is_up(dir_idx: int) -> bool:
        return dir_idx == client_dir

    total_pkts = len(packets)
    total_bytes = sum(p[1] for p in packets)
    payload_packets = [p for p in packets if p[1] > 0]
    stats_packets = payload_packets if len(payload_packets) >= 3 else packets
    lengths = [float(p[1]) for p in stats_packets]
    timestamps = [p[0] for p in stats_packets]
    iat = [max(0.0, timestamps[i] - timestamps[i - 1]) for i in range(1, len(timestamps))]

    mean_len = sum(lengths) / len(lengths) if lengths else 0.0
    var_len = sum((x - mean_len) ** 2 for x in lengths) / len(lengths) if lengths else 0.0
    std_len = var_len ** 0.5
    small_ratio = sum(1 for x in lengths if x < SMALL_PKT_BYTES) / len(lengths) if lengths else 0.0
    mean_iat = sum(iat) / len(iat) if iat else 0.0
    var_iat = sum((x - mean_iat) ** 2 for x in iat) / len(iat) if iat else 0.0
    std_iat = var_iat ** 0.5
    iat_cv = std_iat / mean_iat if mean_iat > 0 else 0.0

    up_bytes = sum(p[1] for p in packets if is_up(p[2]))
    down_bytes = sum(p[1] for p in packets if not is_up(p[2]))
    up_pkts = sum(1 for p in packets if is_up(p[2]))
    down_pkts = total_pkts - up_pkts
    up_down_byte_ratio = (up_bytes + 1.0) / (down_bytes + 1.0)
    up_down_pkt_ratio = (up_pkts + 1.0) / (down_pkts + 1.0)

    # Try the detected client direction first, then the other direction for
    # mid-stream captures where the SYN was not captured.
    tls_info = _reassemble_client_hello_best_effort(state.segments[client_dir])
    if tls_info is None:
        tls_info = _reassemble_client_hello_best_effort(state.segments[1 - client_dir])

    sni = (tls_info or {}).get("sni") or "(无SNI)"
    tls_version = (tls_info or {}).get("tls_version") or "unknown"
    ja3 = (tls_info or {}).get("ja3") or "none"
    cipher_count = int((tls_info or {}).get("cipher_count") or 0)

    start = min(p[0] for p in packets) if packets else state.first_ts
    timestamp = datetime.fromtimestamp(start, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    duration = max(0.0, (max(p[0] for p in packets) - start) if packets else 0.0)

    iat_series = [round(x, 6) for x in iat[:60]]
    pkt_len_series = [
        int(round(p[1] if is_up(p[2]) else -p[1]))
        for p in stats_packets[:60]
    ]

    return {
        "flow_id": flow_id,
        "timestamp": timestamp,
        "src_ip": client[0],
        "src_port": int(client[1]),
        "dst_ip": server[0],
        "dst_port": int(server[1]),
        "sni": sni,
        "tls_version": tls_version,
        "ja3": ja3,
        "duration_s": round(duration, 6),
        "total_pkts": int(total_pkts),
        "total_bytes": int(total_bytes),
        "pkt_len_mean": round(mean_len, 6),
        "pkt_len_std": round(std_len, 6),
        "small_pkt_ratio": round(small_ratio, 6),
        "up_down_byte_ratio": round(up_down_byte_ratio, 6),
        "up_down_pkt_ratio": round(up_down_pkt_ratio, 6),
        "iat_mean_s": round(mean_iat, 6),
        "iat_std_s": round(std_iat, 6),
        "iat_cv": round(iat_cv, 6),
        "cipher_count": int(cipher_count),
        "iat_series": iat_series,
        "pkt_len_series": pkt_len_series,
        "_first_ts": start,
        "_key": state.key,
    }


def parse_pcap_to_flows(
    file_bytes: bytes,
    filename: str = "upload.pcap",
    max_packets: int = DEFAULT_MAX_PACKETS,
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
) -> list[dict[str, Any]]:
    """Parse a classic .pcap byte stream into bidirectional TCP flow records.

    Supports Ethernet (with one VLAN tag), BSD loopback null, Linux cooked v1
    and raw-IP link types.  Only IPv4/TCP is decoded.  Raised ``ValueError``
    messages are intended to be shown to users.
    """
    if not isinstance(file_bytes, (bytes, bytearray)) or len(file_bytes) < 24:
        raise ValueError("PCAP 文件过短或为空，至少需要 24 字节的全局头")
    data = bytes(file_bytes)
    if filename.lower().endswith(".pcapng") or data[:4] == b"\x0a\x0d\x0d\x0a":
        raise ValueError("当前版本仅支持经典 .pcap 文件；请在 Wireshark 中另存为 pcap 后再上传")

    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise ValueError("无法识别的 PCAP 魔数，文件不是经典 pcap 格式")

    try:
        _, major, minor, _, _, snaplen, linktype = struct.unpack_from(endian + "IHHIIII", data, 0)
    except struct.error as exc:
        raise ValueError("PCAP 全局头损坏") from exc
    if major != 2:
        raise ValueError(f"不支持的 PCAP 版本 {major}.{minor}")
    if linktype not in (0, 1, 101, 113):
        raise ValueError(f"不支持的链路层类型 linktype={linktype}（仅支持 0/1/101/113）")

    active: dict[tuple[tuple[str, int], tuple[str, int]], _FlowState] = {}
    finished: list[_FlowState] = []
    offset = 24
    packet_count = 0
    denom = 1_000_000_000.0 if nano else 1_000_000.0

    def finish(key: tuple[tuple[str, int], tuple[str, int]]) -> None:
        state = active.pop(key, None)
        if state is not None and state.packets:
            finished.append(state)

    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError("PCAP 数据包记录头不完整")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if incl_len > MAX_CAPTURE_RECORD:
            raise ValueError("单个抓包记录过大，文件可能已损坏")
        if offset + incl_len > len(data):
            raise ValueError("PCAP 数据包记录被截断，文件不完整")
        packet_count += 1
        if packet_count > max_packets:
            raise ValueError(f"抓包包数超过上限 {max_packets}，请先切分数据")
        raw = data[offset : offset + incl_len]
        offset += incl_len
        ts = ts_sec + ts_frac / denom

        ip_packet = _extract_ip_packet(raw, linktype)
        if ip_packet is None:
            continue
        parsed = _parse_ipv4_tcp(ip_packet)
        if parsed is None:
            continue

        src_ep = (parsed["src_ip"], int(parsed["src_port"]))
        dst_ep = (parsed["dst_ip"], int(parsed["dst_port"]))
        a, b = sorted([src_ep, dst_ep], key=lambda ep: (ep[0], ep[1]))
        key = (a, b)
        dir_idx = 0 if src_ep == a else 1
        flags = int(parsed["flags"])

        state = active.get(key)
        if state is not None:
            # Split on a new SYN after the previous connection was closed, or
            # after an idle timeout.
            if (ts - state.last_ts > idle_timeout) or (state.closed and (flags & TCP_SYN) and not (flags & TCP_ACK)):
                finish(key)
                state = None
        if state is None:
            state = _FlowState(key=key, first_ts=ts, last_ts=ts, first_src=src_ep)
            active[key] = state

        if flags & TCP_SYN:
            if flags & TCP_ACK:
                state.client_endpoint = dst_ep
            else:
                state.client_endpoint = src_ep
        if parsed["payload_len"] > 0:
            state.segments[dir_idx].append((int(parsed["seq"]), parsed["payload"]))
        state.packets.append((ts, int(parsed["payload_len"]), dir_idx, flags))
        state.last_ts = ts
        if flags & (TCP_FIN | TCP_RST):
            state.closed = True

    for key in list(active.keys()):
        finish(key)

    flows: list[dict[str, Any]] = []
    for state in sorted(finished, key=lambda item: (item.first_ts, item.key)):
        record = _flow_to_record(state, "FLW-TEMP")
        record.pop("_first_ts", None)
        record.pop("_key", None)
        flows.append(record)
    for index, record in enumerate(flows, start=1):
        record["flow_id"] = f"FLW-{index:04d}"
    return flows
