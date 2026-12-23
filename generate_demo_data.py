"""Deterministic synthetic demo-data generator.

The generator builds realistic-ish TLS flows as raw Ethernet/IPv4/TCP packets,
writes a classic .pcap, parses it back with pcap_io.py and derives the labelled
CSV from that same parsed result.  The feature CSV never contains labels.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from numpy.random import Generator

from pcap_io import (
    build_ipv4_tcp_packet,
    build_tls_app_data,
    build_tls_client_hello,
    parse_pcap_to_flows,
    write_pcap_file,
)

META_COLS = [
    "flow_id",
    "timestamp",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "sni",
    "tls_version",
    "ja3",
]
FEATURE_COLS = [
    "duration_s",
    "total_pkts",
    "total_bytes",
    "pkt_len_mean",
    "pkt_len_std",
    "small_pkt_ratio",
    "up_down_byte_ratio",
    "up_down_pkt_ratio",
    "iat_mean_s",
    "iat_std_s",
    "iat_cv",
    "cipher_count",
]
SERIES_COLS = ["iat_series", "pkt_len_series"]
CSV_COLS = META_COLS + FEATURE_COLS + SERIES_COLS
LABEL_COLS = ["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "label", "attack_type"]

SNI_POOL = [
    "www.example.com",
    "api.example.org",
    "cdn.example.net",
    "video.example.org",
    "mail.example.com",
    "static.example.net",
    "login.example.org",
    "images.example.com",
]
CLIENT_IPS = [f"192.168.10.{i}" for i in range(20, 61)]
SERVER_IPS = [f"198.51.100.{i}" for i in range(10, 41)] + [f"203.0.113.{i}" for i in range(10, 31)]

# A handful of common-looking browser TLS profiles.  The anomaly classes use
# common profiles too, so the demo cannot be solved by "rare JA3 == attack".
TLS_PROFILES = [
    {
        "name": "chrome-like",
        "ciphers": [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC030, 0xCCA8, 0xCCA9],
        "groups": [0x001D, 0x0017, 0x0018],
        "formats": [0],
        "supported_versions": [0x0304, 0x0303],
        "grease": True,
    },
    {
        "name": "firefox-like",
        "ciphers": [0x1301, 0x1303, 0xC02B, 0xC02F, 0xCCA8, 0xCCA9, 0xC02C, 0xC030],
        "groups": [0x001D, 0x0017, 0x0018, 0x0019],
        "formats": [0],
        "supported_versions": [0x0304, 0x0303],
        "grease": False,
    },
    {
        "name": "safari-like",
        "ciphers": [0x1301, 0x1302, 0xC02C, 0xC02B, 0xC030, 0xC02F, 0x009E],
        "groups": [0x001D, 0x0017, 0x0018],
        "formats": [0],
        "supported_versions": [0x0304, 0x0303],
        "grease": False,
    },
    {
        "name": "legacy-tls12",
        "ciphers": [0xC02F, 0xC030, 0x009E, 0x009C, 0xCCA8, 0xCCA9, 0xC02B],
        "groups": [0x0017, 0x0018, 0x0019],
        "formats": [0, 1],
        "supported_versions": [0x0303],
        "grease": False,
    },
    {
        "name": "edge-like",
        "ciphers": [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC030, 0xCCA8],
        "groups": [0x001D, 0x0017, 0x0018],
        "formats": [0],
        "supported_versions": [0x0304, 0x0303],
        "grease": False,
    },
]

NORMAL_KINDS = ["browsing", "streaming", "download", "keepalive", "upload", "short"]
NORMAL_WEIGHTS = [0.28, 0.16, 0.18, 0.12, 0.14, 0.12]
ANOMALY_KINDS = ["c2_beacon", "covert_exfil", "handshake_probe"]


def _normal_events(kind: str, rng: Generator) -> list[tuple[str, int, float]]:
    events: list[tuple[str, int, float]] = []
    if kind == "browsing":
        for _ in range(int(rng.integers(6, 14))):
            direction = "s" if rng.random() < 0.60 else "c"
            size = int(rng.integers(250, 1300)) if direction == "s" else int(rng.integers(60, 550))
            events.append((direction, size, float(rng.uniform(0.02, 0.45))))
    elif kind == "streaming":
        for _ in range(int(rng.integers(12, 25))):
            if rng.random() < 0.86:
                events.append(("s", int(rng.integers(700, 1340)), float(rng.uniform(0.01, 0.06))))
            else:
                events.append(("c", int(rng.integers(40, 200)), float(rng.uniform(0.01, 0.10))))
    elif kind == "download":
        for _ in range(int(rng.integers(12, 22))):
            if rng.random() < 0.82:
                events.append(("s", int(rng.integers(800, 1340)), float(rng.uniform(0.02, 0.12))))
            else:
                events.append(("c", int(rng.integers(40, 150)), float(rng.uniform(0.02, 0.20))))
    elif kind == "keepalive":
        # Benign periodic small-packet traffic: a deliberate hard negative for
        # the periodicity rule.
        for i in range(int(rng.integers(8, 13))):
            direction = "s" if i % 2 == 0 else "c"
            events.append((direction, int(rng.integers(60, 130)), float(5.0 + rng.uniform(-0.05, 0.05))))
    elif kind == "upload":
        # Benign upload: stronger uplink, but below the exfil rule threshold.
        for i in range(int(rng.integers(8, 14))):
            direction = "c" if i % 2 == 0 else "s"
            size = int(rng.integers(500, 900)) if direction == "c" else int(rng.integers(250, 500))
            events.append((direction, size, float(rng.uniform(0.2, 0.8))))
    elif kind == "short":
        for _ in range(int(rng.integers(3, 6))):
            direction = "s" if rng.random() < 0.55 else "c"
            size = int(rng.integers(120, 600))
            events.append((direction, size, float(rng.uniform(0.08, 0.45))))
    return events


def _anomaly_events(kind: str, rng: Generator) -> list[tuple[str, int, float]]:
    events: list[tuple[str, int, float]] = []
    if kind == "c2_beacon":
        # Alternating small request/response packets at a stable period.
        for i in range(int(rng.integers(10, 15))):
            direction = "s" if i % 2 == 0 else "c"
            size = int(rng.integers(70, 200))
            events.append((direction, size, float(2.0 + rng.uniform(-0.03, 0.03))))
    elif kind == "covert_exfil":
        for _ in range(int(rng.integers(12, 19))):
            if rng.random() < 0.70:
                events.append(("c", int(rng.integers(350, 700)), float(rng.uniform(0.15, 0.9))))
            else:
                events.append(("s", int(rng.integers(120, 250)), float(rng.uniform(0.15, 0.9))))
    elif kind == "handshake_probe":
        events.append(("s", int(rng.integers(80, 220)), 0.01))
    return events


def _pick_profile(rng: Generator, is_anomaly: bool) -> dict[str, Any]:
    if is_anomaly:
        # Only common profiles for anomalies; avoid a label shortcut.
        return TLS_PROFILES[int(rng.integers(0, 3))]
    weights = np.array([0.32, 0.24, 0.20, 0.15, 0.09])
    return TLS_PROFILES[int(rng.choice(len(TLS_PROFILES), p=weights / weights.sum()))]


def _build_flow(
    rng: Generator,
    idx: int,
    kind: str,
    is_anomaly: bool,
    start_ts: float,
    order_counter: list[int],
) -> tuple[list[tuple[float, int, bytes]], dict[str, Any]]:
    client_ip = CLIENT_IPS[int(rng.integers(0, len(CLIENT_IPS)))]
    server_ip = SERVER_IPS[int(rng.integers(0, len(SERVER_IPS)))]
    client_port = 49152 + idx  # unique per demo flow
    if is_anomaly:
        server_port = 443 if rng.random() < 0.85 else 8443
    else:
        server_port = int(rng.choice([443, 8443, 80, 8080], p=[0.75, 0.10, 0.10, 0.05]))

    profile = _pick_profile(rng, is_anomaly)
    sni = SNI_POOL[int(rng.integers(0, len(SNI_POOL)))]
    include_sni = bool(rng.random() < (0.90 if is_anomaly else 0.96))
    if kind == "handshake_probe":
        include_sni = bool(rng.random() < 0.55)

    ch_bytes = build_tls_client_hello(
        sni=sni,
        version=0x0303,
        cipher_suites=profile["ciphers"],
        groups=profile["groups"],
        point_formats=profile["formats"],
        include_sni=include_sni,
        supported_versions=profile["supported_versions"],
        grease=profile["grease"],
    )
    if is_anomaly:
        events = _anomaly_events(kind, rng)
    else:
        events = _normal_events(kind, rng)

    seq_c = int(rng.integers(10_000, 1_000_000_000))
    seq_s = int(rng.integers(10_000, 1_000_000_000))
    packets: list[tuple[float, int, bytes]] = []

    def add(ts: float, direction: str, seq: int, ack: int, flags: int, payload: bytes = b"") -> None:
        if direction == "c":
            raw = build_ipv4_tcp_packet(client_ip, client_port, server_ip, server_port, seq, ack, flags, payload)
        else:
            raw = build_ipv4_tcp_packet(server_ip, server_port, client_ip, client_port, seq, ack, flags, payload)
        packets.append((float(ts), order_counter[0], raw))
        order_counter[0] += 1

    t0 = float(start_ts)
    add(t0, "c", seq_c, 0, 0x02)  # SYN
    seq_c += 1
    add(t0 + 0.001, "s", seq_s, seq_c, 0x12)  # SYN+ACK
    seq_s += 1
    add(t0 + 0.002, "c", seq_c, seq_s, 0x10)  # ACK

    t = t0 + 0.003
    split_ch = bool(rng.random() < 0.15 and kind not in ("keepalive", "c2_beacon", "handshake_probe"))
    if split_ch and len(ch_bytes) > 80:
        cut = len(ch_bytes) // 2
        add(t, "c", seq_c, seq_s, 0x18, ch_bytes[:cut])
        seq_c += cut
        add(t + 0.0005, "c", seq_c, seq_s, 0x18, ch_bytes[cut:])
        seq_c += len(ch_bytes) - cut
    else:
        add(t, "c", seq_c, seq_s, 0x18, ch_bytes)
        seq_c += len(ch_bytes)

    for direction, size, iat in events:
        t += float(iat)
        payload = build_tls_app_data(size)
        if direction == "c":
            add(t, "c", seq_c, seq_s, 0x18, payload)
            seq_c += len(payload)
        else:
            add(t, "s", seq_s, seq_c, 0x18, payload)
            seq_s += len(payload)

    add(t + 0.010, "c", seq_c, seq_s, 0x11)  # FIN+ACK
    seq_c += 1
    add(t + 0.011, "s", seq_s, seq_c, 0x11)  # FIN+ACK
    seq_s += 1

    flow_key = (client_ip, client_port, server_ip, server_port)
    meta = {
        "key": flow_key,
        "label": 1 if is_anomaly else 0,
        "attack_type": kind if is_anomaly else "normal",
        "kind": kind,
    }
    return packets, meta


def generate_dataset(out_dir: str | Path = "test_data", seed: int = 2026, n_flows: int = 600) -> dict[str, Any]:
    """Generate mixed_demo.pcap, mixed_demo.csv and mixed_demo_labels.csv.

    The default anomaly share is 15%, intentionally different from the UI's
    default contamination (0.10), so the demo-top-k evaluation is not tuned to
    the generator's label ratio.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)
    n_anomalies = int(round(n_flows * 0.15))
    n_normal = n_flows - n_anomalies
    anomaly_plan: list[str] = []
    for pos, kind in enumerate(ANOMALY_KINDS):
        count = n_anomalies // len(ANOMALY_KINDS) + (1 if pos < n_anomalies % len(ANOMALY_KINDS) else 0)
        anomaly_plan.extend([kind] * count)
    normal_plan = list(rng.choice(NORMAL_KINDS, size=n_normal, p=NORMAL_WEIGHTS))
    plan: list[tuple[str, bool]] = [(str(k), False) for k in normal_plan] + [(k, True) for k in anomaly_plan]
    permutation = rng.permutation(len(plan))
    plan = [plan[int(i)] for i in permutation]

    base_ts = datetime(2026, 12, 23, 10, 0, 0, tzinfo=timezone.utc).timestamp()
    order_counter = [0]
    all_packets: list[tuple[float, int, bytes]] = []
    meta_map: dict[tuple[str, int, str, int], dict[str, Any]] = {}
    for idx, (kind, is_anomaly) in enumerate(plan):
        start_ts = base_ts + float(rng.uniform(0, 1500))
        packets, meta = _build_flow(rng, idx, kind, is_anomaly, start_ts, order_counter)
        all_packets.extend(packets)
        meta_map[meta["key"]] = meta
        # Also accept the reverse tuple for parser direction robustness.
        key = meta["key"]
        meta_map[(key[2], key[3], key[0], key[1])] = meta

    all_packets.sort(key=lambda item: (item[0], item[1]))
    pcap_path = out / "mixed_demo.pcap"
    write_pcap_file(pcap_path, [(ts, raw) for ts, _, raw in all_packets])

    flows = parse_pcap_to_flows(pcap_path.read_bytes(), pcap_path.name)
    if not flows:
        raise RuntimeError("演示 PCAP 生成后无法解析出任何流")
    csv_rows: list[dict[str, Any]] = []
    label_rows: list[dict[str, Any]] = []
    for flow in flows:
        key = (flow["src_ip"], int(flow["src_port"]), flow["dst_ip"], int(flow["dst_port"]))
        meta = meta_map.get(key)
        if meta is None:
            raise RuntimeError(f"无法为流 {flow['flow_id']} 找到标签元数据")
        row = {col: flow.get(col) for col in META_COLS + FEATURE_COLS}
        row["iat_series"] = json.dumps(flow.get("iat_series", []), ensure_ascii=False)
        row["pkt_len_series"] = json.dumps(flow.get("pkt_len_series", []), ensure_ascii=False)
        csv_rows.append(row)
        label_rows.append(
            {
                "flow_id": flow["flow_id"],
                "src_ip": flow["src_ip"],
                "src_port": int(flow["src_port"]),
                "dst_ip": flow["dst_ip"],
                "dst_port": int(flow["dst_port"]),
                "label": int(meta["label"]),
                "attack_type": meta["attack_type"],
            }
        )

    csv_path = out / "mixed_demo.csv"
    labels_path = out / "mixed_demo_labels.csv"
    pd.DataFrame(csv_rows, columns=CSV_COLS).to_csv(csv_path, index=False, encoding="utf-8-sig")
    pd.DataFrame(label_rows, columns=LABEL_COLS).to_csv(labels_path, index=False, encoding="utf-8-sig")

    actual_anomalies = int(sum(int(row["label"]) for row in label_rows))
    return {
        "out_dir": str(out),
        "pcap": str(pcap_path),
        "csv": str(csv_path),
        "labels": str(labels_path),
        "n_flows": len(flows),
        "n_anomalies": actual_anomalies,
        "n_packets": len(all_packets),
    }


def ensure_demo_data(out_dir: str | Path = "test_data") -> None:
    out = Path(out_dir)
    required = [out / "mixed_demo.csv", out / "mixed_demo_labels.csv", out / "mixed_demo.pcap"]
    if not all(path.exists() and path.stat().st_size > 0 for path in required):
        generate_dataset(out)


if __name__ == "__main__":
    result = generate_dataset()
    print(json.dumps(result, ensure_ascii=False, indent=2))
