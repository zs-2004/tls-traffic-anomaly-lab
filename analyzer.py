"""Dataset loading, unsupervised scoring, evaluation and report export.

The pipeline is intentionally transparent and offline:
* 12 flow-level features are standardised;
* Isolation Forest, Local Outlier Factor and PCA reconstruction provide three
  independent anomaly scores;
* transparent statistical rules provide an interpretable fourth view;
* a rank-normalised weighted ensemble is the default detector.

Labels are never required for detection.  They are only used by the optional
evaluation endpoint and by the HTML report.
"""
from __future__ import annotations

import csv
import html
import io
import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

from pcap_io import parse_pcap_to_flows

MIN_FLOWS = 10
MAX_CSV_ROWS = 20_000
MAX_FILE_BYTES = 64 * 1024 * 1024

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
STRATEGIES = ["if", "lof", "pca", "rules", "ensemble"]
STRATEGY_LABELS = {
    "if": "Isolation Forest",
    "lof": "Local Outlier Factor",
    "pca": "PCA 重构误差",
    "rules": "统计规则",
    "ensemble": "集成评分",
}
FEATURE_LABELS = {
    "duration_s": "持续时间",
    "total_pkts": "包数量",
    "total_bytes": "字节总量",
    "pkt_len_mean": "平均包长",
    "pkt_len_std": "包长波动",
    "small_pkt_ratio": "小包占比",
    "up_down_byte_ratio": "上下行字节比",
    "up_down_pkt_ratio": "上下行包数比",
    "iat_mean_s": "平均包间隔",
    "iat_std_s": "包间隔波动",
    "iat_cv": "包间隔变异系数",
    "cipher_count": "加密套件数量",
}
RISK_LEVELS = ["高危", "中危", "可疑", "低危", "正常"]

META_DEFAULTS = {
    "timestamp": "",
    "src_ip": "-",
    "src_port": 0,
    "dst_ip": "-",
    "dst_port": 0,
    "sni": "(无SNI)",
    "tls_version": "unknown",
    "ja3": "none",
}


class AnalysisError(ValueError):
    """A user-facing validation/analysis error with a machine-readable code."""

    def __init__(self, message: str, code: str = "BAD_REQUEST"):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Validation and small helpers
# ---------------------------------------------------------------------------
def validate_contamination(value: Any) -> float:
    try:
        contamination = float(value)
    except (TypeError, ValueError) as exc:
        raise AnalysisError("污染率必须是 0.01 到 0.50 之间的数字", "CONTAMINATION_RANGE") from exc
    if not math.isfinite(contamination) or not (0.01 <= contamination <= 0.50):
        raise AnalysisError("污染率必须在 0.01 到 0.50 之间", "CONTAMINATION_RANGE")
    return contamination


def validate_strategy(value: Any) -> str:
    strategy = str(value or "ensemble").strip().lower()
    if strategy not in STRATEGIES:
        raise AnalysisError(
            "不支持的检测策略，可选值：" + "、".join(STRATEGIES),
            "INVALID_STRATEGY",
        )
    return strategy


def _decode_text(data: bytes, kind: str = "CSV") -> str:
    if not data:
        raise AnalysisError(f"{kind} 文件为空", "EMPTY_FILE")
    if len(data) > MAX_FILE_BYTES:
        raise AnalysisError("文件超过 64 MB 上限，请先切分数据", "FILE_TOO_LARGE")
    for encoding in ("utf-8-sig", "gb18030", "utf-8"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise AnalysisError(f"{kind} 文件编码无法识别，请使用 UTF-8 编码", "BAD_ENCODING")


def _json_series(value: Any) -> list[float]:
    if isinstance(value, (list, tuple, np.ndarray)):
        values = list(value)
    elif isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return []
        if not isinstance(parsed, list):
            return []
        values = parsed
    else:
        return []
    result: list[float] = []
    for item in values[:500]:
        try:
            number = float(item)
        except (TypeError, ValueError):
            continue
        if math.isfinite(number):
            result.append(round(number, 6))
    return result


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if value is None or (isinstance(value, float) and math.isnan(value)):
            return default
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _safe_str(value: Any, default: str) -> str:
    if value is None:
        return default
    if isinstance(value, float) and math.isnan(value):
        return default
    text = str(value).strip()
    return text if text and text.lower() != "nan" else default


def _percentile_rank(values: np.ndarray) -> np.ndarray:
    series = pd.Series(np.asarray(values, dtype=float))
    return series.rank(method="average", pct=True).to_numpy(dtype=float)


def _topk_flags(
    primary: np.ndarray,
    if_scores: np.ndarray,
    lof_scores: np.ndarray,
    pca_scores: np.ndarray,
    k: int,
) -> np.ndarray:
    n = len(primary)
    base = np.arange(n)
    # Primary score descending, then IF/LOF/PCA descending as deterministic
    # tie-breakers.  This guarantees exactly k flags even with many equal scores.
    order = np.lexsort((base, pca_scores, lof_scores, -if_scores, -primary))
    flags = np.zeros(n, dtype=bool)
    flags[order[: max(0, min(n, k))]] = True
    return flags


def _k_for(n: int, contamination: float) -> int:
    return max(1, min(n, int(round(float(contamination) * n))))


def _lof_neighbors(n_reference: int) -> int:
    """Choose a local neighbourhood for LOF with a bounded, documented rule."""
    return min(50, max(2, int(round(math.sqrt(max(1, n_reference)) * 2.0))))


# ---------------------------------------------------------------------------
# Dataset loading
# ---------------------------------------------------------------------------
def _normalise_record(record: dict[str, Any], fallback_id: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    result["flow_id"] = _safe_str(record.get("flow_id"), fallback_id)
    for name in ("timestamp", "src_ip", "dst_ip", "sni", "tls_version", "ja3"):
        result[name] = _safe_str(record.get(name), META_DEFAULTS[name])
    result["src_port"] = _safe_int(record.get("src_port"), 0)
    result["dst_port"] = _safe_int(record.get("dst_port"), 0)
    for name in FEATURE_COLS:
        value = record.get(name, 0.0)
        try:
            number = float(value)
        except (TypeError, ValueError):
            number = 0.0
        if not math.isfinite(number):
            number = 0.0
        result[name] = number
    for name in SERIES_COLS:
        result[name] = _json_series(record.get(name))
    return result


def load_csv_dataset(file_bytes: bytes, filename: str = "flows.csv") -> list[dict[str, Any]]:
    text = _decode_text(file_bytes, "CSV")
    if not text.strip():
        raise AnalysisError("CSV 文件为空或只有空白字符", "EMPTY_FILE")
    try:
        df = pd.read_csv(io.StringIO(text))
    except Exception as exc:  # pandas raises ParserError or UnicodeError
        raise AnalysisError(f"CSV 解析失败：{exc}", "CSV_PARSE_ERROR") from exc
    df.columns = [str(column).strip() for column in df.columns]
    if df.empty or len(df.columns) == 0:
        raise AnalysisError("CSV 中没有数据行", "EMPTY_FILE")
    if len(df) > MAX_CSV_ROWS:
        raise AnalysisError(f"CSV 行数超过上限 {MAX_CSV_ROWS}，请先切分数据", "TOO_MANY_ROWS")

    missing_features = [name for name in FEATURE_COLS if name not in df.columns]
    if missing_features:
        raise AnalysisError(
            "CSV 缺少特征列：" + "、".join(missing_features),
            "CSV_MISSING_FEATURES",
        )

    for name in FEATURE_COLS:
        df[name] = pd.to_numeric(df[name], errors="coerce").replace([np.inf, -np.inf], np.nan)
        fill_value = float(df[name].median()) if df[name].notna().any() else 0.0
        df[name] = df[name].fillna(fill_value)

    if "flow_id" in df.columns:
        ids = pd.Series(
            [
                _safe_str(value, "") or f"FLW-{index:04d}"
                for index, value in enumerate(df["flow_id"].tolist(), start=1)
            ],
            dtype=str,
        )
    else:
        ids = pd.Series([f"FLW-{index:04d}" for index in range(1, len(df) + 1)], dtype=str)
    if ids.duplicated().any():
        duplicate = ids[ids.duplicated()].iloc[0]
        raise AnalysisError(f"CSV 中 flow_id 重复：{duplicate}", "DUPLICATE_FLOW_ID")

    flows: list[dict[str, Any]] = []
    for row_index, (_, row) in enumerate(df.iterrows(), start=1):
        record: dict[str, Any] = {}
        record["flow_id"] = _safe_str(row.get("flow_id"), f"FLW-{row_index:04d}") if "flow_id" in df.columns else ids.iloc[row_index - 1]
        for name in ("timestamp", "src_ip", "dst_ip", "sni", "tls_version", "ja3"):
            if name in df.columns:
                record[name] = row.get(name)
        record["src_port"] = row.get("src_port") if "src_port" in df.columns else 0
        record["dst_port"] = row.get("dst_port") if "dst_port" in df.columns else 0
        for name in FEATURE_COLS:
            record[name] = row.get(name, 0.0)
        for name in SERIES_COLS:
            record[name] = row.get(name, [])
        normalised = _normalise_record(record, ids.iloc[row_index - 1])
        flows.append(normalised)

    if len(flows) < MIN_FLOWS:
        raise AnalysisError(
            f"样本不足：至少需要 {MIN_FLOWS} 条流，当前 {len(flows)} 条",
            "INSUFFICIENT_SAMPLES",
        )
    return flows


def load_pcap_dataset(file_bytes: bytes, filename: str = "capture.pcap") -> list[dict[str, Any]]:
    if not file_bytes:
        raise AnalysisError("PCAP 文件为空", "EMPTY_FILE")
    if len(file_bytes) > MAX_FILE_BYTES:
        raise AnalysisError("文件超过 64 MB 上限，请先切分数据", "FILE_TOO_LARGE")
    try:
        raw_flows = parse_pcap_to_flows(file_bytes, filename)
    except ValueError as exc:
        raise AnalysisError(f"PCAP 解析失败：{exc}", "PCAP_FORMAT_ERROR") from exc
    if not raw_flows:
        raise AnalysisError("PCAP 中没有可用的 IPv4/TCP 流", "PCAP_NO_FLOW")
    flows = [_normalise_record(flow, flow.get("flow_id", f"FLW-{index:04d}")) for index, flow in enumerate(raw_flows, start=1)]
    if len(flows) < MIN_FLOWS:
        raise AnalysisError(
            f"样本不足：至少需要 {MIN_FLOWS} 条流，当前 {len(flows)} 条",
            "INSUFFICIENT_SAMPLES",
        )
    return flows


# ---------------------------------------------------------------------------
# Unsupervised scoring
# ---------------------------------------------------------------------------
def _feature_matrix(flows: list[dict[str, Any]]) -> np.ndarray:
    matrix = np.asarray(
        [[float(flow.get(name, 0.0) or 0.0) for name in FEATURE_COLS] for flow in flows],
        dtype=float,
    )
    if matrix.ndim != 2 or matrix.shape[0] == 0:
        raise AnalysisError("没有可分析的流数据", "EMPTY_DATASET")
    # Replace non-finite values with the column median; the result must be
    # finite for sklearn estimators.
    for column in range(matrix.shape[1]):
        values = matrix[:, column]
        finite = values[np.isfinite(values)]
        replacement = float(np.median(finite)) if finite.size else 0.0
        values[~np.isfinite(values)] = replacement
    return matrix


def _robust_reasons(
    matrix: np.ndarray,
    index: int,
    rule_hits: list[str],
    final_anomaly: bool,
) -> list[str]:
    reasons: list[str] = []
    if "exfil" in rule_hits:
        reasons.append("上行/下行字节比显著偏高，存在数据外传风险")
    if "beacon" in rule_hits:
        reasons.append("包间隔高度稳定，疑似固定周期心跳/Beacon 流量")
    if "probe" in rule_hits:
        reasons.append("流持续时间短且包数少，疑似 TLS 握手探测")
    if "small_control" in rule_hits:
        reasons.append("小包占比偏高，控制类流量特征明显")

    median = np.median(matrix, axis=0)
    mad = np.median(np.abs(matrix - median), axis=0)
    scale = 1.4826 * mad
    std = np.std(matrix, axis=0)
    scale = np.where(scale < 1e-9, std, scale)
    scale = np.where(scale < 1e-9, 1.0, scale)
    z = (matrix[index] - median) / scale
    order = np.argsort(-np.abs(z))
    for feature_index in order[:3]:
        if abs(z[feature_index]) < 2.0:
            break
        name = FEATURE_COLS[int(feature_index)]
        label = FEATURE_LABELS[name]
        direction = "偏高" if z[feature_index] > 0 else "偏低"
        text = f"{label}{direction}（稳健 Z={z[feature_index]:.1f}）"
        if text not in reasons:
            reasons.append(text)
    if not reasons:
        reasons.append("未发现显著偏离正常基线的特征" if not final_anomaly else "综合模型评分处于高位")
    return reasons[:5]


def analyze_flows(
    flows: list[dict[str, Any]],
    contamination: float = 0.10,
    strategy: str = "ensemble",
    warnings: Optional[list[str]] = None,
    source: str = "csv",
    filename: str = "",
) -> dict[str, Any]:
    contamination = validate_contamination(contamination)
    strategy = validate_strategy(strategy)
    if len(flows) < MIN_FLOWS:
        raise AnalysisError(
            f"样本不足：至少需要 {MIN_FLOWS} 条流，当前 {len(flows)} 条",
            "INSUFFICIENT_SAMPLES",
        )

    n = len(flows)
    matrix = _feature_matrix(flows)
    scaler = StandardScaler()
    scaled = scaler.fit_transform(matrix)
    scaled = np.nan_to_num(scaled, nan=0.0, posinf=0.0, neginf=0.0)

    # Isolation Forest: stable, non-parametric global outlier score.
    if_model = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=42,
        n_jobs=1,
    )
    if_model.fit(scaled)
    if_raw = -if_model.decision_function(scaled)

    # Local Outlier Factor: local density contrast.
    n_neighbors = _lof_neighbors(n - 1)
    lof_model = LocalOutlierFactor(n_neighbors=n_neighbors, contamination="auto")
    lof_model.fit(scaled)
    lof_raw = -np.asarray(lof_model.negative_outlier_factor_, dtype=float)

    # PCA is fitted with two components for both the scatter plot and the
    # reconstruction-error detector.  The reconstruction error therefore
    # measures information lost by the 2-D projection.
    pca_components = max(1, min(2, scaled.shape[0], scaled.shape[1]))
    pca = PCA(n_components=pca_components, random_state=42)
    coordinates = pca.fit_transform(scaled)
    reconstructed = pca.inverse_transform(coordinates)
    pca_raw = np.mean((scaled - reconstructed) ** 2, axis=1)
    if pca_components == 1:
        coordinates = np.column_stack([coordinates[:, 0], np.zeros(n)])

    if_score = _percentile_rank(if_raw)
    lof_score = _percentile_rank(lof_raw)
    pca_score = _percentile_rank(pca_raw)

    # Transparent rules.  Thresholds are fixed and documented rather than
    # learned from labels.
    raw_frame = pd.DataFrame(matrix, columns=FEATURE_COLS)
    iat_cv_median = float(np.median(raw_frame["iat_cv"].to_numpy(dtype=float)))
    periodic_threshold = max(0.05, 0.45 * iat_cv_median)
    exfil_mask = (
        (raw_frame["up_down_byte_ratio"] >= 2.8)
        & (raw_frame["total_pkts"] >= 8)
        & (raw_frame["up_down_pkt_ratio"] > 1.0)
    ).to_numpy()
    beacon_mask = (
        (raw_frame["iat_cv"] < periodic_threshold)
        & (raw_frame["total_pkts"] >= 6)
        & (raw_frame["iat_mean_s"] > 0)
    ).to_numpy()
    probe_mask = (
        (raw_frame["total_pkts"] <= 8)
        & (raw_frame["duration_s"] < 0.20)
    ).to_numpy()
    small_mask = (
        (raw_frame["small_pkt_ratio"] >= 0.72)
        & (raw_frame["total_pkts"] >= 8)
    ).to_numpy()
    rules_raw = (
        0.45 * exfil_mask.astype(float)
        + 0.35 * beacon_mask.astype(float)
        + 0.25 * probe_mask.astype(float)
        + 0.10 * small_mask.astype(float)
    )
    rules_raw = np.clip(rules_raw, 0.0, 1.0)
    rules_score = _percentile_rank(rules_raw)

    ensemble_raw = (
        0.35 * if_score
        + 0.30 * lof_score
        + 0.20 * pca_score
        + 0.15 * rules_score
    )
    ensemble_score = _percentile_rank(ensemble_raw)

    k = _k_for(n, contamination)
    if_flag = _topk_flags(if_score, if_score, lof_score, pca_score, k)
    lof_flag = _topk_flags(lof_score, if_score, lof_score, pca_score, k)
    pca_flag = _topk_flags(pca_score, if_score, lof_score, pca_score, k)
    rules_flag = _topk_flags(rules_score, if_score, lof_score, pca_score, k)
    ensemble_flag = _topk_flags(ensemble_score, if_score, lof_score, pca_score, k)

    score_for_strategy = {
        "if": if_score,
        "lof": lof_score,
        "pca": pca_score,
        "rules": rules_score,
        "ensemble": ensemble_score,
    }[strategy]
    final_flag = _topk_flags(score_for_strategy, if_score, lof_score, pca_score, k)

    # Radar axes use percentile ranks, so values are comparable across flows.
    radar_names = ["持续时间", "包数量", "字节总量", "上下行字节比", "小包占比", "周期稳定"]
    radar_scores = [
        _percentile_rank(raw_frame[name].to_numpy(dtype=float))
        for name in (
            "duration_s",
            "total_pkts",
            "total_bytes",
            "up_down_byte_ratio",
            "small_pkt_ratio",
        )
    ]
    radar_scores.append(_percentile_rank(-raw_frame["iat_cv"].to_numpy(dtype=float)))

    ja3_counts = pd.Series([flow.get("ja3", "none") for flow in flows]).value_counts().to_dict()

    result_flows: list[dict[str, Any]] = []
    for index, flow in enumerate(flows):
        rule_hits: list[str] = []
        if exfil_mask[index]:
            rule_hits.append("exfil")
        if beacon_mask[index]:
            rule_hits.append("beacon")
        if probe_mask[index]:
            rule_hits.append("probe")
        if small_mask[index]:
            rule_hits.append("small_control")
        final_anomaly = bool(final_flag[index])
        score = float(score_for_strategy[index])
        votes = sum(
            bool(flag[index])
            for flag in (if_flag, lof_flag, pca_flag, rules_flag)
        )
        if final_anomaly:
            if votes >= 3 or score >= 0.98:
                risk_level = "高危"
            elif votes >= 2 or score >= 0.94:
                risk_level = "中危"
            else:
                risk_level = "可疑"
        else:
            risk_level = "低危" if votes >= 2 or score >= 0.85 else "正常"
        result = {name: flow.get(name) for name in META_COLS + FEATURE_COLS + SERIES_COLS}
        result.update(
            {
                "ja3_count": int(ja3_counts.get(flow.get("ja3", "none"), 1)),
                "if_score": round(float(if_score[index]), 6),
                "lof_raw": round(float(lof_raw[index]), 6),
                "lof_score": round(float(lof_score[index]), 6),
                "pca_score": round(float(pca_score[index]), 6),
                "rules_score": round(float(rules_score[index]), 6),
                "ensemble_score": round(float(ensemble_score[index]), 6),
                "final_score": round(score, 6),
                "if_flag": bool(if_flag[index]),
                "lof_flag": bool(lof_flag[index]),
                "pca_flag": bool(pca_flag[index]),
                "rules_flag": bool(rules_flag[index]),
                "ensemble_flag": bool(ensemble_flag[index]),
                "final_anomaly": final_anomaly,
                "risk_level": risk_level,
                "rule_hits": rule_hits,
                "reasons": _robust_reasons(matrix, index, rule_hits, final_anomaly),
                "pca_x": round(float(coordinates[index, 0]), 6),
                "pca_y": round(float(coordinates[index, 1]), 6),
                "radar": [
                    {"name": name, "value": round(float(values[index]) * 100.0, 1)}
                    for name, values in zip(radar_names, radar_scores)
                ],
            }
        )
        result_flows.append(result)

    risk_counts = {name: 0 for name in RISK_LEVELS}
    for flow in result_flows:
        risk_counts[flow["risk_level"]] = risk_counts.get(flow["risk_level"], 0) + 1

    risk_distribution = [{"name": name, "value": risk_counts[name]} for name in RISK_LEVELS]
    score_histogram = _histogram(score_for_strategy)
    baseline_medians = {
        name: round(float(np.median(matrix[:, FEATURE_COLS.index(name)])), 6)
        for name in FEATURE_COLS
    }
    return {
        "meta": {
            "source": source,
            "filename": filename,
            "n_flows": n,
            "n_features": len(FEATURE_COLS),
            "n_components_pca": pca_components,
            "pca_explained_variance": [round(float(x), 6) for x in pca.explained_variance_ratio_],
            "contamination": contamination,
            "strategy": strategy,
            "strategy_label": STRATEGY_LABELS[strategy],
            "top_k": k,
            "feature_names": FEATURE_COLS,
            "feature_labels": FEATURE_LABELS,
            "warnings": list(warnings or []),
        },
        "summary": {
            "total_flows": n,
            "anomaly_flows": int(final_flag.sum()),
            "normal_flows": int(n - final_flag.sum()),
            "anomaly_rate": round(float(final_flag.mean()), 6),
            "risk_counts": risk_counts,
            "model_counts": {
                "if": int(if_flag.sum()),
                "lof": int(lof_flag.sum()),
                "pca": int(pca_flag.sum()),
                "rules": int(rules_flag.sum()),
                "ensemble": int(ensemble_flag.sum()),
            },
            "top_k": k,
            "contamination": contamination,
            "strategy": strategy,
            "strategy_label": STRATEGY_LABELS[strategy],
        },
        "risk_distribution": risk_distribution,
        "trend": _trend(result_flows),
        "score_histogram": score_histogram,
        "baseline_medians": baseline_medians,
        "baseline_iat_cv": round(iat_cv_median, 6),
        "flows": result_flows,
    }


def _histogram(scores: np.ndarray) -> dict[str, Any]:
    values = np.clip(np.asarray(scores, dtype=float), 0.0, 1.0)
    counts, edges = np.histogram(values, bins=np.linspace(0.0, 1.0, 11))
    labels = [f"{edges[i]:.1f}-{edges[i + 1]:.1f}" for i in range(len(counts))]
    return {"labels": labels, "counts": [int(value) for value in counts]}


def _trend(flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    timestamps = pd.Series(
        pd.to_datetime([flow.get("timestamp", "") for flow in flows], errors="coerce", utc=True)
    )
    mask = timestamps.notna()
    if not bool(mask.any()):
        return []
    frame = pd.DataFrame(
        {
            "time": timestamps[mask].reset_index(drop=True),
            "anomaly": [
                1 if flows[index].get("final_anomaly") else 0
                for index in range(len(flows))
                if bool(mask.iloc[index])
            ],
        }
    )
    span = frame["time"].max() - frame["time"].min()
    if span > pd.Timedelta(hours=6):
        frequency = "10min"
    elif span > pd.Timedelta(hours=1):
        frequency = "5min"
    else:
        frequency = "1min"
    frame["bucket"] = frame["time"].dt.floor(frequency)
    grouped = frame.groupby("bucket").agg(total=("anomaly", "size"), anomaly=("anomaly", "sum")).reset_index()
    return [
        {
            "time": row["bucket"].strftime("%H:%M"),
            "total": int(row["total"]),
            "anomaly": int(row["anomaly"]),
            "rate": round(float(row["anomaly"]) / float(row["total"]), 6) if row["total"] else 0.0,
        }
        for _, row in grouped.iterrows()
    ]


# ---------------------------------------------------------------------------
# Label parsing and evaluation
# ---------------------------------------------------------------------------
def parse_label_file(file_bytes: bytes, filename: str = "labels.csv") -> pd.DataFrame:
    text = _decode_text(file_bytes, "标签")
    if not text.strip():
        raise AnalysisError("标签文件为空", "EMPTY_FILE")
    try:
        frame = pd.read_csv(io.StringIO(text))
    except Exception as exc:
        raise AnalysisError(f"标签 CSV 解析失败：{exc}", "LABEL_PARSE_ERROR") from exc
    frame.columns = [str(column).strip() for column in frame.columns]
    if "flow_id" not in frame.columns:
        raise AnalysisError("标签文件缺少 flow_id 列", "LABEL_MISSING")
    if "label" not in frame.columns:
        raise AnalysisError("标签文件缺少 label 列", "LABEL_MISSING")
    if frame.empty:
        raise AnalysisError("标签文件没有数据行", "LABEL_MISSING")
    ids = frame["flow_id"].map(lambda value: _safe_str(value, ""))
    if ids.duplicated().any():
        raise AnalysisError("标签文件中的 flow_id 重复", "LABEL_MISMATCH")
    labels = pd.to_numeric(frame["label"], errors="coerce")
    if labels.isna().any():
        raise AnalysisError("标签缺失：label 列存在空值或非数字", "LABEL_MISSING")
    if not labels.isin([0, 1]).all():
        raise AnalysisError("标签只能为 0（正常）或 1（异常）", "LABEL_INVALID")
    attack_types = (
        frame["attack_type"].map(lambda value: _safe_str(value, "未标注"))
        if "attack_type" in frame.columns
        else pd.Series(["未标注"] * len(frame), dtype=str)
    )
    result = pd.DataFrame(
        {
            "flow_id": ids,
            "label": labels.astype(int),
            "attack_type": attack_types,
        }
    )
    return result


def align_labels(flows: list[dict[str, Any]], label_frame: pd.DataFrame) -> pd.DataFrame:
    flow_ids = [str(flow.get("flow_id")) for flow in flows]
    label_ids = [str(value) for value in label_frame["flow_id"].tolist()]
    label_map = {str(row["flow_id"]): row for _, row in label_frame.iterrows()}
    missing = [flow_id for flow_id in flow_ids if flow_id not in label_map]
    if missing:
        raise AnalysisError(
            f"标签缺失：{len(missing)} 条流没有标签，例如 {missing[0]}",
            "LABEL_MISSING",
        )
    unknown = [label_id for label_id in label_ids if label_id not in set(flow_ids)]
    if unknown:
        raise AnalysisError(
            f"标签不匹配：包含 {len(unknown)} 个未知 flow_id，例如 {unknown[0]}",
            "LABEL_MISMATCH",
        )
    aligned = pd.DataFrame(
        [
            {
                "flow_id": flow_id,
                "label": int(label_map[flow_id]["label"]),
                "attack_type": str(label_map[flow_id].get("attack_type", "未标注")),
            }
            for flow_id in flow_ids
        ]
    )
    return aligned


def _classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    scores: np.ndarray,
) -> dict[str, Any]:
    confusion = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(value) for value in confusion.ravel())
    unique = np.unique(y_true)
    auc = float(roc_auc_score(y_true, scores)) if len(unique) == 2 else None
    average_precision = float(average_precision_score(y_true, scores)) if len(unique) == 2 else None
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "auc": round(auc, 6) if auc is not None else None,
        "average_precision": round(average_precision, 6) if average_precision is not None else None,
        "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "support": {"normal": int((y_true == 0).sum()), "anomaly": int((y_true == 1).sum())},
    }


def _novelty_evaluation(
    matrix: np.ndarray,
    y_true: np.ndarray,
) -> dict[str, Any]:
    normal_indices = np.flatnonzero(y_true == 0)
    anomaly_indices = np.flatnonzero(y_true == 1)
    if len(normal_indices) < 4 or len(anomaly_indices) < 2:
        return {
            "available": False,
            "reason": "进行 novel 对照至少需要 4 条正常流和 2 条异常流",
        }
    rng = np.random.default_rng(2026)
    shuffled = normal_indices.copy()
    rng.shuffle(shuffled)
    split = max(2, int(round(len(shuffled) * 0.70)))
    split = min(split, len(shuffled) - 1)
    train_normal = shuffled[:split]
    test_normal = shuffled[split:]
    test_indices = np.concatenate([test_normal, anomaly_indices])
    y_test = np.concatenate([np.zeros(len(test_normal), dtype=int), np.ones(len(anomaly_indices), dtype=int)])

    scaler = StandardScaler()
    train_scaled = scaler.fit_transform(matrix[train_normal])
    test_scaled = scaler.transform(matrix[test_indices])
    train_scaled = np.nan_to_num(train_scaled, nan=0.0, posinf=0.0, neginf=0.0)
    test_scaled = np.nan_to_num(test_scaled, nan=0.0, posinf=0.0, neginf=0.0)

    if_model = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=42,
        n_jobs=1,
    )
    if_model.fit(train_scaled)
    if_scores = -if_model.decision_function(test_scaled)

    lof_model = LocalOutlierFactor(
        n_neighbors=_lof_neighbors(len(train_normal)),
        contamination="auto",
        novelty=True,
    )
    lof_model.fit(train_scaled)
    lof_scores = -lof_model.decision_function(test_scaled)

    components = max(1, min(2, train_scaled.shape[0], train_scaled.shape[1]))
    pca = PCA(n_components=components, random_state=42)
    pca.fit(train_scaled)
    reconstructed = pca.inverse_transform(pca.transform(test_scaled))
    pca_scores = np.mean((test_scaled - reconstructed) ** 2, axis=1)

    ensemble_scores = (
        0.40 * _percentile_rank(if_scores)
        + 0.35 * _percentile_rank(lof_scores)
        + 0.25 * _percentile_rank(pca_scores)
    )
    metrics = {}
    for name, scores in (
        ("if", if_scores),
        ("lof", lof_scores),
        ("pca", pca_scores),
        ("ensemble", ensemble_scores),
    ):
        auc = float(roc_auc_score(y_test, scores)) if len(np.unique(y_test)) == 2 else None
        metrics[name] = {"auc": round(auc, 6) if auc is not None else None}
    return {
        "available": True,
        "train_normal": int(len(train_normal)),
        "test_normal": int(len(test_normal)),
        "test_anomaly": int(len(anomaly_indices)),
        "metrics": metrics,
        "note": "只在正常流训练集上拟合，评估时使用留出正常流与全部异常流；用于观察模型对未见异常的排序能力，阈值仍需人工校准。",
    }


def evaluate_dataset(
    flows: list[dict[str, Any]],
    label_frame: pd.DataFrame,
    analysis: Optional[dict[str, Any]] = None,
    contamination: float = 0.10,
    strategy: str = "ensemble",
) -> dict[str, Any]:
    contamination = validate_contamination(contamination)
    strategy = validate_strategy(strategy)
    aligned = align_labels(flows, label_frame)
    if analysis is None:
        analysis = analyze_flows(flows, contamination, strategy)
    result_flows = analysis["flows"]
    n = len(result_flows)
    y_true = aligned["label"].to_numpy(dtype=int)
    matrix = _feature_matrix(flows)
    if_scores = np.asarray([flow["if_score"] for flow in result_flows], dtype=float)
    lof_scores = np.asarray([flow["lof_score"] for flow in result_flows], dtype=float)
    pca_scores = np.asarray([flow["pca_score"] for flow in result_flows], dtype=float)
    rules_scores = np.asarray([flow["rules_score"] for flow in result_flows], dtype=float)
    ensemble_scores = np.asarray([flow["ensemble_score"] for flow in result_flows], dtype=float)
    score_map = {
        "if": if_scores,
        "lof": lof_scores,
        "pca": pca_scores,
        "rules": rules_scores,
        "ensemble": ensemble_scores,
    }
    k = _k_for(n, contamination)
    strategy_predictions: dict[str, np.ndarray] = {}
    metrics: dict[str, Any] = {}
    for name in STRATEGIES:
        prediction = _topk_flags(score_map[name], if_scores, lof_scores, pca_scores, k)
        strategy_predictions[name] = prediction
        metrics[name] = _classification_metrics(y_true, prediction, score_map[name])

    ensemble_prediction = strategy_predictions["ensemble"]
    subtypes: list[dict[str, Any]] = []
    for attack_type in sorted(set(aligned.loc[aligned["label"] == 1, "attack_type"].tolist())):
        mask = (aligned["label"] == 1) & (aligned["attack_type"] == attack_type)
        total = int(mask.sum())
        detected = int((mask.to_numpy() & ensemble_prediction).sum())
        subtypes.append(
            {
                "attack_type": attack_type,
                "total": total,
                "detected": detected,
                "recall": round(float(detected / total), 6) if total else 0.0,
            }
        )

    sensitivity: list[dict[str, Any]] = []
    for candidate in (0.05, 0.10, 0.15, 0.20, 0.30):
        candidate_k = _k_for(n, candidate)
        candidate_prediction = _topk_flags(ensemble_scores, if_scores, lof_scores, pca_scores, candidate_k)
        candidate_metrics = _classification_metrics(y_true, candidate_prediction, ensemble_scores)
        sensitivity.append(
            {
                "contamination": candidate,
                "precision": candidate_metrics["precision"],
                "recall": candidate_metrics["recall"],
                "f1": candidate_metrics["f1"],
                "auc": candidate_metrics["auc"],
            }
        )

    best_strategy = max(STRATEGIES, key=lambda name: (metrics[name]["f1"], metrics[name]["auc"] or 0.0))
    return {
        "available": True,
        "label_stats": {
            "normal": int((y_true == 0).sum()),
            "anomaly": int((y_true == 1).sum()),
        },
        "summary": {
            "primary_strategy": strategy,
            "primary_strategy_label": STRATEGY_LABELS[strategy],
            "primary_metrics": metrics[strategy],
            "best_strategy": best_strategy,
            "best_strategy_label": STRATEGY_LABELS[best_strategy],
            "best_f1": metrics[best_strategy]["f1"],
        },
        "metrics": metrics,
        "subtypes": subtypes,
        "novelty": _novelty_evaluation(matrix, y_true),
        "sensitivity": sensitivity,
    }


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------
def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def build_export_csv(analysis: dict[str, Any]) -> bytes:
    fields = (
        META_COLS
        + ["ja3_count"]
        + FEATURE_COLS
        + [
            "if_score",
            "lof_raw",
            "lof_score",
            "pca_score",
            "rules_score",
            "ensemble_score",
            "final_score",
            "if_flag",
            "lof_flag",
            "pca_flag",
            "rules_flag",
            "ensemble_flag",
            "final_anomaly",
            "risk_level",
            "reasons",
            "rule_hits",
        ]
    )
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(fields)
    for flow in analysis.get("flows", []):
        row: list[Any] = []
        for field in fields:
            value = flow.get(field)
            if field in ("reasons",):
                value = "；".join(value or [])
            elif field in ("rule_hits",):
                value = ",".join(value or [])
            if isinstance(value, bool):
                row.append("1" if value else "0")
            elif isinstance(value, (int, float)):
                row.append(value)
            else:
                row.append(_csv_safe(value))
        writer.writerow(row)
    return ("\ufeff" + buffer.getvalue()).encode("utf-8")


def _html_metric_table(evaluation: dict[str, Any]) -> str:
    rows = []
    for name in STRATEGIES:
        metric = evaluation.get("metrics", {}).get(name, {})
        auc = metric.get("auc")
        rows.append(
            "<tr><td>{}</td><td>{:.3f}</td><td>{:.3f}</td><td>{:.3f}</td><td>{:.3f}</td><td>{}</td></tr>".format(
                html.escape(STRATEGY_LABELS[name]),
                float(metric.get("precision", 0.0)),
                float(metric.get("recall", 0.0)),
                float(metric.get("f1", 0.0)),
                float(metric.get("accuracy", 0.0)),
                "—" if auc is None else f"{float(auc):.3f}",
            )
        )
    return "\n".join(rows)


def build_html_report(analysis: dict[str, Any], evaluation: Optional[dict[str, Any]] = None) -> str:
    summary = analysis.get("summary", {})
    meta = analysis.get("meta", {})
    risk_counts = summary.get("risk_counts", {})
    rows = []
    for flow in sorted(analysis.get("flows", []), key=lambda item: float(item.get("final_score", 0.0)), reverse=True)[:30]:
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}:{} → {}:{}</td><td>{}</td><td>{}</td><td>{}</td><td>{:.3f}</td><td>{}</td></tr>".format(
                html.escape(str(flow.get("flow_id", ""))),
                html.escape(str(flow.get("timestamp", ""))),
                html.escape(str(flow.get("src_ip", ""))),
                html.escape(str(flow.get("src_port", ""))),
                html.escape(str(flow.get("dst_ip", ""))),
                html.escape(str(flow.get("dst_port", ""))),
                html.escape(str(flow.get("sni", ""))),
                html.escape(str(flow.get("ja3", ""))[:12]),
                html.escape(str(flow.get("risk_level", ""))),
                float(flow.get("final_score", 0.0)),
                html.escape("；".join(flow.get("reasons", []))),
            )
        )
    evaluation_html = ""
    if evaluation and evaluation.get("available"):
        best = evaluation.get("summary", {})
        subtype_rows = "\n".join(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{:.3f}</td></tr>".format(
                html.escape(str(item.get("attack_type", ""))),
                item.get("total", 0),
                item.get("detected", 0),
                float(item.get("recall", 0.0)),
            )
            for item in evaluation.get("subtypes", [])
        )
        sensitivity_rows = "\n".join(
            "<tr><td>{:.2f}</td><td>{:.3f}</td><td>{:.3f}</td><td>{:.3f}</td></tr>".format(
                float(item.get("contamination", 0.0)),
                float(item.get("precision", 0.0)),
                float(item.get("recall", 0.0)),
                float(item.get("f1", 0.0)),
            )
            for item in evaluation.get("sensitivity", [])
        )
        novelty = evaluation.get("novelty", {})
        novelty_line = "不适用"
        if novelty.get("available"):
            novelty_line = "；".join(
                f"{STRATEGY_LABELS[name]} AUC={float(value.get('auc', 0.0)):.3f}"
                for name, value in novelty.get("metrics", {}).items()
                if value.get("auc") is not None
            )
        evaluation_html = f"""
        <section>
          <h2>离线评估</h2>
          <p>主策略：<b>{html.escape(str(best.get('primary_strategy_label', '')))}</b>，
          最佳 F1 策略：<b>{html.escape(str(best.get('best_strategy_label', '')))}</b>（F1={float(best.get('best_f1', 0.0)):.3f}）</p>
          <table><thead><tr><th>策略</th><th>Precision</th><th>Recall</th><th>F1</th><th>Accuracy</th><th>AUC</th></tr></thead><tbody>
          {_html_metric_table(evaluation)}
          </tbody></table>
          <h3>异常子类型召回</h3>
          <table><thead><tr><th>attack_type</th><th>总数</th><th>检出</th><th>召回率</th></tr></thead><tbody>
          {subtype_rows}
          </tbody></table>
          <h3>污染率敏感性（集成）</h3>
          <table><thead><tr><th>contamination</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead><tbody>
          {sensitivity_rows}
          </tbody></table>
          <h3>正常集训练的 novelty 对照</h3>
          <p>{html.escape(str(novelty_line))}</p>
          <p class="muted">{html.escape(str(novelty.get('note', '')))}</p>
        </section>
        """

    risk_html = "".join(
        f"<span class='pill'>{html.escape(name)}：{int(risk_counts.get(name, 0))}</span>" for name in RISK_LEVELS
    )
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>加密流量异常检测报告</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif; margin: 0; background: #0d1424; color: #e6edf7; }}
  main {{ max-width: 1180px; margin: 0 auto; padding: 32px 24px 64px; }}
  h1 {{ margin: 0 0 8px; font-size: 28px; color: #6ee7ff; }}
  h2 {{ margin-top: 32px; font-size: 19px; border-left: 4px solid #38bdf8; padding-left: 10px; }}
  h3 {{ font-size: 15px; color: #b7c7dc; }}
  .cards {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin: 24px 0; }}
  .card {{ background: #131f35; border: 1px solid #233655; border-radius: 10px; padding: 16px; }}
  .card b {{ display: block; font-size: 26px; margin-top: 6px; color: #f8fafc; }}
  .pill {{ display: inline-block; margin: 4px 6px 4px 0; padding: 6px 10px; background: #172640; border: 1px solid #2a4165; border-radius: 999px; font-size: 12px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }}
  th, td {{ border-bottom: 1px solid #263955; padding: 8px 6px; text-align: left; vertical-align: top; }}
  th {{ color: #93c5fd; font-weight: 600; }}
  .muted {{ color: #8ea4c0; font-size: 12px; }}
  .note {{ border-left: 3px solid #f59e0b; padding: 10px 14px; background: #1b2233; color: #cbd5e1; font-size: 12px; margin-top: 24px; }}
</style>
</head>
<body>
<main>
  <h1>加密流量异常检测与可视化分析报告</h1>
  <p class="muted">数据源：{html.escape(str(meta.get('source', '')))} / {html.escape(str(meta.get('filename', '')))}；生成时间：{html.escape(datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'))}</p>
  <div class="cards">
    <div class="card">总流数<b>{int(summary.get('total_flows', 0))}</b></div>
    <div class="card">判定异常<b>{int(summary.get('anomaly_flows', 0))}</b></div>
    <div class="card">异常占比<b>{float(summary.get('anomaly_rate', 0.0)):.1%}</b></div>
    <div class="card">当前策略<b style="font-size:16px">{html.escape(str(summary.get('strategy_label', '')))}</b></div>
  </div>
  <p>污染率：{float(meta.get('contamination', 0.0)):.2f}；Top-K：{int(summary.get('top_k', 0))}；风险分布：{risk_html}</p>
  <section>
    <h2>高风险流（按综合得分排序，最多 30 条）</h2>
    <table>
      <thead><tr><th>flow_id</th><th>时间（UTC）</th><th>四元组</th><th>SNI</th><th>JA3</th><th>风险</th><th>最终得分</th><th>归因</th></tr></thead>
      <tbody>
      {''.join(rows)}
      </tbody>
    </table>
  </section>
  {evaluation_html}
  <div class="note">
    本报告为课程原型分析结果。检测不依赖解密，无法还原 TLS 应用层明文；合成数据的分布和规模不能替代真实网络的长期基线。
    IF、LOF、PCA 与规则在不同环境下的排序能力可能不同，污染率是人工假设，不应被当作真实异常率。
    生产环境应增加流超时策略、标签漂移监控、模型版本管理和人工复核流程。
  </div>
</main>
</body>
</html>"""
