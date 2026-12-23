"""离线 Web 演示：加密流量统计异常检测与可视化分析。

启动：
    python app.py
然后访问 http://127.0.0.1:5000

设计约束：
1. 所有分析在本地完成，不上传数据到外部服务，不引用外网 CDN。
2. 输入既可以是 CSV 流量统计表，也可以是 pcap 报文；二者最终进入同一套特征分析。
3. 标签是可选的：没有标签也能做无监督排序；有标签时才产生评估视图。
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, send_file
from werkzeug.exceptions import HTTPException

import analyzer
from analyzer import (
    AnalysisError,
    MAX_FILE_BYTES,
    STRATEGY_LABELS,
    build_export_csv,
    build_html_report,
    evaluate_dataset,
    load_csv_dataset,
    load_pcap_dataset,
    parse_label_file,
    validate_contamination,
    validate_strategy,
)
from generate_demo_data import ensure_demo_data

BASE_DIR = Path(__file__).resolve().parent
DEMO_DIR = BASE_DIR / "test_data"
STRATEGIES_FOR_UI = list(analyzer.STRATEGIES)
MAX_UI_FLOWS = 1500
MAX_SERIES_POINTS = 60

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES
app.config["JSON_SORT_KEYS"] = False
app.json.ensure_ascii = False
app.json.sort_keys = False
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


def _display_name(raw: str | None, default: str = "uploaded.csv") -> str:
    """A safe name for display only; never used as a filesystem path."""
    name = Path(raw or "").name.replace("\x00", "")
    name = re.sub(r"[\r\n\t]+", " ", name).strip()
    return (name or default)[:160]


def _detect_mode(filename: str) -> str:
    suffix = Path(filename).suffix.lower()
    if suffix in {".pcap", ".cap"}:
        return "pcap"
    if suffix in {".csv", ".txt"}:
        return "csv"
    raise AnalysisError(
        "无法根据文件扩展名判断输入类型，请明确上传 .csv 或 .pcap 文件。",
        "INVALID_MODE",
    )


def _read_upload(field: str, *, required: bool, default_name: str) -> tuple[bytes, str] | None:
    upload = request.files.get(field)
    if upload is None or not upload.filename:
        if required:
            raise AnalysisError(f"缺少上传字段：{field}。", "MISSING_FILE")
        return None
    name = _display_name(upload.filename, default_name)
    data = upload.read()
    if not data:
        raise AnalysisError(f"文件 {name} 为空，无法分析。", "EMPTY_FILE")
    if len(data) > MAX_FILE_BYTES:
        raise AnalysisError(
            f"文件 {name} 超过 {MAX_FILE_BYTES // (1024 * 1024)} MB 限制。",
            "FILE_TOO_LARGE",
        )
    return data, name


def _demo_bytes(kind: str) -> tuple[bytes, str]:
    ensure_demo_data(DEMO_DIR)
    assets = {
        "csv": ("mixed_demo.csv", "mixed_demo.csv"),
        "pcap": ("mixed_demo.pcap", "mixed_demo.pcap"),
        "labels": ("mixed_demo_labels.csv", "mixed_demo_labels.csv"),
    }
    if kind not in assets:
        raise AnalysisError(f"未知演示数据类型：{kind}。", "INVALID_DEMO")
    filename, display = assets[kind]
    path = DEMO_DIR / filename
    return path.read_bytes(), display


def _prepare_analysis() -> dict[str, Any]:
    """Parse the multipart request, validate, analyse, and optionally evaluate."""
    form = request.form
    strategy = validate_strategy(form.get("strategy") or "ensemble")
    contamination = validate_contamination(form.get("contamination") or "0.10")

    demo = form.get("demo") == "1"
    label_frame = None
    labels_uploaded = False

    if demo:
        demo_mode = (form.get("demo_mode") or "csv").strip().lower()
        if demo_mode not in {"csv", "pcap"}:
            raise AnalysisError("演示数据模式只能是 csv 或 pcap。", "INVALID_MODE")
        file_bytes, filename = _demo_bytes(demo_mode)
        label_bytes, label_name = _demo_bytes("labels")
        label_frame = parse_label_file(label_bytes, label_name)
        labels_uploaded = True
        mode = demo_mode
        source = "csv" if demo_mode == "csv" else "pcap"
    else:
        file_bytes, filename = _read_upload("file", required=True, default_name="flows.csv")  # type: ignore[misc]
        labels = _read_upload("labels", required=False, default_name="labels.csv")
        mode = (form.get("mode") or _detect_mode(filename)).strip().lower()
        if mode not in {"csv", "pcap"}:
            raise AnalysisError("输入模式只能是 csv 或 pcap。", "INVALID_MODE")
        if labels is not None:
            label_bytes, label_name = labels
            label_frame = parse_label_file(label_bytes, label_name)
            labels_uploaded = True
        source = mode

    if mode == "csv":
        flows = load_csv_dataset(file_bytes, filename)
    else:
        flows = load_pcap_dataset(file_bytes, filename)

    warnings: list[str] = []
    analysis = analyzer.analyze_flows(
        flows,
        contamination,
        strategy,
        warnings=warnings,
        source=source,
        filename=filename,
    )
    evaluation = None
    if label_frame is not None:
        evaluation = evaluate_dataset(
            flows,
            label_frame,
            analysis,
            contamination,
            strategy,
        )

    return {
        "analysis": analysis,
        "evaluation": evaluation,
        "demo": demo,
        "demo_mode": mode if demo else None,
        "labels_uploaded": labels_uploaded,
        "strategy": strategy,
    }


def _public_analysis(analysis: dict[str, Any]) -> dict[str, Any]:
    """Trim per-flow series and cap the table for a responsive browser."""
    result = dict(analysis)
    flows = list(analysis["flows"])
    flows.sort(key=lambda item: float(item.get("final_score", 0.0)), reverse=True)
    truncated = len(flows) > MAX_UI_FLOWS
    visible = flows[:MAX_UI_FLOWS]
    public_flows = []
    for flow in visible:
        item = dict(flow)
        item["iat_series"] = list(flow.get("iat_series", []))[:MAX_SERIES_POINTS]
        item["pkt_len_series"] = list(flow.get("pkt_len_series", []))[:MAX_SERIES_POINTS]
        public_flows.append(item)
    result["flows"] = public_flows
    result["meta"] = {
        **analysis.get("meta", {}),
        "ui_visible_flows": len(public_flows),
        "ui_truncated": truncated,
        "ui_series_limit": MAX_SERIES_POINTS,
    }
    return result


def _json_error(code: str, message: str, status: int = 400):
    return jsonify({"ok": False, "error": {"code": code, "message": message}}), status


@app.errorhandler(AnalysisError)
def handle_analysis_error(error: AnalysisError):
    return _json_error(getattr(error, "code", "ANALYSIS_ERROR"), str(error), 400)


@app.errorhandler(413)
def handle_too_large(_error):
    return _json_error(
        "FILE_TOO_LARGE",
        f"上传内容超过 {MAX_FILE_BYTES // (1024 * 1024)} MB 限制。",
        413,
    )


@app.errorhandler(Exception)
def handle_unexpected_error(error: Exception):
    if isinstance(error, AnalysisError):
        return handle_analysis_error(error)
    if isinstance(error, HTTPException):
        return _json_error(
            "HTTP_ERROR",
            error.description or "请求失败。",
            int(error.code or 400),
        )
    app.logger.exception("Unhandled request error")
    return _json_error("INTERNAL_ERROR", "服务器内部错误，请查看终端日志。", 500)


@app.after_request
def add_security_headers(response: Response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    # ECharts is bundled locally; the dashboard uses no external resources.
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'self'",
    )
    return response


@app.get("/favicon.ico")
def favicon():
    return Response(status=204)


@app.get("/")
def index():
    return render_template(
        "index.html",
        strategies=STRATEGIES_FOR_UI,
        strategy_labels=STRATEGY_LABELS,
        default_contamination=0.10,
    )


@app.get("/api/health")
def health():
    return jsonify(
        {
            "ok": True,
            "service": "tls-traffic-anomaly-demo",
            "offline": True,
            "max_file_mb": MAX_FILE_BYTES // (1024 * 1024),
            "strategies": STRATEGIES_FOR_UI,
        }
    )


@app.post("/api/analyze")
def api_analyze():
    context = _prepare_analysis()
    return jsonify(
        {
            "ok": True,
            "analysis": _public_analysis(context["analysis"]),
            "evaluation": context["evaluation"],
            "demo": context["demo"],
            "demo_mode": context["demo_mode"],
            "labels_uploaded": context["labels_uploaded"],
        }
    )


@app.post("/api/export/csv")
def api_export_csv():
    context = _prepare_analysis()
    content = build_export_csv(context["analysis"])
    original = Path(context["analysis"].get("meta", {}).get("filename", "flows")).stem
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", original).strip("._") or "flows"
    response = Response(content, mimetype="text/csv; charset=utf-8")
    response.headers["Content-Disposition"] = (
        f'attachment; filename="anomaly_result_{base}.csv"'
    )
    return response


@app.post("/api/export/html")
def api_export_html():
    context = _prepare_analysis()
    html = build_html_report(context["analysis"], context["evaluation"])
    response = Response(html, mimetype="text/html; charset=utf-8")
    response.headers["Content-Disposition"] = (
        'attachment; filename="tls_traffic_report.html"'
    )
    return response


@app.get("/api/sample/<kind>")
def download_sample(kind: str):
    if kind not in {"csv", "pcap", "labels"}:
        raise AnalysisError("示例文件类型只能是 csv、pcap 或 labels。", "INVALID_SAMPLE")
    ensure_demo_data(DEMO_DIR)
    names = {
        "csv": ("mixed_demo.csv", "mixed_demo.csv", "text/csv"),
        "pcap": ("mixed_demo.pcap", "mixed_demo.pcap", "application/vnd.tcpdump.pcap"),
        "labels": ("mixed_demo_labels.csv", "mixed_demo_labels.csv", "text/csv"),
    }
    filename, download_name, mimetype = names[kind]
    return send_file(
        DEMO_DIR / filename,
        mimetype=mimetype,
        as_attachment=True,
        download_name=download_name,
    )



if __name__ == "__main__":
    ensure_demo_data(DEMO_DIR)
    print("离线分析平台已启动：http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
