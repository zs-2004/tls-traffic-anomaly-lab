"""Self-tests for the local TLS traffic anomaly analysis project.

Run from the project root:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import csv
import io
import json
import unittest
from pathlib import Path

import pandas as pd

import analyzer
from analyzer import (
    AnalysisError,
    FEATURE_COLS,
    align_labels,
    analyze_flows,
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

ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = ROOT / "test_data"


def make_flows(n: int) -> list[dict[str, object]]:
    """Build a small, deterministic, non-empty feature table."""
    flows: list[dict[str, object]] = []
    for index in range(n):
        row: dict[str, object] = {name: float(index + 1 + offset * 0.25) for offset, name in enumerate(FEATURE_COLS)}
        row.update(
            {
                "flow_id": f"T-{index:03d}",
                "timestamp": "2026-01-01T00:00:00Z",
                "src_ip": "10.0.0.1",
                "src_port": 40000 + index,
                "dst_ip": "10.0.0.2",
                "dst_port": 443,
                "sni": f"demo{index}.example.test",
                "tls_version": "TLS 1.3",
                "ja3": "0123456789abcdef0123456789abcdef",
                "iat_series": [0.1, 0.2, 0.3],
                "pkt_len_series": [100, 200, 300],
            }
        )
        flows.append(row)
    return flows


def make_label_frame(flows: list[dict[str, object]]) -> pd.DataFrame:
    return pd.DataFrame(
        {
            "flow_id": [str(item["flow_id"]) for item in flows],
            "label": [1 if index % 4 == 0 else 0 for index in range(len(flows))],
            "attack_type": ["synthetic" if index % 4 == 0 else "normal" for index in range(len(flows))],
        }
    )


class AnalyzerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        ensure_demo_data(DEMO_DIR)
        cls.csv_bytes = (DEMO_DIR / "mixed_demo.csv").read_bytes()
        cls.pcap_bytes = (DEMO_DIR / "mixed_demo.pcap").read_bytes()
        cls.label_bytes = (DEMO_DIR / "mixed_demo_labels.csv").read_bytes()
        cls.flows = load_csv_dataset(cls.csv_bytes, "mixed_demo.csv")
        cls.label_frame = parse_label_file(cls.label_bytes, "mixed_demo_labels.csv")
        cls.analysis = analyze_flows(
            cls.flows,
            contamination=0.10,
            strategy="ensemble",
            source="csv",
            filename="mixed_demo.csv",
        )
        cls.evaluation = evaluate_dataset(
            cls.flows,
            cls.label_frame,
            cls.analysis,
            0.10,
            "ensemble",
        )

    def test_demo_csv_and_pcap_analysis(self) -> None:
        self.assertEqual(len(self.flows), 600)
        self.assertEqual(len(load_pcap_dataset(self.pcap_bytes, "mixed_demo.pcap")), 600)
        self.assertEqual(self.analysis["meta"]["n_flows"], 600)
        self.assertEqual(self.analysis["meta"]["top_k"], 60)
        self.assertEqual(self.analysis["summary"]["anomaly_flows"], 60)
        self.assertEqual(len(self.analysis["flows"]), 600)
        self.assertEqual(sum(self.analysis["summary"]["risk_counts"].values()), 600)

    def test_demo_evaluation_is_consistent(self) -> None:
        self.assertTrue(self.evaluation["available"])
        metrics = self.evaluation["summary"]["primary_metrics"]
        confusion = metrics["confusion"]
        self.assertEqual(sum(confusion.values()), 600)
        self.assertEqual(confusion["tp"] + confusion["fn"], 90)
        self.assertGreaterEqual(metrics["precision"], 0.0)
        self.assertLessEqual(metrics["precision"], 1.0)
        self.assertEqual(self.evaluation["summary"]["primary_strategy"], "ensemble")

    def test_empty_files_are_rejected(self) -> None:
        for loader, name in (
            (load_csv_dataset, "empty.csv"),
            (parse_label_file, "empty.csv"),
            (load_pcap_dataset, "empty.pcap"),
        ):
            with self.assertRaises(AnalysisError) as context:
                loader(b"", name)
            self.assertEqual(context.exception.code, "EMPTY_FILE")

    def test_insufficient_samples(self) -> None:
        with self.assertRaises(AnalysisError) as context:
            analyze_flows(make_flows(9))
        self.assertEqual(context.exception.code, "INSUFFICIENT_SAMPLES")

    def test_label_missing(self) -> None:
        with self.assertRaises(AnalysisError) as context:
            parse_label_file(b"flow_id\nT-000\n", "labels.csv")
        self.assertEqual(context.exception.code, "LABEL_MISSING")

        flows = make_flows(20)
        labels = make_label_frame(flows).iloc[:-1].copy()
        with self.assertRaises(AnalysisError) as context:
            align_labels(flows, labels)
        self.assertEqual(context.exception.code, "LABEL_MISSING")

    def test_label_mismatch(self) -> None:
        flows = make_flows(20)
        labels = make_label_frame(flows)
        extra = pd.DataFrame([{"flow_id": "UNKNOWN", "label": 1, "attack_type": "other"}])
        with self.assertRaises(AnalysisError) as context:
            align_labels(flows, pd.concat([labels, extra], ignore_index=True))
        self.assertEqual(context.exception.code, "LABEL_MISMATCH")

        duplicated = pd.concat([labels, labels.iloc[[0]]], ignore_index=True)
        with self.assertRaises(AnalysisError) as context:
            parse_label_file(duplicated.to_csv(index=False).encode("utf-8"), "labels.csv")
        self.assertEqual(context.exception.code, "LABEL_MISMATCH")

    def test_invalid_strategy_and_contamination(self) -> None:
        with self.assertRaises(AnalysisError) as context:
            validate_strategy("not-a-strategy")
        self.assertEqual(context.exception.code, "INVALID_STRATEGY")

        for value in (0.0, -0.1, 0.9):
            with self.assertRaises(AnalysisError) as context:
                validate_contamination(value)
            self.assertEqual(context.exception.code, "CONTAMINATION_RANGE")

    def test_pcap_format_error(self) -> None:
        with self.assertRaises(AnalysisError) as context:
            load_pcap_dataset(b"this is not a pcap file", "bad.pcap")
        self.assertEqual(context.exception.code, "PCAP_FORMAT_ERROR")

    def test_csv_missing_feature_columns(self) -> None:
        with self.assertRaises(AnalysisError) as context:
            load_csv_dataset(b"flow_id,src_ip\nF-001,10.0.0.1\n", "missing.csv")
        self.assertEqual(context.exception.code, "CSV_MISSING_FEATURES")

    def test_export_csv_has_bom_and_all_rows(self) -> None:
        blob = build_export_csv(self.analysis)
        self.assertTrue(blob.startswith(b"\xef\xbb\xbf"))
        rows = list(csv.DictReader(io.StringIO(blob.decode("utf-8-sig"))))
        self.assertEqual(len(rows), 600)
        self.assertIn("flow_id", rows[0])
        self.assertIn("final_anomaly", rows[0])
        self.assertIn("risk_level", rows[0])

    def test_export_html_report(self) -> None:
        report = build_html_report(self.analysis, self.evaluation)
        self.assertIn("<!doctype html>", report.lower())
        self.assertIn("flow_id", report)
        self.assertIn("PCA", report)
        self.assertTrue(report.rstrip().endswith("</html>"))

    def test_csv_export_neutralizes_formula_injection(self) -> None:
        flows = [dict(flow) for flow in self.analysis["flows"]]
        flows[0]["sni"] = '=HYPERLINK("http://example.invalid")'
        blob = build_export_csv({**self.analysis, "flows": flows})
        rows = list(csv.DictReader(io.StringIO(blob.decode("utf-8-sig"))))
        target = next(row for row in rows if row["flow_id"] == flows[0]["flow_id"])
        self.assertTrue(target["sni"].startswith("'="))
        self.assertNotEqual(target["sni"], flows[0]["sni"])


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from app import app

        cls.client = app.test_client()

    def test_index_page(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("加密流量", response.get_data(as_text=True))

    def test_health_and_sample_download(self) -> None:
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        body = health.get_json()
        self.assertTrue(body["ok"])
        self.assertTrue(body["offline"])
        sample = self.client.get("/api/sample/csv")
        self.assertEqual(sample.status_code, 200)
        self.assertGreater(len(sample.data), 100)
        sample.close()

    def test_api_empty_upload(self) -> None:
        response = self.client.post(
            "/api/analyze",
            data={
                "strategy": "ensemble",
                "contamination": "0.10",
                "mode": "csv",
                "file": (io.BytesIO(b""), "empty.csv"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"]["code"], "EMPTY_FILE")

    def test_api_invalid_strategy(self) -> None:
        response = self.client.post(
            "/api/analyze",
            data={"strategy": "bogus", "contamination": "0.10", "demo": "1", "demo_mode": "csv"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"]["code"], "INVALID_STRATEGY")

    def test_api_demo_analysis(self) -> None:
        response = self.client.post(
            "/api/analyze",
            data={
                "demo": "1",
                "demo_mode": "csv",
                "strategy": "ensemble",
                "contamination": "0.10",
            },
        )
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["analysis"]["meta"]["n_flows"], 600)
        self.assertEqual(len(body["analysis"]["flows"]), 600)
        self.assertEqual(body["evaluation"]["summary"]["primary_strategy"], "ensemble")

    def test_api_export_csv_and_html(self) -> None:
        form = {
            "demo": "1",
            "demo_mode": "csv",
            "strategy": "ensemble",
            "contamination": "0.10",
        }
        csv_response = self.client.post("/api/export/csv", data=form)
        self.assertEqual(csv_response.status_code, 200)
        self.assertTrue(csv_response.data.startswith(b"\xef\xbb\xbf"))
        self.assertIn("attachment", csv_response.headers.get("Content-Disposition", ""))

        html_response = self.client.post("/api/export/html", data=form)
        self.assertEqual(html_response.status_code, 200)
        self.assertIn("<!doctype html>", html_response.get_data(as_text=True).lower())

    def test_api_label_mismatch_upload(self) -> None:
        flows = make_flows(20)
        csv_bytes = "\n".join(
            [
                "flow_id,timestamp,src_ip,src_port,dst_ip,dst_port,sni,tls_version,ja3,"
                + ",".join(FEATURE_COLS),
            ]
            + [
                ",".join(
                    [str(flow["flow_id"]), str(flow["timestamp"]), str(flow["src_ip"]), str(flow["src_port"]), str(flow["dst_ip"]), str(flow["dst_port"]), str(flow["sni"]), str(flow["tls_version"]), str(flow["ja3"])]
                    + [str(flow[name]) for name in FEATURE_COLS]
                )
                for flow in flows
            ]
        ).encode("utf-8")
        labels = make_label_frame(flows).iloc[:-1].to_csv(index=False).encode("utf-8")
        response = self.client.post(
            "/api/analyze",
            data={
                "strategy": "ensemble",
                "contamination": "0.10",
                "mode": "csv",
                "file": (io.BytesIO(csv_bytes), "small.csv"),
                "labels": (io.BytesIO(labels), "small_labels.csv"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"]["code"], "LABEL_MISSING")


if __name__ == "__main__":
    unittest.main(verbosity=2)
