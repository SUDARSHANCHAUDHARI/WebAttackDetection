"""Tests for the Web Attack Detection MVP."""

from __future__ import annotations

import unittest
from pathlib import Path

from dashboard.app import analyze
from src.nginx_parser import parse_nginx_file, parse_nginx_log
from src.risk_score import build_ip_risk, build_markdown_report, detect_request_bursts, summarize
from src.sqli_detector import detect_sqli
from src.xss_detector import detect_sensitive_paths, detect_suspicious_user_agents, detect_xss


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data/nginx-web-attacks.log"


class WebAttackDetectionTests(unittest.TestCase):
    def test_parses_nginx_sample(self) -> None:
        events = parse_nginx_file(SAMPLE)

        self.assertEqual(len(events), 8)
        self.assertEqual(events[0]["ip"], "203.0.113.10")
        self.assertIn("timestamp_epoch", events[0])

    def test_detects_sqli_xss_and_scanners(self) -> None:
        events = parse_nginx_file(SAMPLE)
        findings = [
            *detect_sqli(events),
            *detect_xss(events),
            *detect_suspicious_user_agents(events),
            *detect_sensitive_paths(events),
            *detect_request_bursts(events),
        ]
        kinds = {finding["kind"] for finding in findings}

        self.assertIn("web.sqli", kinds)
        self.assertIn("web.xss", kinds)
        self.assertIn("web.scanner", kinds)
        self.assertIn("web.sensitive_path", kinds)
        self.assertIn("web.burst", kinds)

    def test_summary_and_report_outputs(self) -> None:
        events = parse_nginx_file(SAMPLE)
        findings = [
            *detect_sqli(events),
            *detect_xss(events),
            *detect_suspicious_user_agents(events),
            *detect_sensitive_paths(events),
            *detect_request_bursts(events),
        ]
        summary = summarize(events, findings)
        ip_risk = build_ip_risk(events, findings)

        self.assertEqual(summary["requests"], 8)
        self.assertEqual(summary["highest_severity"], "high")
        self.assertGreater(summary["risk_score"], 0)
        self.assertTrue(any(row["ip"] == "198.51.100.25" for row in ip_risk))

    def test_report_escapes_log_controlled_evidence(self) -> None:
        line = (
            '203.0.113.9 - - [10/Oct/2026:10:00:00 +0000] '
            '"GET /x?q=<script>`|[a](http://evil)& HTTP/1.1" 200 1 "-" "sqlmap"'
        )
        events = parse_nginx_log(line)
        findings = [*detect_xss(events), *detect_suspicious_user_agents(events)]
        report = build_markdown_report(summarize(events, findings), findings)
        evidence = [row for row in report.splitlines() if row.startswith("- Evidence:")]

        self.assertEqual(len(evidence), 2)
        for row in evidence:
            self.assertNotIn("<script>", row)
            self.assertNotIn("`", row.replace("\\`", ""))
        self.assertTrue(any("\\<script\\>" in row and "\\|\\[a\\]" in row for row in evidence))

    def test_malformed_timestamp_line_is_skipped(self) -> None:
        line = '203.0.113.9 - - [not a date] "GET / HTTP/1.1" 200 1 "-" "curl"'

        self.assertEqual(parse_nginx_log(line), [])

    def test_cli_analyze_writes_outputs(self) -> None:
        out_dir = ROOT / "reports"
        summary = analyze(SAMPLE, out_dir)

        self.assertGreaterEqual(summary["findings"], 4)
        self.assertTrue((out_dir / "report.md").exists())
        self.assertTrue((out_dir / "triage.md").exists())
        self.assertTrue((out_dir / "ip-risk.json").exists())


if __name__ == "__main__":
    unittest.main()
