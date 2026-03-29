"""
Tests for report generation.
Validates HTML/JSON output without requiring WeasyPrint or Plotly rendering.
"""

import json
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from reconbot.core.models import ScanResult, RiskLevel, Finding

# Resolve template dir relative to this file so tests work from any cwd
TEMPLATES_DIR = Path(__file__).parent.parent / "templates"


class TestReportGenerator:
    @pytest.fixture
    def output_dir(self, tmp_path):
        d = tmp_path / "reports"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def test_json_report_created(self, full_scan_result, output_dir):
        from reconbot.report.generator import _save_json
        path = _save_json(full_scan_result, output_dir)
        assert path.exists()
        assert path.suffix == ".json"

    def test_json_report_valid_json(self, full_scan_result, output_dir):
        from reconbot.report.generator import _save_json
        path = _save_json(full_scan_result, output_dir)
        data = json.loads(path.read_text())
        assert data["domain"] == "example.com"
        assert data["scan_id"] == "TEST0001"

    def test_json_report_contains_all_modules(self, full_scan_result, output_dir):
        from reconbot.report.generator import _save_json
        path = _save_json(full_scan_result, output_dir)
        data = json.loads(path.read_text())
        assert "whois" in data
        assert "dns" in data
        assert "subdomains" in data
        assert "osint" in data
        assert "breaches" in data
        assert "github_dorks" in data

    def _render(self, result):
        """Helper: render HTML with correct template path."""
        from reconbot.report import generator as gen_mod
        import reconbot.report.generator as gen
        with patch.object(gen, "TEMPLATES_DIR", TEMPLATES_DIR):
            return gen._render_html(result, charts={})

    def test_html_report_created(self, full_scan_result, output_dir):
        from reconbot.report import generator as gen
        with patch.object(gen, "TEMPLATES_DIR", TEMPLATES_DIR):
            html = gen._render_html(full_scan_result, charts={})
        path = gen._save_html(html, full_scan_result, output_dir)
        assert path.exists()
        assert path.suffix == ".html"

    def test_html_report_contains_domain(self, full_scan_result):
        html = self._render(full_scan_result)
        assert "example.com" in html

    def test_html_report_contains_scan_id(self, full_scan_result):
        html = self._render(full_scan_result)
        assert "TEST0001" in html

    def test_html_report_contains_risk_score(self, full_scan_result):
        full_scan_result.risk_score = 55
        full_scan_result.risk_label = RiskLevel.HIGH
        html = self._render(full_scan_result)
        assert "55" in html

    def test_html_report_contains_findings(self, full_scan_result):
        full_scan_result.all_findings = [
            Finding(title="Test Finding XYZ", description="Desc", risk=RiskLevel.HIGH, source="test")
        ]
        html = self._render(full_scan_result)
        assert "Test Finding XYZ" in html

    def test_html_report_contains_subdomains(self, full_scan_result):
        html = self._render(full_scan_result)
        assert "www.example.com" in html

    def test_html_report_contains_whois_data(self, full_scan_result):
        html = self._render(full_scan_result)
        assert "Example Registrar" in html

    def test_generate_reports_creates_files(self, full_scan_result, tmp_path):
        from reconbot.report import generator as gen
        with patch.object(gen, "TEMPLATES_DIR", TEMPLATES_DIR), \
             patch.object(gen, "settings") as mock_settings, \
             patch("reconbot.report.generator.generate_all", return_value={}):
            mock_settings.scan_output_dir = tmp_path
            paths = gen.generate_reports(full_scan_result, pdf=False)

        assert paths["json"] is not None
        assert paths["html"] is not None
        assert paths["pdf"] is None
        assert paths["json"].exists()
        assert paths["html"].exists()

    def test_pdf_skipped_when_flag_false(self, full_scan_result, tmp_path):
        from reconbot.report import generator as gen
        with patch.object(gen, "TEMPLATES_DIR", TEMPLATES_DIR), \
             patch.object(gen, "settings") as mock_settings, \
             patch("reconbot.report.generator.generate_all", return_value={}):
            mock_settings.scan_output_dir = tmp_path
            paths = gen.generate_reports(full_scan_result, pdf=False)

        assert paths["pdf"] is None


class TestVisualizer:
    """Test that visualizer functions return strings (or empty string on failure)."""

    def test_risk_pie_returns_string(self, full_scan_result):
        from reconbot.report.visualizer import risk_pie_chart
        with patch("reconbot.report.visualizer._fig_to_b64", return_value="base64data"):
            result = risk_pie_chart(full_scan_result)
        assert isinstance(result, str)

    def test_network_graph_returns_string(self, full_scan_result):
        from reconbot.report.visualizer import network_graph
        with patch("reconbot.report.visualizer._fig_to_b64", return_value="base64data"):
            result = network_graph(full_scan_result)
        assert isinstance(result, str)

    def test_generate_all_returns_dict(self, full_scan_result):
        from reconbot.report.visualizer import generate_all
        with patch("reconbot.report.visualizer.risk_pie_chart", return_value="a"), \
             patch("reconbot.report.visualizer.subdomain_bar_chart", return_value="b"), \
             patch("reconbot.report.visualizer.network_graph", return_value="c"):
            charts = generate_all(full_scan_result)
        assert set(charts.keys()) == {"risk_pie", "subdomain_bar", "network_graph"}

    def test_visualizer_handles_import_error_gracefully(self, full_scan_result):
        """If plotly/networkx not available, should return empty string, not crash."""
        from reconbot.report.visualizer import risk_pie_chart
        with patch("reconbot.report.visualizer._fig_to_b64", side_effect=Exception("no plotly")):
            result = risk_pie_chart(full_scan_result)
        assert result == ""
