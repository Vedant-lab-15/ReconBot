"""
Report generator.
Produces:
  - JSON report (full machine-readable data)
  - HTML report (Jinja2 template, self-contained with embedded charts)
  - PDF report (WeasyPrint from HTML)
"""

import json
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from reconbot.config import settings
from reconbot.core.models import ScanResult, RiskLevel
from reconbot.report.visualizer import generate_all
from reconbot.utils.logger import get_logger

log = get_logger(__name__)

TEMPLATES_DIR = Path(__file__).parent.parent.parent / "templates"
STATIC_DIR = Path(__file__).parent.parent.parent / "static"

RISK_BADGE_CLASS = {
    RiskLevel.CRITICAL: "badge-critical",
    RiskLevel.HIGH: "badge-high",
    RiskLevel.MEDIUM: "badge-medium",
    RiskLevel.LOW: "badge-low",
    RiskLevel.INFO: "badge-info",
}


def _load_static_css() -> str:
    css_path = STATIC_DIR / "report.css"
    if css_path.exists():
        return css_path.read_text()
    return ""


def _render_html(result: ScanResult, charts: dict[str, str]) -> str:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html"]),
    )
    env.globals["RiskLevel"] = RiskLevel
    env.globals["risk_badge"] = lambda r: RISK_BADGE_CLASS.get(r, "badge-info")
    env.globals["now"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    template = env.get_template("report.html.j2")
    return template.render(
        result=result,
        charts=charts,
        css=_load_static_css(),
    )


def _save_json(result: ScanResult, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"{result.domain}_{result.scan_id}.json"
    path.write_text(result.model_dump_json(indent=2))
    return path


def _save_html(html: str, result: ScanResult, output_dir: Path) -> Path:
    path = output_dir / f"{result.domain}_{result.scan_id}.html"
    path.write_text(html, encoding="utf-8")
    return path


def _save_pdf(html: str, result: ScanResult, output_dir: Path) -> Path | None:
    path = output_dir / f"{result.domain}_{result.scan_id}.pdf"
    try:
        from weasyprint import HTML as WP_HTML
        WP_HTML(string=html, base_url=str(output_dir)).write_pdf(str(path))
        return path
    except ImportError:
        log.warning("WeasyPrint not installed — skipping PDF export")
    except Exception as e:
        log.warning("PDF generation failed: %s", e)
    return None


def generate_reports(result: ScanResult, pdf: bool = False) -> dict[str, Path | None]:
    """
    Generate all report formats and return paths.
    Returns: {"json": Path, "html": Path, "pdf": Path | None}
    """
    output_dir = settings.scan_output_dir / result.domain
    output_dir.mkdir(parents=True, exist_ok=True)

    log.info("[report] Generating reports in %s", output_dir)

    charts = generate_all(result)
    html = _render_html(result, charts)

    paths = {
        "json": _save_json(result, output_dir),
        "html": _save_html(html, result, output_dir),
        "pdf": _save_pdf(html, result, output_dir) if pdf else None,
    }

    log.info("[report] JSON: %s", paths["json"])
    log.info("[report] HTML: %s", paths["html"])
    if paths["pdf"]:
        log.info("[report] PDF:  %s", paths["pdf"])

    return paths
