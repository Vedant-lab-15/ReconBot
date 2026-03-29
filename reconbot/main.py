"""
Async scan orchestrator.
Runs all recon modules concurrently, correlates data, scores risk, generates reports.
"""

import asyncio
import time
from datetime import datetime

from reconbot.config import settings
from reconbot.core.database import Database
from reconbot.core.models import ScanResult
from reconbot.core import risk_scorer, correlator
from reconbot.modules import (
    whois_module,
    dns_module,
    subdomain_module,
    osint_module,
    breach_module,
    github_dork_module,
    llm_summary,
)
from reconbot.report.generator import generate_reports
from reconbot.utils.http_client import AsyncHTTPClient
from reconbot.utils.logger import get_logger

log = get_logger(__name__)


async def scan(
    domain: str,
    pdf: bool = False,
    skip_github: bool = False,
    skip_llm: bool = False,
    progress_callback=None,
) -> ScanResult:
    """
    Run a full passive recon scan against a domain.

    Args:
        domain: Target domain (e.g. example.com)
        pdf: Also generate PDF report
        skip_github: Skip GitHub dorking (slower, requires token for good results)
        skip_llm: Skip LLM executive summary
        progress_callback: Optional async callable(step: str, pct: int)

    Returns:
        Completed ScanResult
    """
    db = Database()
    await db.init()

    scan_id = Database.new_scan_id()
    result = ScanResult(scan_id=scan_id, domain=domain)
    start = time.monotonic()

    async def _progress(step: str, pct: int) -> None:
        if progress_callback:
            await progress_callback(step, pct)
        log.info("[%s] %s (%d%%)", scan_id, step, pct)

    async with AsyncHTTPClient() as client:
        await _progress("WHOIS lookup", 5)
        await _progress("DNS enumeration", 10)
        await _progress("Subdomain enumeration", 15)

        # Phase 1: Run WHOIS, DNS, subdomains concurrently
        whois_res, dns_res, sub_res = await asyncio.gather(
            whois_module.run(domain, client),
            dns_module.run(domain, client),
            subdomain_module.run(domain, client),
            return_exceptions=True,
        )

        result.whois = whois_res if not isinstance(whois_res, Exception) else None
        result.dns = dns_res if not isinstance(dns_res, Exception) else None
        result.subdomains = sub_res if not isinstance(sub_res, Exception) else None

        # Extract resolved IPs for Shodan lookups
        resolved_ips: list[str] = []
        if result.dns:
            for rec in result.dns.records:
                if rec.record_type == "A":
                    resolved_ips.extend(rec.values)

        await _progress("OSINT gathering", 50)
        await _progress("Breach check", 55)

        # Phase 2: OSINT + breach concurrently
        osint_res, breach_res = await asyncio.gather(
            osint_module.run(domain, client, resolved_ips),
            breach_module.run(domain, client),
            return_exceptions=True,
        )

        result.osint = osint_res if not isinstance(osint_res, Exception) else None
        result.breaches = breach_res if not isinstance(breach_res, Exception) else None

        # Phase 3: GitHub dorking (optional, sequential due to rate limits)
        if not skip_github:
            await _progress("GitHub dorking", 70)
            try:
                result.github_dorks = await github_dork_module.run(domain, client)
            except Exception as e:
                log.warning("GitHub dorking failed: %s", e)

    # Phase 4: Correlate, score, summarise
    await _progress("Correlating findings", 80)
    result.collect_findings()
    result = correlator.correlate(result)

    await _progress("Scoring risk", 85)
    result.risk_score, result.risk_label = risk_scorer.score(result)

    if not skip_llm:
        await _progress("Generating executive summary", 90)
        result.executive_summary = await llm_summary.generate(result)
    else:
        result.executive_summary = risk_scorer.generate_rule_based_summary(result)

    # Finalise
    result.completed_at = datetime.utcnow()
    result.duration_seconds = round(time.monotonic() - start, 2)

    await _progress("Generating reports", 95)
    paths = generate_reports(result, pdf=pdf)

    await db.save_scan(result)
    await _progress("Done", 100)

    return result


async def scan_multiple(
    domains: list[str],
    pdf: bool = False,
    skip_github: bool = False,
    skip_llm: bool = False,
) -> list[ScanResult]:
    """Scan multiple domains sequentially (to avoid rate limit issues)."""
    results = []
    for domain in domains:
        log.info("Starting scan for %s", domain)
        result = await scan(domain, pdf=pdf, skip_github=skip_github, skip_llm=skip_llm)
        results.append(result)
    return results
