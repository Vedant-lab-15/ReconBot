"""
WHOIS module — domain registration data.
Uses python-whois (sync) wrapped in asyncio executor to avoid blocking.
"""

import asyncio
import re
from datetime import datetime, timezone
import whois

from reconbot.core.models import WHOISResult, Finding, RiskLevel
from reconbot.utils.logger import get_logger

log = get_logger(__name__)

# Domains expiring within this many days trigger a finding
EXPIRY_WARN_DAYS = 30


def _safe_str(val: object) -> str | None:
    if val is None:
        return None
    if isinstance(val, list):
        val = val[0] if val else None
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val)


def _safe_list(val: object) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v) for v in val if v]
    return [str(val)]


def _fetch_whois(domain: str) -> WHOISResult:
    """Synchronous WHOIS fetch — run in executor."""
    result = WHOISResult(domain=domain)
    findings: list[Finding] = []

    try:
        w = whois.whois(domain)
        result.registrar = _safe_str(w.registrar)
        result.creation_date = _safe_str(w.creation_date)
        result.expiration_date = _safe_str(w.expiration_date)
        result.updated_date = _safe_str(w.updated_date)
        result.name_servers = [ns.lower() for ns in _safe_list(w.name_servers)]
        result.status = _safe_list(w.status)
        result.emails = list(set(_safe_list(w.emails)))
        result.org = _safe_str(w.org)
        result.country = _safe_str(w.country)

        # Check expiry
        exp = w.expiration_date
        if isinstance(exp, list):
            exp = exp[0]
        if isinstance(exp, datetime):
            exp = exp.replace(tzinfo=timezone.utc) if exp.tzinfo is None else exp
            days_left = (exp - datetime.now(timezone.utc)).days
            if days_left < 0:
                findings.append(Finding(
                    title="Domain registration EXPIRED",
                    description=f"{domain} expired {abs(days_left)} days ago.",
                    risk=RiskLevel.CRITICAL,
                    source="whois",
                    recommendation="Renew the domain immediately to prevent hijacking.",
                ))
            elif days_left <= EXPIRY_WARN_DAYS:
                findings.append(Finding(
                    title=f"Domain expiring in {days_left} days",
                    description=f"{domain} expires on {exp.date()}.",
                    risk=RiskLevel.HIGH,
                    source="whois",
                    recommendation="Renew the domain before expiry.",
                ))

        # Privacy-protected registrations hide abuse contact
        if result.registrar and "privacy" in result.registrar.lower():
            findings.append(Finding(
                title="WHOIS privacy protection enabled",
                description="Registrant details are hidden behind a privacy service.",
                risk=RiskLevel.INFO,
                source="whois",
            ))

    except Exception as e:
        log.warning("WHOIS lookup failed for %s: %s", domain, e)
        findings.append(Finding(
            title="WHOIS lookup failed",
            description=str(e),
            risk=RiskLevel.LOW,
            source="whois",
        ))

    result.findings = findings
    return result


async def run(domain: str, client=None) -> WHOISResult:
    log.info("[whois] Querying WHOIS for %s", domain)
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, _fetch_whois, domain)
