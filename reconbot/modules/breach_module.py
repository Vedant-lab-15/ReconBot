"""
Breach / leak check module.
Uses HaveIBeenPwned domain search API (requires paid API key for domain-level search).
Falls back to public breach list for informational context.
"""

import asyncio
from reconbot.config import settings
from reconbot.core.models import BreachResult, BreachEntry, Finding, RiskLevel
from reconbot.utils.http_client import AsyncHTTPClient
from reconbot.utils.logger import get_logger

log = get_logger(__name__)

HIBP_BASE = "https://haveibeenpwned.com/api/v3"


async def _hibp_domain_breaches(domain: str, client: AsyncHTTPClient) -> list[BreachEntry]:
    """
    Query HIBP for all breaches associated with a domain.
    Requires a paid HIBP API key (hibp-api-key header).
    """
    if not settings.hibp_api_key:
        log.info("[breach] No HIBP API key — skipping domain breach search")
        return []

    entries = []
    try:
        data = await client.get_json(
            f"{HIBP_BASE}/breacheddomain/{domain}",
            headers={
                "hibp-api-key": settings.hibp_api_key,
                "User-Agent": "ReconBot/1.0",
            },
        )
        if isinstance(data, dict):
            # Response: {email: [breach_names]}
            # Fetch breach details for unique breach names
            breach_names: set[str] = set()
            for breach_list in data.values():
                breach_names.update(breach_list)

            for name in breach_names:
                detail = await client.get_json(
                    f"{HIBP_BASE}/breach/{name}",
                    headers={"hibp-api-key": settings.hibp_api_key},
                )
                if detail:
                    entries.append(BreachEntry(
                        name=detail.get("Name", name),
                        domain=detail.get("Domain", ""),
                        breach_date=detail.get("BreachDate", ""),
                        pwn_count=detail.get("PwnCount", 0),
                        data_classes=detail.get("DataClasses", []),
                        description=detail.get("Description", "")[:300],
                    ))
    except Exception as e:
        log.debug("HIBP domain search failed: %s", e)

    log.info("[breach] HIBP: %d breach(es) found", len(entries))
    return entries


async def _hibp_public_breaches(domain: str, client: AsyncHTTPClient) -> list[BreachEntry]:
    """
    Public HIBP breach list — filter by domain name match.
    No API key required but only returns breaches where the domain was the source.
    """
    entries = []
    try:
        data = await client.get_json(f"{HIBP_BASE}/breaches")
        if isinstance(data, list):
            for breach in data:
                if domain.lower() in breach.get("Domain", "").lower():
                    entries.append(BreachEntry(
                        name=breach.get("Name", ""),
                        domain=breach.get("Domain", ""),
                        breach_date=breach.get("BreachDate", ""),
                        pwn_count=breach.get("PwnCount", 0),
                        data_classes=breach.get("DataClasses", []),
                        description=breach.get("Description", "")[:300],
                    ))
    except Exception as e:
        log.debug("HIBP public breach list failed: %s", e)

    log.info("[breach] HIBP public list: %d match(es) for %s", len(entries), domain)
    return entries


def _analyse(result: BreachResult) -> list[Finding]:
    findings = []
    if not result.breaches:
        return findings

    total_pwned = sum(b.pwn_count for b in result.breaches)
    result.total_pwned = total_pwned

    severity = RiskLevel.HIGH if total_pwned > 10000 else RiskLevel.MEDIUM

    findings.append(Finding(
        title=f"{len(result.breaches)} data breach(es) associated with {result.domain}",
        description=(
            f"Domain appears in {len(result.breaches)} known breach(es) "
            f"affecting approximately {total_pwned:,} accounts."
        ),
        risk=severity,
        source="breach",
        evidence=", ".join(b.name for b in result.breaches[:5]),
        recommendation="Enforce password resets for affected users and enable MFA.",
    ))

    # Flag if passwords were exposed
    for breach in result.breaches:
        if any("password" in dc.lower() for dc in breach.data_classes):
            findings.append(Finding(
                title=f"Passwords exposed in '{breach.name}' breach",
                description=f"The {breach.name} breach ({breach.breach_date}) included plaintext or hashed passwords.",
                risk=RiskLevel.CRITICAL,
                source="breach",
                recommendation="Force password resets and audit for credential reuse.",
            ))

    return findings


async def run(domain: str, client: AsyncHTTPClient) -> BreachResult:
    log.info("[breach] Checking breach data for %s", domain)
    result = BreachResult(domain=domain)

    # Try authenticated domain search first, fall back to public list
    if settings.hibp_api_key:
        result.breaches = await _hibp_domain_breaches(domain, client)
    else:
        result.breaches = await _hibp_public_breaches(domain, client)

    result.findings = _analyse(result)
    return result
