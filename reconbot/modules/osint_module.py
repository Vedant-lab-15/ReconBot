"""
OSINT aggregation module.
Collects: emails, employee names, tech stack, Shodan data, VirusTotal reputation.
Sources: Hunter.io, Shodan, VirusTotal, HackerTarget headers.
"""

import asyncio
import re
import shodan as shodan_lib

from reconbot.config import settings
from reconbot.core.models import OSINTResult, TechStack, Finding, RiskLevel
from reconbot.utils.http_client import AsyncHTTPClient
from reconbot.utils.logger import get_logger

log = get_logger(__name__)


async def _hunter_emails(domain: str, client: AsyncHTTPClient) -> tuple[list[str], list[dict]]:
    """Fetch emails and employee names from Hunter.io."""
    emails, employees = [], []
    if not settings.hunter_io_api_key:
        return emails, employees
    try:
        data = await client.get_json(
            f"https://api.hunter.io/v2/domain-search",
            params={"domain": domain, "api_key": settings.hunter_io_api_key, "limit": 100},
        )
        if data and "data" in data:
            for entry in data["data"].get("emails", []):
                addr = entry.get("value", "")
                if addr:
                    emails.append(addr)
                fn = entry.get("first_name", "")
                ln = entry.get("last_name", "")
                pos = entry.get("position", "")
                if fn or ln:
                    employees.append({"name": f"{fn} {ln}".strip(), "position": pos, "email": addr})
    except Exception as e:
        log.debug("Hunter.io failed: %s", e)
    log.info("[osint] Hunter.io: %d emails, %d employees", len(emails), len(employees))
    return emails, employees


async def _virustotal_domain(domain: str, client: AsyncHTTPClient) -> dict:
    """VirusTotal domain reputation."""
    if not settings.virustotal_api_key:
        return {}
    try:
        data = await client.get_json(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": settings.virustotal_api_key},
        )
        if data and "data" in data:
            attrs = data["data"].get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "reputation": attrs.get("reputation", 0),
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "categories": attrs.get("categories", {}),
                "registrar": attrs.get("registrar"),
                "creation_date": attrs.get("creation_date"),
            }
    except Exception as e:
        log.debug("VirusTotal domain failed: %s", e)
    return {}


def _shodan_ip(ip: str) -> dict:
    """Synchronous Shodan host lookup."""
    if not settings.shodan_api_key:
        return {}
    try:
        api = shodan_lib.Shodan(settings.shodan_api_key)
        host = api.host(ip)
        return {
            "ip": host.get("ip_str"),
            "org": host.get("org"),
            "os": host.get("os"),
            "ports": host.get("ports", []),
            "vulns": list(host.get("vulns", [])),
            "hostnames": host.get("hostnames", []),
            "services": [
                {
                    "port": s["port"],
                    "transport": s.get("transport", "tcp"),
                    "product": s.get("product", ""),
                    "version": s.get("version", ""),
                    "banner": s.get("data", "")[:300],
                }
                for s in host.get("data", [])
            ],
        }
    except shodan_lib.APIError as e:
        log.debug("Shodan lookup failed for %s: %s", ip, e)
        return {}


async def _shodan_ips(ips: list[str]) -> dict[str, dict]:
    """Run Shodan lookups for multiple IPs concurrently (in executor)."""
    loop = asyncio.get_event_loop()
    results = {}
    tasks = {ip: loop.run_in_executor(None, _shodan_ip, ip) for ip in ips[:5]}
    for ip, task in tasks.items():
        results[ip] = await task
    return results


async def _detect_tech_stack(domain: str, client: AsyncHTTPClient) -> list[TechStack]:
    """
    Lightweight tech detection via HTTP headers and VirusTotal categories.
    Not a full Wappalyzer — just surface-level passive signals.
    """
    techs: list[TechStack] = []
    header_signatures = {
        "x-powered-by": "Backend",
        "server": "Web Server",
        "x-generator": "CMS",
        "x-drupal-cache": "Drupal",
        "x-wordpress-cache": "WordPress",
        "x-shopify-stage": "Shopify",
    }
    try:
        async with client._session.head(
            f"https://{domain}", allow_redirects=True, timeout=10
        ) as resp:
            for header, category in header_signatures.items():
                val = resp.headers.get(header)
                if val:
                    techs.append(TechStack(name=val, category=category, confidence=80))
    except Exception:
        pass
    return techs


def _analyse(result: OSINTResult) -> list[Finding]:
    findings = []

    vt = result.virustotal_data
    if vt.get("malicious", 0) > 0:
        findings.append(Finding(
            title=f"Domain flagged as malicious by {vt['malicious']} VirusTotal engine(s)",
            description=f"VirusTotal reputation: {vt.get('reputation', 'N/A')}",
            risk=RiskLevel.CRITICAL,
            source="osint",
            recommendation="Investigate and remediate any malware or phishing infrastructure.",
        ))
    elif vt.get("suspicious", 0) > 3:
        findings.append(Finding(
            title=f"Domain flagged as suspicious by {vt['suspicious']} VirusTotal engine(s)",
            description="Multiple engines report suspicious activity.",
            risk=RiskLevel.HIGH,
            source="osint",
        ))

    if result.emails:
        findings.append(Finding(
            title=f"{len(result.emails)} email address(es) publicly exposed",
            description="Exposed emails can be used for phishing and credential stuffing.",
            risk=RiskLevel.MEDIUM,
            source="osint",
            evidence=", ".join(result.emails[:5]),
            recommendation="Obfuscate public email addresses and enforce MFA.",
        ))

    for ip, sdata in result.shodan_data.items():
        if sdata.get("vulns"):
            findings.append(Finding(
                title=f"CVEs detected on {ip} via Shodan",
                description=f"{len(sdata['vulns'])} CVE(s): {', '.join(sdata['vulns'][:5])}",
                risk=RiskLevel.HIGH,
                source="osint",
                evidence=f"IP: {ip}",
                recommendation="Apply patches for listed CVEs immediately.",
            ))

    return findings


async def run(domain: str, client: AsyncHTTPClient, resolved_ips: list[str] | None = None) -> OSINTResult:
    log.info("[osint] Gathering OSINT for %s", domain)
    result = OSINTResult(domain=domain)

    hunter_res, vt_data, shodan_data, techs = await asyncio.gather(
        _hunter_emails(domain, client),
        _virustotal_domain(domain, client),
        _shodan_ips(resolved_ips or []),
        _detect_tech_stack(domain, client),
        return_exceptions=True,
    )

    # Unpack safely
    if isinstance(hunter_res, tuple):
        result.emails, result.employees = hunter_res
    if isinstance(vt_data, dict):
        result.virustotal_data = vt_data
    if isinstance(shodan_data, dict):
        result.shodan_data = shodan_data
    if isinstance(techs, list):
        result.technologies = techs

    result.findings = _analyse(result)
    return result
