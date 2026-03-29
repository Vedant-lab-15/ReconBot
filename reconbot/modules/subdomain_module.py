"""
Subdomain enumeration module.
Sources (all passive):
  1. crt.sh — certificate transparency logs
  2. SecurityTrails API (requires key)
  3. HackerTarget (free, no key)
  4. DNS brute force using built-in wordlist
  5. VirusTotal passive DNS (requires key)

Results are merged and deduplicated. Live IPs resolved via DNS.
"""

import asyncio
import re
import dns.resolver
import dns.exception

from reconbot.config import settings
from reconbot.core.models import SubdomainResult, Subdomain, Finding, RiskLevel
from reconbot.utils.http_client import AsyncHTTPClient
from reconbot.utils.logger import get_logger

log = get_logger(__name__)


def _make_resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.nameservers = settings.dns_resolvers
    r.timeout = 3
    r.lifetime = 6
    return r


def _resolve_ips(name: str) -> list[str]:
    try:
        resolver = _make_resolver()
        answers = resolver.resolve(name, "A")
        return [r.to_text() for r in answers]
    except Exception:
        return []


def _resolve_cname(name: str) -> str | None:
    try:
        resolver = _make_resolver()
        answers = resolver.resolve(name, "CNAME")
        return str(answers[0].target).rstrip(".")
    except Exception:
        return None


async def _crtsh(domain: str, client: AsyncHTTPClient) -> set[str]:
    """Certificate transparency via crt.sh."""
    found: set[str] = set()
    try:
        data = await client.get_json(f"https://crt.sh/?q=%.{domain}&output=json")
        if data:
            for entry in data:
                for name in entry.get("name_value", "").split("\n"):
                    name = name.strip().lstrip("*.").lower()
                    if name.endswith(f".{domain}") or name == domain:
                        found.add(name)
    except Exception as e:
        log.debug("crt.sh failed: %s", e)
    log.info("[subdomains] crt.sh: %d entries", len(found))
    return found


async def _hackertarget(domain: str, client: AsyncHTTPClient) -> set[str]:
    """HackerTarget free subdomain lookup."""
    found: set[str] = set()
    try:
        text = await client.get_text(
            f"https://api.hackertarget.com/hostsearch/?q={domain}"
        )
        if text and "error" not in text.lower():
            for line in text.splitlines():
                parts = line.split(",")
                if parts:
                    name = parts[0].strip().lower()
                    if name.endswith(f".{domain}"):
                        found.add(name)
    except Exception as e:
        log.debug("HackerTarget failed: %s", e)
    log.info("[subdomains] HackerTarget: %d entries", len(found))
    return found


async def _securitytrails(domain: str, client: AsyncHTTPClient) -> set[str]:
    """SecurityTrails subdomain API (requires API key)."""
    found: set[str] = set()
    if not settings.securitytrails_api_key:
        return found
    try:
        data = await client.get_json(
            f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
            headers={"APIKEY": settings.securitytrails_api_key},
        )
        if data and "subdomains" in data:
            for sub in data["subdomains"]:
                found.add(f"{sub}.{domain}")
    except Exception as e:
        log.debug("SecurityTrails failed: %s", e)
    log.info("[subdomains] SecurityTrails: %d entries", len(found))
    return found


async def _virustotal(domain: str, client: AsyncHTTPClient) -> set[str]:
    """VirusTotal passive DNS subdomains (requires API key)."""
    found: set[str] = set()
    if not settings.virustotal_api_key:
        return found
    try:
        data = await client.get_json(
            f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40",
            headers={"x-apikey": settings.virustotal_api_key},
        )
        if data and "data" in data:
            for item in data["data"]:
                name = item.get("id", "").lower()
                if name:
                    found.add(name)
    except Exception as e:
        log.debug("VirusTotal subdomains failed: %s", e)
    log.info("[subdomains] VirusTotal: %d entries", len(found))
    return found


async def _bruteforce(domain: str) -> set[str]:
    """Async DNS brute force using built-in wordlist."""
    found: set[str] = set()
    loop = asyncio.get_event_loop()

    async def check(word: str) -> None:
        fqdn = f"{word}.{domain}"
        ips = await loop.run_in_executor(None, _resolve_ips, fqdn)
        if ips:
            found.add(fqdn)

    # Run in batches of 20 to avoid overwhelming resolvers
    batch_size = 20
    words = settings.subdomain_wordlist
    for i in range(0, len(words), batch_size):
        batch = words[i:i + batch_size]
        await asyncio.gather(*[check(w) for w in batch])

    log.info("[subdomains] Brute force: %d entries", len(found))
    return found


def _check_subdomain_takeover(sub: Subdomain) -> Finding | None:
    """
    Detect potential subdomain takeover via dangling CNAME.
    Checks if CNAME points to a service that no longer exists.
    """
    takeover_signatures = {
        "github.io": "GitHub Pages",
        "s3.amazonaws.com": "AWS S3",
        "azurewebsites.net": "Azure Web Apps",
        "cloudapp.net": "Azure Cloud",
        "herokuapp.com": "Heroku",
        "shopify.com": "Shopify",
        "fastly.net": "Fastly",
        "pantheonsite.io": "Pantheon",
        "surge.sh": "Surge.sh",
    }
    if sub.cname and not sub.ips:
        for sig, service in takeover_signatures.items():
            if sig in sub.cname:
                return Finding(
                    title=f"Potential subdomain takeover: {sub.name}",
                    description=(
                        f"{sub.name} has a CNAME pointing to {sub.cname} ({service}) "
                        f"but resolves to no IPs — the target may be unclaimed."
                    ),
                    risk=RiskLevel.CRITICAL,
                    source="subdomains",
                    evidence=f"CNAME: {sub.cname}",
                    recommendation=f"Remove the dangling CNAME or reclaim the {service} resource.",
                )
    return None


async def run(domain: str, client: AsyncHTTPClient) -> SubdomainResult:
    log.info("[subdomains] Starting enumeration for %s", domain)

    # Run all passive sources concurrently
    results = await asyncio.gather(
        _crtsh(domain, client),
        _hackertarget(domain, client),
        _securitytrails(domain, client),
        _virustotal(domain, client),
        _bruteforce(domain),
        return_exceptions=True,
    )

    all_names: set[str] = set()
    for r in results:
        if isinstance(r, set):
            all_names.update(r)

    # Resolve IPs and CNAMEs concurrently
    loop = asyncio.get_event_loop()

    async def enrich(name: str) -> Subdomain:
        ips = await loop.run_in_executor(None, _resolve_ips, name)
        cname = await loop.run_in_executor(None, _resolve_cname, name)
        return Subdomain(name=name, ips=ips, cname=cname, sources=["passive"])

    subdomains = await asyncio.gather(*[enrich(n) for n in sorted(all_names)])

    findings: list[Finding] = []
    for sub in subdomains:
        f = _check_subdomain_takeover(sub)
        if f:
            findings.append(f)

    if len(subdomains) > 50:
        findings.append(Finding(
            title=f"Large attack surface: {len(subdomains)} subdomains",
            description="A large number of subdomains increases the attack surface.",
            risk=RiskLevel.MEDIUM,
            source="subdomains",
            recommendation="Audit and decommission unused subdomains.",
        ))

    return SubdomainResult(
        domain=domain,
        total=len(subdomains),
        subdomains=list(subdomains),
        findings=findings,
    )
