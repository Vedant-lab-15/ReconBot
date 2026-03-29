"""
DNS enumeration module.
Queries A, AAAA, MX, NS, TXT, SOA, CNAME, CAA records.
Checks SPF, DMARC configuration and attempts zone transfer.
"""

import asyncio
import re
import dns.resolver
import dns.zone
import dns.query
import dns.exception

from reconbot.config import settings
from reconbot.core.models import DNSResult, DNSRecord, Finding, RiskLevel
from reconbot.utils.logger import get_logger

log = get_logger(__name__)

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "CAA"]


def _make_resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.nameservers = settings.dns_resolvers
    r.timeout = 5
    r.lifetime = 10
    return r


def _query_records(domain: str) -> list[DNSRecord]:
    resolver = _make_resolver()
    records = []
    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype, raise_on_no_answer=False)
            values = [r.to_text() for r in answers]
            if values:
                records.append(DNSRecord(record_type=rtype, values=values))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                dns.resolver.NoNameservers, dns.exception.Timeout):
            pass
        except Exception as e:
            log.debug("DNS %s query error for %s: %s", rtype, domain, e)
    return records


def _check_zone_transfer(domain: str) -> tuple[bool, dict]:
    """Attempt AXFR against all NS servers."""
    resolver = _make_resolver()
    vulnerable = False
    details: dict[str, str] = {}

    try:
        ns_records = resolver.resolve(domain, "NS")
        for ns in ns_records:
            ns_host = str(ns.target).rstrip(".")
            try:
                zone = dns.zone.from_xfr(
                    dns.query.xfr(ns_host, domain, timeout=5, lifetime=10)
                )
                names = [str(n) for n in zone.nodes.keys()]
                details[ns_host] = f"VULNERABLE — {len(names)} records leaked"
                vulnerable = True
                log.warning("Zone transfer SUCCEEDED on %s for %s", ns_host, domain)
            except Exception:
                details[ns_host] = "refused"
    except Exception:
        pass

    return vulnerable, details


def _extract_spf(records: list[DNSRecord]) -> str | None:
    for rec in records:
        if rec.record_type == "TXT":
            for val in rec.values:
                if "v=spf1" in val.lower():
                    return val.strip('"')
    return None


def _extract_dmarc(domain: str) -> tuple[str | None, str | None]:
    """Query _dmarc.<domain> TXT record."""
    resolver = _make_resolver()
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        for r in answers:
            txt = r.to_text().strip('"')
            if "v=dmarc1" in txt.lower():
                policy = None
                m = re.search(r"p=(\w+)", txt, re.IGNORECASE)
                if m:
                    policy = m.group(1).lower()
                return txt, policy
    except Exception:
        pass
    return None, None


def _analyse(result: DNSResult) -> list[Finding]:
    findings = []

    if result.zone_transfer_vulnerable:
        findings.append(Finding(
            title="DNS Zone Transfer Enabled (AXFR)",
            description="One or more nameservers allow unauthenticated zone transfers, exposing all DNS records.",
            risk=RiskLevel.CRITICAL,
            source="dns",
            evidence=str(result.zone_transfer_details),
            recommendation="Restrict AXFR to authorised secondary nameservers only.",
        ))

    if not result.spf_record:
        findings.append(Finding(
            title="No SPF record found",
            description="Missing SPF record allows anyone to spoof email from this domain.",
            risk=RiskLevel.HIGH,
            source="dns",
            recommendation='Add a TXT record: "v=spf1 include:_spf.yourmailprovider.com ~all"',
        ))
    elif "+all" in (result.spf_record or ""):
        findings.append(Finding(
            title="SPF record uses +all (permissive)",
            description="SPF +all allows any server to send mail as this domain.",
            risk=RiskLevel.HIGH,
            source="dns",
            recommendation="Change +all to ~all or -all.",
        ))

    if not result.dmarc_record:
        findings.append(Finding(
            title="No DMARC record found",
            description="Without DMARC, phishing emails from this domain are not rejected.",
            risk=RiskLevel.HIGH,
            source="dns",
            recommendation='Add _dmarc TXT: "v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com"',
        ))
    elif result.dmarc_policy == "none":
        findings.append(Finding(
            title="DMARC policy is 'none' (monitor only)",
            description="DMARC is configured but not enforcing — spoofed emails are not blocked.",
            risk=RiskLevel.MEDIUM,
            source="dns",
            recommendation="Upgrade DMARC policy to p=quarantine or p=reject.",
        ))

    return findings


def _run_sync(domain: str) -> DNSResult:
    result = DNSResult(domain=domain)
    result.records = _query_records(domain)
    result.zone_transfer_vulnerable, result.zone_transfer_details = _check_zone_transfer(domain)
    result.spf_record = _extract_spf(result.records)
    result.dmarc_record, result.dmarc_policy = _extract_dmarc(domain)
    result.findings = _analyse(result)
    return result


async def run(domain: str, client=None) -> DNSResult:
    log.info("[dns] Enumerating DNS records for %s", domain)
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, _run_sync, domain)
