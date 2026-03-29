"""
Data correlation engine.
Links findings across modules to surface relationships:
  - Subdomains → IPs → Shodan data
  - Emails → Breach data
  - Technologies → Known CVEs (informational)
"""

from reconbot.core.models import ScanResult, Finding, RiskLevel
from reconbot.utils.logger import get_logger

log = get_logger(__name__)


def correlate(result: ScanResult) -> ScanResult:
    """
    Enrich the scan result with cross-module correlations.
    Mutates result in place and returns it.
    """
    _correlate_subdomain_ips_with_shodan(result)
    _correlate_emails_with_breaches(result)
    _flag_interesting_tech(result)
    return result


def _correlate_subdomain_ips_with_shodan(result: ScanResult) -> None:
    """Tag subdomains with Shodan port/vuln data if IPs match."""
    if not result.subdomains or not result.osint:
        return

    shodan_by_ip = result.osint.shodan_data  # {ip: {...}}

    for sub in result.subdomains.subdomains:
        for ip in sub.ips:
            if ip in shodan_by_ip:
                sdata = shodan_by_ip[ip]
                sub.open_ports = sdata.get("ports", [])
                vulns = sdata.get("vulns", [])
                if vulns:
                    result.all_findings.append(Finding(
                        title=f"Known CVEs on {sub.name} ({ip})",
                        description=f"Shodan reports {len(vulns)} CVE(s): {', '.join(vulns[:5])}",
                        risk=RiskLevel.HIGH,
                        source="correlator",
                        evidence=f"IP: {ip}, CVEs: {', '.join(vulns)}",
                        recommendation="Patch or mitigate the listed vulnerabilities immediately.",
                    ))


def _correlate_emails_with_breaches(result: ScanResult) -> None:
    """If OSINT found emails and breaches exist, note the overlap."""
    if not result.osint or not result.breaches:
        return

    if result.osint.emails and result.breaches.breaches:
        result.all_findings.append(Finding(
            title="Exposed emails found in breach data",
            description=(
                f"{len(result.osint.emails)} email address(es) discovered via OSINT "
                f"and {len(result.breaches.breaches)} breach(es) are associated with this domain."
            ),
            risk=RiskLevel.HIGH,
            source="correlator",
            recommendation="Enforce password resets and MFA for all affected accounts.",
        ))


def _flag_interesting_tech(result: ScanResult) -> None:
    """Flag outdated or risky technologies."""
    if not result.osint:
        return

    risky_tech = {
        "wordpress": "Ensure WordPress core, themes, and plugins are up to date.",
        "drupal": "Drupal has a history of critical RCEs — verify patch level.",
        "joomla": "Joomla installations are frequently targeted — verify patch level.",
        "php/5": "PHP 5.x is end-of-life and contains unpatched vulnerabilities.",
        "apache/2.2": "Apache 2.2 is end-of-life.",
        "openssl/1.0": "OpenSSL 1.0.x is end-of-life.",
    }

    for tech in result.osint.technologies:
        tech_lower = tech.name.lower() + ("/" + tech.version.lower() if tech.version else "")
        for pattern, rec in risky_tech.items():
            if pattern in tech_lower:
                result.all_findings.append(Finding(
                    title=f"Potentially risky technology: {tech.name} {tech.version}",
                    description=f"Detected {tech.name} {tech.version} which may have known vulnerabilities.",
                    risk=RiskLevel.MEDIUM,
                    source="correlator",
                    recommendation=rec,
                ))
                break
