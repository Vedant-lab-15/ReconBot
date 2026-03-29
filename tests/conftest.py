"""
Shared fixtures for all ReconBot tests.
All external I/O (DNS, HTTP, WHOIS, Shodan) is mocked — no real network calls.
"""

import asyncio
import sys
from pathlib import Path
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# Make the reconbot package importable from the tests directory
sys.path.insert(0, str(Path(__file__).parent.parent))

from reconbot.core.models import (
    ScanResult, Finding, RiskLevel,
    DNSResult, DNSRecord,
    WHOISResult, SubdomainResult, Subdomain,
    OSINTResult, TechStack,
    BreachResult, BreachEntry,
    GitHubDorkResult, GitHubLeak,
)


# ---------------------------------------------------------------------------
# Reusable model fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_finding_critical():
    return Finding(
        title="Zone Transfer Enabled",
        description="AXFR allowed on ns1.example.com",
        risk=RiskLevel.CRITICAL,
        source="dns",
        recommendation="Restrict AXFR to authorised secondaries.",
    )


@pytest.fixture
def sample_finding_high():
    return Finding(
        title="No SPF record",
        description="Missing SPF allows spoofing.",
        risk=RiskLevel.HIGH,
        source="dns",
        recommendation="Add SPF record.",
    )


@pytest.fixture
def sample_finding_medium():
    return Finding(
        title="DMARC policy is none",
        description="Not enforcing.",
        risk=RiskLevel.MEDIUM,
        source="dns",
    )


@pytest.fixture
def sample_dns_result():
    return DNSResult(
        domain="example.com",
        records=[
            DNSRecord(record_type="A", values=["93.184.216.34"]),
            DNSRecord(record_type="MX", values=["10 mail.example.com."]),
            DNSRecord(record_type="NS", values=["ns1.example.com.", "ns2.example.com."]),
            DNSRecord(record_type="TXT", values=['"v=spf1 include:_spf.example.com ~all"']),
        ],
        spf_record="v=spf1 include:_spf.example.com ~all",
        dmarc_record="v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
        dmarc_policy="reject",
        zone_transfer_vulnerable=False,
    )


@pytest.fixture
def sample_whois_result():
    return WHOISResult(
        domain="example.com",
        registrar="Example Registrar Inc.",
        creation_date="1995-08-14T00:00:00",
        expiration_date="2030-08-13T00:00:00",
        updated_date="2023-08-14T00:00:00",
        name_servers=["ns1.example.com", "ns2.example.com"],
        status=["clientDeleteProhibited"],
        emails=["admin@example.com"],
        org="Example Organization",
        country="US",
    )


@pytest.fixture
def sample_subdomain_result():
    return SubdomainResult(
        domain="example.com",
        total=3,
        subdomains=[
            Subdomain(name="www.example.com", ips=["93.184.216.34"], sources=["crt.sh"]),
            Subdomain(name="mail.example.com", ips=["93.184.216.35"], sources=["bruteforce"]),
            Subdomain(name="api.example.com", ips=[], cname="api.cloudfront.net", sources=["crt.sh"]),
        ],
    )


@pytest.fixture
def sample_osint_result():
    return OSINTResult(
        domain="example.com",
        emails=["admin@example.com", "info@example.com"],
        employees=[{"name": "John Doe", "position": "CTO", "email": "john@example.com"}],
        technologies=[
            TechStack(name="nginx", category="Web Server", version="1.24", confidence=90),
            TechStack(name="WordPress", category="CMS", version="6.4", confidence=85),
        ],
        virustotal_data={
            "reputation": 0,
            "malicious": 0,
            "suspicious": 0,
            "harmless": 80,
        },
        shodan_data={
            "93.184.216.34": {
                "ports": [80, 443],
                "vulns": [],
                "org": "EDGECAST",
                "os": None,
            }
        },
    )


@pytest.fixture
def sample_breach_result():
    return BreachResult(
        domain="example.com",
        breaches=[
            BreachEntry(
                name="ExampleBreach2023",
                domain="example.com",
                breach_date="2023-01-15",
                pwn_count=50000,
                data_classes=["Email addresses", "Passwords", "Usernames"],
                description="Example breach description.",
            )
        ],
        total_pwned=50000,
    )


@pytest.fixture
def sample_github_result():
    return GitHubDorkResult(
        domain="example.com",
        leaks=[
            GitHubLeak(
                repo="someuser/somerepo",
                file_path="config/settings.py",
                url="https://github.com/someuser/somerepo/blob/main/config/settings.py",
                snippet='DB_PASSWORD = "supersecret123"',
                leak_type="Generic Secret",
            )
        ],
    )


@pytest.fixture
def full_scan_result(
    sample_whois_result,
    sample_dns_result,
    sample_subdomain_result,
    sample_osint_result,
    sample_breach_result,
    sample_github_result,
):
    """A fully populated ScanResult with all modules filled."""
    result = ScanResult(
        scan_id="TEST0001",
        domain="example.com",
        whois=sample_whois_result,
        dns=sample_dns_result,
        subdomains=sample_subdomain_result,
        osint=sample_osint_result,
        breaches=sample_breach_result,
        github_dorks=sample_github_result,
    )
    result.collect_findings()
    return result


@pytest.fixture
def mock_http_client():
    """A mock AsyncHTTPClient that returns None for all requests by default."""
    client = MagicMock()
    client.get_json = AsyncMock(return_value=None)
    client.get_text = AsyncMock(return_value=None)
    client._session = MagicMock()
    return client
