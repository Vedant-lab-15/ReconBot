"""
Tests for the data correlation engine.
"""

import pytest
from reconbot.core.models import (
    ScanResult, Finding, RiskLevel,
    SubdomainResult, Subdomain,
    OSINTResult, TechStack,
    BreachResult, BreachEntry,
)
from reconbot.core.correlator import correlate, _correlate_subdomain_ips_with_shodan, _correlate_emails_with_breaches, _flag_interesting_tech


def _base_result(**kwargs) -> ScanResult:
    return ScanResult(scan_id="T", domain="example.com", **kwargs)


class TestSubdomainShodanCorrelation:
    def test_ports_enriched_from_shodan(self):
        result = _base_result()
        result.subdomains = SubdomainResult(
            domain="example.com",
            total=1,
            subdomains=[Subdomain(name="www.example.com", ips=["1.2.3.4"])],
        )
        result.osint = OSINTResult(
            domain="example.com",
            shodan_data={"1.2.3.4": {"ports": [80, 443], "vulns": []}},
        )
        result.all_findings = []
        _correlate_subdomain_ips_with_shodan(result)
        assert result.subdomains.subdomains[0].open_ports == [80, 443]

    def test_cve_finding_added_when_vulns_present(self):
        result = _base_result()
        result.subdomains = SubdomainResult(
            domain="example.com",
            total=1,
            subdomains=[Subdomain(name="www.example.com", ips=["1.2.3.4"])],
        )
        result.osint = OSINTResult(
            domain="example.com",
            shodan_data={"1.2.3.4": {"ports": [22], "vulns": ["CVE-2021-44228", "CVE-2022-0001"]}},
        )
        result.all_findings = []
        _correlate_subdomain_ips_with_shodan(result)
        assert len(result.all_findings) == 1
        assert result.all_findings[0].risk == RiskLevel.HIGH
        assert "CVE" in result.all_findings[0].title

    def test_no_finding_when_no_vulns(self):
        result = _base_result()
        result.subdomains = SubdomainResult(
            domain="example.com",
            total=1,
            subdomains=[Subdomain(name="www.example.com", ips=["1.2.3.4"])],
        )
        result.osint = OSINTResult(
            domain="example.com",
            shodan_data={"1.2.3.4": {"ports": [80], "vulns": []}},
        )
        result.all_findings = []
        _correlate_subdomain_ips_with_shodan(result)
        assert result.all_findings == []

    def test_no_crash_when_ip_not_in_shodan(self):
        result = _base_result()
        result.subdomains = SubdomainResult(
            domain="example.com",
            total=1,
            subdomains=[Subdomain(name="www.example.com", ips=["9.9.9.9"])],
        )
        result.osint = OSINTResult(domain="example.com", shodan_data={})
        result.all_findings = []
        _correlate_subdomain_ips_with_shodan(result)  # should not raise
        assert result.all_findings == []

    def test_skips_when_no_subdomains(self):
        result = _base_result()
        result.subdomains = None
        result.osint = OSINTResult(domain="example.com")
        result.all_findings = []
        _correlate_subdomain_ips_with_shodan(result)  # should not raise


class TestEmailBreachCorrelation:
    def test_finding_added_when_emails_and_breaches(self):
        result = _base_result()
        result.osint = OSINTResult(domain="example.com", emails=["a@example.com"])
        result.breaches = BreachResult(
            domain="example.com",
            breaches=[BreachEntry(name="TestBreach")]
        )
        result.all_findings = []
        _correlate_emails_with_breaches(result)
        assert len(result.all_findings) == 1
        assert result.all_findings[0].risk == RiskLevel.HIGH
        assert "breach" in result.all_findings[0].title.lower()

    def test_no_finding_when_no_emails(self):
        result = _base_result()
        result.osint = OSINTResult(domain="example.com", emails=[])
        result.breaches = BreachResult(
            domain="example.com",
            breaches=[BreachEntry(name="TestBreach")]
        )
        result.all_findings = []
        _correlate_emails_with_breaches(result)
        assert result.all_findings == []

    def test_no_finding_when_no_breaches(self):
        result = _base_result()
        result.osint = OSINTResult(domain="example.com", emails=["a@example.com"])
        result.breaches = BreachResult(domain="example.com", breaches=[])
        result.all_findings = []
        _correlate_emails_with_breaches(result)
        assert result.all_findings == []

    def test_skips_when_osint_none(self):
        result = _base_result()
        result.osint = None
        result.breaches = BreachResult(domain="example.com", breaches=[BreachEntry(name="B")])
        result.all_findings = []
        _correlate_emails_with_breaches(result)  # should not raise


class TestTechCorrelation:
    def test_wordpress_flagged(self):
        result = _base_result()
        result.osint = OSINTResult(
            domain="example.com",
            technologies=[TechStack(name="WordPress", category="CMS", version="6.4")],
        )
        result.all_findings = []
        _flag_interesting_tech(result)
        assert len(result.all_findings) == 1
        assert result.all_findings[0].risk == RiskLevel.MEDIUM
        assert "WordPress" in result.all_findings[0].title

    def test_php5_flagged(self):
        result = _base_result()
        result.osint = OSINTResult(
            domain="example.com",
            technologies=[TechStack(name="PHP", category="Backend", version="5.6")],
        )
        result.all_findings = []
        _flag_interesting_tech(result)
        assert len(result.all_findings) == 1
        assert "PHP" in result.all_findings[0].title

    def test_modern_tech_not_flagged(self):
        result = _base_result()
        result.osint = OSINTResult(
            domain="example.com",
            technologies=[TechStack(name="nginx", category="Web Server", version="1.24")],
        )
        result.all_findings = []
        _flag_interesting_tech(result)
        assert result.all_findings == []

    def test_skips_when_osint_none(self):
        result = _base_result()
        result.osint = None
        result.all_findings = []
        _flag_interesting_tech(result)  # should not raise


class TestCorrelateOrchestrator:
    def test_correlate_returns_result(self, full_scan_result):
        returned = correlate(full_scan_result)
        assert returned is full_scan_result  # mutates in place

    def test_correlate_full_result_no_crash(self, full_scan_result):
        """Full correlation pipeline should not raise on a complete result."""
        correlate(full_scan_result)
