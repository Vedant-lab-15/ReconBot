"""
Tests for Pydantic data models.
Validates construction, defaults, serialization, and collect_findings().
"""

import pytest
from reconbot.core.models import (
    Finding, RiskLevel, ScanResult,
    DNSResult, DNSRecord, WHOISResult,
    SubdomainResult, Subdomain,
    OSINTResult, TechStack,
    BreachResult, BreachEntry,
    GitHubDorkResult, GitHubLeak,
)


class TestFinding:
    def test_defaults(self):
        f = Finding(title="Test", description="Desc")
        assert f.risk == RiskLevel.INFO
        assert f.source == ""
        assert f.evidence == ""
        assert f.recommendation == ""

    def test_risk_levels_are_strings(self):
        """RiskLevel is a str enum — safe to use in JSON/templates."""
        assert RiskLevel.CRITICAL == "critical"
        assert RiskLevel.HIGH == "high"
        assert RiskLevel.MEDIUM.value == "medium"

    def test_all_risk_levels_exist(self):
        levels = {r.value for r in RiskLevel}
        assert levels == {"critical", "high", "medium", "low", "info"}

    def test_finding_serialization(self):
        f = Finding(title="T", description="D", risk=RiskLevel.HIGH, source="dns")
        data = f.model_dump()
        assert data["risk"] == "high"
        assert data["title"] == "T"


class TestDNSModels:
    def test_dns_record_defaults(self):
        rec = DNSRecord(record_type="A")
        assert rec.values == []

    def test_dns_result_defaults(self):
        r = DNSResult(domain="example.com")
        assert r.zone_transfer_vulnerable is False
        assert r.spf_record is None
        assert r.dmarc_record is None
        assert r.records == []
        assert r.findings == []

    def test_dns_result_with_records(self, sample_dns_result):
        assert sample_dns_result.domain == "example.com"
        assert any(r.record_type == "A" for r in sample_dns_result.records)
        assert sample_dns_result.spf_record is not None
        assert sample_dns_result.dmarc_policy == "reject"


class TestSubdomainModels:
    def test_subdomain_defaults(self):
        s = Subdomain(name="www.example.com")
        assert s.ips == []
        assert s.cname is None
        assert s.open_ports == []

    def test_subdomain_result_total(self, sample_subdomain_result):
        assert sample_subdomain_result.total == 3
        assert len(sample_subdomain_result.subdomains) == 3

    def test_subdomain_with_cname(self, sample_subdomain_result):
        api_sub = next(s for s in sample_subdomain_result.subdomains if s.name == "api.example.com")
        assert api_sub.cname == "api.cloudfront.net"
        assert api_sub.ips == []


class TestScanResultCollectFindings:
    def test_collect_findings_empty(self):
        result = ScanResult(scan_id="X", domain="example.com")
        result.collect_findings()
        assert result.all_findings == []

    def test_collect_findings_aggregates_all_modules(self, full_scan_result):
        """collect_findings() should pull from all module .findings lists."""
        # Add a finding to dns module
        full_scan_result.dns.findings = [
            Finding(title="DNS Issue", description="Test", risk=RiskLevel.HIGH, source="dns")
        ]
        full_scan_result.collect_findings()
        sources = {f.source for f in full_scan_result.all_findings}
        assert "dns" in sources

    def test_collect_findings_handles_none_modules(self):
        result = ScanResult(scan_id="X", domain="example.com")
        result.whois = None
        result.dns = None
        result.collect_findings()  # should not raise
        assert result.all_findings == []

    def test_scan_result_serialization(self, full_scan_result):
        """model_dump_json() must not raise — used by database and reports."""
        json_str = full_scan_result.model_dump_json()
        assert "example.com" in json_str
        assert "TEST0001" in json_str


class TestBreachModels:
    def test_breach_entry_defaults(self):
        b = BreachEntry(name="TestBreach")
        assert b.pwn_count == 0
        assert b.data_classes == []

    def test_breach_result(self, sample_breach_result):
        assert len(sample_breach_result.breaches) == 1
        assert sample_breach_result.total_pwned == 50000
        assert "Passwords" in sample_breach_result.breaches[0].data_classes


class TestGitHubModels:
    def test_github_leak(self, sample_github_result):
        assert len(sample_github_result.leaks) == 1
        leak = sample_github_result.leaks[0]
        assert leak.leak_type == "Generic Secret"
        assert "somerepo" in leak.repo
