"""
Tests for the risk scoring engine and rule-based summary generator.
"""

import pytest
from reconbot.core.models import (
    ScanResult, Finding, RiskLevel,
    DNSResult, BreachResult, BreachEntry,
    GitHubDorkResult, GitHubLeak,
    SubdomainResult,
)
from reconbot.core import risk_scorer


def _make_result(**kwargs) -> ScanResult:
    return ScanResult(scan_id="TEST", domain="example.com", **kwargs)


class TestScoring:
    def test_empty_scan_scores_zero(self):
        result = _make_result()
        result.collect_findings()
        score, label = risk_scorer.score(result)
        assert score == 0
        assert label == RiskLevel.INFO

    def test_single_critical_finding(self):
        result = _make_result()
        result.all_findings = [
            Finding(title="X", description="Y", risk=RiskLevel.CRITICAL, source="test")
        ]
        score, label = risk_scorer.score(result)
        assert score == 25
        assert label == RiskLevel.MEDIUM

    def test_multiple_findings_accumulate(self):
        result = _make_result()
        result.all_findings = [
            Finding(title="A", description="", risk=RiskLevel.CRITICAL, source="t"),
            Finding(title="B", description="", risk=RiskLevel.HIGH, source="t"),
            Finding(title="C", description="", risk=RiskLevel.MEDIUM, source="t"),
        ]
        score, label = risk_scorer.score(result)
        # 25 + 15 + 8 = 48
        assert score == 48
        assert label == RiskLevel.MEDIUM

    def test_score_capped_at_100(self):
        result = _make_result()
        # 10 critical findings = 250 pts, should cap at 100
        result.all_findings = [
            Finding(title=f"C{i}", description="", risk=RiskLevel.CRITICAL, source="t")
            for i in range(10)
        ]
        score, label = risk_scorer.score(result)
        assert score == 100
        assert label == RiskLevel.CRITICAL

    def test_zone_transfer_bonus(self):
        result = _make_result()
        result.all_findings = []
        result.dns = DNSResult(domain="example.com", zone_transfer_vulnerable=True)
        score, label = risk_scorer.score(result)
        # zone transfer (+20) + no dmarc (+10) + no spf (+5) = 35
        assert score == 35
        assert label == RiskLevel.MEDIUM

    def test_breach_bonus(self):
        result = _make_result()
        result.all_findings = []
        result.breaches = BreachResult(
            domain="example.com",
            breaches=[BreachEntry(name="TestBreach")]
        )
        score, _ = risk_scorer.score(result)
        assert score == 15

    def test_github_leak_bonus(self):
        result = _make_result()
        result.all_findings = []
        result.github_dorks = GitHubDorkResult(
            domain="example.com",
            leaks=[GitHubLeak(repo="r", file_path="f", url="u")]
        )
        score, _ = risk_scorer.score(result)
        assert score == 20

    def test_no_dmarc_bonus(self):
        result = _make_result()
        result.all_findings = []
        result.dns = DNSResult(domain="example.com", dmarc_record=None, spf_record="v=spf1 ~all")
        score, _ = risk_scorer.score(result)
        assert score == 10  # no dmarc only

    def test_dmarc_none_policy_partial_bonus(self):
        result = _make_result()
        result.all_findings = []
        result.dns = DNSResult(
            domain="example.com",
            dmarc_record="v=DMARC1; p=none",
            dmarc_policy="none",
            spf_record="v=spf1 ~all",
        )
        score, _ = risk_scorer.score(result)
        assert score == 5  # dmarc p=none only

    def test_no_spf_bonus(self):
        result = _make_result()
        result.all_findings = []
        result.dns = DNSResult(
            domain="example.com",
            dmarc_record="v=DMARC1; p=reject",
            dmarc_policy="reject",
            spf_record=None,
        )
        score, _ = risk_scorer.score(result)
        assert score == 5  # no spf only

    def test_label_thresholds(self):
        """Verify label boundaries directly against the scoring function output."""
        from reconbot.core.models import DNSResult

        # CRITICAL: 4 critical findings = 100 pts (capped)
        r = _make_result()
        r.all_findings = [Finding(title=f"C{i}", description="", risk=RiskLevel.CRITICAL, source="t") for i in range(4)]
        _, label = risk_scorer.score(r)
        assert label == RiskLevel.CRITICAL

        # HIGH: 3 high findings = 45 pts + no dmarc(10) + no spf(5) = 60
        r = _make_result()
        r.all_findings = [Finding(title=f"H{i}", description="", risk=RiskLevel.HIGH, source="t") for i in range(3)]
        r.dns = DNSResult(domain="example.com", dmarc_record=None, spf_record=None)
        _, label = risk_scorer.score(r)
        assert label == RiskLevel.HIGH

        # MEDIUM: 1 high = 15 + no dmarc(10) = 25
        r = _make_result()
        r.all_findings = [Finding(title="H", description="", risk=RiskLevel.HIGH, source="t")]
        r.dns = DNSResult(domain="example.com", dmarc_record=None, spf_record="v=spf1 ~all")
        _, label = risk_scorer.score(r)
        assert label == RiskLevel.MEDIUM

        # LOW: 1 medium = 8 + no spf(5) = 13 (but only if dmarc present)
        r = _make_result()
        r.all_findings = [Finding(title="M", description="", risk=RiskLevel.MEDIUM, source="t")]
        r.dns = DNSResult(domain="example.com", dmarc_record="v=DMARC1; p=reject", dmarc_policy="reject", spf_record=None)
        score_val, label = risk_scorer.score(r)
        assert label == RiskLevel.LOW

        # INFO: no findings, no dns
        r = _make_result()
        r.all_findings = []
        score_val, label = risk_scorer.score(r)
        assert label == RiskLevel.INFO


class TestRuleBasedSummary:
    def test_summary_contains_domain(self, full_scan_result):
        full_scan_result.risk_score = 45
        full_scan_result.risk_label = RiskLevel.MEDIUM
        summary = risk_scorer.generate_rule_based_summary(full_scan_result)
        assert "example.com" in summary

    def test_summary_contains_score(self, full_scan_result):
        full_scan_result.risk_score = 72
        full_scan_result.risk_label = RiskLevel.HIGH
        summary = risk_scorer.generate_rule_based_summary(full_scan_result)
        assert "72" in summary

    def test_summary_mentions_subdomains(self, full_scan_result):
        summary = risk_scorer.generate_rule_based_summary(full_scan_result)
        assert "subdomain" in summary.lower()

    def test_summary_mentions_breaches(self, full_scan_result):
        summary = risk_scorer.generate_rule_based_summary(full_scan_result)
        assert "breach" in summary.lower()

    def test_summary_mentions_leaks(self, full_scan_result):
        summary = risk_scorer.generate_rule_based_summary(full_scan_result)
        assert "leak" in summary.lower()

    def test_summary_no_breaches_no_mention(self):
        result = _make_result()
        result.collect_findings()
        result.risk_score = 5
        result.risk_label = RiskLevel.INFO
        summary = risk_scorer.generate_rule_based_summary(result)
        assert "breach" not in summary.lower()
