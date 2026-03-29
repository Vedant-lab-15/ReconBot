"""
Tests for all recon modules.
All external calls (DNS, HTTP, WHOIS, Shodan) are mocked.
No real network traffic is generated.
"""

import asyncio
from datetime import datetime, timezone, timedelta
from unittest.mock import AsyncMock, MagicMock, patch, call
import pytest

from reconbot.core.models import (
    RiskLevel, Finding,
    DNSResult, WHOISResult, SubdomainResult,
    OSINTResult, BreachResult, GitHubDorkResult,
)


# ---------------------------------------------------------------------------
# WHOIS Module
# ---------------------------------------------------------------------------

class TestWHOISModule:
    def _make_whois_mock(self, **overrides):
        w = MagicMock()
        w.registrar = overrides.get("registrar", "Test Registrar")
        w.creation_date = overrides.get("creation_date", datetime(2000, 1, 1))
        w.expiration_date = overrides.get("expiration_date", datetime(2030, 1, 1))
        w.updated_date = overrides.get("updated_date", datetime(2023, 1, 1))
        w.name_servers = overrides.get("name_servers", ["ns1.example.com"])
        w.status = overrides.get("status", ["active"])
        w.emails = overrides.get("emails", ["admin@example.com"])
        w.org = overrides.get("org", "Test Org")
        w.country = overrides.get("country", "US")
        return w

    @pytest.mark.asyncio
    async def test_successful_whois(self):
        from reconbot.modules import whois_module
        mock_w = self._make_whois_mock()
        with patch("reconbot.modules.whois_module.whois.whois", return_value=mock_w):
            result = await whois_module.run("example.com")
        assert isinstance(result, WHOISResult)
        assert result.domain == "example.com"
        assert result.registrar == "Test Registrar"
        assert result.country == "US"
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_expired_domain_generates_critical_finding(self):
        from reconbot.modules import whois_module
        expired = datetime.now(timezone.utc) - timedelta(days=10)
        mock_w = self._make_whois_mock(expiration_date=expired)
        with patch("reconbot.modules.whois_module.whois.whois", return_value=mock_w):
            result = await whois_module.run("example.com")
        assert any(f.risk == RiskLevel.CRITICAL for f in result.findings)
        assert any("expired" in f.title.lower() for f in result.findings)

    @pytest.mark.asyncio
    async def test_expiring_soon_generates_high_finding(self):
        from reconbot.modules import whois_module
        soon = datetime.now(timezone.utc) + timedelta(days=10)
        mock_w = self._make_whois_mock(expiration_date=soon)
        with patch("reconbot.modules.whois_module.whois.whois", return_value=mock_w):
            result = await whois_module.run("example.com")
        assert any(f.risk == RiskLevel.HIGH for f in result.findings)

    @pytest.mark.asyncio
    async def test_whois_failure_returns_result_with_finding(self):
        from reconbot.modules import whois_module
        with patch("reconbot.modules.whois_module.whois.whois", side_effect=Exception("timeout")):
            result = await whois_module.run("example.com")
        assert isinstance(result, WHOISResult)
        assert any("failed" in f.title.lower() for f in result.findings)

    @pytest.mark.asyncio
    async def test_privacy_registrar_generates_info_finding(self):
        from reconbot.modules import whois_module
        mock_w = self._make_whois_mock(registrar="Domains By Proxy Privacy Service")
        with patch("reconbot.modules.whois_module.whois.whois", return_value=mock_w):
            result = await whois_module.run("example.com")
        assert any("privacy" in f.title.lower() for f in result.findings)


# ---------------------------------------------------------------------------
# DNS Module
# ---------------------------------------------------------------------------

class TestDNSModule:
    def _mock_resolver_answer(self, values: list[str]):
        answers = []
        for v in values:
            m = MagicMock()
            m.to_text.return_value = v
            answers.append(m)
        return answers

    @pytest.mark.asyncio
    async def test_missing_spf_generates_high_finding(self):
        from reconbot.modules import dns_module

        def mock_resolve(domain, rtype, **kwargs):
            if rtype == "TXT":
                return []  # no SPF
            return []

        with patch("reconbot.modules.dns_module._query_records", return_value=[]), \
             patch("reconbot.modules.dns_module._check_zone_transfer", return_value=(False, {})), \
             patch("reconbot.modules.dns_module._extract_spf", return_value=None), \
             patch("reconbot.modules.dns_module._extract_dmarc", return_value=(None, None)):
            result = await dns_module.run("example.com")

        assert any(f.risk == RiskLevel.HIGH and "SPF" in f.title for f in result.findings)

    @pytest.mark.asyncio
    async def test_missing_dmarc_generates_high_finding(self):
        from reconbot.modules import dns_module

        with patch("reconbot.modules.dns_module._query_records", return_value=[]), \
             patch("reconbot.modules.dns_module._check_zone_transfer", return_value=(False, {})), \
             patch("reconbot.modules.dns_module._extract_spf", return_value="v=spf1 ~all"), \
             patch("reconbot.modules.dns_module._extract_dmarc", return_value=(None, None)):
            result = await dns_module.run("example.com")

        assert any(f.risk == RiskLevel.HIGH and "DMARC" in f.title for f in result.findings)

    @pytest.mark.asyncio
    async def test_dmarc_none_policy_generates_medium_finding(self):
        from reconbot.modules import dns_module

        with patch("reconbot.modules.dns_module._query_records", return_value=[]), \
             patch("reconbot.modules.dns_module._check_zone_transfer", return_value=(False, {})), \
             patch("reconbot.modules.dns_module._extract_spf", return_value="v=spf1 ~all"), \
             patch("reconbot.modules.dns_module._extract_dmarc", return_value=("v=DMARC1; p=none", "none")):
            result = await dns_module.run("example.com")

        assert any(f.risk == RiskLevel.MEDIUM and "none" in f.title.lower() for f in result.findings)

    @pytest.mark.asyncio
    async def test_zone_transfer_generates_critical_finding(self):
        from reconbot.modules import dns_module

        with patch("reconbot.modules.dns_module._query_records", return_value=[]), \
             patch("reconbot.modules.dns_module._check_zone_transfer",
                   return_value=(True, {"ns1.example.com": "VULNERABLE — 50 records leaked"})), \
             patch("reconbot.modules.dns_module._extract_spf", return_value="v=spf1 ~all"), \
             patch("reconbot.modules.dns_module._extract_dmarc", return_value=("v=DMARC1; p=reject", "reject")):
            result = await dns_module.run("example.com")

        assert result.zone_transfer_vulnerable is True
        assert any(f.risk == RiskLevel.CRITICAL and "Zone Transfer" in f.title for f in result.findings)

    @pytest.mark.asyncio
    async def test_spf_plus_all_generates_high_finding(self):
        from reconbot.modules import dns_module

        with patch("reconbot.modules.dns_module._query_records", return_value=[]), \
             patch("reconbot.modules.dns_module._check_zone_transfer", return_value=(False, {})), \
             patch("reconbot.modules.dns_module._extract_spf", return_value="v=spf1 +all"), \
             patch("reconbot.modules.dns_module._extract_dmarc", return_value=("v=DMARC1; p=reject", "reject")):
            result = await dns_module.run("example.com")

        assert any("+all" in f.title for f in result.findings)
        assert any(f.risk == RiskLevel.HIGH for f in result.findings)

    @pytest.mark.asyncio
    async def test_healthy_dns_no_findings(self):
        from reconbot.modules import dns_module

        with patch("reconbot.modules.dns_module._query_records", return_value=[]), \
             patch("reconbot.modules.dns_module._check_zone_transfer", return_value=(False, {})), \
             patch("reconbot.modules.dns_module._extract_spf", return_value="v=spf1 ~all"), \
             patch("reconbot.modules.dns_module._extract_dmarc", return_value=("v=DMARC1; p=reject", "reject")):
            result = await dns_module.run("example.com")

        assert result.findings == []


# ---------------------------------------------------------------------------
# Subdomain Module
# ---------------------------------------------------------------------------

class TestSubdomainModule:
    @pytest.mark.asyncio
    async def test_crtsh_results_included(self, mock_http_client):
        from reconbot.modules import subdomain_module

        crtsh_data = [
            {"name_value": "www.example.com\nmail.example.com"},
            {"name_value": "api.example.com"},
        ]
        mock_http_client.get_json = AsyncMock(return_value=crtsh_data)

        with patch("reconbot.modules.subdomain_module._resolve_ips", return_value=["1.2.3.4"]), \
             patch("reconbot.modules.subdomain_module._resolve_cname", return_value=None), \
             patch("reconbot.modules.subdomain_module._bruteforce", return_value=set()):
            result = await subdomain_module.run("example.com", mock_http_client)

        assert result.total >= 2
        names = [s.name for s in result.subdomains]
        assert "www.example.com" in names

    @pytest.mark.asyncio
    async def test_subdomain_takeover_detected(self, mock_http_client):
        from reconbot.modules import subdomain_module

        mock_http_client.get_json = AsyncMock(return_value=None)

        with patch("reconbot.modules.subdomain_module._crtsh", return_value={"dangling.example.com"}), \
             patch("reconbot.modules.subdomain_module._hackertarget", return_value=set()), \
             patch("reconbot.modules.subdomain_module._securitytrails", return_value=set()), \
             patch("reconbot.modules.subdomain_module._virustotal", return_value=set()), \
             patch("reconbot.modules.subdomain_module._bruteforce", return_value=set()), \
             patch("reconbot.modules.subdomain_module._resolve_ips", return_value=[]), \
             patch("reconbot.modules.subdomain_module._resolve_cname", return_value="unclaimed.github.io"):
            result = await subdomain_module.run("example.com", mock_http_client)

        assert any("takeover" in f.title.lower() for f in result.findings)
        assert any(f.risk == RiskLevel.CRITICAL for f in result.findings)

    @pytest.mark.asyncio
    async def test_large_subdomain_count_generates_finding(self, mock_http_client):
        from reconbot.modules import subdomain_module

        # 60 subdomains should trigger the large attack surface finding
        big_set = {f"sub{i}.example.com" for i in range(60)}

        with patch("reconbot.modules.subdomain_module._crtsh", return_value=big_set), \
             patch("reconbot.modules.subdomain_module._hackertarget", return_value=set()), \
             patch("reconbot.modules.subdomain_module._securitytrails", return_value=set()), \
             patch("reconbot.modules.subdomain_module._virustotal", return_value=set()), \
             patch("reconbot.modules.subdomain_module._bruteforce", return_value=set()), \
             patch("reconbot.modules.subdomain_module._resolve_ips", return_value=[]), \
             patch("reconbot.modules.subdomain_module._resolve_cname", return_value=None):
            result = await subdomain_module.run("example.com", mock_http_client)

        assert any("attack surface" in f.title.lower() for f in result.findings)

    @pytest.mark.asyncio
    async def test_empty_sources_returns_empty_result(self, mock_http_client):
        from reconbot.modules import subdomain_module

        mock_http_client.get_json = AsyncMock(return_value=None)
        mock_http_client.get_text = AsyncMock(return_value=None)

        with patch("reconbot.modules.subdomain_module._crtsh", return_value=set()), \
             patch("reconbot.modules.subdomain_module._hackertarget", return_value=set()), \
             patch("reconbot.modules.subdomain_module._securitytrails", return_value=set()), \
             patch("reconbot.modules.subdomain_module._virustotal", return_value=set()), \
             patch("reconbot.modules.subdomain_module._bruteforce", return_value=set()):
            result = await subdomain_module.run("example.com", mock_http_client)

        assert result.total == 0
        assert result.subdomains == []


# ---------------------------------------------------------------------------
# Breach Module
# ---------------------------------------------------------------------------

class TestBreachModule:
    @pytest.mark.asyncio
    async def test_no_api_key_uses_public_list(self, mock_http_client):
        from reconbot.modules import breach_module

        public_breaches = [
            {
                "Name": "ExampleBreach",
                "Domain": "example.com",
                "BreachDate": "2023-01-01",
                "PwnCount": 10000,
                "DataClasses": ["Email addresses", "Passwords"],
                "Description": "Test breach",
            }
        ]
        mock_http_client.get_json = AsyncMock(return_value=public_breaches)

        with patch("reconbot.modules.breach_module.settings") as mock_settings:
            mock_settings.hibp_api_key = ""
            result = await breach_module.run("example.com", mock_http_client)

        assert len(result.breaches) == 1
        assert result.breaches[0].name == "ExampleBreach"

    @pytest.mark.asyncio
    async def test_password_breach_generates_critical_finding(self, mock_http_client):
        from reconbot.modules import breach_module
        from reconbot.core.models import BreachEntry

        result = BreachResult(
            domain="example.com",
            breaches=[
                BreachEntry(
                    name="PasswordBreach",
                    data_classes=["Email addresses", "Passwords"],
                    pwn_count=5000,
                )
            ],
        )
        from reconbot.modules.breach_module import _analyse
        findings = _analyse(result)
        assert any(f.risk == RiskLevel.CRITICAL for f in findings)
        assert any("password" in f.title.lower() for f in findings)

    @pytest.mark.asyncio
    async def test_no_breaches_no_findings(self, mock_http_client):
        from reconbot.modules.breach_module import _analyse
        from reconbot.core.models import BreachResult

        result = BreachResult(domain="example.com", breaches=[])
        findings = _analyse(result)
        assert findings == []

    @pytest.mark.asyncio
    async def test_large_breach_generates_high_finding(self):
        from reconbot.modules.breach_module import _analyse
        from reconbot.core.models import BreachResult, BreachEntry

        result = BreachResult(
            domain="example.com",
            breaches=[BreachEntry(name="HugeBreach", pwn_count=500000, data_classes=["Emails"])],
        )
        findings = _analyse(result)
        assert any(f.risk == RiskLevel.HIGH for f in findings)


# ---------------------------------------------------------------------------
# GitHub Dork Module
# ---------------------------------------------------------------------------

class TestGitHubDorkModule:
    @pytest.mark.asyncio
    async def test_no_results_returns_empty(self, mock_http_client):
        from reconbot.modules import github_dork_module

        mock_http_client.get_json = AsyncMock(return_value={"items": []})
        result = await github_dork_module.run("example.com", mock_http_client)
        assert result.leaks == []
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_leak_classified_correctly(self):
        from reconbot.modules.github_dork_module import _classify_snippet

        assert _classify_snippet('AKIAIOSFODNN7EXAMPLE') == "AWS Access Key"
        assert _classify_snippet('-----BEGIN RSA PRIVATE KEY-----') == "Private Key Header"
        assert _classify_snippet('mongodb://user:pass@host/db') == "Connection String"
        assert _classify_snippet('password = "hunter2"') == "Generic Secret"
        assert _classify_snippet('nothing interesting here') == "potential_secret"

    @pytest.mark.asyncio
    async def test_leaks_generate_finding(self, mock_http_client):
        from reconbot.modules import github_dork_module

        github_response = {
            "items": [
                {
                    "html_url": "https://github.com/user/repo/blob/main/config.py",
                    "path": "config.py",
                    "repository": {"full_name": "user/repo"},
                    "text_matches": [{"fragment": 'DB_PASSWORD = "secret123"'}],
                }
            ]
        }
        mock_http_client.get_json = AsyncMock(return_value=github_response)

        result = await github_dork_module.run("example.com", mock_http_client)
        assert len(result.leaks) >= 1
        assert len(result.findings) == 1
        assert result.findings[0].risk in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    @pytest.mark.asyncio
    async def test_deduplicates_same_url(self, mock_http_client):
        from reconbot.modules import github_dork_module

        same_item = {
            "html_url": "https://github.com/user/repo/blob/main/config.py",
            "path": "config.py",
            "repository": {"full_name": "user/repo"},
            "text_matches": [],
        }
        # Return same item for every dork query
        mock_http_client.get_json = AsyncMock(return_value={"items": [same_item]})

        result = await github_dork_module.run("example.com", mock_http_client)
        # Should be deduplicated to 1 even though multiple dorks ran
        assert len(result.leaks) == 1


# ---------------------------------------------------------------------------
# OSINT Module
# ---------------------------------------------------------------------------

class TestOSINTModule:
    @pytest.mark.asyncio
    async def test_no_api_keys_returns_empty_result(self, mock_http_client):
        from reconbot.modules import osint_module

        with patch("reconbot.modules.osint_module.settings") as mock_settings:
            mock_settings.hunter_io_api_key = ""
            mock_settings.virustotal_api_key = ""
            mock_settings.shodan_api_key = ""
            result = await osint_module.run("example.com", mock_http_client, [])

        assert isinstance(result, OSINTResult)
        assert result.emails == []
        assert result.virustotal_data == {}

    @pytest.mark.asyncio
    async def test_malicious_vt_generates_critical_finding(self):
        from reconbot.modules.osint_module import _analyse

        result = OSINTResult(
            domain="example.com",
            virustotal_data={"malicious": 5, "suspicious": 0, "harmless": 10, "reputation": -50},
        )
        findings = _analyse(result)
        assert any(f.risk == RiskLevel.CRITICAL for f in findings)
        assert any("malicious" in f.title.lower() for f in findings)

    @pytest.mark.asyncio
    async def test_exposed_emails_generate_medium_finding(self):
        from reconbot.modules.osint_module import _analyse

        result = OSINTResult(
            domain="example.com",
            emails=["a@example.com", "b@example.com"],
            virustotal_data={},
        )
        findings = _analyse(result)
        assert any(f.risk == RiskLevel.MEDIUM for f in findings)
        assert any("email" in f.title.lower() for f in findings)

    @pytest.mark.asyncio
    async def test_shodan_cves_generate_high_finding(self):
        from reconbot.modules.osint_module import _analyse

        result = OSINTResult(
            domain="example.com",
            shodan_data={
                "1.2.3.4": {"vulns": ["CVE-2021-44228"], "ports": [8080]}
            },
            virustotal_data={},
        )
        findings = _analyse(result)
        assert any(f.risk == RiskLevel.HIGH for f in findings)
        assert any("CVE" in f.title for f in findings)
