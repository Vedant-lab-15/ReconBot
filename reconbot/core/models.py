"""
Pydantic data models for all recon findings.
Every module returns typed objects — no raw dicts passed around.
"""

from __future__ import annotations
from datetime import datetime
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    """A single notable finding with risk context."""
    title: str
    description: str
    risk: RiskLevel = RiskLevel.INFO
    source: str = ""
    evidence: str = ""
    recommendation: str = ""


# --- DNS ---

class DNSRecord(BaseModel):
    record_type: str
    values: list[str] = []


class DNSResult(BaseModel):
    domain: str
    records: list[DNSRecord] = []
    zone_transfer_vulnerable: bool = False
    zone_transfer_details: dict[str, Any] = {}
    spf_record: str | None = None
    dmarc_record: str | None = None
    dmarc_policy: str | None = None  # none / quarantine / reject
    findings: list[Finding] = []


# --- WHOIS ---

class WHOISResult(BaseModel):
    domain: str
    registrar: str | None = None
    creation_date: str | None = None
    expiration_date: str | None = None
    updated_date: str | None = None
    name_servers: list[str] = []
    status: list[str] = []
    emails: list[str] = []
    org: str | None = None
    country: str | None = None
    raw: str | None = None
    findings: list[Finding] = []


# --- Subdomains ---

class Subdomain(BaseModel):
    name: str
    ips: list[str] = []
    sources: list[str] = []
    cname: str | None = None
    open_ports: list[int] = []
    technologies: list[str] = []


class SubdomainResult(BaseModel):
    domain: str
    total: int = 0
    subdomains: list[Subdomain] = []
    findings: list[Finding] = []


# --- OSINT ---

class TechStack(BaseModel):
    name: str
    category: str = ""
    version: str = ""
    confidence: int = 0


class OSINTResult(BaseModel):
    domain: str
    emails: list[str] = []
    employees: list[dict[str, str]] = []
    technologies: list[TechStack] = []
    shodan_data: dict[str, Any] = {}
    virustotal_data: dict[str, Any] = {}
    findings: list[Finding] = []


# --- Breach ---

class BreachEntry(BaseModel):
    name: str
    domain: str = ""
    breach_date: str = ""
    pwn_count: int = 0
    data_classes: list[str] = []
    description: str = ""


class BreachResult(BaseModel):
    domain: str
    breaches: list[BreachEntry] = []
    total_pwned: int = 0
    findings: list[Finding] = []


# --- GitHub Dorking ---

class GitHubLeak(BaseModel):
    repo: str
    file_path: str
    url: str
    snippet: str = ""
    leak_type: str = ""  # api_key, password, token, etc.


class GitHubDorkResult(BaseModel):
    domain: str
    leaks: list[GitHubLeak] = []
    findings: list[Finding] = []


# --- Aggregated Scan Result ---

class ScanResult(BaseModel):
    scan_id: str
    domain: str
    started_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: datetime | None = None
    duration_seconds: float = 0.0

    whois: WHOISResult | None = None
    dns: DNSResult | None = None
    subdomains: SubdomainResult | None = None
    osint: OSINTResult | None = None
    breaches: BreachResult | None = None
    github_dorks: GitHubDorkResult | None = None

    all_findings: list[Finding] = []
    risk_score: int = 0          # 0–100
    risk_label: RiskLevel = RiskLevel.INFO
    executive_summary: str = ""  # LLM-generated or rule-based

    def collect_findings(self) -> None:
        """Aggregate findings from all modules into all_findings."""
        self.all_findings = []
        for module in [self.whois, self.dns, self.subdomains,
                       self.osint, self.breaches, self.github_dorks]:
            if module and hasattr(module, "findings"):
                self.all_findings.extend(module.findings)
