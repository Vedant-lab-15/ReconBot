"""
Risk scoring engine.
Assigns a 0–100 score and label based on aggregated findings.

Scoring weights:
  CRITICAL finding  → +25 pts (capped)
  HIGH finding      → +15 pts
  MEDIUM finding    → +8 pts
  LOW finding       → +3 pts
  INFO finding      → +0 pts

Additional bonuses:
  - Zone transfer vulnerable     → +20
  - Active breaches found        → +15
  - GitHub secrets leaked        → +20
  - No DMARC / weak DMARC        → +10
  - No SPF                       → +5
"""

from reconbot.core.models import ScanResult, RiskLevel, Finding

_WEIGHTS = {
    RiskLevel.CRITICAL: 25,
    RiskLevel.HIGH: 15,
    RiskLevel.MEDIUM: 8,
    RiskLevel.LOW: 3,
    RiskLevel.INFO: 0,
}


def score(result: ScanResult) -> tuple[int, RiskLevel]:
    """Return (score 0-100, risk label)."""
    pts = 0

    for finding in result.all_findings:
        pts += _WEIGHTS.get(finding.risk, 0)

    # Structural bonuses
    if result.dns and result.dns.zone_transfer_vulnerable:
        pts += 20
    if result.breaches and result.breaches.breaches:
        pts += 15
    if result.github_dorks and result.github_dorks.leaks:
        pts += 20
    if result.dns:
        if not result.dns.dmarc_record:
            pts += 10
        elif result.dns.dmarc_policy == "none":
            pts += 5
        if not result.dns.spf_record:
            pts += 5

    pts = min(pts, 100)

    if pts >= 75:
        label = RiskLevel.CRITICAL
    elif pts >= 50:
        label = RiskLevel.HIGH
    elif pts >= 25:
        label = RiskLevel.MEDIUM
    elif pts >= 10:
        label = RiskLevel.LOW
    else:
        label = RiskLevel.INFO

    return pts, label


def generate_rule_based_summary(result: ScanResult) -> str:
    """Fallback executive summary when no LLM is available."""
    lines = [
        f"ReconBot passive reconnaissance scan for {result.domain} completed.",
        f"Risk Score: {result.risk_score}/100 ({result.risk_label.upper()}).",
        "",
    ]

    critical = [f for f in result.all_findings if f.risk == RiskLevel.CRITICAL]
    high = [f for f in result.all_findings if f.risk == RiskLevel.HIGH]

    if critical:
        lines.append(f"CRITICAL issues ({len(critical)}): " + "; ".join(f.title for f in critical[:3]) + ".")
    if high:
        lines.append(f"High-risk issues ({len(high)}): " + "; ".join(f.title for f in high[:3]) + ".")

    sub_count = result.subdomains.total if result.subdomains else 0
    lines.append(f"{sub_count} subdomains discovered.")

    breach_count = len(result.breaches.breaches) if result.breaches else 0
    if breach_count:
        lines.append(f"{breach_count} public data breach(es) associated with this domain.")

    leak_count = len(result.github_dorks.leaks) if result.github_dorks else 0
    if leak_count:
        lines.append(f"{leak_count} potential secret leak(s) found on GitHub.")

    lines.append("")
    lines.append("Immediate action recommended on all CRITICAL and HIGH findings.")
    return " ".join(lines)
