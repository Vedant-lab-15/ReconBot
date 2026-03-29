"""
GitHub dorking module.
Searches GitHub code search API for exposed secrets related to the target domain.
Requires a GitHub personal access token for meaningful results (unauthenticated = 10 req/min).

Dork patterns target: API keys, passwords, tokens, connection strings, private keys.
"""

import re
import asyncio
from reconbot.config import settings
from reconbot.core.models import GitHubDorkResult, GitHubLeak, Finding, RiskLevel
from reconbot.utils.http_client import AsyncHTTPClient
from reconbot.utils.logger import get_logger

log = get_logger(__name__)

GITHUB_API = "https://api.github.com/search/code"

# Dork queries — each is appended with the domain
DORK_QUERIES = [
    '"{domain}" password',
    '"{domain}" api_key',
    '"{domain}" secret_key',
    '"{domain}" access_token',
    '"{domain}" private_key',
    '"{domain}" db_password',
    '"{domain}" smtp_password',
    '"{domain}" aws_secret',
    '"{domain}" BEGIN RSA PRIVATE KEY',
]

# Regex patterns to detect secrets in snippets
SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Generic API Key": r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{20,}",
    "Generic Secret": r"(?i)(secret|password|passwd|pwd)\s*[:=]\s*['\"]?.{8,}",
    "Private Key Header": r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----",
    "Bearer Token": r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*",
    "Connection String": r"(?i)(mongodb|mysql|postgres|redis):\/\/[^\s\"']+",
}


def _classify_snippet(snippet: str) -> str:
    """Return the most specific leak type found in a code snippet."""
    for leak_type, pattern in SECRET_PATTERNS.items():
        if re.search(pattern, snippet):
            return leak_type
    return "potential_secret"


async def _search_dork(query: str, client: AsyncHTTPClient) -> list[dict]:
    """Execute a single GitHub code search query."""
    headers = {
        "Accept": "application/vnd.github.v3.text-match+json",
    }
    if settings.github_token:
        headers["Authorization"] = f"token {settings.github_token}"

    try:
        data = await client.get_json(
            GITHUB_API,
            params={"q": query, "per_page": 10},
            headers=headers,
        )
        if data and "items" in data:
            return data["items"]
    except Exception as e:
        log.debug("GitHub dork failed for '%s': %s", query, e)
    return []


async def run(domain: str, client: AsyncHTTPClient) -> GitHubDorkResult:
    log.info("[github] Dorking GitHub for %s", domain)
    result = GitHubDorkResult(domain=domain)
    leaks: list[GitHubLeak] = []
    seen_urls: set[str] = set()

    # Run dorks sequentially to respect rate limits
    for dork_template in DORK_QUERIES:
        query = dork_template.format(domain=domain)
        items = await _search_dork(query, client)

        for item in items:
            url = item.get("html_url", "")
            if url in seen_urls:
                continue
            seen_urls.add(url)

            # Extract snippet from text matches
            snippet = ""
            for match in item.get("text_matches", []):
                snippet += match.get("fragment", "") + "\n"
            snippet = snippet[:500]

            leak_type = _classify_snippet(snippet)
            leaks.append(GitHubLeak(
                repo=item.get("repository", {}).get("full_name", ""),
                file_path=item.get("path", ""),
                url=url,
                snippet=snippet,
                leak_type=leak_type,
            ))

        # Respect GitHub rate limit between queries
        await asyncio.sleep(1.5)

    result.leaks = leaks

    findings: list[Finding] = []
    if leaks:
        high_severity = [l for l in leaks if l.leak_type in (
            "AWS Access Key", "Private Key Header", "Connection String"
        )]
        risk = RiskLevel.CRITICAL if high_severity else RiskLevel.HIGH

        findings.append(Finding(
            title=f"{len(leaks)} potential secret leak(s) found on GitHub",
            description=(
                f"GitHub code search found {len(leaks)} file(s) referencing {domain} "
                f"with potential credentials or secrets."
            ),
            risk=risk,
            source="github_dorks",
            evidence="\n".join(f"{l.repo}/{l.file_path} ({l.leak_type})" for l in leaks[:5]),
            recommendation=(
                "Rotate all exposed credentials immediately. "
                "Use git-secrets or truffleHog to scan your repositories. "
                "Add secrets scanning to your CI/CD pipeline."
            ),
        ))

    result.findings = findings
    return result
