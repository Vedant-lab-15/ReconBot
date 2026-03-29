"""
LLM executive summary module.
Uses Groq (free tier) for fast inference. Falls back to rule-based summary.
Model: llama3-8b-8192 (fast, free on Groq)
"""

import json
from reconbot.config import settings
from reconbot.core.models import ScanResult
from reconbot.core.risk_scorer import generate_rule_based_summary
from reconbot.utils.logger import get_logger

log = get_logger(__name__)

GROQ_API = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL = "llama3-8b-8192"

SYSTEM_PROMPT = """You are a senior cybersecurity analyst writing an executive summary 
for a passive reconnaissance report. Be concise, professional, and actionable. 
Focus on business risk, not technical jargon. Maximum 3 paragraphs."""


def _build_context(result: ScanResult) -> str:
    """Build a compact JSON context for the LLM."""
    ctx = {
        "domain": result.domain,
        "risk_score": result.risk_score,
        "risk_label": result.risk_label,
        "subdomain_count": result.subdomains.total if result.subdomains else 0,
        "breach_count": len(result.breaches.breaches) if result.breaches else 0,
        "github_leaks": len(result.github_dorks.leaks) if result.github_dorks else 0,
        "top_findings": [
            {"title": f.title, "risk": f.risk, "recommendation": f.recommendation}
            for f in result.all_findings[:8]
        ],
        "dmarc_policy": result.dns.dmarc_policy if result.dns else None,
        "spf_present": bool(result.dns and result.dns.spf_record) if result.dns else False,
        "zone_transfer_vulnerable": result.dns.zone_transfer_vulnerable if result.dns else False,
    }
    return json.dumps(ctx, indent=2)


async def generate(result: ScanResult) -> str:
    """Generate executive summary. Returns LLM output or rule-based fallback."""
    if not settings.groq_api_key:
        log.info("[llm] No GROQ_API_KEY — using rule-based summary")
        return generate_rule_based_summary(result)

    try:
        import aiohttp
        context = _build_context(result)
        payload = {
            "model": GROQ_MODEL,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": (
                        f"Write an executive summary for this passive recon scan:\n\n{context}"
                    ),
                },
            ],
            "max_tokens": 400,
            "temperature": 0.3,
        }

        async with aiohttp.ClientSession() as session:
            async with session.post(
                GROQ_API,
                json=payload,
                headers={
                    "Authorization": f"Bearer {settings.groq_api_key}",
                    "Content-Type": "application/json",
                },
                timeout=aiohttp.ClientTimeout(total=30),
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    summary = data["choices"][0]["message"]["content"].strip()
                    log.info("[llm] Executive summary generated via Groq")
                    return summary
                else:
                    log.warning("[llm] Groq returned HTTP %s", resp.status)

    except Exception as e:
        log.warning("[llm] Groq failed: %s — falling back to rule-based summary", e)

    return generate_rule_based_summary(result)
