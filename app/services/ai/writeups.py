from typing import Optional
from .factory import get_ai_provider


def generate_technical_writeup(
    cve_id: str,
    description: str,
    severity: Optional[str] = None,
    cvss: Optional[float] = None,
    kev: bool = False,
    epss: Optional[float] = None,
    asset_context: Optional[str] = None,
    existing_notes: Optional[str] = None,
) -> str:
    """Generate a concise technical write-up for a Finding or CVE."""
    provider = get_ai_provider()

    system = (
        "You are a senior vulnerability analyst writing clear, factual technical summaries. "
        "Be precise, avoid hype, and base everything only on the provided context. "
        "Output plain text with short paragraphs or bullet points."
    )

    prompt = f"""Write a technical summary for {cve_id}.

CVE Description:
{description or "Not provided"}

Severity: {severity or "Unknown"}
CVSS: {cvss if cvss is not None else "Unknown"}
In CISA KEV: {"Yes" if kev else "No"}
EPSS: {epss if epss is not None else "Unknown"}

Asset / Environment Context:
{asset_context or "None provided"}

Existing Analyst Notes:
{existing_notes or "None"}

Cover:
- What the vulnerability is
- Likely impact
- Exploitability notes (based only on the data above)
- Any relevant remediation or verification considerations

Keep it under 250 words."""

    return provider.generate(prompt, system=system)


def generate_risk_justification(
    cve_id: str,
    rationale: str,
    compensating_controls: Optional[str] = None,
    severity: Optional[str] = None,
    asset_criticality: Optional[str] = None,
    residual_risk_notes: Optional[str] = None,
) -> str:
    """Generate a residual risk / exception justification statement."""
    provider = get_ai_provider()

    system = (
        "You are a risk officer drafting a clear residual-risk statement for an exception request. "
        "Be factual, balanced, and professional. Do not invent controls or data that were not provided. "
        "Output plain text."
    )

    prompt = f"""Draft a residual risk justification for an exception on {cve_id}.

Original Rationale:
{rationale or "Not provided"}

Compensating Controls:
{compensating_controls or "None stated"}

Severity: {severity or "Unknown"}
Asset Criticality: {asset_criticality or "Unknown"}

Additional Residual Risk Notes:
{residual_risk_notes or "None"}

Produce a short, executive-readable residual risk statement that covers:
- Why the exception is being requested
- What compensating controls reduce the risk
- What residual risk remains
- Any recommended review or expiration considerations

Keep it under 200 words."""

    return provider.generate(prompt, system=system)
