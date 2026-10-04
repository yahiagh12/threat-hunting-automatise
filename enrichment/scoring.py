from __future__ import annotations

SEVERITY_NORMALISATION = {"low": 0.3, "medium": 0.5, "high": 0.8, "critical": 1.0}


def risk_level(score: float) -> str:
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def calculate_score(
    severity: str,
    threat_intel: float,
    criticality: float,
    rarity: float,
    corroboration: float,
) -> tuple[float, str]:
    sigma = SEVERITY_NORMALISATION[severity.lower()]
    factors = (sigma, threat_intel, criticality, rarity, corroboration)
    if any(not 0 <= factor <= 1 for factor in factors):
        raise ValueError("all scoring factors must be between 0 and 1")
    score = min(
        100.0, 40 * sigma + 25 * threat_intel + 15 * criticality + 10 * rarity + 10 * corroboration
    )
    return round(score, 2), risk_level(score)
