"""Explainable risk scoring. See docs/RISK_SCORING.md.

IMPORTANT: this is a SENTINEL X *prioritization* score (0-100). It is NOT a CVSS score
and must never be presented as one.
"""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_BASE = {"critical": 90.0, "high": 70.0, "medium": 45.0, "low": 20.0, "info": 5.0}
CRITICALITY_WEIGHT = {"low": 0.7, "medium": 0.9, "high": 1.1, "critical": 1.3}
CONFIDENCE_WEIGHT = {"high": 1.0, "medium": 0.85, "low": 0.6}
CRITICALITY_ORDER = ["low", "medium", "high", "critical"]
EXPOSURE_MULTIPLIER = 1.15
EPSS_MAX_BONUS = 15.0
KEV_BONUS = 15.0
METHODOLOGY_VERSION = "1.0"


@dataclass
class RiskInput:
    severity: str
    confidence: str = "medium"
    category: str = "sast"
    cvss: float | None = None
    epss: float | None = None
    in_kev: bool | None = None  # None = unknown (no intel), False = checked and not listed
    asset_criticality: str = "medium"
    internet_exposed: bool = False
    fix_available: bool = False


@dataclass
class RiskResult:
    score: float
    category: str
    evidence_class: str  # confirmed | potential_exposure | unverified_hypothesis
    reasons: list[str] = field(default_factory=list)
    methodology_version: str = METHODOLOGY_VERSION
    custom_score_notice: str = "SENTINEL X prioritization score; not a CVSS score."


def classify_evidence(category: str, confidence: str) -> str:
    """A vulnerable package being present does NOT prove exploitability -> potential exposure."""
    if confidence == "low":
        return "unverified_hypothesis"
    if category == "sca":
        return "potential_exposure"
    return "confirmed"


def risk_category(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def max_criticality(levels: list[str]) -> str:
    valid = [x for x in levels if x in CRITICALITY_ORDER]
    return max(valid, key=CRITICALITY_ORDER.index) if valid else "medium"


def score_finding(i: RiskInput) -> RiskResult:
    reasons: list[str] = []
    if i.cvss is not None:
        base, basis = i.cvss * 10, f"CVSS base {i.cvss} (reported by source)"
    else:
        base, basis = SEVERITY_BASE.get(i.severity, 5.0), f"scanner severity '{i.severity}' (no CVSS available)"
    reasons.append(f"Base {base:.0f} from {basis}")
    score = base

    if i.epss is not None:
        bonus = EPSS_MAX_BONUS * i.epss
        score += bonus
        reasons.append(f"+{bonus:.1f} EPSS exploitation probability {i.epss:.3f}")
    else:
        reasons.append("EPSS unknown: no bonus applied")

    if i.in_kev is True:
        score += KEV_BONUS
        reasons.append(f"+{KEV_BONUS:.0f} listed in CISA KEV (known exploited)")
    elif i.in_kev is None:
        reasons.append("KEV status unknown: no bonus applied")

    cw = CRITICALITY_WEIGHT.get(i.asset_criticality, 0.9)
    score *= cw
    reasons.append(f"x{cw} asset business criticality '{i.asset_criticality}'")

    if i.internet_exposed:
        score *= EXPOSURE_MULTIPLIER
        reasons.append(f"x{EXPOSURE_MULTIPLIER} internet-exposed asset")

    conf = CONFIDENCE_WEIGHT.get(i.confidence, 0.85)
    if conf != 1.0:
        score *= conf
        reasons.append(f"x{conf} finding confidence '{i.confidence}'")

    score = round(max(0.0, min(100.0, score)), 1)
    evidence_class = classify_evidence(i.category, i.confidence)
    if evidence_class == "potential_exposure":
        reasons.append("Potential exposure: vulnerable component present; reachability/exploitability not verified")
    if i.fix_available:
        reasons.append("Fix available: remediation can be scheduled immediately")
    return RiskResult(score, risk_category(score), evidence_class, reasons)


def propagate_criticality(asset_id: int, criticality: dict[int, str], edges: list[tuple[int, int]]) -> tuple[str, list[int]]:
    """Risk propagation: an asset inherits the highest criticality among assets it feeds into.

    edges are (source, target): source runs inside / supports / is contained by target.
    Returns the effective criticality and the path of asset ids that contributed it.
    """
    adj: dict[int, list[int]] = {}
    for s, t in edges:
        adj.setdefault(s, []).append(t)
    best, best_path = criticality.get(asset_id, "medium"), [asset_id]
    seen, stack = {asset_id}, [(asset_id, [asset_id])]
    while stack:
        node, path = stack.pop()
        for nxt in adj.get(node, []):
            if nxt in seen:
                continue
            seen.add(nxt)
            npath = path + [nxt]
            c = criticality.get(nxt, "medium")
            if CRITICALITY_ORDER.index(c) > CRITICALITY_ORDER.index(best):
                best, best_path = c, npath
            stack.append((nxt, npath))
    return best, best_path
