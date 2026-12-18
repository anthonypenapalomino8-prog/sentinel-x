from app.risk.scoring import RiskInput, classify_evidence, max_criticality, propagate_criticality, score_finding


def test_kev_and_epss_raise_score():
    base = score_finding(RiskInput(severity="high", asset_criticality="medium"))
    boosted = score_finding(RiskInput(severity="high", asset_criticality="medium", epss=0.9, in_kev=True))
    assert boosted.score > base.score
    assert any("KEV" in r for r in boosted.reasons)


def test_unknown_intel_is_stated_not_assumed():
    res = score_finding(RiskInput(severity="medium"))
    assert any("EPSS unknown" in r for r in res.reasons)
    assert any("KEV status unknown" in r for r in res.reasons)


def test_score_capped_and_not_labelled_cvss():
    res = score_finding(RiskInput(severity="critical", cvss=10, epss=1, in_kev=True, asset_criticality="critical", internet_exposed=True))
    assert res.score == 100.0
    assert "not a CVSS" in res.custom_score_notice


def test_low_confidence_reduces_score_and_is_hypothesis():
    hi = score_finding(RiskInput(severity="high", confidence="high"))
    lo = score_finding(RiskInput(severity="high", confidence="low"))
    assert lo.score < hi.score and lo.evidence_class == "unverified_hypothesis"


def test_sca_is_potential_exposure_not_confirmed():
    assert classify_evidence("sca", "high") == "potential_exposure"
    assert classify_evidence("sast", "high") == "confirmed"


def test_criticality_propagates_through_relationships():
    crit = {1: "low", 2: "medium", 3: "critical"}  # lib-app(1) -> container(2) -> payment service(3)
    eff, path = propagate_criticality(1, crit, [(1, 2), (2, 3)])
    assert eff == "critical" and path == [1, 2, 3]


def test_propagation_handles_cycles():
    eff, _ = propagate_criticality(1, {1: "low", 2: "high"}, [(1, 2), (2, 1)])
    assert eff == "high"


def test_max_criticality_default():
    assert max_criticality([]) == "medium"
