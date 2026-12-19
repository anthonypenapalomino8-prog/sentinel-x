from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset, AssetRelationship, CveIntel, Finding
from ..risk.scoring import RiskInput, propagate_criticality, score_finding

OPEN_STATES = ("open", "acknowledged", "in_progress", "reopened")


def build_priority_queue(db: Session, org_id: int) -> list[dict]:
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.organization_id == org_id))}
    crit = {i: a.criticality for i, a in assets.items()}
    edges = [(r.source_id, r.target_id) for r in db.scalars(select(AssetRelationship).where(AssetRelationship.organization_id == org_id))]
    findings = db.scalars(select(Finding).where(Finding.organization_id == org_id, Finding.status.in_(OPEN_STATES))).all()
    intel = {i.cve_id: i for i in db.scalars(select(CveIntel).where(CveIntel.cve_id.in_([f.cve_id for f in findings if f.cve_id])))}
    out = []
    for f in findings:
        asset = assets[f.asset_id]
        eff_crit, path = propagate_criticality(asset.id, crit, edges)
        info = intel.get(f.cve_id) if f.cve_id else None
        res = score_finding(RiskInput(
            severity=f.severity, confidence=f.confidence, category=f.category,
            cvss=(info.cvss_score if info and info.cvss_score is not None else f.evidence.get("cvss")), epss=info.epss_score if info else None,
            in_kev=info.in_kev if info else None, asset_criticality=eff_crit,
            internet_exposed=asset.internet_exposed, fix_available=bool(f.fixed_version)))
        out.append({
            "finding_id": f.id, "title": f.title, "asset": asset.name, "scanner": f.scanner, "cve_id": f.cve_id,
            "score": res.score, "risk_category": res.category, "evidence_class": res.evidence_class,
            "effective_criticality": eff_crit, "criticality_path": [assets[i].name for i in path],
            "reasons": res.reasons, "notice": res.custom_score_notice,
            "intel_sources": ({"cvss": info.cvss_source, "epss": info.epss_source, "kev": info.kev_source} if info else ({"cvss": f.evidence.get("cvss_source"), "epss": None, "kev": None} if f.evidence.get("cvss") else None)),
        })
    out.sort(key=lambda r: (-r["score"], r["finding_id"]))
    for rank, r in enumerate(out, 1):
        r["rank"] = rank
    return out
