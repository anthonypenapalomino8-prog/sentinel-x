from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Asset, CveIntel, Finding, PostureSnapshot
from .prioritization import OPEN_STATES, build_priority_queue
from .remediation import is_overdue


def take_snapshot(db: Session, org_id: int) -> PostureSnapshot:
    rows = db.execute(select(Finding.severity, func.count()).where(Finding.organization_id == org_id, Finding.status.in_(OPEN_STATES)).group_by(Finding.severity)).all()
    by_sev = {sev: n for sev, n in rows}
    queue = build_priority_queue(db, org_id)
    snap = PostureSnapshot(organization_id=org_id, open_total=sum(by_sev.values()), by_severity=by_sev, top_score=queue[0]["score"] if queue else None)
    db.add(snap)
    db.commit()
    return snap


def dashboard(db: Session, org_id: int) -> dict:
    findings = db.scalars(select(Finding).where(Finding.organization_id == org_id)).all()
    open_f = [f for f in findings if f.status in OPEN_STATES]
    count = lambda items, key: {k: sum(1 for i in items if getattr(i, key) == k) for k in sorted({getattr(i, key) for i in items})}  # noqa: E731
    cves = {f.cve_id for f in findings if f.cve_id}
    intel = {i.cve_id: i for i in db.scalars(select(CveIntel).where(CveIntel.cve_id.in_(cves)))} if cves else {}
    closed = sum(1 for f in findings if f.status == "remediated")
    snaps = db.scalars(select(PostureSnapshot).where(PostureSnapshot.organization_id == org_id).order_by(PostureSnapshot.id.desc()).limit(30)).all()
    return {
        "observed": {  # counts taken directly from scanner results and user actions
            "assets": db.scalar(select(func.count()).select_from(Asset).where(Asset.organization_id == org_id)),
            "findings_total": len(findings), "findings_open": len(open_f),
            "open_by_severity": count(open_f, "severity"), "open_by_category": count(open_f, "category"),
            "by_status": count(findings, "status"), "overdue": sum(1 for f in open_f if is_overdue(f)),
            "kev_listed_cves": sum(1 for c in cves if intel.get(c) and intel[c].in_kev),
            "cves_without_intel": sum(1 for c in cves if c not in intel),
            "remediated": closed, "remediated_verified": sum(1 for f in findings if f.status == "remediated" and f.verified_at),
        },
        "estimated": {"note": "Priority scores are SENTINEL X heuristics, not CVSS.", "top_priorities": build_priority_queue(db, org_id)[:5]},
        "trend": [{"at": s.created_at, "open_total": s.open_total, "by_severity": s.by_severity, "top_score": s.top_score} for s in reversed(snaps)],
    }
