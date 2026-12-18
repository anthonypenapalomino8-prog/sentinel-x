from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ..deps import OrgContext, audit, org_access
from ..models import AiInvestigation, Asset, AssetRelationship, AuditEvent, CveIntel, Finding, FindingEvent, SbomDocument, ScannerExecution
from ..schemas import AskIn, SbomIn, AssetIn, AssetOut, AssignIn, CommentIn, FindingOut, RelationshipIn, ScanIn, StatusChangeIn
from ..scanners.base import ScopeError
from ..scanners.base import validate_scan_path
from ..services import analyst as analyst_svc
from ..services import intel as intel_svc
from ..services import posture as posture_svc
from ..services import reports as reports_svc
from ..services import remediation as rem
from ..services import sbom as sbom_svc
from ..services.prioritization import build_priority_queue
from ..services.scanning import run_scan

router = APIRouter(prefix="/orgs/{org_id}", tags=["organization"])


def _asset(ctx: OrgContext, asset_id: int) -> Asset:
    a = ctx.db.get(Asset, asset_id)
    if not a or a.organization_id != ctx.org_id:  # org isolation on every lookup
        raise HTTPException(404, "Asset not found")
    return a


@router.post("/assets", response_model=AssetOut, status_code=201)
def create_asset(body: AssetIn, ctx: OrgContext = Depends(org_access("analyst"))):
    a = Asset(organization_id=ctx.org_id, **body.model_dump())
    ctx.db.add(a)
    try:
        ctx.db.commit()
    except IntegrityError:
        ctx.db.rollback()
        raise HTTPException(409, "Asset name already exists in this organization")
    audit(ctx.db, ctx.org_id, ctx.user.id, "asset.create", a.name)
    return a


@router.get("/assets", response_model=list[AssetOut])
def list_assets(ctx: OrgContext = Depends(org_access("viewer"))):
    return ctx.db.scalars(select(Asset).where(Asset.organization_id == ctx.org_id).order_by(Asset.id)).all()


@router.post("/relationships", status_code=201)
def create_relationship(body: RelationshipIn, ctx: OrgContext = Depends(org_access("analyst"))):
    s, t = _asset(ctx, body.source_id), _asset(ctx, body.target_id)
    if s.id == t.id:
        raise HTTPException(422, "An asset cannot relate to itself")
    ctx.db.add(AssetRelationship(organization_id=ctx.org_id, source_id=s.id, target_id=t.id, relation=body.relation))
    try:
        ctx.db.commit()
    except IntegrityError:
        ctx.db.rollback()
        raise HTTPException(409, "Relationship already exists")
    audit(ctx.db, ctx.org_id, ctx.user.id, "relationship.create", f"{s.name}-{body.relation}->{t.name}")
    return {"status": "created"}


@router.post("/assets/{asset_id}/scans", status_code=201)
def start_scan(asset_id: int, body: ScanIn, ctx: OrgContext = Depends(org_access("analyst"))):
    asset = _asset(ctx, asset_id)
    if asset.kind not in ("repository", "application"):
        raise HTTPException(422, "Source scans require a repository or application asset")
    try:
        execs = run_scan(ctx.db, ctx.org_id, asset, body.path, body.scanners)
    except ScopeError as e:
        audit(ctx.db, ctx.org_id, ctx.user.id, "scan.denied_scope", asset.name, path=body.path[:200])
        raise HTTPException(403, str(e))
    except ValueError as e:
        raise HTTPException(422, str(e))
    posture_svc.take_snapshot(ctx.db, ctx.org_id)
    audit(ctx.db, ctx.org_id, ctx.user.id, "scan.run", asset.name, scanners=[e.scanner for e in execs])
    return [{"scanner": e.scanner, "version": e.scanner_version, "status": e.status, "duration_ms": e.duration_ms, "error": e.error, "summary": e.summary} for e in execs]


@router.get("/findings", response_model=list[FindingOut])
def list_findings(severity: str | None = None, ctx: OrgContext = Depends(org_access("viewer"))):
    q = select(Finding).where(Finding.organization_id == ctx.org_id).order_by(Finding.id)
    if severity:
        q = q.where(Finding.severity == severity)
    return ctx.db.scalars(q).all()


@router.get("/risk/priorities")
def priorities(ctx: OrgContext = Depends(org_access("viewer"))):
    return build_priority_queue(ctx.db, ctx.org_id)


@router.get("/scanner-executions")
def executions(ctx: OrgContext = Depends(org_access("viewer"))):
    rows = ctx.db.scalars(select(ScannerExecution).where(ScannerExecution.organization_id == ctx.org_id).order_by(ScannerExecution.id.desc())).all()
    return [{"id": r.id, "scanner": r.scanner, "version": r.scanner_version, "status": r.status, "duration_ms": r.duration_ms, "error": r.error} for r in rows]


@router.get("/audit")
def audit_log(ctx: OrgContext = Depends(org_access("admin"))):
    rows = ctx.db.scalars(select(AuditEvent).where(AuditEvent.organization_id == ctx.org_id).order_by(AuditEvent.id.desc()).limit(200)).all()
    return [{"id": r.id, "user_id": r.user_id, "action": r.action, "target": r.target, "detail": r.detail, "at": r.created_at} for r in rows]


def _finding(ctx: OrgContext, finding_id: int) -> Finding:
    f = ctx.db.get(Finding, finding_id)
    if not f or f.organization_id != ctx.org_id:
        raise HTTPException(404, "Finding not found")
    return f


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: int, ctx: OrgContext = Depends(org_access("viewer"))):
    f = _finding(ctx, finding_id)
    events = ctx.db.scalars(select(FindingEvent).where(FindingEvent.finding_id == f.id).order_by(FindingEvent.id)).all()
    return {"finding": FindingOut.model_validate(f), "overdue": rem.is_overdue(f),
            "history": [{"kind": e.kind, "user_id": e.user_id, "from": e.from_status, "to": e.to_status, "comment": e.comment, "at": e.created_at} for e in events]}


@router.patch("/findings/{finding_id}/status", response_model=FindingOut)
def set_status(finding_id: int, body: StatusChangeIn, ctx: OrgContext = Depends(org_access("analyst"))):
    f = _finding(ctx, finding_id)
    try:
        rem.change_status(ctx.db, f, body.status, ctx.user.id, ctx.role, body.comment)
    except rem.RemediationError as e:
        raise HTTPException(e.status_code, str(e))
    posture_svc.take_snapshot(ctx.db, ctx.org_id)
    audit(ctx.db, ctx.org_id, ctx.user.id, "finding.status", f"finding:{f.id}", to=body.status)
    return f


@router.patch("/findings/{finding_id}/assignment", response_model=FindingOut)
def set_assignment(finding_id: int, body: AssignIn, ctx: OrgContext = Depends(org_access("analyst"))):
    f = _finding(ctx, finding_id)
    try:
        rem.assign(ctx.db, f, ctx.user.id, body.assignee_id, body.due_date)
    except rem.RemediationError as e:
        raise HTTPException(e.status_code, str(e))
    audit(ctx.db, ctx.org_id, ctx.user.id, "finding.assign", f"finding:{f.id}", assignee=body.assignee_id)
    return f


@router.post("/findings/{finding_id}/comments", status_code=201)
def comment(finding_id: int, body: CommentIn, ctx: OrgContext = Depends(org_access("analyst"))):
    f = _finding(ctx, finding_id)
    rem.add_comment(ctx.db, f, ctx.user.id, body.text)
    return {"status": "created"}


def _intel_view(i: CveIntel | None) -> dict | None:
    if not i:
        return None
    return {"cvss": i.cvss_score, "epss": i.epss_score, "in_kev": i.in_kev, "description": i.description,
            "sources": i.field_timestamps, "fetched_at": i.fetched_at}


@router.post("/intel/refresh")
def refresh_intel(ctx: OrgContext = Depends(org_access("admin"))):
    """Refreshes intelligence only for CVEs present in this organization's findings."""
    cves = [c for (c,) in ctx.db.execute(select(Finding.cve_id).where(Finding.organization_id == ctx.org_id, Finding.cve_id.is_not(None)).distinct())]
    report = intel_svc.refresh_intel(ctx.db, cves, intel_svc.get_intel_client())
    audit(ctx.db, ctx.org_id, ctx.user.id, "intel.refresh", None, **{k: v for k, v in report.items() if k != "errors"})
    return report


@router.get("/vulnerabilities")
def list_vulnerabilities(q: str | None = None, ctx: OrgContext = Depends(org_access("viewer"))):
    rows = ctx.db.scalars(select(Finding).where(Finding.organization_id == ctx.org_id, Finding.cve_id.is_not(None))).all()
    intel = {i.cve_id: i for i in ctx.db.scalars(select(CveIntel).where(CveIntel.cve_id.in_({f.cve_id for f in rows})))}
    grouped: dict[str, dict] = {}
    for f in rows:
        g = grouped.setdefault(f.cve_id, {"cve_id": f.cve_id, "finding_ids": [], "packages": set(), "fixed_versions": set()})
        g["finding_ids"].append(f.id)
        g["packages"].add(f"{f.package} {f.package_version}")
        if f.fixed_version:
            g["fixed_versions"].add(f.fixed_version)
    out = []
    for cid, g in sorted(grouped.items()):
        if q and q.lower() not in cid.lower() and not any(q.lower() in p.lower() for p in g["packages"]):
            continue
        out.append({**g, "packages": sorted(g["packages"]), "fixed_versions": sorted(g["fixed_versions"]),
                    "intel": _intel_view(intel.get(cid)), "intel_status": "available" if cid in intel else "not_fetched"})
    return out


@router.get("/vulnerabilities/{cve_id}")
def vulnerability_detail(cve_id: str, ctx: OrgContext = Depends(org_access("viewer"))):
    cve_id = cve_id.upper()
    fs = ctx.db.scalars(select(Finding).where(Finding.organization_id == ctx.org_id, Finding.cve_id == cve_id)).all()
    if not fs:
        raise HTTPException(404, "CVE not present in this organization's findings")
    assets = {a.id: a.name for a in ctx.db.scalars(select(Asset).where(Asset.organization_id == ctx.org_id))}
    return {"cve_id": cve_id, "intel": _intel_view(ctx.db.get(CveIntel, cve_id)),
            "affected": [{"finding_id": f.id, "asset": assets.get(f.asset_id), "package": f.package, "version": f.package_version,
                          "fixed_version": f.fixed_version, "status": f.status} for f in fs]}


@router.post("/assets/{asset_id}/sbom", status_code=201)
def generate_sbom(asset_id: int, body: SbomIn, ctx: OrgContext = Depends(org_access("analyst"))):
    asset = _asset(ctx, asset_id)
    try:
        target = validate_scan_path(body.path)
        comps, unpinned = sbom_svc.collect_components(target)
    except ScopeError as e:
        raise HTTPException(403, str(e))
    except ValueError as e:
        raise HTTPException(422, str(e))
    if not comps:
        raise HTTPException(422, "No supported pinned dependencies found (requirements.txt, package-lock.json)")
    fs = ctx.db.scalars(select(Finding).where(Finding.organization_id == ctx.org_id, Finding.asset_id == asset.id, Finding.category == "sca")).all()
    doc = sbom_svc.build_cyclonedx(asset.name, comps, unpinned,
                                   [{"package": f.package, "package_version": f.package_version, "cve_id": f.cve_id, "rule_id": f.rule_id,
                                     "scanner": f.scanner, "fixed_version": f.fixed_version} for f in fs], "0.1.0")
    rec = SbomDocument(organization_id=ctx.org_id, asset_id=asset.id, component_count=len(comps), document=doc)
    ctx.db.add(rec)
    ctx.db.commit()
    audit(ctx.db, ctx.org_id, ctx.user.id, "sbom.generate", asset.name, components=len(comps))
    return {"id": rec.id, "components": len(comps), "unpinned_skipped": len(unpinned)}


@router.get("/assets/{asset_id}/sbom")
def latest_sbom(asset_id: int, ctx: OrgContext = Depends(org_access("viewer"))):
    _asset(ctx, asset_id)
    rec = ctx.db.scalar(select(SbomDocument).where(SbomDocument.organization_id == ctx.org_id, SbomDocument.asset_id == asset_id).order_by(SbomDocument.id.desc()))
    if not rec:
        raise HTTPException(404, "No SBOM generated for this asset")
    return rec.document


@router.get("/dashboard")
def dashboard(ctx: OrgContext = Depends(org_access("viewer"))):
    return posture_svc.dashboard(ctx.db, ctx.org_id)


@router.get("/reports/findings.csv")
def report_csv(ctx: OrgContext = Depends(org_access("viewer"))):
    audit(ctx.db, ctx.org_id, ctx.user.id, "report.csv")
    body = reports_svc.findings_csv(build_priority_queue(ctx.db, ctx.org_id))
    return Response(body, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=sentinelx-findings.csv"})


@router.get("/reports/executive.pdf")
def report_pdf(ctx: OrgContext = Depends(org_access("viewer"))):
    from ..models import Organization
    org = ctx.db.get(Organization, ctx.org_id)
    audit(ctx.db, ctx.org_id, ctx.user.id, "report.pdf")
    pdf = reports_svc.executive_pdf(org.name, posture_svc.dashboard(ctx.db, ctx.org_id))
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=sentinelx-executive.pdf"})


@router.post("/ai/ask")
def ai_ask(body: AskIn, ctx: OrgContext = Depends(org_access("analyst"))):
    resp = analyst_svc.ask(ctx.db, ctx.org_id, body.question)
    ctx.db.add(AiInvestigation(organization_id=ctx.org_id, user_id=ctx.user.id, question=body.question, intent=resp["intent"], provider=resp["provider"], response=resp))
    ctx.db.commit()
    audit(ctx.db, ctx.org_id, ctx.user.id, "ai.ask", None, intent=resp["intent"], provider=resp["provider"])
    return resp
