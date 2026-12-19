from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from ..config import settings
from ..deps import OrgContext, audit, org_access
from ..models import FindingAttachment, Project, Membership, User, AuthorizedScope, SurfaceAssessment, ScanJob, AiInvestigation, Asset, AssetRelationship, AuditEvent, CveIntel, Finding, FindingEvent, SbomDocument, ScannerExecution
from ..schemas import AssetProjectIn, ProjectIn, MemberIn, RoleIn, AssessIn, ScopeIn, AskIn, SbomIn, AssetIn, AssetOut, AssignIn, CommentIn, FindingOut, RelationshipIn, ScanIn, StatusChangeIn
from ..scanners.base import ScopeError
from ..scanners.base import validate_scan_path
from ..services import analyst as analyst_svc
from ..services import intel as intel_svc
from ..services import jobs as jobs_svc
from ..services import surface as surface_svc
from ..services.scanning import ingest_result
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
    if body.project_id is not None:
        _project(ctx, body.project_id)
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
def list_findings(response: Response, severity: str | None = None, status: str | None = None, category: str | None = None, asset_id: int | None = None,
                  q: str | None = Query(default=None, max_length=100), limit: int = Query(default=200, ge=1, le=1000), offset: int = Query(default=0, ge=0),
                  ctx: OrgContext = Depends(org_access("viewer"))):
    """Filterable, paginated. The total number of matches is returned in the X-Total-Count header."""
    cond = [Finding.organization_id == ctx.org_id]
    if severity:
        cond.append(Finding.severity == severity)
    if status:
        cond.append(Finding.status == status)
    if category:
        cond.append(Finding.category.in_(category.split(",")))
    if asset_id:
        cond.append(Finding.asset_id == asset_id)
    if q:
        like = f"%{q.replace('%', '').replace('_', '')}%"
        cond.append(Finding.title.ilike(like) | Finding.file_path.ilike(like) | Finding.package.ilike(like))
    response.headers["X-Total-Count"] = str(ctx.db.scalar(select(func.count()).select_from(Finding).where(*cond)))
    response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"
    return ctx.db.scalars(select(Finding).where(*cond).order_by(Finding.id).limit(limit).offset(offset)).all()


@router.get("/risk/priorities")
def priorities(limit: int = Query(default=200, ge=1, le=1000), ctx: OrgContext = Depends(org_access("viewer"))):
    return build_priority_queue(ctx.db, ctx.org_id)[:limit]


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
    if not intel_svc.has_intel(i):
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
    rows = ctx.db.scalars(select(Finding).where(Finding.organization_id == ctx.org_id, Finding.category == "sca")).all()
    intel = {i.cve_id: i for i in ctx.db.scalars(select(CveIntel).where(CveIntel.cve_id.in_({f.cve_id for f in rows if f.cve_id})))}
    grouped: dict[str, dict] = {}
    for f in rows:
        key = f.cve_id or f.rule_id  # npm advisories have GHSA ids and no CVE
        g = grouped.setdefault(key, {"cve_id": key, "finding_ids": [], "packages": set(), "fixed_versions": set()})
        g["finding_ids"].append(f.id)
        g["packages"].add(f"{f.package} {f.package_version}")
        if f.fixed_version:
            g["fixed_versions"].add(f.fixed_version)
    out = []
    for cid, g in sorted(grouped.items()):
        if q and q.lower() not in cid.lower() and not any(q.lower() in p.lower() for p in g["packages"]):
            continue
        out.append({**g, "packages": sorted(g["packages"]), "fixed_versions": sorted(g["fixed_versions"]),
                    "intel": _intel_view(intel.get(cid)), "intel_status": "available" if intel_svc.has_intel(intel.get(cid)) else "not_fetched"})
    return out


@router.get("/vulnerabilities/{cve_id}")
def vulnerability_detail(cve_id: str, ctx: OrgContext = Depends(org_access("viewer"))):
    cve_id = cve_id.upper()
    fs = ctx.db.scalars(select(Finding).where(Finding.organization_id == ctx.org_id, Finding.category == "sca", (Finding.cve_id == cve_id) | (func.upper(Finding.rule_id) == cve_id))).all()
    if not fs:
        raise HTTPException(404, "Vulnerability not present in this organization's findings")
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
    scored = {q["finding_id"]: q for q in build_priority_queue(ctx.db, ctx.org_id)}
    names = {a.id: a.name for a in ctx.db.scalars(select(Asset).where(Asset.organization_id == ctx.org_id))}
    rows = []
    for f in ctx.db.scalars(select(Finding).where(Finding.organization_id == ctx.org_id).order_by(Finding.id)):
        q = scored.get(f.id, {})
        rows.append({"finding_id": f.id, "rank": q.get("rank"), "asset": names.get(f.asset_id), "title": f.title, "scanner": f.scanner, "detectors": "+".join(f.evidence.get("detectors", [f.scanner])),
                     "severity": f.severity, "status": f.status, "category": f.category, "cve_id": f.cve_id, "package": f.package, "package_version": f.package_version,
                     "fixed_version": f.fixed_version, "file_path": f.file_path, "line": f.line, "score": q.get("score"), "risk_category": q.get("risk_category"),
                     "evidence_class": q.get("evidence_class"), "effective_criticality": q.get("effective_criticality"), "assignee_id": f.assignee_id,
                     "due_date": f.due_date.date().isoformat() if f.due_date else None, "fix_verified": bool(f.verified_at)})
    return Response(reports_svc.findings_csv(rows), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=sentinelx-findings.csv"})


@router.get("/reports/executive.pdf")
def report_pdf(ctx: OrgContext = Depends(org_access("viewer"))):
    from ..models import Organization
    org = ctx.db.get(Organization, ctx.org_id)
    audit(ctx.db, ctx.org_id, ctx.user.id, "report.pdf")
    pdf = reports_svc.executive_pdf(org.name, posture_svc.executive_data(ctx.db, ctx.org_id))
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=sentinelx-executive.pdf"})


@router.post("/ai/ask")
def ai_ask(body: AskIn, ctx: OrgContext = Depends(org_access("analyst"))):
    resp = analyst_svc.ask(ctx.db, ctx.org_id, body.question)
    ctx.db.add(AiInvestigation(organization_id=ctx.org_id, user_id=ctx.user.id, question=body.question, intent=resp["intent"], provider=resp["provider"], response=resp))
    ctx.db.commit()
    audit(ctx.db, ctx.org_id, ctx.user.id, "ai.ask", None, intent=resp["intent"], provider=resp["provider"])
    return resp


@router.post("/assets/{asset_id}/scan-jobs", status_code=202)
def queue_scan(asset_id: int, body: ScanIn, ctx: OrgContext = Depends(org_access("analyst"))):
    """Validates scope synchronously (fast feedback + audit), then runs the scan in the background."""
    asset = _asset(ctx, asset_id)
    if asset.kind not in ("repository", "application"):
        raise HTTPException(422, "Source scans require a repository or application asset")
    try:
        validate_scan_path(body.path)
    except ScopeError as e:
        audit(ctx.db, ctx.org_id, ctx.user.id, "scan.denied_scope", asset.name, path=body.path[:200])
        raise HTTPException(403, str(e))
    from ..scanners.registry import ADAPTERS
    unknown = [n for n in (body.scanners or []) if n not in ADAPTERS]
    if unknown:
        raise HTTPException(422, f"Unknown scanner(s): {', '.join(unknown)}")
    try:
        job = jobs_svc.submit(ctx.db, ctx.org_id, asset.id, ctx.user.id, body.path, body.scanners)
    except jobs_svc.QueueFull as e:
        raise HTTPException(429, str(e))
    except jobs_svc.QueueUnavailable as e:
        raise HTTPException(503, str(e))
    return {"job_id": job.id, "status": job.status}


def _job_view(j: ScanJob) -> dict:
    return {"id": j.id, "asset_id": j.asset_id, "status": j.status, "scanners": j.scanners, "result": j.result, "error": j.error,
            "created_at": j.created_at, "started_at": j.started_at, "finished_at": j.finished_at}


@router.get("/scan-jobs")
def list_jobs(ctx: OrgContext = Depends(org_access("viewer"))):
    rows = ctx.db.scalars(select(ScanJob).where(ScanJob.organization_id == ctx.org_id).order_by(ScanJob.id.desc()).limit(50)).all()
    return [_job_view(j) for j in rows]


@router.get("/scan-jobs/{job_id}")
def get_job(job_id: int, ctx: OrgContext = Depends(org_access("viewer"))):
    j = ctx.db.get(ScanJob, job_id)
    if not j or j.organization_id != ctx.org_id:
        raise HTTPException(404, "Job not found")
    return _job_view(j)


def _scope(ctx: OrgContext, scope_id: int) -> AuthorizedScope:
    sc = ctx.db.get(AuthorizedScope, scope_id)
    if not sc or sc.organization_id != ctx.org_id:
        raise HTTPException(404, "Scope not found")
    return sc


def _scope_view(sc: AuthorizedScope) -> dict:
    return {"id": sc.id, "domain": sc.domain, "asset_id": sc.asset_id, "active": sc.active, "allow_private": sc.allow_private,
            "authorized_by": sc.authorized_by, "statement": sc.statement, "created_at": sc.created_at}


@router.post("/scopes", status_code=201)
def register_scope(body: ScopeIn, ctx: OrgContext = Depends(org_access("admin"))):
    """Registers an explicit authorization to assess a domain. Only admins can attest authorization."""
    try:
        domain = surface_svc.validate_domain(body.domain)
    except ValueError as e:
        raise HTTPException(422, str(e))
    if ctx.db.scalar(select(AuthorizedScope).where(AuthorizedScope.organization_id == ctx.org_id, AuthorizedScope.domain == domain)):
        raise HTTPException(409, "Scope already registered")
    asset = ctx.db.scalar(select(Asset).where(Asset.organization_id == ctx.org_id, Asset.name == domain))
    if not asset:
        asset = Asset(organization_id=ctx.org_id, name=domain, kind="domain", criticality="medium", internet_exposed=False)
        ctx.db.add(asset)
        ctx.db.flush()
    sc = AuthorizedScope(organization_id=ctx.org_id, asset_id=asset.id, domain=domain, statement=body.statement, authorized_by=ctx.user.id, allow_private=body.allow_private)
    ctx.db.add(sc)
    ctx.db.commit()
    audit(ctx.db, ctx.org_id, ctx.user.id, "scope.register", domain, allow_private=body.allow_private)
    return _scope_view(sc)


@router.get("/scopes")
def list_scopes(ctx: OrgContext = Depends(org_access("viewer"))):
    return [_scope_view(s) for s in ctx.db.scalars(select(AuthorizedScope).where(AuthorizedScope.organization_id == ctx.org_id).order_by(AuthorizedScope.id))]


@router.post("/scopes/{scope_id}/deactivate")
def deactivate_scope(scope_id: int, ctx: OrgContext = Depends(org_access("admin"))):
    sc = _scope(ctx, scope_id)
    sc.active = False
    ctx.db.commit()
    audit(ctx.db, ctx.org_id, ctx.user.id, "scope.deactivate", sc.domain)
    return _scope_view(sc)


@router.post("/scopes/{scope_id}/assess")
def assess_scope(scope_id: int, body: AssessIn, ctx: OrgContext = Depends(org_access("analyst"))):
    from datetime import datetime, timezone
    import time
    sc = _scope(ctx, scope_id)
    if not sc.active:
        raise HTTPException(403, "Scope is deactivated")
    last = ctx.db.scalar(select(SurfaceAssessment).where(SurfaceAssessment.scope_id == sc.id).order_by(SurfaceAssessment.id.desc()))
    if last:
        age = (datetime.now(timezone.utc) - last.created_at.replace(tzinfo=timezone.utc)).total_seconds()
        if age < settings.surface_min_interval_seconds:
            raise HTTPException(429, f"Rate limited: wait {int(settings.surface_min_interval_seconds - age) + 1}s before reassessing this domain")
    started = time.monotonic()
    try:
        res = surface_svc.assess(sc.domain, sc.allow_private, body.ports)
    except surface_svc.ScopeViolation as e:
        audit(ctx.db, ctx.org_id, ctx.user.id, "surface.denied", sc.domain, reason=str(e)[:200])
        raise HTTPException(403, str(e))
    except ValueError as e:
        raise HTTPException(422, str(e))
    asset = ctx.db.get(Asset, sc.asset_id)
    if any(surface_svc.is_public(a) for a in res["addresses"]) and any(p["class"] == "web" for p in res["open_ports"]):
        asset.internet_exposed = True
    ex = ingest_result(ctx.db, ctx.org_id, asset, surface_svc.SCANNER, surface_svc.to_scan_result(surface_svc.derive_findings(res), int((time.monotonic() - started) * 1000)))
    diff = surface_svc.exposure_diff(last.results if last else None, res)
    rec = SurfaceAssessment(organization_id=ctx.org_id, scope_id=sc.id, results=res, changes=diff)
    ctx.db.add(rec)
    ctx.db.commit()
    posture_svc.take_snapshot(ctx.db, ctx.org_id)
    audit(ctx.db, ctx.org_id, ctx.user.id, "surface.assess", sc.domain, open_ports=[p["port"] for p in res["open_ports"]])
    return {"assessment_id": rec.id, "results": res, "changes": diff, "findings": ex.summary}


@router.get("/scopes/{scope_id}/history")
def scope_history(scope_id: int, ctx: OrgContext = Depends(org_access("viewer"))):
    sc = _scope(ctx, scope_id)
    rows = ctx.db.scalars(select(SurfaceAssessment).where(SurfaceAssessment.scope_id == sc.id).order_by(SurfaceAssessment.id.desc()).limit(50)).all()
    return [{"id": r.id, "at": r.created_at, "open_ports": [p["port"] for p in r.results["open_ports"]], "changes": r.changes, "results": r.results} for r in rows]


@router.get("/graph")
def risk_graph(ctx: OrgContext = Depends(org_access("viewer"))):
    """Assets as nodes, relationships as edges, each node annotated with its open-finding load and effective (propagated) criticality."""
    from ..risk.scoring import propagate_criticality
    assets = ctx.db.scalars(select(Asset).where(Asset.organization_id == ctx.org_id)).all()
    rels = ctx.db.scalars(select(AssetRelationship).where(AssetRelationship.organization_id == ctx.org_id)).all()
    queue = build_priority_queue(ctx.db, ctx.org_id)
    by_asset: dict[str, list] = {}
    for q in queue:
        by_asset.setdefault(q["asset"], []).append(q)
    crit = {a.id: a.criticality for a in assets}
    edges = [(r.source_id, r.target_id) for r in rels]
    nodes = []
    for a in assets:
        eff, path = propagate_criticality(a.id, crit, edges)
        items = by_asset.get(a.name, [])
        nodes.append({"id": a.id, "name": a.name, "kind": a.kind, "criticality": a.criticality, "effective_criticality": eff, "internet_exposed": a.internet_exposed,
                      "open_findings": len(items), "top_score": items[0]["score"] if items else None, "top_category": items[0]["risk_category"] if items else None,
                      "inherits_from": [n for n in path[1:]]})
    return {"nodes": nodes, "edges": [{"source": r.source_id, "target": r.target_id, "relation": r.relation} for r in rels]}


@router.get("/integrations")
def integrations(ctx: OrgContext = Depends(org_access("viewer"))):
    import shutil
    from ..scanners.registry import ADAPTERS
    from ..scanners.base import scanner_env
    path = scanner_env()["PATH"]
    last = {e.scanner: e for e in ctx.db.scalars(select(ScannerExecution).where(ScannerExecution.organization_id == ctx.org_id).order_by(ScannerExecution.id))}
    out = []
    for name, ad in ADAPTERS.items():
        ex = last.get(name)
        out.append({"scanner": name, "category": ad.category, "installed": shutil.which(name, path=path) is not None,
                    "last_status": ex.status if ex else None, "last_version": ex.scanner_version if ex else None, "last_error": ex.error if ex else None,
                    "last_duration_ms": ex.duration_ms if ex else None})
    from ..models import CveIntel
    return {"scanners": out, "intel": {"cve_records": ctx.db.scalar(select(func.count()).select_from(CveIntel)), "sources": ["NVD", "FIRST EPSS", "CISA KEV"]},
            "ai": {"provider": settings.ai_provider if settings.ai_api_key or settings.ai_provider == "demo" else "demo"}}


@router.get("/members")
def members(ctx: OrgContext = Depends(org_access("admin"))):
    rows = ctx.db.execute(select(Membership.user_id, Membership.role, User.email).join(User, User.id == Membership.user_id).where(Membership.organization_id == ctx.org_id)).all()
    return [{"user_id": u, "email": e, "role": r} for u, r, e in rows]


@router.post("/members", status_code=201)
def add_member(body: MemberIn, ctx: OrgContext = Depends(org_access("admin"))):
    """Adds an EXISTING user (they must register first). No invitation emails are sent."""
    user = ctx.db.scalar(select(User).where(User.email == body.email.strip().lower()))
    if not user:
        raise HTTPException(404, "No registered user with that email; ask them to register first")
    if ctx.db.scalar(select(Membership).where(Membership.user_id == user.id, Membership.organization_id == ctx.org_id)):
        raise HTTPException(409, "Already a member")
    ctx.db.add(Membership(user_id=user.id, organization_id=ctx.org_id, role=body.role))
    ctx.db.commit()
    audit(ctx.db, ctx.org_id, ctx.user.id, "member.add", user.email, role=body.role)
    return {"user_id": user.id, "role": body.role}


@router.patch("/members/{user_id}")
def change_role(user_id: int, body: RoleIn, ctx: OrgContext = Depends(org_access("admin"))):
    m = ctx.db.scalar(select(Membership).where(Membership.user_id == user_id, Membership.organization_id == ctx.org_id))
    if not m:
        raise HTTPException(404, "Member not found")
    if m.role == "admin" and body.role != "admin":
        admins = ctx.db.scalar(select(func.count()).select_from(Membership).where(Membership.organization_id == ctx.org_id, Membership.role == "admin"))
        if admins <= 1:
            raise HTTPException(422, "An organization must keep at least one admin")
    old, m.role = m.role, body.role
    ctx.db.commit()
    audit(ctx.db, ctx.org_id, ctx.user.id, "member.role", f"user:{user_id}", old=old, new=body.role)
    return {"user_id": user_id, "role": body.role}


@router.get("/ops")
def operations(ctx: OrgContext = Depends(org_access("viewer"))):
    """Operational telemetry: scanner reliability and duration, job states and recent failures for this organization."""
    execs = ctx.db.scalars(select(ScannerExecution).where(ScannerExecution.organization_id == ctx.org_id)).all()
    per: dict[str, dict] = {}
    for e in execs:
        d = per.setdefault(e.scanner, {"scanner": e.scanner, "runs": 0, "success": 0, "failed": 0, "skipped": 0, "timeout": 0, "total_ms": 0})
        d["runs"] += 1
        d[e.status if e.status in ("success", "failed", "skipped", "timeout") else "failed"] += 1
        d["total_ms"] += e.duration_ms or 0
    scanners = [{**{k: v for k, v in d.items() if k != "total_ms"}, "avg_ms": d["total_ms"] // max(d["runs"] - d["skipped"], 1),
                 "failure_rate": round((d["failed"] + d["timeout"]) / max(d["runs"] - d["skipped"], 1), 3)} for d in per.values()]
    jobs: dict[str, int] = {}
    for j in ctx.db.scalars(select(ScanJob).where(ScanJob.organization_id == ctx.org_id)):
        jobs[j.status] = jobs.get(j.status, 0) + 1
    failures = [{"scanner": e.scanner, "at": e.started_at, "error": (e.error or "")[:200]} for e in sorted(execs, key=lambda x: x.id, reverse=True) if e.status in ("failed", "timeout")][:10]
    return {"scanners": sorted(scanners, key=lambda x: x["scanner"]), "jobs": jobs, "recent_failures": failures}


# ---------------------------------------------------------------- projects
def _project(ctx: OrgContext, project_id: int) -> Project:
    p = ctx.db.get(Project, project_id)
    if not p or p.organization_id != ctx.org_id:
        raise HTTPException(404, "Project not found")
    return p


@router.post("/projects", status_code=201)
def create_project(body: ProjectIn, ctx: OrgContext = Depends(org_access("analyst"))):
    p = Project(organization_id=ctx.org_id, name=body.name.strip(), description=body.description)
    ctx.db.add(p)
    try:
        ctx.db.commit()
    except IntegrityError:
        ctx.db.rollback()
        raise HTTPException(409, "A project with this name already exists")
    audit(ctx.db, ctx.org_id, ctx.user.id, "project.create", p.name)
    return {"id": p.id, "name": p.name, "description": p.description}


@router.get("/projects")
def list_projects(ctx: OrgContext = Depends(org_access("viewer"))):
    """Projects with their asset count, open findings and highest estimated score; unassigned assets are reported separately."""
    queue = build_priority_queue(ctx.db, ctx.org_id)
    assets = ctx.db.scalars(select(Asset).where(Asset.organization_id == ctx.org_id)).all()
    by_name = {a.name: a for a in assets}

    def summarize(items: list[Asset]) -> dict:
        names = {a.name for a in items}
        mine = [q for q in queue if q["asset"] in names]
        return {"assets": [{"id": a.id, "name": a.name, "kind": a.kind, "criticality": a.criticality} for a in items], "open_findings": len(mine),
                "top_score": mine[0]["score"] if mine else None, "top_category": mine[0]["risk_category"] if mine else None}
    out = [{"id": p.id, "name": p.name, "description": p.description, **summarize([a for a in assets if a.project_id == p.id])}
           for p in ctx.db.scalars(select(Project).where(Project.organization_id == ctx.org_id).order_by(Project.name))]
    return {"projects": out, "unassigned": summarize([a for a in assets if a.project_id is None])}


@router.patch("/assets/{asset_id}/project")
def assign_project(asset_id: int, body: AssetProjectIn, ctx: OrgContext = Depends(org_access("analyst"))):
    asset = _asset(ctx, asset_id)
    if body.project_id is not None:
        _project(ctx, body.project_id)
    asset.project_id = body.project_id
    ctx.db.commit()
    audit(ctx.db, ctx.org_id, ctx.user.id, "asset.project", asset.name, project_id=body.project_id)
    return {"asset_id": asset.id, "project_id": asset.project_id}


# ------------------------------------------------------------- attachments
import hashlib  # noqa: E402
import re as _re  # noqa: E402

_SIGNATURES = [(b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"%PDF-", "application/pdf")]


def detect_content_type(data: bytes) -> str | None:
    """Allowlist: PNG, JPEG, PDF and plain UTF-8 text. Anything else (HTML, SVG, executables, archives) is refused."""
    for sig, ctype in _SIGNATURES:
        if data.startswith(sig):
            return ctype
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return "text/plain" if "\x00" not in text and not text.lstrip().lower().startswith(("<!doctype", "<html", "<svg", "<script", "<?xml")) else None


def safe_filename(name: str | None) -> str:
    base = (name or "evidence").replace("\\", "/").rsplit("/", 1)[-1]
    return _re.sub(r"[^A-Za-z0-9._ -]", "_", base).strip(". ")[:100] or "evidence"


@router.post("/findings/{finding_id}/attachments", status_code=201)
async def upload_attachment(finding_id: int, file: UploadFile = File(...), ctx: OrgContext = Depends(org_access("analyst"))):
    f = _finding(ctx, finding_id)
    data = await file.read(settings.max_attachment_bytes + 1)
    if len(data) > settings.max_attachment_bytes:
        raise HTTPException(413, f"File exceeds the {settings.max_attachment_bytes // 1024 // 1024} MB limit")
    if not data:
        raise HTTPException(422, "Empty file")
    ctype = detect_content_type(data)
    if not ctype:
        raise HTTPException(415, "Unsupported file type. Allowed: PNG, JPEG, PDF and plain text")
    existing = ctx.db.scalar(select(func.count()).select_from(FindingAttachment).where(FindingAttachment.finding_id == f.id))
    if existing >= settings.max_attachments_per_finding:
        raise HTTPException(422, "Attachment limit reached for this finding")
    att = FindingAttachment(organization_id=ctx.org_id, finding_id=f.id, user_id=ctx.user.id, filename=safe_filename(file.filename), content_type=ctype,
                            size=len(data), sha256=hashlib.sha256(data).hexdigest(), data=data)
    ctx.db.add(att)
    ctx.db.add(FindingEvent(organization_id=ctx.org_id, finding_id=f.id, user_id=ctx.user.id, kind="attachment", comment=f"Attached {att.filename} ({ctype}, sha256 {att.sha256[:12]})"))
    ctx.db.commit()
    audit(ctx.db, ctx.org_id, ctx.user.id, "attachment.upload", f"finding:{f.id}", filename=att.filename, size=att.size)
    return {"id": att.id, "filename": att.filename, "content_type": ctype, "size": att.size, "sha256": att.sha256}


@router.get("/findings/{finding_id}/attachments")
def list_attachments(finding_id: int, ctx: OrgContext = Depends(org_access("viewer"))):
    f = _finding(ctx, finding_id)
    rows = ctx.db.scalars(select(FindingAttachment).where(FindingAttachment.finding_id == f.id).order_by(FindingAttachment.id)).all()
    return [{"id": a.id, "filename": a.filename, "content_type": a.content_type, "size": a.size, "sha256": a.sha256, "user_id": a.user_id, "created_at": a.created_at} for a in rows]


@router.get("/findings/{finding_id}/attachments/{attachment_id}")
def download_attachment(finding_id: int, attachment_id: int, ctx: OrgContext = Depends(org_access("viewer"))):
    f = _finding(ctx, finding_id)
    a = ctx.db.get(FindingAttachment, attachment_id)
    if not a or a.finding_id != f.id or a.organization_id != ctx.org_id:
        raise HTTPException(404, "Attachment not found")
    return Response(a.data, media_type=a.content_type, headers={"Content-Disposition": f'attachment; filename="{a.filename}"', "X-Content-Type-Options": "nosniff",
                                                               "Content-Security-Policy": "default-src 'none'; sandbox"})
