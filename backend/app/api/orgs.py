from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ..deps import OrgContext, audit, org_access
from ..models import Asset, AssetRelationship, AuditEvent, Finding, ScannerExecution
from ..schemas import AssetIn, AssetOut, FindingOut, RelationshipIn, ScanIn
from ..scanners.base import ScopeError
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
    audit(ctx.db, ctx.org_id, ctx.user.id, "scan.run", asset.name, scanners=[e.scanner for e in execs])
    return [{"scanner": e.scanner, "version": e.scanner_version, "status": e.status, "duration_ms": e.duration_ms, "error": e.error} for e in execs]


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
