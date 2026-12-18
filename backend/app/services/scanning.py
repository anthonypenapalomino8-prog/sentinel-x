from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset, Finding, FindingEvent, ScannerExecution
from ..scanners.base import ScanResult, validate_scan_path
from ..scanners.registry import ADAPTERS


def ingest_result(db: Session, org_id: int, asset: Asset, name: str, res: ScanResult) -> ScannerExecution:
    """Persists one scanner result: execution metadata, deduplicated findings, reopen/verify logic and before/after summary."""
    ex = ScannerExecution(organization_id=org_id, asset_id=asset.id, scanner=name, scanner_version=res.version,
                          status=res.status, duration_ms=res.duration_ms, error=res.error)
    db.add(ex)
    db.flush()
    now = datetime.now(timezone.utc)
    summary = {"new": 0, "still_present": 0, "reopened": 0, "fix_verified": 0}
    seen_fps: set[str] = set()
    for nf in res.findings:
        if nf.fingerprint in seen_fps:  # scanners can report the same issue twice in one run
            continue
        seen_fps.add(nf.fingerprint)
        existing = db.scalar(select(Finding).where(Finding.organization_id == org_id, Finding.asset_id == asset.id,
                                                  Finding.fingerprint == nf.fingerprint))
        if existing:
            existing.last_seen = now
            if existing.scanner != name:  # cross-scanner deduplication: remember every tool that detected it
                also = sorted(set(existing.evidence.get("also_detected_by", [])) | {name})
                existing.evidence = {**existing.evidence, "also_detected_by": also}
            else:
                existing.execution_id = ex.id
            if existing.status == "remediated":
                existing.status = "reopened"
                existing.verified_at = None
                db.add(FindingEvent(organization_id=org_id, finding_id=existing.id, kind="rescan", from_status="remediated",
                                    to_status="reopened", comment=f"Rescan by {name} still detects this finding"))
                summary["reopened"] += 1
            else:
                summary["still_present"] += 1
        else:
            summary["new"] += 1
            db.add(Finding(organization_id=org_id, asset_id=asset.id, execution_id=ex.id, fingerprint=nf.fingerprint,
                           scanner=nf.scanner, category=nf.category, rule_id=nf.rule_id, title=nf.title[:500],
                           severity=nf.severity, confidence=nf.confidence, file_path=nf.file_path, line=nf.line,
                           package=nf.package, package_version=nf.package_version, cve_id=nf.cve_id,
                           fixed_version=nf.fixed_version, remediation=nf.remediation, evidence=nf.evidence))
    if res.status == "success":  # a failed/timed-out scan can never verify a fix
        claimed = db.scalars(select(Finding).where(Finding.organization_id == org_id, Finding.asset_id == asset.id,
                                                   Finding.scanner == name, Finding.status == "remediated",
                                                   Finding.verified_at.is_(None))).all()
        for f in claimed:
            if f.fingerprint not in seen_fps:
                f.verified_at = now
                summary["fix_verified"] += 1
                db.add(FindingEvent(organization_id=org_id, finding_id=f.id, kind="rescan", from_status="remediated",
                                    to_status="remediated", comment=f"Fix verified: {name} no longer detects this finding"))
    ex.summary = summary
    return ex


def run_scan(db: Session, org_id: int, asset: Asset, path: str, scanner_names: list[str] | None) -> list[ScannerExecution]:
    target = validate_scan_path(path)
    names = scanner_names or list(ADAPTERS)
    unknown = [n for n in names if n not in ADAPTERS]
    if unknown:
        raise ValueError(f"Unknown scanner(s): {', '.join(unknown)}")
    executions = [ingest_result(db, org_id, asset, name, ADAPTERS[name].run(target)) for name in names]
    db.commit()
    return executions
