from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset, Finding, ScannerExecution
from ..scanners.base import validate_scan_path
from ..scanners.registry import ADAPTERS


def run_scan(db: Session, org_id: int, asset: Asset, path: str, scanner_names: list[str] | None) -> list[ScannerExecution]:
    target = validate_scan_path(path)
    names = scanner_names or list(ADAPTERS)
    unknown = [n for n in names if n not in ADAPTERS]
    if unknown:
        raise ValueError(f"Unknown scanner(s): {', '.join(unknown)}")
    executions: list[ScannerExecution] = []
    for name in names:
        res = ADAPTERS[name].run(target)
        ex = ScannerExecution(organization_id=org_id, asset_id=asset.id, scanner=name, scanner_version=res.version,
                              status=res.status, duration_ms=res.duration_ms, error=res.error)
        db.add(ex)
        db.flush()
        now = datetime.now(timezone.utc)
        for nf in res.findings:
            existing = db.scalar(select(Finding).where(Finding.organization_id == org_id, Finding.asset_id == asset.id,
                                                      Finding.fingerprint == nf.fingerprint))
            if existing:  # deduplication: refresh last_seen, reopen if previously remediated
                existing.last_seen = now
                existing.execution_id = ex.id
                if existing.status == "remediated":
                    existing.status = "reopened"
            else:
                db.add(Finding(organization_id=org_id, asset_id=asset.id, execution_id=ex.id, fingerprint=nf.fingerprint,
                               scanner=nf.scanner, category=nf.category, rule_id=nf.rule_id, title=nf.title[:500],
                               severity=nf.severity, confidence=nf.confidence, file_path=nf.file_path, line=nf.line,
                               package=nf.package, package_version=nf.package_version, cve_id=nf.cve_id,
                               fixed_version=nf.fixed_version, remediation=nf.remediation, evidence=nf.evidence))
        executions.append(ex)
    db.commit()
    return executions
