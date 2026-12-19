"""Reproducible demo: a FICTIONAL organization scanned with the REAL scanners against the intentionally vulnerable samples.

Usage:  SENTINEL_DATABASE_URL=sqlite:///./demo.db SENTINEL_SCAN_ROOT=$PWD/samples python scripts/seed_demo.py
All demo data is labelled "[DEMO]". Credentials below are for local demo use only.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from sqlalchemy import select  # noqa: E402

from app.db import Base, SessionLocal, engine  # noqa: E402
from app.models import Asset, AssetRelationship, Membership, Organization, Project, User  # noqa: E402
from app.security import hash_password  # noqa: E402
from app.services import intel as intel_svc  # noqa: E402
from app.services import posture, sbom as sbom_svc  # noqa: E402
from app.services.scanning import run_scan  # noqa: E402

DEMO_PASSWORD = "demo-password-123456"


def main() -> None:
    sys.path.insert(0, str(ROOT / "samples"))
    from prepare import ensure_demo_secret
    ensure_demo_secret()
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if db.scalar(select(Organization).where(Organization.name == "[DEMO] Northwind Corp")):
            print("Demo organization already exists; delete the database to re-seed.")
            return
        org = Organization(name="[DEMO] Northwind Corp")
        admin, analyst = (User(email=e, password_hash=hash_password(DEMO_PASSWORD)) for e in ("admin@northwind.demo", "analyst@northwind.demo"))
        db.add_all([org, admin, analyst])
        db.flush()
        db.add_all([Membership(user_id=admin.id, organization_id=org.id, role="admin"), Membership(user_id=analyst.id, organization_id=org.id, role="analyst")])
        mk = lambda **k: Asset(organization_id=org.id, **k)  # noqa: E731
        shop = mk(name="shop-api", kind="application", criticality="medium", owner="team-storefront", internet_exposed=True)
        pay = mk(name="payments-service", kind="infrastructure", criticality="critical", owner="team-payments", internet_exposed=True)
        tools = mk(name="internal-tools", kind="application", criticality="low", owner="it-ops", environment="staging")
        web = mk(name="storefront-web", kind="application", criticality="high", owner="team-storefront", internet_exposed=True)
        infra = mk(name="platform-infra", kind="repository", criticality="high", owner="platform-team")
        db.add_all([shop, pay, tools, web, infra])
        db.flush()
        store, plat = Project(organization_id=org.id, name="Storefront", description="Customer-facing shop"), Project(organization_id=org.id, name="Platform", description="Shared infrastructure and internal tools")
        db.add_all([store, plat])
        db.flush()
        for a, pr in ((shop, store), (web, store), (pay, plat), (infra, plat), (tools, plat)):
            a.project_id = pr.id
        db.add_all([AssetRelationship(organization_id=org.id, source_id=shop.id, target_id=pay.id, relation="supports"),
                    AssetRelationship(organization_id=org.id, source_id=web.id, target_id=pay.id, relation="supports"),
                    AssetRelationship(organization_id=org.id, source_id=infra.id, target_id=pay.id, relation="deployed_in")])
        db.commit()
        py = ROOT / "samples" / "vulnerable-python"
        for asset, names in ((shop, None), (tools, ["bandit", "gitleaks"])):
            for ex in run_scan(db, org.id, asset, str(py), names):
                print(f"  {asset.name:<16} {ex.scanner:<10} {ex.status:<8} {ex.duration_ms:>6} ms  {ex.error or ''}")
        for ex in run_scan(db, org.id, infra, str(ROOT / "samples" / "vulnerable-infra"), ["checkov", "trivy"]):
            print(f"  {infra.name:<16} {ex.scanner:<10} {ex.status:<8} {ex.duration_ms:>6} ms  {ex.error or ''}")
        for ex in run_scan(db, org.id, web, str(ROOT / "samples" / "vulnerable-node"), ["npm-audit", "semgrep"]):
            print(f"  {web.name:<16} {ex.scanner:<10} {ex.status:<8} {ex.duration_ms:>6} ms  {(ex.error or '')[:80]}")
        for asset, path in ((shop, py), (web, ROOT / "samples" / "vulnerable-node")):
            comps, unpinned = sbom_svc.collect_components(path)
            print(f"  SBOM inputs for {asset.name}: {len(comps)} components")
        posture.take_snapshot(db, org.id)
        try:
            from app.models import Finding
            cves = [c for (c,) in db.execute(select(Finding.cve_id).where(Finding.cve_id.is_not(None)).distinct())]
            rep = intel_svc.refresh_intel(db, cves, intel_svc.get_intel_client())
            print("  intel refresh:", rep["sources"], rep["errors"][:3])
        except Exception as e:  # offline demo is supported: scores simply carry no EPSS/KEV bonus
            print("  intel refresh skipped:", type(e).__name__)
    print(f"Done. Login: admin@northwind.demo / {DEMO_PASSWORD}")


if __name__ == "__main__":
    main()
