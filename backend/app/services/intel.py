"""Vulnerability intelligence: pure parsers + resilient refresh. Values are stored only when a source returned them."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

import httpx
from sqlalchemy.orm import Session

from ..config import settings
from ..models import CveIntel

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def parse_nvd(payload: dict) -> dict | None:
    """Returns {cvss, description} from an NVD 2.0 response, or None if the CVE is absent. Prefers the newest CVSS version."""
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return None
    cve = vulns[0].get("cve", {})
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    score = None
    for key in _CVSS_KEYS:
        metrics = cve.get("metrics", {}).get(key) or []
        if metrics:
            primary = next((m for m in metrics if m.get("type") == "Primary"), metrics[0])
            score = primary.get("cvssData", {}).get("baseScore")
            if score is not None:
                break
    return {"cvss": float(score) if score is not None else None, "description": desc}


def parse_epss(payload: dict) -> dict[str, float]:
    out = {}
    for row in payload.get("data", []):
        try:
            out[row["cve"].upper()] = float(row["epss"])
        except (KeyError, ValueError, TypeError):
            continue
    return out


def parse_kev(payload: dict) -> set[str]:
    return {v["cveID"].upper() for v in payload.get("vulnerabilities", []) if "cveID" in v}


class IntelClient:
    def __init__(self, transport: httpx.BaseTransport | None = None, sleep=time.sleep):
        self.http = httpx.Client(timeout=settings.intel_timeout_seconds, transport=transport, follow_redirects=True)
        self.sleep = sleep

    def nvd(self, cve_id: str) -> dict | None:
        headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
        r = self.http.get(settings.nvd_url, params={"cveId": cve_id}, headers=headers)
        r.raise_for_status()
        return parse_nvd(r.json())

    def epss(self, cve_ids: list[str]) -> dict[str, float]:
        r = self.http.get(settings.epss_url, params={"cve": ",".join(cve_ids)})
        r.raise_for_status()
        return parse_epss(r.json())

    def kev(self) -> set[str]:
        r = self.http.get(settings.kev_url)
        r.raise_for_status()
        return parse_kev(r.json())


def has_intel(row: CveIntel | None) -> bool:
    return bool(row) and any(v is not None for v in (row.cvss_score, row.epss_score, row.in_kev, row.description))


def get_intel_client() -> IntelClient:  # indirection so tests can inject a mock transport
    return IntelClient()


def refresh_intel(db: Session, cve_ids: list[str], client: IntelClient) -> dict:
    """Each source fails independently; a failure never erases previously stored data and is reported, not hidden."""
    ids = sorted({c.upper() for c in cve_ids if CVE_RE.match(c.upper())})
    report: dict = {"requested": len(ids), "sources": {"nvd": "ok", "epss": "ok", "kev": "ok"}, "errors": []}
    if not ids:
        return report
    now = datetime.now(timezone.utc)
    rows = {i: db.get(CveIntel, i) or CveIntel(cve_id=i, field_timestamps={}) for i in ids}

    def stamp(row: CveIntel, field: str, source: str) -> None:
        row.field_timestamps = {**(row.field_timestamps or {}), field: {"source": source, "at": now.isoformat()}}

    try:
        kev = client.kev()
        for i, row in rows.items():
            row.in_kev, row.kev_source = (i in kev), "CISA-KEV"
            stamp(row, "in_kev", "CISA-KEV")
    except Exception as e:
        report["sources"]["kev"] = "failed"
        report["errors"].append(f"kev: {type(e).__name__}")
    try:
        scores = client.epss(ids)
        for i, row in rows.items():
            if i in scores:
                row.epss_score, row.epss_source = scores[i], "FIRST-EPSS"
                stamp(row, "epss_score", "FIRST-EPSS")
    except Exception as e:
        report["sources"]["epss"] = "failed"
        report["errors"].append(f"epss: {type(e).__name__}")
    for n, i in enumerate(ids):
        try:
            if n and not settings.nvd_api_key:
                client.sleep(settings.nvd_delay_seconds)
            data = client.nvd(i)
            if data:
                if data["cvss"] is not None:
                    rows[i].cvss_score, rows[i].cvss_source = data["cvss"], "NVD"
                    stamp(rows[i], "cvss_score", "NVD")
                if data["description"]:
                    rows[i].description = data["description"]
                    stamp(rows[i], "description", "NVD")
        except Exception as e:
            report["sources"]["nvd"] = "partial"
            report["errors"].append(f"nvd {i}: {type(e).__name__}")
    for row in rows.values():
        if not has_intel(row):  # a failed refresh must not leave an empty record that looks like "intelligence available"
            continue
        row.fetched_at = now
        db.add(row)
    db.commit()
    return report
