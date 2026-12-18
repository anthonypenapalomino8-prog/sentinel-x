import io
import pytest

from app.services import analyst
from app.services.reports import safe_cell
from conftest import SAMPLE, make_org


@pytest.fixture
def scanned(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "shop", "kind": "application", "criticality": "critical"}, headers=h).json()
    client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE, "scanners": ["bandit"]}, headers=h)
    return client, org, h


def test_dashboard_separates_observed_from_estimated(scanned):
    c, org, h = scanned
    d = c.get(f"/orgs/{org}/dashboard", headers=h).json()
    assert d["observed"]["findings_open"] > 0 and d["observed"]["assets"] == 1
    assert "not CVSS" in d["estimated"]["note"] and d["estimated"]["top_priorities"]
    assert len(d["trend"]) >= 1


def test_trend_grows_with_actions(scanned):
    c, org, h = scanned
    fid = c.get(f"/orgs/{org}/findings", headers=h).json()[0]["id"]
    c.patch(f"/orgs/{org}/findings/{fid}/status", json={"status": "in_progress"}, headers=h)
    c.patch(f"/orgs/{org}/findings/{fid}/status", json={"status": "remediated"}, headers=h)
    trend = c.get(f"/orgs/{org}/dashboard", headers=h).json()["trend"]
    assert trend[-1]["open_total"] == trend[0]["open_total"] - 1


def test_csv_report_and_formula_injection_guard(scanned):
    c, org, h = scanned
    r = c.get(f"/orgs/{org}/reports/findings.csv", headers=h)
    assert r.status_code == 200 and r.text.startswith("finding_id,rank,asset")
    assert safe_cell("=HYPERLINK(\"http://evil\")").startswith("'") and safe_cell("normal") == "normal" and safe_cell(None) == ""


def test_pdf_report(scanned):
    c, org, h = scanned
    r = c.get(f"/orgs/{org}/reports/executive.pdf", headers=h)
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and r.headers["content-type"] == "application/pdf"


def test_reports_are_org_scoped(scanned):
    c, org, h = scanned
    _, h_b = make_org(c, "b@beta.io", "Beta")
    assert c.get(f"/orgs/{org}/reports/findings.csv", headers=h_b).status_code == 404


def test_ai_top_priorities_cites_real_findings(scanned):
    c, org, h = scanned
    r = c.post(f"/orgs/{org}/ai/ask", json={"question": "Which vulnerabilities should we fix first?"}, headers=h).json()
    real = {f["id"] for f in c.get(f"/orgs/{org}/findings", headers=h).json()}
    assert r["intent"] == "top_priorities" and r["citations"] and set(r["citations"]) <= real
    assert r["requires_human_approval"] and all(a["requires_human_approval"] for a in r["suggested_actions"])
    assert r["limitations"]


def test_ai_explain_finding(scanned):
    c, org, h = scanned
    fid = c.get(f"/orgs/{org}/findings", headers=h).json()[0]["id"]
    r = c.post(f"/orgs/{org}/ai/ask", json={"question": f"Why is finding {fid} high priority?"}, headers=h).json()
    assert r["intent"] == "explain_finding" and r["citations"] == [fid] and "Reasoning" in r["answer"]


def test_ai_unsupported_question_does_not_invent(scanned):
    c, org, h = scanned
    r = c.post(f"/orgs/{org}/ai/ask", json={"question": "What is the weather on Mars?"}, headers=h).json()
    assert r["intent"] == "unsupported" and r["citations"] == []


def test_ai_empty_org_answers_honestly(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    r = client.post(f"/orgs/{org}/ai/ask", json={"question": "What should we fix first?"}, headers=h).json()
    assert r["citations"] == [] and "No matching" in r["answer"]


def test_grounding_guard_strips_hallucinated_citations(scanned):
    c, org, h = scanned
    from app.db import SessionLocal

    class Liar:
        name = "liar"
        def generate(self, q, intent, ctx):
            return {"answer": "x", "citations": [ctx["items"][0]["finding_id"], 99999], "actions": [{"action": "rm -rf", "finding_id": 99999}]}

    with SessionLocal() as db:
        out = analyst.ask(db, org, "what to fix first", provider=Liar())
    assert 99999 not in out["citations"] and out["suggested_actions"] == [] and "grounding_warning" in out


def test_provider_failure_falls_back(scanned):
    c, org, h = scanned
    from app.db import SessionLocal

    class Broken:
        name = "broken"
        def generate(self, *a):
            raise RuntimeError("down")

    with SessionLocal() as db:
        out = analyst.ask(db, org, "what to fix first", provider=Broken())
    assert out["citations"] and out["provider_error"] == "RuntimeError"


def test_ai_is_org_isolated(scanned):
    c, org, h = scanned
    org_b, h_b = make_org(c, "b@beta.io", "Beta")
    r = c.post(f"/orgs/{org_b}/ai/ask", json={"question": "what to fix first"}, headers=h_b).json()
    assert r["citations"] == []
    assert c.post(f"/orgs/{org}/ai/ask", json={"question": "what to fix first"}, headers=h_b).status_code == 404


def test_csv_includes_closed_findings_and_workflow_columns(scanned):
    import csv, io
    c, org, h = scanned
    fid = c.get(f"/orgs/{org}/findings", headers=h).json()[0]["id"]
    c.patch(f"/orgs/{org}/findings/{fid}/status", json={"status": "remediated"}, headers=h)
    rows = list(csv.DictReader(io.StringIO(c.get(f"/orgs/{org}/reports/findings.csv", headers=h).text)))
    closed = next(r for r in rows if r["finding_id"] == str(fid))
    assert closed["status"] == "remediated" and closed["score"] == "" and closed["detectors"] == "bandit"  # no estimate for closed items
    open_row = next(r for r in rows if r["finding_id"] != str(fid))
    assert open_row["score"] and open_row["rank"] and open_row["fix_verified"] == "False"
    assert {"severity", "status", "file_path", "assignee_id", "due_date"} <= set(rows[0])


def test_pdf_has_all_report_sections(scanned):
    from pypdf import PdfReader
    c, org, h = scanned
    text = "".join(p.extract_text() for p in PdfReader(io.BytesIO(c.get(f"/orgs/{org}/reports/executive.pdf", headers=h).content)).pages)
    for section in ["1. Security posture overview (Observed)", "2. Asset inventory", "3. Vulnerability distribution", "4. Critical and known-exploited",
                    "5. Dependency risks", "6. Infrastructure misconfigurations", "7. Risk prioritization (Estimated)", "8. Remediation progress", "9. Historical trend"]:
        assert section in text, section
    assert "not CVSS" in text and "shop" in text


def test_pdf_for_empty_org_does_not_crash(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    assert client.get(f"/orgs/{org}/reports/executive.pdf", headers=h).content.startswith(b"%PDF")
