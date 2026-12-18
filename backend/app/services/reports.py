import csv
import io

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(v) -> str:
    """Neutralise CSV/Excel formula injection from scanner-controlled text."""
    s = "" if v is None else str(v)
    return "'" + s if s.startswith(_FORMULA) else s


def findings_csv(rows: list[dict]) -> str:
    cols = ["finding_id", "rank", "asset", "title", "scanner", "cve_id", "score", "risk_category", "evidence_class", "effective_criticality"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow([safe_cell(r.get(c)) for c in cols])
    return buf.getvalue()


def executive_pdf(org_name: str, dash: dict) -> bytes:
    st = getSampleStyleSheet()
    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, title=f"SENTINEL X report - {org_name}")
    o = dash["observed"]
    story = [Paragraph(f"SENTINEL X Executive Security Report", st["Title"]), Paragraph(f"Organization: {org_name}", st["Normal"]), Spacer(1, 12),
             Paragraph("Observed data", st["Heading2"]),
             Paragraph(f"Assets: {o['assets']} | Findings: {o['findings_total']} (open {o['findings_open']}) | Overdue: {o['overdue']} | "
                       f"KEV-listed CVEs: {o['kev_listed_cves']} | CVEs without intelligence: {o['cves_without_intel']}", st["Normal"]),
             Paragraph("Open findings by severity: " + (", ".join(f"{k}: {v}" for k, v in o["open_by_severity"].items()) or "none"), st["Normal"]),
             Spacer(1, 12), Paragraph("Estimated risk (SENTINEL X heuristic, not CVSS)", st["Heading2"])]
    data = [["#", "Score", "Category", "Asset", "Finding"]] + [[str(p["rank"]), str(p["score"]), p["risk_category"], p["asset"], Paragraph(p["title"][:90], st["BodyText"])] for p in dash["estimated"]["top_priorities"]]
    t = Table(data, repeatRows=1, colWidths=[24, 44, 60, 90, 280])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1220")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [t, Spacer(1, 12), Paragraph("Scores prioritize remediation order. Findings marked potential exposure are not confirmed exploitable.", st["Italic"])]
    doc.build(story)
    return out.getvalue()
