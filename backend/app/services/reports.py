import csv
import io
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(v) -> str:
    """Neutralise CSV/Excel formula injection from scanner-controlled text."""
    s = "" if v is None else str(v)
    return "'" + s if s.startswith(_FORMULA) else s


CSV_COLUMNS = ["finding_id", "rank", "asset", "title", "scanner", "detectors", "severity", "status", "category", "cve_id", "package", "package_version",
               "fixed_version", "file_path", "line", "score", "risk_category", "evidence_class", "effective_criticality", "assignee_id", "due_date", "fix_verified"]


def safe_cell(v) -> str:
    """Neutralise CSV/Excel formula injection from scanner-controlled text."""
    s = "" if v is None else str(v)
    return "'" + s if s.startswith(_FORMULA) else s


def findings_csv(rows: list[dict]) -> str:
    """One row per finding (open and closed). Score columns are SENTINEL X estimates and are empty for closed findings."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for r in rows:
        w.writerow([safe_cell(r.get(c)) for c in CSV_COLUMNS])
    return buf.getvalue()


def executive_pdf(org_name: str, d: dict) -> bytes:
    st = getSampleStyleSheet()
    small = st["BodyText"].clone("small", fontSize=8.5, leading=11)
    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, title=f"SENTINEL X executive report - {org_name}", leftMargin=36, rightMargin=36, topMargin=40, bottomMargin=40)
    o, est = d["observed"], d["estimated"]
    head = colors.HexColor("#0B1220")

    def table(rows, widths, header=True):
        t = Table(rows, repeatRows=1 if header else 0, colWidths=widths)
        style = [("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 8.5)]
        if header:
            style += [("BACKGROUND", (0, 0), (-1, 0), head), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
        t.setStyle(TableStyle(style))
        return t

    P = lambda text: Paragraph(str(text)[:140], small)  # noqa: E731
    story = [Paragraph("SENTINEL X Executive Security Report", st["Title"]), Paragraph(f"Organization: {org_name}", st["Normal"]),
             Paragraph(f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}. Sections marked <b>Observed</b> come directly from scanners and recorded actions; "
                       "sections marked <b>Estimated</b> use SENTINEL X heuristics (not CVSS).", small), Spacer(1, 10)]

    story += [Paragraph("1. Security posture overview (Observed)", st["Heading2"]),
              table([["Assets", "Open findings", "Overdue", "KEV-listed CVEs", "CVEs without intelligence"],
                     [o["assets"], o["findings_open"], o["overdue"], o["kev_listed_cves"], o["cves_without_intel"]]], [90, 90, 90, 100, 130])]

    story += [Paragraph("2. Asset inventory (Observed)", st["Heading2"]),
              table([["Asset", "Kind", "Criticality", "Exposure", "Open findings"]] + [[P(a["name"]), a["kind"], a["criticality"], "Internet" if a["exposed"] else "Internal", a["open_findings"]] for a in d["assets"]] or [["No assets"]],
                    [170, 80, 80, 70, 80]), Paragraph(f"{d['relationships']} asset relationships recorded.", small)]

    sev, cat = o["open_by_severity"], o["open_by_category"]
    story += [Paragraph("3. Vulnerability distribution (Observed)", st["Heading2"]),
              table([["Severity", *sev.keys()], ["Open", *sev.values()]] if sev else [["No open findings"]], None, header=bool(sev)),
              Spacer(1, 4), table([["Category", *cat.keys()], ["Open", *cat.values()]] if cat else [["-"]], None, header=bool(cat))]

    story += [Paragraph("4. Critical and known-exploited findings (Estimated priority; KEV status Observed)", st["Heading2"])]
    story += [table([["#", "Score", "Asset", "CVE", "Finding"]] + [[x["id"], x["score"], P(x["asset"]), x["cve"] or "-", P(x["title"])] for x in d["critical_and_kev"]], [30, 40, 90, 90, 280])] if d["critical_and_kev"] else [Paragraph("None. No finding reached the critical category and none is listed in CISA KEV (or intelligence has not been fetched).", small)]

    dr, inf = d["dependency_risk"], d["infrastructure"]
    story += [Paragraph("5. Dependency risks (Observed)", st["Heading2"]),
              Paragraph(f"{dr['open']} open vulnerable-dependency findings across {dr['packages']} package versions; {dr['with_fix']} have a published fixed version.", small),
              Paragraph("6. Infrastructure misconfigurations (Observed)", st["Heading2"]),
              Paragraph(f"{inf['open']} open IaC findings: " + (", ".join(f"{k} {v}" for k, v in inf["by_severity"].items() if v) or "none") + ".", small)]

    story += [Paragraph("7. Risk prioritization (Estimated)", st["Heading2"]),
              table([["Rank", "Score", "Category", "Asset", "Evidence class", "Finding"]] + [[p["rank"], p["score"], p["risk_category"], P(p["asset"]), p["evidence_class"].replace("_", " "), P(p["title"])] for p in d["top_priorities_full"]] if d["top_priorities_full"] else [["No open findings"]],
                    [32, 36, 52, 80, 90, 230] if d["top_priorities_full"] else None, header=bool(d["top_priorities_full"])),
              Paragraph("Potential exposure means a vulnerable component is present but exploitability has not been verified.", small)]

    bs = o["by_status"]
    story += [Paragraph("8. Remediation progress (Observed)", st["Heading2"]),
              table([["Status", *bs.keys()], ["Findings", *bs.values()]] if bs else [["No findings"]], None, header=bool(bs)),
              Paragraph(f"{o['remediated']} remediated, of which {o['remediated_verified']} verified by rescan.", small)]

    tr = d["trend"][-10:]
    story += [Paragraph("9. Historical trend (Observed)", st["Heading2"])]
    story += [table([["Snapshot", "Open findings", "Highest estimated score"]] + [[t["at"].strftime("%Y-%m-%d %H:%M") if hasattr(t["at"], "strftime") else str(t["at"])[:16], t["open_total"], t["top_score"] if t["top_score"] is not None else "-"] for t in tr], [140, 100, 140])] if tr else [Paragraph("History appears after scans and status changes.", small)]
    doc.build(story)
    return out.getvalue()
