"""Professional PDF Security Assessment Report Generator using ReportLab.

Generates downloadable, cleanly formatted reports containing all required sections:
branding, metadata, executive summary, scope & authorization, methodology, statistics,
severity distribution chart, detailed findings, sanitized evidence, remediations,
testing limitations, disclaimer, and page numbering.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.finding import Finding
from app.models.scan import Scan
from app.scanner.finding_normalizer import SEVERITY_ORDER

# Color palette — crisp SOC enterprise styling
_NAVY = colors.HexColor("#0f172a")
_SLATE = colors.HexColor("#334155")
_MUTED = colors.HexColor("#64748b")
_BORDER = colors.HexColor("#cbd5e1")
_SURFACE = colors.HexColor("#f8fafc")
_ACCENT = colors.HexColor("#0284c7")

_SEV_COLORS: Dict[str, colors.Color] = {
    "Critical": colors.HexColor("#dc2626"),
    "High": colors.HexColor("#ea580c"),
    "Medium": colors.HexColor("#d97706"),
    "Low": colors.HexColor("#0284c7"),
    "Informational": colors.HexColor("#64748b"),
}


class _NumberedCanvas(canvas.Canvas):
    """Canvas adding consistent running header and 'Page X of Y' footer."""

    def __init__(self, *args, scan_id: int = 0, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []
        self._scan_id = scan_id

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(total_pages)
            super().showPage()
        super().save()

    def _draw_chrome(self, total_pages: int):
        page_num = self._pageNumber
        width, height = letter
        self.saveState()

        # Running header on content pages
        if page_num > 1:
            self.setStrokeColor(_BORDER)
            self.setLineWidth(0.5)
            self.line(0.65 * inch, height - 0.55 * inch, width - 0.65 * inch, height - 0.55 * inch)
            self.setFont("Helvetica-Bold", 8)
            self.setFillColor(_NAVY)
            self.drawString(0.65 * inch, height - 0.45 * inch, "VULNSCOPE")
            self.setFont("Helvetica", 8)
            self.setFillColor(_MUTED)
            self.drawRightString(
                width - 0.65 * inch,
                height - 0.45 * inch,
                f"Web Application Vulnerability Assessment — Scan #{self._scan_id}",
            )

        # Running footer on every page
        self.setStrokeColor(_BORDER)
        self.setLineWidth(0.5)
        self.line(0.65 * inch, 0.55 * inch, width - 0.65 * inch, 0.55 * inch)
        self.setFont("Helvetica", 7.5)
        self.setFillColor(_MUTED)
        self.drawString(
            0.65 * inch,
            0.38 * inch,
            "Confidential — Authorized Security Assessment Report",
        )
        self.drawRightString(
            width - 0.65 * inch,
            0.38 * inch,
            f"Page {page_num} of {total_pages}",
        )
        self.restoreState()


def _safe(text: object) -> str:
    """Escape text for ReportLab Paragraph XML markup."""
    if text is None:
        return ""
    return escape(str(text)).replace("\n", "<br/>")


def _build_severity_chart(counts: Dict[str, int]) -> Drawing:
    """Create a horizontal bar chart showing finding distribution by severity."""
    drawing = Drawing(480, 145)
    drawing.add(Rect(0, 0, 480, 145, fillColor=_SURFACE, strokeColor=_BORDER, strokeWidth=0.6))

    labels = ["Informational", "Low", "Medium", "High", "Critical"]
    data_values = [counts.get(lbl, 0) for lbl in labels]
    max_val = max(data_values) if data_values and max(data_values) > 0 else 1

    chart = HorizontalBarChart()
    chart.x = 105
    chart.y = 18
    chart.width = 345
    chart.height = 108
    chart.data = [data_values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontName = "Helvetica-Bold"
    chart.categoryAxis.labels.fontSize = 8
    chart.categoryAxis.labels.fillColor = _SLATE
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max_val + (1 if max_val < 5 else 2)
    chart.valueAxis.valueStep = max(1, (max_val + 1) // 5)
    chart.valueAxis.labels.fontSize = 7.5
    chart.valueAxis.labels.fillColor = _MUTED
    chart.bars[0].fillColor = _ACCENT
    chart.bars[0].strokeColor = None
    for idx, lbl in enumerate(labels):
        chart.bars[(0, idx)].fillColor = _SEV_COLORS[lbl]

    chart.barLabelFormat = "%d"
    chart.barLabels.nudge = 8
    chart.barLabels.fontSize = 7.5
    chart.barLabels.fontName = "Helvetica-Bold"
    chart.barLabels.fillColor = _NAVY

    drawing.add(String(12, 130, "Findings Distribution by Severity", fontName="Helvetica-Bold", fontSize=9, fillColor=_NAVY))
    drawing.add(chart)
    return drawing


def _format_dt(value: datetime | None) -> str:
    if not value:
        return "N/A"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def generate_scan_pdf_report(db: Session, scan: Scan) -> Path:
    """Generate (or regenerate) a PDF vulnerability assessment report for a scan."""
    settings = get_settings()
    output_path = settings.reports_path / f"vulnscope_report_scan_{scan.id}.pdf"

    findings: List[Finding] = (
        db.query(Finding)
        .filter(Finding.scan_id == scan.id)
        .all()
    )
    findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(f.severity, 0),
            f.category.lower(),
            f.vulnerability_name.lower(),
        )
    )

    counts = {sev: 0 for sev in ("Critical", "High", "Medium", "Low", "Informational")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    try:
        module_statuses = json.loads(scan.module_statuses) if scan.module_statuses else {}
    except json.JSONDecodeError:
        module_statuses = {}

    # Styles
    base_styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "VulnTitle",
        parent=base_styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=28,
        textColor=colors.white,
    )
    subtitle_style = ParagraphStyle(
        "VulnSubtitle",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#cbd5e1"),
    )
    h2_style = ParagraphStyle(
        "VulnH2",
        parent=base_styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=16,
        spaceBefore=14,
        spaceAfter=6,
        textColor=_NAVY,
    )
    body_style = ParagraphStyle(
        "VulnBody",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=_SLATE,
        spaceAfter=5,
    )
    small_label = ParagraphStyle(
        "SmallLabel",
        parent=base_styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.5,
        leading=10,
        spaceAfter=4,
        textColor=_MUTED,
    )
    code_style = ParagraphStyle(
        "VulnCode",
        parent=base_styles["Code"],
        fontName="Courier",
        fontSize=7.5,
        leading=10.5,
        textColor=_NAVY,
        leftIndent=0,
        rightIndent=0,
    )

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.72 * inch,
        bottomMargin=0.72 * inch,
        title=f"VulnScope Security Report - Scan #{scan.id}",
        author="VulnScope Vulnerability Assessment Platform",
    )

    story = []

    # ------------------------------------------------------------------
    # Cover Banner (Branding + Assessment Title + Metadata)
    # ------------------------------------------------------------------
    banner_data = [
        [
            Paragraph("VULNSCOPE", ParagraphStyle("Brand", fontName="Helvetica-Bold", fontSize=10, textColor=colors.HexColor("#38bdf8"), spaceAfter=6)),
        ],
        [Paragraph("Web Application Vulnerability<br/>Assessment Report", title_style)],
        [Paragraph("Automated Passive & Safe Security Configuration Audit", subtitle_style)],
    ]
    banner = Table(banner_data, colWidths=[7.2 * inch])
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _NAVY),
                ("LEFTPADDING", (0, 0), (-1, -1), 24),
                ("RIGHTPADDING", (0, 0), (-1, -1), 24),
                ("TOPPADDING", (0, 0), (0, 0), 26),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 28),
                ("LINEBELOW", (0, -1), (-1, -1), 3, _ACCENT),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 0.25 * inch))

    # Assessment Metadata Table
    meta_rows = [
        [Paragraph("TARGET URL", small_label), Paragraph(_safe(scan.target_url), body_style)],
        [Paragraph("SCAN ID", small_label), Paragraph(f"#{scan.id}", body_style)],
        [Paragraph("ASSESSMENT STATUS", small_label), Paragraph(_safe(scan.status.upper()), body_style)],
        [Paragraph("SCAN MODE", small_label), Paragraph(_safe("Local Lab Mode (Allowlisted)" if scan.scan_mode == "local_lab" else "Public Authorized Mode"), body_style)],
        [Paragraph("AUTHORIZATION CONFIRMED", small_label), Paragraph(f"Yes — Recorded {_safe(_format_dt(scan.authorization_timestamp))}" if scan.authorization_confirmed else "No", body_style)],
        [Paragraph("STARTED AT", small_label), Paragraph(_safe(_format_dt(scan.started_at)), body_style)],
        [Paragraph("COMPLETED AT", small_label), Paragraph(_safe(_format_dt(scan.completed_at)), body_style)],
        [Paragraph("REPORT GENERATED", small_label), Paragraph(_safe(_format_dt(datetime.now(timezone.utc))), body_style)],
    ]
    meta_table = Table(meta_rows, colWidths=[2.1 * inch, 5.1 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), _SURFACE),
                ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 0.25 * inch))

    # Executive Severity KPI Strip
    kpi_cells = []
    for sev in ("Critical", "High", "Medium", "Low", "Informational"):
        kpi_cells.append(
            Paragraph(
                f"<font size='18' color='{_SEV_COLORS[sev].hexval()}'><b>{counts[sev]}</b></font><br/>"
                f"<font size='7.5' color='#475569'><b>{sev.upper()}</b></font>",
                ParagraphStyle(f"KPI_{sev}", alignment=1, leading=16),
            )
        )
    kpi_table = Table([kpi_cells], colWidths=[1.44 * inch] * 5)
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _SURFACE),
                ("GRID", (0, 0), (-1, -1), 0.6, _BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ]
        )
    )
    story.append(kpi_table)
    story.append(Spacer(1, 0.22 * inch))

    # Executive Summary
    story.append(Paragraph("1. Executive Summary", h2_style))
    story.append(HRFlowable(width="100%", thickness=0.6, color=_BORDER, spaceAfter=6))
    highest = next((s for s in ("Critical", "High", "Medium", "Low", "Informational") if counts[s] > 0), "None")
    exec_text = (
        f"VulnScope performed an authorized, non-destructive vulnerability assessment against "
        f"<b>{_safe(scan.target_url)}</b> (Scan #{scan.id}). The assessment identified a total of "
        f"<b>{len(findings)}</b> normalized finding(s): <b>{counts['Critical']}</b> Critical, "
        f"<b>{counts['High']}</b> High, <b>{counts['Medium']}</b> Medium, <b>{counts['Low']}</b> Low, "
        f"and <b>{counts['Informational']}</b> Informational. "
        f"The highest severity level observed was <b>{highest}</b>."
    )
    story.append(Paragraph(exec_text, body_style))

    # Chart
    story.append(Spacer(1, 0.1 * inch))
    story.append(_build_severity_chart(counts))
    story.append(Spacer(1, 0.18 * inch))

    # Assessment Scope & Methodology
    story.append(Paragraph("2. Assessment Scope &amp; Scan Methodology", h2_style))
    story.append(HRFlowable(width="100%", thickness=0.6, color=_BORDER, spaceAfter=6))
    story.append(
        Paragraph(
            "Testing was constrained strictly to the explicitly authorized target URL under VulnScope's "
            "SSRF-protected scope validator (blocking cloud metadata endpoints, unauthorized private "
            "networks, embedded credentials, unsafe redirects, and unbounded response reads). "
            "All checks used passive analysis or safe, non-destructive HTTP requests (GET/HEAD/OPTIONS/safe TRACE).",
            body_style,
        )
    )

    if module_statuses:
        mod_hdr_style = ParagraphStyle("ModHdr", parent=body_style, fontSize=8, leading=10, textColor=colors.white)
        mod_cell_style = ParagraphStyle("ModCell", parent=body_style, fontSize=7.5, leading=10, textColor=_SLATE)
        mod_rows = [[
            Paragraph(f"<b>{label}</b>", mod_hdr_style)
            for label in ("Scanner Module", "Status", "Findings", "Duration", "Notes")
        ]]
        for mod_key, info in module_statuses.items():
            dur = f"{info.get('duration_ms')} ms" if info.get("duration_ms") is not None else "—"
            note = info.get("message") or info.get("error") or ""
            mod_rows.append([
                Paragraph(_safe(info.get("label") or mod_key), mod_cell_style),
                Paragraph(_safe(str(info.get("status", "")).upper()), mod_cell_style),
                Paragraph(str(info.get("findings_count", 0)), mod_cell_style),
                Paragraph(dur, mod_cell_style),
                Paragraph(_safe(note[:90]), mod_cell_style),
            ])
        mod_table = Table(mod_rows, colWidths=[1.65 * inch, 1.05 * inch, 0.75 * inch, 0.75 * inch, 3.0 * inch])
        mod_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
                    ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _SURFACE]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(Spacer(1, 0.08 * inch))
        story.append(mod_table)

    # ------------------------------------------------------------------
    # Detailed Findings Section
    # ------------------------------------------------------------------
    story.append(PageBreak())
    story.append(Paragraph("3. Detailed Technical Findings", h2_style))
    story.append(HRFlowable(width="100%", thickness=0.6, color=_BORDER, spaceAfter=8))

    if not findings:
        story.append(
            Paragraph(
                "No vulnerabilities or misconfigurations were recorded by the enabled modules for this assessment.",
                body_style,
            )
        )
    else:
        for idx, finding in enumerate(findings, start=1):
            sev_color = _SEV_COLORS.get(finding.severity, _MUTED).hexval()
            cvss_str = f"  |  CVSS 4.0: {finding.cvss_score}" if finding.cvss_score is not None else ""
            header_table = Table(
                [
                    [
                        Paragraph(
                            f"<b>{idx}. {_safe(finding.vulnerability_name)}</b>",
                            ParagraphStyle("FTitle", fontName="Helvetica-Bold", fontSize=10.5, textColor=_NAVY),
                        ),
                        Paragraph(
                            f"<font color='{sev_color}'><b>{_safe(finding.severity.upper())}</b></font>",
                            ParagraphStyle("FSev", alignment=TA_RIGHT, fontName="Helvetica-Bold", fontSize=9),
                        ),
                    ]
                ],
                colWidths=[5.9 * inch, 1.3 * inch],
            )
            header_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), _SURFACE),
                        ("LINEABOVE", (0, 0), (-1, 0), 2, _SEV_COLORS.get(finding.severity, _MUTED)),
                        ("BOX", (0, 0), (-1, -1), 0.5, _BORDER),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 9),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                        ("TOPPADDING", (0, 0), (-1, -1), 6),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )

            block = [
                header_table,
                Spacer(1, 4),
                Paragraph(
                    f"<b>Category:</b> {_safe(finding.category)}  |  "
                    f"<b>Module:</b> {_safe(finding.scanner_module)}  |  "
                    f"<b>Confidence:</b> {_safe(finding.confidence)}{cvss_str}",
                    ParagraphStyle("FMeta", fontSize=8, textColor=_MUTED, spaceAfter=4),
                ),
                Paragraph(f"<b>Affected Endpoint:</b> {_safe(finding.affected_url)}", body_style),
                Paragraph(f"<b>Description:</b> {_safe(finding.description)}", body_style),
            ]
            if finding.why_it_matters:
                block.append(Paragraph(f"<b>Why This Matters:</b> {_safe(finding.why_it_matters)}", body_style))
            if finding.evidence:
                block.append(Spacer(1, 3))
                block.append(Paragraph("<b>Observed Evidence (Sanitized):</b>", small_label))
                ev_table = Table(
                    [[Paragraph(_safe(finding.evidence[:900]), code_style)]],
                    colWidths=[7.2 * inch],
                )
                ev_table.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, -1), _SURFACE),
                            ("BOX", (0, 0), (-1, -1), 0.5, _BORDER),
                            ("LEFTPADDING", (0, 0), (-1, -1), 8),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                            ("TOPPADDING", (0, 0), (-1, -1), 6),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                        ]
                    )
                )
                block.append(ev_table)
                block.append(Spacer(1, 6))
            block.append(Paragraph(f"<b>Remediation:</b> {_safe(finding.remediation)}", body_style))

            try:
                refs = json.loads(finding.references) if finding.references else []
            except json.JSONDecodeError:
                refs = []
            if refs:
                ref_links = ", ".join(_safe(r.get("title") or r.get("url", "")) for r in refs[:4] if isinstance(r, dict))
                if ref_links:
                    block.append(Paragraph(f"<b>References:</b> {ref_links}", ParagraphStyle("Refs", fontSize=7.8, textColor=_MUTED)))

            block.append(Spacer(1, 12))
            story.append(KeepTogether(block))

    # ------------------------------------------------------------------
    # Limitations & Disclaimer
    # ------------------------------------------------------------------
    story.append(
        KeepTogether(
            [
                Spacer(1, 0.1 * inch),
                Paragraph("4. Testing Limitations &amp; Disclaimer", h2_style),
                HRFlowable(width="100%", thickness=0.6, color=_BORDER, spaceAfter=6),
                Paragraph(
                    "<b>Testing Limitations:</b> This automated assessment performs passive HTTP/TLS/cookie/CORS/header "
                    "analysis, safe HTTP method checks, and optional OWASP ZAP baseline inspection. It does NOT perform "
                    "destructive exploitation, authenticated business-logic testing, SQL injection exploitation, or full "
                    "source-code review. Absence of findings does not guarantee absence of vulnerabilities.",
                    body_style,
                ),
                Paragraph(
                    "<b>Authorization Disclaimer:</b> This report was generated solely for the target explicitly confirmed "
                    "as owned or authorized for testing by the initiating user. VulnScope must only be used against systems "
                    "for which explicit written permission has been granted. All cookie values, tokens, and potential secrets "
                    "are intentionally redacted from findings and report output.",
                    body_style,
                ),
            ]
        )
    )

    def _canvas_factory(*args, **kwargs):
        return _NumberedCanvas(*args, scan_id=scan.id, **kwargs)

    doc.build(story, canvasmaker=_canvas_factory)
    return output_path
