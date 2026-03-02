"""
KLDF Suite – Centralized PDF Report Engine
Uses reportlab to generate professional forensic reports
"""
import os
import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                TableStyle, HRFlowable, KeepTogether)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

# Brand colors as reportlab Color objects
NAVY   = colors.HexColor("#0F172A")
BLUE   = colors.HexColor("#38BDF8")
DARK   = colors.HexColor("#050810")
GREY   = colors.HexColor("#5A8AAF")
WHITE  = colors.HexColor("#C8D8E8")
RED    = colors.HexColor("#FF4444")
GREEN  = colors.HexColor("#00FF88")
YELLOW = colors.HexColor("#FFB800")
MID    = colors.HexColor("#0D1526")


def _get_styles():
    styles = getSampleStyleSheet()
    custom = {
        "title": ParagraphStyle(
            "ReportTitle",
            fontName="Helvetica-Bold",
            fontSize=22,
            textColor=BLUE,
            alignment=TA_CENTER,
            spaceAfter=4,
            letterSpacing=3,
        ),
        "subtitle": ParagraphStyle(
            "Subtitle",
            fontName="Helvetica",
            fontSize=10,
            textColor=GREY,
            alignment=TA_CENTER,
            spaceAfter=2,
        ),
        "section": ParagraphStyle(
            "SectionHead",
            fontName="Helvetica-Bold",
            fontSize=13,
            textColor=BLUE,
            spaceBefore=12,
            spaceAfter=4,
            borderPadding=(0, 0, 4, 0),
        ),
        "body": ParagraphStyle(
            "Body",
            fontName="Helvetica",
            fontSize=10,
            textColor=colors.HexColor("#333333"),
            leading=14,
            spaceAfter=4,
        ),
        "mono": ParagraphStyle(
            "Mono",
            fontName="Courier",
            fontSize=9,
            textColor=colors.HexColor("#1A3A5A"),
            leading=12,
            leftIndent=10,
        ),
        "warning": ParagraphStyle(
            "Warning",
            fontName="Helvetica-Bold",
            fontSize=10,
            textColor=colors.HexColor("#CC8800"),
            leading=14,
        ),
        "meta": ParagraphStyle(
            "Meta",
            fontName="Helvetica",
            fontSize=9,
            textColor=GREY,
            alignment=TA_RIGHT,
        ),
    }
    return custom


def generate_pdf(title: str, sections: list, output_path: str,
                 operator: str = "KLDF Analyst", module: str = "General"):
    """
    Generate a professional PDF forensic report.

    Args:
        title:       Report title
        sections:    List of dicts, each with:
                       {"heading": str, "content": str | list-of-rows, "type": "text"|"table"|"code"}
        output_path: Full path to save the PDF
        operator:    Name of the logged-in user
        module:      Which KLDF module generated this report
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        topMargin=20*mm,
        bottomMargin=20*mm,
        leftMargin=18*mm,
        rightMargin=18*mm,
    )
    S = _get_styles()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    story = []

    # ── Header ──────────────────────────────────────────────────────────────
    story.append(Paragraph("KLDF SUITE", S["title"]))
    story.append(Paragraph("INTEGRATED CYBER FORENSICS &amp; SECURITY PLATFORM", S["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=2, color=BLUE, spaceAfter=6))
    story.append(Paragraph(title.upper(), ParagraphStyle(
        "RepTitle2", fontName="Helvetica-Bold", fontSize=16,
        textColor=colors.HexColor("#0D2040"),
        alignment=TA_CENTER, spaceBefore=4, spaceAfter=8
    )))

    # Metadata table
    meta_data = [
        ["Report Generated:", now],
        ["Module:", module],
        ["Operator:", operator],
        ["Classification:", "CONFIDENTIAL – FORENSIC USE ONLY"],
    ]
    meta_table = Table(meta_data, colWidths=[50*mm, 110*mm])
    meta_table.setStyle(TableStyle([
        ("FONTNAME",    (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE",    (0, 0), (-1, -1), 9),
        ("FONTNAME",    (0, 0), (0, -1), "Helvetica-Bold"),
        ("TEXTCOLOR",   (0, 0), (0, -1), GREY),
        ("TEXTCOLOR",   (1, 0), (1, -1), colors.HexColor("#222222")),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.HexColor("#F5F7FA"), colors.white]),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 10*mm))

    # ── Sections ─────────────────────────────────────────────────────────────
    for sec in sections:
        heading = sec.get("heading", "")
        content = sec.get("content", "")
        sec_type = sec.get("type", "text")

        if heading:
            story.append(HRFlowable(width="100%", thickness=0.5, color=GREY, spaceBefore=4, spaceAfter=2))
            story.append(Paragraph(heading.upper(), S["section"]))

        if sec_type == "text":
            for line in str(content).split("\n"):
                story.append(Paragraph(line or "&nbsp;", S["body"]))

        elif sec_type == "code":
            for line in str(content).split("\n"):
                story.append(Paragraph(line.replace(" ", "&nbsp;") or "&nbsp;", S["mono"]))

        elif sec_type == "table" and isinstance(content, list) and content:
            headers = content[0]
            rows = content[1:]
            col_count = len(headers)
            avail_width = 174*mm
            col_w = avail_width / col_count

            tbl = Table([headers] + rows, colWidths=[col_w] * col_count, repeatRows=1)
            tbl.setStyle(TableStyle([
                ("BACKGROUND",  (0, 0), (-1, 0),  MID),
                ("TEXTCOLOR",   (0, 0), (-1, 0),  BLUE),
                ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
                ("FONTSIZE",    (0, 0), (-1, -1), 9),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F7FA")]),
                ("GRID",        (0, 0), (-1, -1), 0.4, colors.HexColor("#CCDDEE")),
                ("VALIGN",      (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING",  (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(tbl)

        elif sec_type == "warning":
            story.append(Paragraph(f"⚠ {content}", S["warning"]))

        story.append(Spacer(1, 4*mm))

    # ── Footer ───────────────────────────────────────────────────────────────
    story.append(Spacer(1, 8*mm))
    story.append(HRFlowable(width="100%", thickness=1, color=BLUE))
    story.append(Paragraph(
        "This report was generated by KLDF Suite – For authorized forensic use only. "
        "Unauthorized disclosure is prohibited.",
        ParagraphStyle("Footer", fontName="Helvetica", fontSize=8,
                       textColor=GREY, alignment=TA_CENTER, spaceBefore=4)
    ))

    doc.build(story)
    return output_path
