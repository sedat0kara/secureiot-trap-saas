"""
reporting.py — Enterprise PDF Report Generation
Generates CISO-level PDF reports with charts.
"""
from __future__ import annotations

import io
from datetime import datetime
from typing import Sequence

import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from models import Attack


def generate_incident_report(attack: Attack, tenant_name: str) -> bytes:
    """Generates a PDF incident report for a single attack."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40,
    )
    elements = []
    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=24,
        textColor=colors.HexColor("#00ff41"),  # Cyberpunk neon green
        spaceAfter=20,
        alignment=0,
    )
    h2_style = ParagraphStyle(
        "Heading2Custom",
        parent=styles["Heading2"],
        fontSize=14,
        textColor=colors.HexColor("#00c3ff"),
        spaceBefore=15,
        spaceAfter=10,
    )
    normal_style = styles["Normal"]

    # Header
    elements.append(Paragraph(f"SecureIoT Incident Report", title_style))
    elements.append(Paragraph(f"<b>Tenant:</b> {tenant_name}", normal_style))
    elements.append(Paragraph(f"<b>Date:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", normal_style))
    elements.append(Paragraph(f"<b>Event ID:</b> {attack.event_id}", normal_style))
    elements.append(Spacer(1, 0.2 * inch))

    # Executive Summary Table
    elements.append(Paragraph("Executive Summary", h2_style))
    summary_data = [
        ["Severity", attack.severity.upper()],
        ["CVSS Score", str(attack.cvss)],
        ["Attack Type", attack.attack_type],
        ["Target Protocol", attack.protocol],
        ["Source IP", f"{attack.src_ip} ({attack.src_country})"],
        ["Target Device", f"{attack.target_name} ({attack.target_ip})"],
    ]
    t = Table(summary_data, colWidths=[2 * inch, 4 * inch])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f0f4f8")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.black),
                ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ]
        )
    )
    elements.append(t)
    elements.append(Spacer(1, 0.2 * inch))

    # Actionable Intelligence (AI Analysis)
    elements.append(Paragraph("Actionable Intelligence", h2_style))
    if attack.ai_analysis:
        import re
        ai_text = re.sub(r"\*\*(.*?)\*\*", r"<b>\1</b>", attack.ai_analysis).replace("\n", "<br/>")
        elements.append(Paragraph(ai_text, normal_style))
    else:
        elements.append(Paragraph("AI analysis not available for this event.", normal_style))

    # Build PDF
    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes


def generate_monthly_report(attacks: Sequence[Attack], tenant_name: str) -> bytes:
    """Generates a CISO-level executive summary report."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40,
    )
    elements = []
    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=24,
        textColor=colors.HexColor("#00ff41"),
        spaceAfter=20,
        alignment=0,
    )
    h2_style = ParagraphStyle(
        "Heading2Custom",
        parent=styles["Heading2"],
        fontSize=14,
        textColor=colors.HexColor("#00c3ff"),
        spaceBefore=15,
        spaceAfter=10,
    )
    normal_style = styles["Normal"]

    elements.append(Paragraph(f"Executive Security Summary", title_style))
    elements.append(Paragraph(f"<b>Tenant:</b> {tenant_name}", normal_style))
    elements.append(Paragraph(f"<b>Date:</b> {datetime.now().strftime('%Y-%m-%d')}", normal_style))
    elements.append(Spacer(1, 0.2 * inch))

    total_attacks = len(attacks)
    critical_attacks = len([a for a in attacks if a.severity == "critical"])
    trapped_attacks = len([a for a in attacks if a.is_honey])

    # 1. Executive Summary
    elements.append(Paragraph("1. Executive Summary", h2_style))
    summary_text = f"""
    During this period, the SecureIoT platform monitored the network and intercepted 
    <b>{total_attacks}</b> malicious events. Of these, <b>{critical_attacks}</b> were 
    classified as CRITICAL threats requiring immediate attention. Additionally, 
    <b>{trapped_attacks}</b> attackers were successfully routed to isolated Honeypots, 
    preventing direct access to production devices.
    """
    elements.append(Paragraph(summary_text, normal_style))
    elements.append(Spacer(1, 0.2 * inch))

    # 2. Threat Landscape (Chart)
    elements.append(Paragraph("2. Threat Landscape", h2_style))
    if total_attacks > 0:
        # Generate Pie Chart with matplotlib
        types = {}
        for a in attacks:
            types[a.attack_type] = types.get(a.attack_type, 0) + 1

        labels = list(types.keys())[:5]
        sizes = list(types.values())[:5]

        plt.figure(figsize=(6, 4))
        plt.pie(sizes, labels=labels, autopct="%1.1f%%", startangle=140)
        plt.title("Top Attack Vectors")
        plt.axis("equal")

        chart_buf = io.BytesIO()
        plt.savefig(chart_buf, format="png", bbox_inches="tight")
        chart_buf.seek(0)
        plt.close()

        img = Image(chart_buf, width=4 * inch, height=2.6 * inch)
        elements.append(img)
    else:
        elements.append(Paragraph("No attack data available for this period.", normal_style))

    elements.append(Spacer(1, 0.2 * inch))

    # 3. Actionable Intelligence
    elements.append(Paragraph("3. Actionable Intelligence & Recommendations", h2_style))
    recs = [
        "<b>Zero Trust Architecture:</b> Ensure all IoT devices are segmented on an isolated VLAN.",
        "<b>Firmware Updates:</b> Critical exploits observed. Apply vendor patches immediately.",
        "<b>Honeypot Strategy:</b> Maintain current honeypot traps to divert automated scanners.",
    ]
    for r in recs:
        elements.append(Paragraph(f"• {r}", normal_style))
        elements.append(Spacer(1, 0.05 * inch))

    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes
