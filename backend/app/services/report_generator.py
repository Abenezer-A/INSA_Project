import io
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_JUSTIFY, TA_LEFT, TA_CENTER
from reportlab.lib import colors

from app.db import models

def generate_pdf_report(scan: models.Scan) -> bytes:
    """Generates a PDF report for a given scan object."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=18)
    
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='Justify', alignment=TA_JUSTIFY))
    styles.add(ParagraphStyle(name='Center', alignment=TA_CENTER))

    story = []
    story.append(Paragraph(f"Awavs Security Scan Report", styles['h1']))
    story.append(Spacer(1, 24))

    # Summary Table
    summary_data = [
        ['Target URL:', Paragraph(scan.target.url, styles["BodyText"])],
        ['Scan ID:', str(scan.id)],
        ['Scan Profile:', scan.profile.name],
        ['Status:', scan.status.name],
        ['Started At:', scan.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')],
        ['Completed At:', scan.completed_at.strftime('%Y-%m-%d %H:%M:%S UTC') if scan.completed_at else 'N/A'],
        ['Total Vulnerabilities:', str(len(scan.vulnerabilities))]
    ]
    summary_table = Table(summary_data, colWidths=[120, 360])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.grey), ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'), ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12), ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0,0), (-1,-1), 1, colors.black)
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 24))

    # Vulnerabilities Section
    story.append(Paragraph("Vulnerability Details", styles['h2']))
    story.append(Spacer(1, 12))

    if not scan.vulnerabilities:
        story.append(Paragraph("No vulnerabilities were found during this scan.", styles['BodyText']))
    else:
        severity_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
        sorted_vulns = sorted(scan.vulnerabilities, key=lambda v: severity_order.get(v.severity.name, 0), reverse=True)

        for vuln in sorted_vulns:
            story.append(Paragraph(f"{vuln.type} ({vuln.severity.name})", styles['h3']))
            
            # Clean up markdown for PDF
            evidence_text = (vuln.evidence or 'N/A').replace('**', '').replace('###', '').replace('##', '')
            
            vuln_data = [
                ['URL:', Paragraph(vuln.url, styles["BodyText"])],
                ['Payload:', Paragraph(vuln.payload if vuln.payload else 'N/A', styles["Code"])],
                ['Analysis:', Paragraph(evidence_text, styles["BodyText"])],
                ['PoC:', Paragraph(vuln.poc if vuln.poc else 'N/A', styles["Code"])]
            ]
            vuln_table = Table(vuln_data, colWidths=[80, 400])
            vuln_table.setStyle(TableStyle([
                ('ALIGN', (0, 0), (0, -1), 'RIGHT'), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'), ('GRID', (0,0), (-1,-1), 0.5, colors.grey)
            ]))
            story.append(vuln_table)
            story.append(Spacer(1, 24))

    doc.build(story)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes