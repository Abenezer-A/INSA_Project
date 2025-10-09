import io
import json
from urllib.parse import urlparse
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_JUSTIFY, TA_LEFT, TA_CENTER
from reportlab.lib import colors

from app.db import models

def build_asset_tree(assets: dict, base_url: str) -> dict:
    """
    Takes a flat list of assets and organizes them into a hierarchical
    dictionary (tree) based on their URL paths.
    """
    tree = {}
    base_hostname = urlparse(base_url).hostname
    
    all_urls = set(assets.get('links', []))
    for form in assets.get('forms', []):
        if form.get('url'): all_urls.add(form['url'])
    for endpoint in assets.get('json_endpoints', []):
        if endpoint.get('url'): all_urls.add(endpoint['url'])

    for url in sorted(list(filter(None, all_urls))):
        try:
            parsed_url = urlparse(url)
            if parsed_url.hostname != base_hostname:
                continue

            path_string = parsed_url.path
            if path_string == '/' and parsed_url.hash.startswith('#/'):
                path_string = parsed_url.hash[1:]

            path_parts = [part for part in path_string.strip('/').split('/') if part]
            if not path_parts and path_string == '/':
                 path_parts = ['/']
            
            current_level = tree
            for part in path_parts:
                current_level = current_level.setdefault(part, {})
        except Exception as e:
            print(f"[Report Gen] Skipping invalid URL during tree build: {url} ({e})")
            continue
            
    return tree

def generate_tree_story(story: list, node: dict, style: ParagraphStyle, indent_level: int = 0):
    """
    Recursively traverses the asset tree and appends formatted Paragraphs
    to the main story list for the PDF.
    """
    indented_style = ParagraphStyle(
        name=f'Indent{indent_level}',
        parent=style,
        leftIndent=15 * (indent_level + 1)
    )
    
    for key, value in sorted(node.items()):
        is_folder = bool(value)
        prefix = "▼" if is_folder else "▶"
        text = f"<b>{key}</b>" if is_folder else key
        
        p = Paragraph(f"{prefix}&nbsp;{text}", indented_style)
        story.append(p)
        
        if is_folder:
            generate_tree_story(story, value, style, indent_level + 1)


def generate_pdf_report(scan: models.Scan) -> bytes:
    """Generates a PDF report for a given scan object."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=18)
    
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='Justify', alignment=TA_JUSTIFY))
    styles.add(ParagraphStyle(name='Center', alignment=TA_CENTER))
    styles.add(ParagraphStyle(name='CodeBlock', parent=styles['Code'], leftIndent=10, rightIndent=10, spaceBefore=6, spaceAfter=6, leading=12, backColor=colors.smokywhite, borderColor=colors.lightgrey, borderWidth=1, borderPadding=5))
    styles.add(ParagraphStyle(name='TreeItem', parent=styles['BodyText'], spaceAfter=2))
    styles.add(ParagraphStyle(name='AttackPathDesc', parent=styles['BodyText'], spaceBefore=6, leftIndent=10))

    story = []
    story.append(Paragraph(f"Awavs Security Scan Report", styles['h1']))
    story.append(Spacer(1, 24))

    total_vulns = len(scan.vulnerabilities) + len(scan.attack_paths)
    summary_data = [
        ['Target URL:', Paragraph(scan.target.url, styles["BodyText"])],
        ['Scan ID:', str(scan.id)],
        ['Scan Types:', ', '.join(scan.scan_types or [])],
        ['Status:', scan.status.name],
        ['Started At:', scan.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')],
        ['Completed At:', scan.completed_at.strftime('%Y-%m-%d %H:%M:%S UTC') if scan.completed_at else 'N/A'],
        ['Total Vulnerabilities:', str(total_vulns)]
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

    story.append(PageBreak())

    # Attack Paths Section
    if scan.attack_paths:
        story.append(Paragraph("Correlated Attack Paths", styles['h2']))
        story.append(Spacer(1, 12))
        for path in scan.attack_paths:
            story.append(Paragraph(f"{path.title} ({path.severity.name})", styles['h3']))
            story.append(Paragraph(path.description.replace("\n", "<br/>"), styles['AttackPathDesc']))
            story.append(Spacer(1, 18))
        story.append(PageBreak())

    # Vulnerabilities Section
    story.append(Paragraph("Individual Vulnerability Details", styles['h2']))
    story.append(Spacer(1, 12))

    if not scan.vulnerabilities:
        story.append(Paragraph("No individual vulnerabilities were found during this scan.", styles['BodyText']))
    else:
        severity_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
        sorted_vulns = sorted(scan.vulnerabilities, key=lambda v: severity_order.get(v.severity.name, 0), reverse=True)

        for vuln in sorted_vulns:
            story.append(Paragraph(f"{vuln.type} ({vuln.severity.name})", styles['h3']))
            
            evidence_text = (vuln.evidence or 'N/A').replace('**', '').replace('###', '').replace('##', '')
            
            vuln_data = [
                ['URL:', Paragraph(vuln.url, styles["BodyText"])],
                ['Payload:', Paragraph(vuln.payload if vuln.payload else 'N/A', styles["Code"])],
                ['Analysis:', Paragraph(evidence_text, styles["BodyText"])],
                ['PoC:', Paragraph(vuln.poc if vuln.poc else 'N/A', styles["CodeBlock"])]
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