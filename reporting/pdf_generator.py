# 📄 Professional PDF Report Generator
"""
Enterprise-grade PDF report generation for security scan results.
"""

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from datetime import datetime
from typing import Dict, List, Any
import json

class SecurityReportGenerator:
    """🏢 Enterprise security report generator"""
    
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self.setup_custom_styles()
    
    def setup_custom_styles(self):
        """Setup custom report styles"""
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Title'],
            fontSize=24,
            spaceAfter=30,
            textColor=colors.darkblue,
            alignment=1
        ))
        
        self.styles.add(ParagraphStyle(
            name='ExecutiveSummary',
            parent=self.styles['Normal'],
            fontSize=12,
            spaceAfter=12,
            leftIndent=20,
            rightIndent=20
        ))
    
    def generate_executive_report(self, scan_data: Dict[str, Any], output_path: str) -> str:
        """📈 Generate executive-level summary report"""
        return self.generate_comprehensive_report(scan_data, output_path)
    
    def generate_comprehensive_report(self, scan_data: Dict[str, Any], output_path: str) -> str:
        """📊 Generate comprehensive security assessment report"""
        
        doc = SimpleDocTemplate(output_path, pagesize=A4, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=18)
        story = []
        
        # Report Header
        story.append(Paragraph("🛡️ ENTERPRISE SECURITY SCANNER", self.styles['CustomTitle']))
        story.append(Spacer(1, 20))
        
        # Metadata table
        metadata_data = [
            ['Report Type:', 'Comprehensive Network Security Assessment'],
            ['Scan ID:', scan_data.get('scan_id', 'N/A')],
            ['Generated:', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
            ['Targets Scanned:', str(scan_data.get('total_hosts', 0))],
            ['Active Hosts:', str(scan_data.get('active_hosts', 0))]
        ]
        
        metadata_table = Table(metadata_data, colWidths=[2*inch, 4*inch])
        metadata_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.lightblue),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(metadata_table)
        story.append(Spacer(1, 30))
        
        # Executive Summary
        story.append(Paragraph("📈 EXECUTIVE SUMMARY", self.styles['Heading1']))
        
        risk_dist = scan_data.get('risk_distribution', {})
        total_risks = sum(risk_dist.values())
        critical_count = risk_dist.get('CRITICAL', 0)
        
        security_status = "🚨 CRITICAL" if critical_count > 0 else "✅ ACCEPTABLE"
        
        summary_text = f"""
        <b>Security Status:</b> {security_status}<br/>
        <b>Total Threats:</b> {total_risks}<br/>
        <b>Critical Issues:</b> {critical_count}<br/>
        <b>Open Ports:</b> {scan_data.get('open_ports', 0)}<br/>
        """
        
        story.append(Paragraph(summary_text, self.styles['ExecutiveSummary']))
        
        # Risk Distribution Table
        story.append(Spacer(1, 20))
        story.append(Paragraph("📊 RISK DISTRIBUTION", self.styles['Heading2']))
        
        risk_data = [['Risk Level', 'Count', 'Action Required']]
        risk_data.append(['🚨 CRITICAL', str(risk_dist.get('CRITICAL', 0)), 'Immediate'])
        risk_data.append(['⚠️ HIGH', str(risk_dist.get('HIGH', 0)), 'Within 24 hours'])
        risk_data.append(['⚡ MEDIUM', str(risk_dist.get('MEDIUM', 0)), 'Within 1 week'])
        risk_data.append(['ℹ️ LOW', str(risk_dist.get('LOW', 0)), 'During maintenance'])
        
        risk_table = Table(risk_data, colWidths=[2*inch, 1*inch, 2*inch])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.navy),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(risk_table)
        
        # Build PDF
        doc.build(story)
        print(f"✅ Report generated: {output_path}")
        return output_path
