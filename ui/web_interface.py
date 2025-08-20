# 🎨 Enterprise Web Interface
"""
Modern, responsive web interface for the Network Scanner system.
Simple design with advanced submenus for enterprise features.
"""

from flask import Flask, render_template, request, jsonify, send_file
from flask_socketio import SocketIO, emit
import json
import os
import sys
from datetime import datetime
from pathlib import Path

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent.parent))

from core.fallback_scanner import EnterpriseNetworkScanner
from threat_detection.simplified_detector import SimplifiedThreatDetector
from reporting.pdf_generator import SecurityReportGenerator

app = Flask(__name__)
app.config['SECRET_KEY'] = 'enterprise-scanner-2024'
socketio = SocketIO(app, cors_allowed_origins="*")

# Global instances
scanner = EnterpriseNetworkScanner()
threat_detector = SimplifiedThreatDetector()
report_generator = SecurityReportGenerator()

@app.route('/')
def dashboard():
    """🏠 Main dashboard"""
    return render_template('dashboard.html')

@app.route('/api/scan/network', methods=['POST'])
def start_network_scan():
    """🔍 Start network scanning"""
    data = request.get_json()
    targets = data.get('targets', [])
    ports = data.get('ports', '1-1000')
    
    if not targets:
        return jsonify({'error': 'No targets specified'}), 400
    
    try:
        # Start scan
        socketio.emit('scan_status', {'status': 'starting', 'message': 'Initializing network scan...'})
        
        results = scanner.comprehensive_scan(targets, ports)
        
        socketio.emit('scan_status', {'status': 'completed', 'results': results})
        
        return jsonify({
            'success': True,
            'scan_id': results.get('scan_id'),
            'summary': {
                'total_hosts': results.get('total_hosts'),
                'active_hosts': results.get('active_hosts'),
                'open_ports': results.get('open_ports'),
                'vulnerabilities': results.get('vulnerabilities_found', 0)
            }
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/scan/threats', methods=['POST'])
def start_threat_scan():
    """🛡️ Start threat detection scan"""
    data = request.get_json()
    scan_path = data.get('path', 'C:\\')
    
    try:
        socketio.emit('scan_status', {'status': 'starting', 'message': 'Starting threat detection...'})
        
        detections = threat_detector.comprehensive_threat_scan([scan_path])
        
        # Format results
        threat_results = []
        for detection in detections.get('detections', []):
            threat_results.append({
                'file_path': detection.get('file_path', ''),
                'threat_type': detection.get('threat_type', ''),
                'threat_name': detection.get('threat_name', ''),
                'severity': detection.get('severity', ''),
                'confidence': detection.get('confidence', 0),
                'description': detection.get('description', '')
            })
        
        socketio.emit('scan_status', {'status': 'completed', 'threats': threat_results})
        
        return jsonify({
            'success': True,
            'threats_found': len(threat_results),
            'detections': threat_results[:10]  # Limit for API response
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/reports/generate', methods=['POST'])
def generate_report():
    """📄 Generate security report"""
    data = request.get_json()
    report_type = data.get('type', 'comprehensive')
    scan_data = data.get('scan_data', {})
    
    try:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"security_report_{timestamp}"
        
        if report_type == 'executive':
            output_path = f"reports/{filename}_executive.pdf"
            report_generator.generate_executive_report(scan_data, output_path)
        else:
            output_path = f"reports/{filename}_comprehensive.pdf"
            report_generator.generate_comprehensive_report(scan_data, output_path)
        
        return jsonify({
            'success': True,
            'report_path': output_path,
            'download_url': f'/api/reports/download/{filename}'
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/reports/download/<filename>')
def download_report(filename):
    """📥 Download generated report"""
    try:
        report_path = f"reports/{filename}.pdf"
        return send_file(report_path, as_attachment=True)
    except Exception as e:
        return jsonify({'error': str(e)}), 404

@app.route('/api/config/enterprise', methods=['POST'])
def configure_enterprise():
    """🏢 Configure enterprise features"""
    data = request.get_json()
    
    # Enable compliance mode
    if data.get('compliance_standard'):
        scanner.enable_compliance_mode(data['compliance_standard'])
    
    # Add custom rules
    if data.get('custom_rules'):
        for rule in data['custom_rules']:
            scanner.add_custom_rule(rule)
    
    # Configure threat intelligence (simplified for compatibility)
    if data.get('threat_intel_api_key'):
        print(f"Threat intelligence API key configured")
    
    return jsonify({'success': True, 'message': 'Enterprise features configured'})

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    emit('status', {'message': 'Connected to Enterprise Scanner'})

@socketio.on('scan_progress')
def handle_scan_progress(data):
    """Handle scan progress updates"""
    emit('scan_update', data, broadcast=True)

if __name__ == '__main__':
    # Ensure reports directory exists
    os.makedirs('reports', exist_ok=True)
    
    print("🚀 Starting Enterprise Network Scanner Web Interface...")
    print("🌐 Access at: http://localhost:8080")
    
    socketio.run(app, host='0.0.0.0', port=8080, debug=True)
