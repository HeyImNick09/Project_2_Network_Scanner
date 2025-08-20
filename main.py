# 🚀 Enterprise Network Scanner - Main Application
"""
Main entry point for the Enterprise Network Scanner system.
Provides both CLI and web interface options for comprehensive security scanning.
"""

import sys
import os
import argparse
from pathlib import Path
import threading
import time

# Fix Windows console encoding for emojis
if sys.platform.startswith('win'):
    import codecs
    sys.stdout = codecs.getwriter('utf-8')(sys.stdout.buffer)
    sys.stderr = codecs.getwriter('utf-8')(sys.stderr.buffer)

# Add project root to Python path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from core.fallback_scanner import EnterpriseNetworkScanner
from threat_detection.simplified_detector import SimplifiedThreatDetector
from reporting.pdf_generator import SecurityReportGenerator
from ui.web_interface import app, socketio
from config.settings import Config

class EnterpriseSecurityScanner:
    """🏢 Main enterprise security scanner orchestrator"""
    
    def __init__(self):
        self.network_scanner = EnterpriseNetworkScanner()
        self.threat_detector = SimplifiedThreatDetector()
        self.report_generator = SecurityReportGenerator()
        self.config = Config()
        
        # Create necessary directories
        self._setup_directories()
    
    def _setup_directories(self):
        """Create required directories"""
        directories = ['reports', 'logs', 'database', 'temp']
        for directory in directories:
            os.makedirs(directory, exist_ok=True)
    
    def run_comprehensive_scan(self, targets: list, output_dir: str = "reports") -> dict:
        """🔍 Run complete security assessment"""
        print("🚀 Starting Enterprise Security Assessment...")
        
        # Network scanning
        print("🔍 Phase 1: Network Discovery & Port Scanning")
        network_results = self.network_scanner.comprehensive_scan(targets)
        
        # Threat detection on discovered hosts
        print("🛡️ Phase 2: Threat Detection & Malware Analysis")
        threat_scan_results = self.threat_detector.comprehensive_threat_scan(["C:\\Windows\\Temp", "C:\\Users"])
        threat_results = threat_scan_results.get('detections', [])
        
        # Combine results
        comprehensive_results = {
            **network_results,
            'threat_detections': len(threat_results),
            'threats': threat_results[:10],  # Limit for performance
            'scan_type': 'comprehensive',
            'enterprise_features_enabled': True
        }
        
        # Generate reports
        print("📄 Phase 3: Report Generation")
        timestamp = time.strftime('%Y%m%d_%H%M%S')
        report_base = f"{output_dir}/enterprise_scan_{timestamp}"
        
        # Generate multiple report formats
        reports = {
            'executive': self.report_generator.generate_executive_report(
                comprehensive_results, f"{report_base}_executive.pdf"
            ),
            'technical': self.report_generator.generate_comprehensive_report(
                comprehensive_results, f"{report_base}_technical.pdf"
            )
        }
        
        comprehensive_results['generated_reports'] = reports
        
        print("✅ Enterprise Security Assessment Complete!")
        print(f"📊 Results: {network_results.get('active_hosts', 0)} hosts, {network_results.get('open_ports', 0)} open ports")
        print(f"🛡️ Threats: {len(threat_results)} potential threats detected")
        print(f"📄 Reports: {len(reports)} professional reports generated")
        
        return comprehensive_results
    
    def start_web_interface(self, host: str = '0.0.0.0', port: int = 8080):
        """🌐 Start web interface"""
        print("🌐 Starting Enterprise Web Interface...")
        print(f"🔗 Access at: http://localhost:{port}")
        print("🛡️ Enterprise features enabled")
        
        socketio.run(app, host=host, port=port, debug=False)
    
    def start_real_time_monitoring(self, paths: list):
        """🔄 Start real-time threat monitoring"""
        print("🔄 Starting real-time monitoring...")
        
        def monitor_thread():
            self.threat_detector.real_time_monitor(paths)
        
        monitor = threading.Thread(target=monitor_thread, daemon=True)
        monitor.start()
        
        return monitor

def main():
    """🚀 Main application entry point"""
    parser = argparse.ArgumentParser(
        description="🛡️ Enterprise Network Scanner - Professional Security Assessment Tool"
    )
    
    parser.add_argument(
        '--mode', 
        choices=['web', 'cli', 'scan'], 
        default='web',
        help='Application mode: web interface, CLI, or direct scan'
    )
    
    parser.add_argument(
        '--targets', 
        nargs='+',
        help='Target networks or IPs to scan (e.g., 192.168.1.0/24 10.0.0.1)'
    )
    
    parser.add_argument(
        '--ports',
        default='1-1000',
        help='Port range to scan (default: 1-1000)'
    )
    
    parser.add_argument(
        '--output',
        default='reports',
        help='Output directory for reports'
    )
    
    parser.add_argument(
        '--enterprise',
        action='store_true',
        help='Enable enterprise features'
    )
    
    parser.add_argument(
        '--compliance',
        choices=['PCI_DSS', 'ISO_27001', 'NIST'],
        help='Enable compliance mode'
    )
    
    args = parser.parse_args()
    
    # Initialize scanner
    scanner = EnterpriseSecurityScanner()
    
    # Configure enterprise features
    if args.enterprise:
        scanner.network_scanner.enable_compliance_mode(args.compliance or 'ISO_27001')
        print("🏢 Enterprise features enabled")
    
    # Run based on mode
    if args.mode == 'web':
        scanner.start_web_interface()
    
    elif args.mode == 'cli':
        print("🛡️ Enterprise Network Scanner - CLI Mode")
        print("=" * 50)
        
        if not args.targets:
            print("❌ Error: --targets required for CLI mode")
            print("Example: python main.py --mode cli --targets 192.168.1.0/24")
            return
        
        results = scanner.run_comprehensive_scan(args.targets, args.output)
        
        # Display summary
        print("\n📊 SCAN SUMMARY")
        print("=" * 30)
        print(f"🎯 Targets: {len(args.targets)}")
        print(f"🖥️ Active Hosts: {results.get('active_hosts', 0)}")
        print(f"🔓 Open Ports: {results.get('open_ports', 0)}")
        print(f"🚨 Critical Issues: {results.get('risk_distribution', {}).get('CRITICAL', 0)}")
        print(f"⚠️ High Risk Issues: {results.get('risk_distribution', {}).get('HIGH', 0)}")
        print(f"📄 Reports Generated: {len(results.get('generated_reports', {}))}")
    
    elif args.mode == 'scan':
        if not args.targets:
            print("❌ Error: --targets required for scan mode")
            return
        
        # Quick scan mode
        print("⚡ Quick Scan Mode")
        results = scanner.network_scanner.comprehensive_scan(args.targets, args.ports)
        
        print(f"✅ Scan complete: {results.get('active_hosts', 0)} hosts found")
        for host_result in results.get('detailed_results', [])[:5]:  # Show first 5
            host = host_result.get('host')
            open_ports = sum(
                len(ports) for ports in host_result.get('protocols', {}).values()
            )
            print(f"  🖥️ {host}: {open_ports} open ports")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n🛑 Scanner stopped by user")
    except Exception as e:
        print(f"❌ Fatal error: {e}")
        sys.exit(1)
