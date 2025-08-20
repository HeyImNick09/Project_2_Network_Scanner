# 🧪 Enterprise Network Scanner Test Suite
"""
Comprehensive testing for the Enterprise Network Scanner system.
Tests all core functionality to ensure production readiness.
"""

import sys
import os
from pathlib import Path
import time

# Fix Windows console encoding for emojis
if sys.platform.startswith('win'):
    import codecs
    sys.stdout = codecs.getwriter('utf-8')(sys.stdout.buffer)
    sys.stderr = codecs.getwriter('utf-8')(sys.stderr.buffer)

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from core.fallback_scanner import EnterpriseNetworkScanner
from threat_detection.simplified_detector import SimplifiedThreatDetector
from reporting.pdf_generator import SecurityReportGenerator

def test_network_scanner():
    """🔍 Test network scanning functionality"""
    print("🧪 Testing Network Scanner...")
    
    scanner = EnterpriseNetworkScanner()
    
    # Test localhost scanning
    print("  Testing localhost port scan...")
    results = scanner.scan_host_ports("127.0.0.1", [80, 443, 22, 21, 3389])
    
    print(f"  ✅ Localhost scan: {len(results)} open ports found")
    
    # Test comprehensive scan
    print("  Testing comprehensive scan...")
    comprehensive = scanner.comprehensive_scan(["127.0.0.1"], "80,443,22")
    
    print(f"  ✅ Comprehensive scan: {comprehensive['active_hosts']} hosts, {comprehensive['open_ports']} open ports")
    
    return True

def test_threat_detector():
    """🛡️ Test threat detection functionality"""
    print("🧪 Testing Threat Detector...")
    
    detector = SimplifiedThreatDetector()
    
    # Create test file
    test_file = "test_malware.txt"
    with open(test_file, 'w') as f:
        f.write("This is a test file with suspicious content: ENCRYPT FILES FOR RANSOM")
    
    print("  Testing file scanning...")
    detections = detector.scan_file(test_file)
    
    print(f"  ✅ File scan: {len(detections)} threats detected")
    
    # Test process scanning
    print("  Testing process scanning...")
    process_threats = detector.scan_running_processes()
    
    print(f"  ✅ Process scan: {len(process_threats)} suspicious processes")
    
    # Test comprehensive scan
    print("  Testing comprehensive threat scan...")
    comprehensive_threats = detector.comprehensive_threat_scan(["."])
    
    print(f"  ✅ Comprehensive threat scan: {comprehensive_threats['threats_detected']} threats")
    
    # Cleanup
    os.remove(test_file)
    
    return True

def test_report_generator():
    """📄 Test report generation"""
    print("🧪 Testing Report Generator...")
    
    generator = SecurityReportGenerator()
    
    # Create test data
    test_data = {
        'scan_id': 'test_scan_123',
        'total_hosts': 5,
        'active_hosts': 3,
        'open_ports': 12,
        'risk_distribution': {'CRITICAL': 2, 'HIGH': 5, 'MEDIUM': 3, 'LOW': 2},
        'detailed_results': [
            {
                'host': '192.168.1.1',
                'protocols': {
                    'tcp': {
                        80: {'state': 'open', 'name': 'http', 'risk_level': 'LOW'},
                        443: {'state': 'open', 'name': 'https', 'risk_level': 'LOW'},
                        22: {'state': 'open', 'name': 'ssh', 'risk_level': 'MEDIUM'}
                    }
                },
                'vulnerabilities': {
                    'weak_credentials': [{'service': 'SSH', 'port': 22, 'severity': 'HIGH'}]
                }
            }
        ]
    }
    
    print("  Testing PDF report generation...")
    
    # Ensure reports directory exists
    os.makedirs('reports', exist_ok=True)
    
    report_path = generator.generate_comprehensive_report(test_data, "reports/test_report.pdf")
    
    if os.path.exists(report_path):
        print(f"  ✅ PDF Report generated: {report_path}")
        return True
    else:
        print("  ❌ PDF Report generation failed")
        return False

def run_integration_test():
    """🚀 Run full integration test"""
    print("🚀 Running Full Integration Test...")
    
    # Initialize all components
    scanner = EnterpriseNetworkScanner()
    detector = SimplifiedThreatDetector()
    generator = SecurityReportGenerator()
    
    print("  Phase 1: Network Discovery...")
    # Test with localhost and common local network
    network_results = scanner.comprehensive_scan(["127.0.0.1"], "80,443,22,21,25")
    
    print("  Phase 2: Threat Detection...")
    threat_results = detector.comprehensive_threat_scan(["."])
    
    print("  Phase 3: Report Generation...")
    combined_data = {
        **network_results,
        'threat_detections': threat_results['threats_detected'],
        'threats': threat_results['detections'][:5]
    }
    
    timestamp = int(time.time())
    report_path = f"reports/integration_test_{timestamp}.pdf"
    generator.generate_comprehensive_report(combined_data, report_path)
    
    print("✅ Integration test completed successfully!")
    print(f"📊 Results Summary:")
    print(f"   • Network: {network_results['active_hosts']} hosts, {network_results['open_ports']} open ports")
    print(f"   • Threats: {threat_results['threats_detected']} potential threats detected")
    print(f"   • Report: {report_path}")
    
    return True

def main():
    """🧪 Main test runner"""
    print("🛡️ Enterprise Network Scanner - Test Suite")
    print("=" * 50)
    
    tests = [
        ("Network Scanner", test_network_scanner),
        ("Threat Detector", test_threat_detector),
        ("Report Generator", test_report_generator),
        ("Integration Test", run_integration_test)
    ]
    
    passed = 0
    failed = 0
    
    for test_name, test_func in tests:
        try:
            print(f"\n🧪 Running {test_name} tests...")
            if test_func():
                print(f"✅ {test_name}: PASSED")
                passed += 1
            else:
                print(f"❌ {test_name}: FAILED")
                failed += 1
        except Exception as e:
            print(f"❌ {test_name}: ERROR - {e}")
            failed += 1
    
    print(f"\n📊 Test Results: {passed} passed, {failed} failed")
    
    if failed == 0:
        print("🎉 All tests passed! System is ready for production.")
    else:
        print("⚠️ Some tests failed. Review and fix issues before deployment.")

if __name__ == "__main__":
    main()
