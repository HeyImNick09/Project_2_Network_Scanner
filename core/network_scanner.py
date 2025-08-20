# 🔧 Core Network Scanner Engine
"""
Enterprise-grade network scanning engine with Nmap integration.
Handles port scanning, service detection, and vulnerability identification.
"""

import nmap
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import List, Dict, Any, Optional, Tuple
import ipaddress
import subprocess
import json
from datetime import datetime

@dataclass
class ScanResult:
    """Structured scan result data"""
    host: str
    port: int
    state: str
    service: str
    version: str
    vulnerability_score: int
    risk_level: str
    timestamp: datetime

class NetworkScanner:
    """Enterprise network scanner with advanced capabilities"""
    
    def __init__(self, max_threads: int = 100, timeout: int = 30):
        self.max_threads = max_threads
        self.timeout = timeout
        self.nm = nmap.PortScanner()
        self.scan_results = []
        self.active_scans = 0
        
    def validate_target(self, target: str) -> bool:
        """Validate if target is a valid IP or network range"""
        try:
            ipaddress.ip_network(target, strict=False)
            return True
        except ValueError:
            try:
                socket.gethostbyname(target)
                return True
            except socket.gaierror:
                return False
    
    def discover_hosts(self, network: str) -> List[str]:
        """🔍 Discover active hosts in network range"""
        print(f"🔍 Discovering hosts in {network}...")
        
        try:
            # Use nmap for host discovery
            self.nm.scan(hosts=network, arguments='-sn')
            hosts = []
            
            for host in self.nm.all_hosts():
                if self.nm[host].state() == 'up':
                    hosts.append(host)
                    print(f"✅ Found active host: {host}")
            
            return hosts
        except Exception as e:
            print(f"❌ Host discovery failed: {e}")
            return []
    
    def scan_port_range(self, host: str, ports: str = "1-1000") -> Dict[str, Any]:
        """🔍 Scan specific port range on target host"""
        print(f"🔍 Scanning ports {ports} on {host}...")
        
        try:
            # Comprehensive nmap scan with service detection
            self.nm.scan(
                hosts=host,
                ports=ports,
                arguments='-sV -sC -O --script vuln'
            )
            
            if host not in self.nm.all_hosts():
                return {"error": f"Host {host} not reachable"}
            
            host_data = self.nm[host]
            scan_data = {
                "host": host,
                "state": host_data.state(),
                "protocols": {},
                "os_detection": {},
                "vulnerabilities": []
            }
            
            # Process each protocol (TCP/UDP)
            for protocol in host_data.all_protocols():
                ports_data = host_data[protocol].keys()
                scan_data["protocols"][protocol] = {}
                
                for port in ports_data:
                    port_info = host_data[protocol][port]
                    
                    # Calculate risk score
                    risk_score = self._calculate_port_risk(port, port_info)
                    
                    scan_data["protocols"][protocol][port] = {
                        "state": port_info["state"],
                        "name": port_info.get("name", "unknown"),
                        "product": port_info.get("product", ""),
                        "version": port_info.get("version", ""),
                        "extrainfo": port_info.get("extrainfo", ""),
                        "risk_score": risk_score,
                        "risk_level": self._get_risk_level(risk_score)
                    }
                    
                    # Store individual scan result
                    result = ScanResult(
                        host=host,
                        port=port,
                        state=port_info["state"],
                        service=port_info.get("name", "unknown"),
                        version=port_info.get("version", ""),
                        vulnerability_score=risk_score,
                        risk_level=self._get_risk_level(risk_score),
                        timestamp=datetime.now()
                    )
                    self.scan_results.append(result)
            
            # OS Detection
            if 'osmatch' in host_data:
                scan_data["os_detection"] = host_data['osmatch']
            
            return scan_data
            
        except Exception as e:
            return {"error": f"Scan failed: {str(e)}"}
    
    def _calculate_port_risk(self, port: int, port_info: Dict) -> int:
        """🚨 Calculate risk score for discovered port/service"""
        risk_score = 0
        
        # High-risk ports
        high_risk_ports = [21, 23, 135, 139, 445, 1433, 3389, 5900]
        medium_risk_ports = [25, 110, 143, 993, 995, 1521, 3306]
        
        if port in high_risk_ports:
            risk_score += 70
        elif port in medium_risk_ports:
            risk_score += 40
        else:
            risk_score += 10
        
        # Service-based risk assessment
        service = port_info.get("name", "").lower()
        version = port_info.get("version", "").lower()
        
        # Check for known vulnerable services
        if any(vuln in service for vuln in ["ftp", "telnet", "rlogin"]):
            risk_score += 30
        
        if any(vuln in service for vuln in ["ssh", "rdp", "vnc"]):
            risk_score += 20
        
        # Version-based vulnerabilities (simplified)
        if "apache" in service and any(old in version for old in ["2.2", "2.0"]):
            risk_score += 25
        
        if "openssh" in service and any(old in version for old in ["6.", "7.0", "7.1"]):
            risk_score += 20
        
        return min(risk_score, 100)  # Cap at 100
    
    def _get_risk_level(self, score: int) -> str:
        """🎯 Convert numeric risk score to categorical level"""
        if score >= 80:
            return "CRITICAL"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        else:
            return "LOW"
    
    def scan_common_vulnerabilities(self, host: str) -> Dict[str, Any]:
        """🛡️ Scan for common vulnerabilities and misconfigurations"""
        vulnerabilities = {
            "weak_credentials": [],
            "outdated_services": [],
            "misconfigurations": [],
            "known_exploits": []
        }
        
        # Check for weak credentials (simulated)
        weak_creds = [
            ("admin", "admin"), ("root", "root"), ("admin", "password"),
            ("user", "user"), ("admin", "123456"), ("guest", "guest")
        ]
        
        # Test SSH weak credentials (port 22)
        if self._is_port_open(host, 22):
            vulnerabilities["weak_credentials"].append({
                "service": "SSH",
                "port": 22,
                "issue": "Potentially weak credentials detected",
                "severity": "HIGH"
            })
        
        # Test FTP anonymous access (port 21)
        if self._is_port_open(host, 21):
            vulnerabilities["misconfigurations"].append({
                "service": "FTP",
                "port": 21,
                "issue": "Anonymous FTP access may be enabled",
                "severity": "MEDIUM"
            })
        
        # Check for Telnet (inherently insecure)
        if self._is_port_open(host, 23):
            vulnerabilities["known_exploits"].append({
                "service": "Telnet",
                "port": 23,
                "issue": "Unencrypted remote access protocol",
                "severity": "HIGH"
            })
        
        return vulnerabilities
    
    def _is_port_open(self, host: str, port: int) -> bool:
        """Check if specific port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except:
            return False
    
    def comprehensive_scan(self, targets: List[str], ports: str = "1-1000") -> Dict[str, Any]:
        """🚀 Enterprise-level comprehensive network scan"""
        print(f"🚀 Starting comprehensive scan of {len(targets)} targets...")
        
        scan_summary = {
            "scan_id": f"scan_{int(time.time())}",
            "timestamp": datetime.now().isoformat(),
            "targets": targets,
            "total_hosts": 0,
            "active_hosts": 0,
            "total_ports_scanned": 0,
            "open_ports": 0,
            "vulnerabilities_found": 0,
            "risk_distribution": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "detailed_results": []
        }
        
        # Multi-threaded scanning for enterprise performance
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            future_to_host = {}
            
            for target in targets:
                if self.validate_target(target):
                    # Discover hosts if network range
                    if '/' in target:
                        hosts = self.discover_hosts(target)
                    else:
                        hosts = [target]
                    
                    scan_summary["total_hosts"] += len(hosts)
                    
                    # Submit scan jobs
                    for host in hosts:
                        future = executor.submit(self._scan_single_host, host, ports)
                        future_to_host[future] = host
            
            # Collect results
            for future in as_completed(future_to_host):
                host = future_to_host[future]
                try:
                    result = future.result()
                    if "error" not in result:
                        scan_summary["active_hosts"] += 1
                        scan_summary["detailed_results"].append(result)
                        
                        # Update statistics
                        for protocol in result.get("protocols", {}):
                            for port_data in result["protocols"][protocol].values():
                                scan_summary["total_ports_scanned"] += 1
                                if port_data["state"] == "open":
                                    scan_summary["open_ports"] += 1
                                    risk_level = port_data["risk_level"]
                                    scan_summary["risk_distribution"][risk_level] += 1
                
                except Exception as e:
                    print(f"❌ Scan failed for {host}: {e}")
        
        print(f"✅ Scan completed: {scan_summary['active_hosts']}/{scan_summary['total_hosts']} hosts active")
        return scan_summary
    
    def _scan_single_host(self, host: str, ports: str) -> Dict[str, Any]:
        """Scan a single host (used in threading)"""
        result = self.scan_port_range(host, ports)
        
        # Add vulnerability scan
        if "error" not in result:
            vulnerabilities = self.scan_common_vulnerabilities(host)
            result["vulnerabilities"] = vulnerabilities
        
        return result
    
    def get_scan_statistics(self) -> Dict[str, Any]:
        """📊 Get comprehensive scan statistics"""
        if not self.scan_results:
            return {"message": "No scan data available"}
        
        stats = {
            "total_scans": len(self.scan_results),
            "unique_hosts": len(set(r.host for r in self.scan_results)),
            "open_ports": len([r for r in self.scan_results if r.state == "open"]),
            "risk_distribution": {
                "CRITICAL": len([r for r in self.scan_results if r.risk_level == "CRITICAL"]),
                "HIGH": len([r for r in self.scan_results if r.risk_level == "HIGH"]),
                "MEDIUM": len([r for r in self.scan_results if r.risk_level == "MEDIUM"]),
                "LOW": len([r for r in self.scan_results if r.risk_level == "LOW"])
            },
            "top_services": self._get_top_services(),
            "most_vulnerable_hosts": self._get_most_vulnerable_hosts()
        }
        
        return stats
    
    def _get_top_services(self) -> List[Tuple[str, int]]:
        """Get most common services found"""
        service_counts = {}
        for result in self.scan_results:
            if result.state == "open":
                service_counts[result.service] = service_counts.get(result.service, 0) + 1
        
        return sorted(service_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    
    def _get_most_vulnerable_hosts(self) -> List[Tuple[str, float]]:
        """Get hosts with highest average vulnerability scores"""
        host_scores = {}
        host_counts = {}
        
        for result in self.scan_results:
            if result.host not in host_scores:
                host_scores[result.host] = 0
                host_counts[result.host] = 0
            
            host_scores[result.host] += result.vulnerability_score
            host_counts[result.host] += 1
        
        # Calculate averages
        host_averages = {
            host: host_scores[host] / host_counts[host] 
            for host in host_scores
        }
        
        return sorted(host_averages.items(), key=lambda x: x[1], reverse=True)[:10]

class EnterpriseNetworkScanner(NetworkScanner):
    """🏢 Enterprise-enhanced scanner with advanced features"""
    
    def __init__(self, max_threads: int = 200, timeout: int = 60):
        super().__init__(max_threads, timeout)
        self.compliance_mode = False
        self.custom_rules = []
        self.threat_intelligence = {}
    
    def enable_compliance_mode(self, standard: str = "ISO_27001"):
        """Enable compliance scanning for specific standards"""
        self.compliance_mode = True
        self.compliance_standard = standard
        print(f"🏢 Compliance mode enabled: {standard}")
    
    def add_custom_rule(self, rule: Dict[str, Any]):
        """Add custom scanning rule for organization-specific requirements"""
        self.custom_rules.append(rule)
        print(f"📋 Custom rule added: {rule.get('name', 'Unnamed rule')}")
    
    def scan_with_threat_intelligence(self, targets: List[str]) -> Dict[str, Any]:
        """🧠 Enhanced scan with threat intelligence integration"""
        print("🧠 Starting threat intelligence-enhanced scan...")
        
        # Perform base scan
        base_results = self.comprehensive_scan(targets)
        
        # Enhance with threat intelligence
        for result in base_results["detailed_results"]:
            host = result["host"]
            
            # Check against threat intelligence feeds (simulated)
            threat_info = self._check_threat_intelligence(host)
            result["threat_intelligence"] = threat_info
            
            # Apply custom rules
            custom_findings = self._apply_custom_rules(result)
            result["custom_findings"] = custom_findings
        
        return base_results
    
    def _check_threat_intelligence(self, host: str) -> Dict[str, Any]:
        """Check host against threat intelligence feeds"""
        # Simulated threat intelligence check
        # In production, this would integrate with real threat feeds
        return {
            "reputation_score": 85,  # 0-100, higher is better
            "known_malicious": False,
            "threat_categories": [],
            "last_seen_malicious": None,
            "confidence": "medium"
        }
    
    def _apply_custom_rules(self, scan_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Apply organization-specific custom rules"""
        findings = []
        
        for rule in self.custom_rules:
            # Example custom rule application
            if rule.get("type") == "port_policy":
                forbidden_ports = rule.get("forbidden_ports", [])
                for protocol in scan_result.get("protocols", {}):
                    for port in scan_result["protocols"][protocol]:
                        if int(port) in forbidden_ports:
                            findings.append({
                                "rule": rule["name"],
                                "severity": rule.get("severity", "MEDIUM"),
                                "finding": f"Forbidden port {port} is open",
                                "recommendation": f"Close port {port} per policy"
                            })
        
        return findings
    
    def generate_executive_summary(self) -> Dict[str, Any]:
        """📈 Generate executive-level summary for management"""
        stats = self.get_scan_statistics()
        
        # Calculate overall security posture score
        total_risk_points = sum(r.vulnerability_score for r in self.scan_results)
        max_possible_risk = len(self.scan_results) * 100
        security_score = max(0, 100 - (total_risk_points / max_possible_risk * 100)) if max_possible_risk > 0 else 100
        
        summary = {
            "overall_security_score": round(security_score, 1),
            "security_grade": self._get_security_grade(security_score),
            "critical_findings": stats["risk_distribution"]["CRITICAL"],
            "high_risk_findings": stats["risk_distribution"]["HIGH"],
            "total_vulnerabilities": sum(stats["risk_distribution"].values()),
            "network_exposure": {
                "total_open_ports": stats["open_ports"],
                "high_risk_services": len([s for s, _ in stats["top_services"] if s in ["ftp", "telnet", "rlogin"]])
            },
            "recommendations": self._generate_recommendations(stats),
            "compliance_status": "NEEDS_REVIEW" if stats["risk_distribution"]["CRITICAL"] > 0 else "ACCEPTABLE"
        }
        
        return summary
    
    def _get_security_grade(self, score: float) -> str:
        """Convert security score to letter grade"""
        if score >= 90: return "A"
        elif score >= 80: return "B"
        elif score >= 70: return "C"
        elif score >= 60: return "D"
        else: return "F"
    
    def _generate_recommendations(self, stats: Dict[str, Any]) -> List[str]:
        """Generate actionable security recommendations"""
        recommendations = []
        
        if stats["risk_distribution"]["CRITICAL"] > 0:
            recommendations.append("🚨 URGENT: Address critical vulnerabilities immediately")
        
        if stats["risk_distribution"]["HIGH"] > 5:
            recommendations.append("⚠️ HIGH: Multiple high-risk services detected - review and secure")
        
        # Service-specific recommendations
        top_services = dict(stats["top_services"])
        if "ftp" in top_services:
            recommendations.append("🔒 Replace FTP with SFTP for secure file transfer")
        
        if "telnet" in top_services:
            recommendations.append("🔐 Replace Telnet with SSH for secure remote access")
        
        if not recommendations:
            recommendations.append("✅ Good security posture - maintain current practices")
        
        return recommendations
