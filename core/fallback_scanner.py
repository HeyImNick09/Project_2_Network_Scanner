# 🔧 Fallback Network Scanner (No Nmap Required)
"""
Windows-compatible network scanner that works without external dependencies.
Uses built-in Python libraries for network scanning and service detection.
"""

import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import List, Dict, Any, Optional, Tuple
import ipaddress
import subprocess
from datetime import datetime
import psutil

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

class FallbackNetworkScanner:
    """🔍 Pure Python network scanner (no external tools required)"""
    
    def __init__(self, max_threads: int = 50, timeout: int = 3):
        self.max_threads = max_threads
        self.timeout = timeout
        self.scan_results = []
        self.common_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 993: "IMAPS",
            995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL",
            3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Alt"
        }
        
    def validate_target(self, target: str) -> bool:
        """Validate if target is a valid IP or hostname"""
        try:
            # Try as IP address
            ipaddress.ip_address(target)
            return True
        except ValueError:
            try:
                # Try as hostname
                socket.gethostbyname(target)
                return True
            except socket.gaierror:
                return False
    
    def ping_host(self, host: str) -> bool:
        """🏓 Check if host is alive using ping"""
        try:
            # Use Windows ping command
            result = subprocess.run(
                ['ping', '-n', '1', '-w', '1000', host],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except:
            return False
    
    def scan_port(self, host: str, port: int) -> Optional[ScanResult]:
        """🔍 Scan a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            result = sock.connect_ex((host, port))
            sock.close()
            
            if result == 0:
                service_name = self.common_ports.get(port, f"port-{port}")
                risk_score = self._calculate_port_risk(port, service_name)
                
                return ScanResult(
                    host=host,
                    port=port,
                    state="open",
                    service=service_name,
                    version="unknown",
                    vulnerability_score=risk_score,
                    risk_level=self._get_risk_level(risk_score),
                    timestamp=datetime.now()
                )
        except Exception:
            pass
        
        return None
    
    def _calculate_port_risk(self, port: int, service: str) -> int:
        """🚨 Calculate risk score for port/service"""
        risk_score = 10  # Base score
        
        # High-risk ports
        high_risk_ports = [21, 23, 135, 139, 445, 1433, 3389, 5900]
        medium_risk_ports = [25, 110, 143, 993, 995, 1521, 3306]
        
        if port in high_risk_ports:
            risk_score += 60
        elif port in medium_risk_ports:
            risk_score += 30
        
        # Service-based risk
        high_risk_services = ["ftp", "telnet", "rlogin", "rsh"]
        medium_risk_services = ["ssh", "rdp", "vnc", "smtp"]
        
        service_lower = service.lower()
        if any(hrs in service_lower for hrs in high_risk_services):
            risk_score += 20
        elif any(mrs in service_lower for mrs in medium_risk_services):
            risk_score += 10
        
        return min(risk_score, 100)
    
    def _get_risk_level(self, score: int) -> str:
        """Convert risk score to level"""
        if score >= 80: return "CRITICAL"
        elif score >= 60: return "HIGH"
        elif score >= 40: return "MEDIUM"
        else: return "LOW"
    
    def scan_host_ports(self, host: str, ports: List[int]) -> List[ScanResult]:
        """🔍 Scan multiple ports on a single host"""
        if not self.ping_host(host):
            print(f"❌ Host {host} is not reachable")
            return []
        
        print(f"🔍 Scanning {len(ports)} ports on {host}...")
        results = []
        
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            future_to_port = {
                executor.submit(self.scan_port, host, port): port 
                for port in ports
            }
            
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    if result:
                        results.append(result)
                        print(f"✅ {host}:{port} - {result.service} ({result.risk_level})")
                except Exception as e:
                    print(f"❌ Error scanning {host}:{port} - {e}")
        
        self.scan_results.extend(results)
        return results
    
    def discover_network_hosts(self, network: str) -> List[str]:
        """🔍 Discover active hosts in network"""
        hosts = []
        
        try:
            network_obj = ipaddress.ip_network(network, strict=False)
            print(f"🔍 Discovering hosts in {network}...")
            
            # Limit host discovery for performance
            host_list = list(network_obj.hosts())[:50]  # Max 50 hosts
            
            with ThreadPoolExecutor(max_workers=20) as executor:
                future_to_host = {
                    executor.submit(self.ping_host, str(host)): str(host)
                    for host in host_list
                }
                
                for future in as_completed(future_to_host):
                    host = future_to_host[future]
                    try:
                        if future.result():
                            hosts.append(host)
                            print(f"✅ Found active host: {host}")
                    except Exception:
                        pass
        
        except Exception as e:
            print(f"❌ Host discovery error: {e}")
        
        return hosts
    
    def comprehensive_scan(self, targets: List[str], port_range: str = "1-1000") -> Dict[str, Any]:
        """🚀 Comprehensive network security scan"""
        print(f"🚀 Starting comprehensive scan...")
        
        # Parse port range
        if '-' in port_range:
            start_port, end_port = map(int, port_range.split('-'))
            ports = list(range(start_port, min(end_port + 1, 1001)))  # Limit to 1000 ports max
        else:
            ports = [int(p) for p in port_range.split(',')]
        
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
        
        all_hosts = []
        
        # Process targets
        for target in targets:
            if '/' in target:  # Network range
                discovered_hosts = self.discover_network_hosts(target)
                all_hosts.extend(discovered_hosts)
            else:  # Single host
                if self.validate_target(target):
                    all_hosts.append(target)
        
        scan_summary["total_hosts"] = len(all_hosts)
        
        # Scan each host
        for host in all_hosts:
            host_results = self.scan_host_ports(host, ports)
            
            if host_results:
                scan_summary["active_hosts"] += 1
                
                # Create host result structure
                host_data = {
                    "host": host,
                    "state": "up",
                    "protocols": {"tcp": {}},
                    "vulnerabilities": self._check_host_vulnerabilities(host, host_results)
                }
                
                # Process port results
                for result in host_results:
                    scan_summary["total_ports_scanned"] += 1
                    if result.state == "open":
                        scan_summary["open_ports"] += 1
                        scan_summary["risk_distribution"][result.risk_level] += 1
                        
                        host_data["protocols"]["tcp"][result.port] = {
                            "state": result.state,
                            "name": result.service,
                            "risk_level": result.risk_level,
                            "risk_score": result.vulnerability_score
                        }
                
                scan_summary["detailed_results"].append(host_data)
        
        scan_summary["vulnerabilities_found"] = sum(scan_summary["risk_distribution"].values())
        
        print(f"✅ Scan completed: {scan_summary['active_hosts']}/{scan_summary['total_hosts']} hosts active")
        print(f"🔓 Open ports: {scan_summary['open_ports']}")
        print(f"⚠️ Vulnerabilities: {scan_summary['vulnerabilities_found']}")
        
        return scan_summary
    
    def _check_host_vulnerabilities(self, host: str, port_results: List[ScanResult]) -> Dict[str, List]:
        """Check for common vulnerabilities on host"""
        vulnerabilities = {
            "weak_credentials": [],
            "outdated_services": [],
            "misconfigurations": []
        }
        
        for result in port_results:
            if result.state == "open":
                # Check for insecure services
                if result.service.lower() in ["ftp", "telnet", "rlogin"]:
                    vulnerabilities["misconfigurations"].append({
                        "service": result.service,
                        "port": result.port,
                        "issue": f"Insecure protocol {result.service} detected",
                        "severity": "HIGH"
                    })
                
                # Check for database services (potential credential issues)
                if result.service.lower() in ["mssql", "mysql", "postgresql"]:
                    vulnerabilities["weak_credentials"].append({
                        "service": result.service,
                        "port": result.port,
                        "issue": "Database service may have weak credentials",
                        "severity": "MEDIUM"
                    })
        
        return vulnerabilities
    
    def get_scan_statistics(self) -> Dict[str, Any]:
        """📊 Get scan statistics"""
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
            "top_services": self._get_top_services()
        }
        
        return stats
    
    def _get_top_services(self) -> List[Tuple[str, int]]:
        """Get most common services found"""
        service_counts = {}
        for result in self.scan_results:
            if result.state == "open":
                service_counts[result.service] = service_counts.get(result.service, 0) + 1
        
        return sorted(service_counts.items(), key=lambda x: x[1], reverse=True)[:10]

class EnterpriseNetworkScanner(FallbackNetworkScanner):
    """🏢 Enterprise-enhanced fallback scanner"""
    
    def __init__(self, max_threads: int = 100, timeout: int = 5):
        super().__init__(max_threads, timeout)
        self.compliance_mode = False
        self.custom_rules = []
    
    def enable_compliance_mode(self, standard: str = "ISO_27001"):
        """Enable compliance scanning"""
        self.compliance_mode = True
        self.compliance_standard = standard
        print(f"🏢 Compliance mode enabled: {standard}")
    
    def add_custom_rule(self, rule: Dict[str, Any]):
        """Add custom scanning rule"""
        self.custom_rules.append(rule)
        print(f"📋 Custom rule added: {rule.get('name', 'Unnamed rule')}")
    
    def generate_executive_summary(self) -> Dict[str, Any]:
        """📈 Generate executive summary"""
        stats = self.get_scan_statistics()
        
        if not self.scan_results:
            return {"message": "No scan data available for executive summary"}
        
        # Calculate security score
        total_risk = sum(r.vulnerability_score for r in self.scan_results)
        max_risk = len(self.scan_results) * 100
        security_score = max(0, 100 - (total_risk / max_risk * 100)) if max_risk > 0 else 100
        
        summary = {
            "overall_security_score": round(security_score, 1),
            "security_grade": self._get_security_grade(security_score),
            "critical_findings": stats["risk_distribution"]["CRITICAL"],
            "high_risk_findings": stats["risk_distribution"]["HIGH"],
            "total_vulnerabilities": sum(stats["risk_distribution"].values()),
            "network_exposure": {
                "total_open_ports": stats["open_ports"],
                "unique_hosts": stats["unique_hosts"]
            },
            "recommendations": self._generate_recommendations(stats)
        }
        
        return summary
    
    def _get_security_grade(self, score: float) -> str:
        """Convert security score to grade"""
        if score >= 90: return "A"
        elif score >= 80: return "B"
        elif score >= 70: return "C"
        elif score >= 60: return "D"
        else: return "F"
    
    def _generate_recommendations(self, stats: Dict[str, Any]) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []
        
        if stats["risk_distribution"]["CRITICAL"] > 0:
            recommendations.append("🚨 URGENT: Address critical vulnerabilities immediately")
        
        if stats["risk_distribution"]["HIGH"] > 3:
            recommendations.append("⚠️ HIGH: Multiple high-risk services - review security")
        
        if stats["open_ports"] > 20:
            recommendations.append("🔒 Consider closing unnecessary open ports")
        
        if not recommendations:
            recommendations.append("✅ Good security posture - maintain current practices")
        
        return recommendations
