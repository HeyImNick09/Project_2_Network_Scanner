# 🛡️ Simplified Threat Detection Engine
"""
Windows-compatible threat detection system without complex dependencies.
Focuses on file analysis, behavioral patterns, and network threat detection.
"""

import os
import re
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from datetime import datetime
import concurrent.futures
import psutil

@dataclass
class ThreatDetection:
    """Structured threat detection result"""
    file_path: str
    threat_type: str
    threat_name: str
    severity: str
    confidence: float
    description: str
    remediation: str
    timestamp: datetime

class SimplifiedThreatDetector:
    """🛡️ Simplified but comprehensive threat detector"""
    
    def __init__(self):
        self.threat_signatures = self._load_threat_signatures()
        self.scan_results = []
        
    def _load_threat_signatures(self) -> Dict[str, Any]:
        """Load comprehensive threat signature database"""
        return {
            # 🦠 Virus Signatures (Based on research)
            "boot_sector_virus": {
                "file_patterns": [rb"BOOT.*SECTOR", rb"MBR.*VIRUS", rb"BOOTKIT"],
                "file_locations": ["boot.ini", "bootmgr"],
                "severity": "CRITICAL",
                "description": "Boot sector virus - infects system boot area"
            },
            
            "file_infector": {
                "file_patterns": [rb"PE.*INFECT", rb"EXECUTABLE.*VIRUS", rb"ENTRY.*POINT"],
                "file_extensions": [".exe", ".com", ".scr", ".pif", ".bat"],
                "severity": "HIGH",
                "description": "File infector virus - attaches to executable files"
            },
            
            "macro_virus": {
                "file_patterns": [rb"VBA.*MALICIOUS", rb"MACRO.*VIRUS", rb"OFFICE.*EXPLOIT"],
                "file_extensions": [".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"],
                "severity": "MEDIUM",
                "description": "Macro virus - infects documents with malicious macros"
            },
            
            "ransomware": {
                "file_patterns": [
                    rb"ENCRYPT.*FILES", rb"RANSOM.*NOTE", rb"CRYPTO.*LOCKER",
                    rb"PAY.*BITCOIN", rb"DECRYPT.*KEY", rb"YOUR.*FILES.*ENCRYPTED"
                ],
                "file_extensions": [".encrypted", ".locked", ".crypto", ".crypt"],
                "severity": "CRITICAL",
                "description": "Ransomware - encrypts data for ransom payment"
            },
            
            "trojan": {
                "file_patterns": [
                    rb"TROJAN.*HORSE", rb"BACKDOOR.*ACCESS", rb"REMOTE.*CONTROL",
                    rb"KEYLOG", rb"PASSWORD.*STEAL"
                ],
                "severity": "HIGH",
                "description": "Trojan horse - disguised malicious software"
            },
            
            "rootkit": {
                "file_patterns": [
                    rb"ROOTKIT", rb"KERNEL.*HOOK", rb"SYSTEM.*HIDE",
                    rb"DRIVER.*MALICIOUS", rb"STEALTH.*MODE"
                ],
                "severity": "CRITICAL",
                "description": "Rootkit - low-level system compromise"
            },
            
            "spyware": {
                "file_patterns": [
                    rb"KEYLOG", rb"SCREEN.*CAPTURE", rb"DATA.*STEAL",
                    rb"CREDENTIAL.*HARVEST", rb"PERSONAL.*INFO"
                ],
                "severity": "HIGH",
                "description": "Spyware - covertly gathers personal information"
            },
            
            "worm": {
                "file_patterns": [
                    rb"NETWORK.*WORM", rb"SELF.*REPLICATE", rb"LATERAL.*MOVEMENT",
                    rb"PROPAGATE.*NETWORK", rb"AUTO.*SPREAD"
                ],
                "severity": "HIGH",
                "description": "Network worm - self-replicating malware"
            }
        }
    
    def scan_file(self, file_path: str) -> List[ThreatDetection]:
        """🔍 Comprehensive file threat analysis"""
        detections = []
        
        if not os.path.exists(file_path):
            return detections
        
        try:
            file_size = os.path.getsize(file_path)
            
            # Skip very large files for performance
            if file_size > 50 * 1024 * 1024:  # 50MB limit
                return detections
            
            # Read file content
            with open(file_path, 'rb') as f:
                content = f.read()
            
            # File hash analysis
            file_hash = hashlib.sha256(content).hexdigest()
            hash_detection = self._check_known_malware_hashes(file_hash, file_path)
            if hash_detection:
                detections.append(hash_detection)
            
            # Signature-based detection
            signature_detections = self._signature_scan(content, file_path)
            detections.extend(signature_detections)
            
            # Behavioral analysis
            behavioral_detections = self._behavioral_analysis(file_path, content)
            detections.extend(behavioral_detections)
            
            # File extension analysis
            extension_detections = self._analyze_file_extension(file_path, content)
            detections.extend(extension_detections)
            
        except Exception as e:
            print(f"❌ Error scanning {file_path}: {e}")
        
        return detections
    
    def _signature_scan(self, content: bytes, file_path: str) -> List[ThreatDetection]:
        """Pattern-based signature scanning"""
        detections = []
        
        for threat_type, signature_data in self.threat_signatures.items():
            patterns = signature_data.get("file_patterns", [])
            
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    detection = ThreatDetection(
                        file_path=file_path,
                        threat_type="MALWARE",
                        threat_name=threat_type.replace("_", " ").title(),
                        severity=signature_data["severity"],
                        confidence=0.80,
                        description=signature_data["description"],
                        remediation=f"Quarantine and remove {threat_type}",
                        timestamp=datetime.now()
                    )
                    detections.append(detection)
                    break  # One detection per threat type
        
        return detections
    
    def _behavioral_analysis(self, file_path: str, content: bytes) -> List[ThreatDetection]:
        """🎯 Behavioral pattern analysis"""
        detections = []
        
        # Suspicious command patterns
        suspicious_commands = [
            (rb"cmd\.exe.*\/c", "Command execution"),
            (rb"powershell.*-enc", "Encoded PowerShell"),
            (rb"net\s+user.*\/add", "User account creation"),
            (rb"reg\s+add.*HKLM", "Registry modification"),
            (rb"schtasks.*\/create", "Scheduled task creation"),
            (rb"wmic.*process.*call.*create", "WMI process creation"),
            (rb"certutil.*-decode", "Certificate utility abuse"),
            (rb"bitsadmin.*\/transfer", "BITS admin file transfer")
        ]
        
        found_patterns = []
        for pattern, description in suspicious_commands:
            if re.search(pattern, content, re.IGNORECASE):
                found_patterns.append(description)
        
        if len(found_patterns) >= 2:
            detection = ThreatDetection(
                file_path=file_path,
                threat_type="BEHAVIORAL",
                threat_name="Suspicious System Commands",
                severity="MEDIUM" if len(found_patterns) < 4 else "HIGH",
                confidence=0.70,
                description=f"Multiple suspicious patterns: {', '.join(found_patterns)}",
                remediation="Review file for malicious behavior and consider quarantine",
                timestamp=datetime.now()
            )
            detections.append(detection)
        
        # Check for obfuscation/packing
        if self._detect_obfuscation(content):
            detection = ThreatDetection(
                file_path=file_path,
                threat_type="SUSPICIOUS",
                threat_name="Obfuscated Code",
                severity="MEDIUM",
                confidence=0.65,
                description="File appears to contain obfuscated or packed code",
                remediation="Analyze with advanced tools or sandbox environment",
                timestamp=datetime.now()
            )
            detections.append(detection)
        
        return detections
    
    def _detect_obfuscation(self, content: bytes) -> bool:
        """Detect code obfuscation or packing"""
        # High entropy indicates possible encryption/packing
        if len(content) < 100:
            return False
        
        # Calculate byte frequency entropy
        byte_counts = [0] * 256
        for byte in content:
            byte_counts[byte] += 1
        
        entropy = 0
        content_length = len(content)
        for count in byte_counts:
            if count > 0:
                p = count / content_length
                entropy -= p * (p.bit_length() - 1) if p > 0 else 0
        
        # High entropy (>7.5) suggests obfuscation
        return entropy > 7.5
    
    def _analyze_file_extension(self, file_path: str, content: bytes) -> List[ThreatDetection]:
        """Analyze file based on extension and content mismatch"""
        detections = []
        
        file_ext = Path(file_path).suffix.lower()
        
        # Suspicious double extensions
        suspicious_extensions = [
            ".pdf.exe", ".doc.exe", ".jpg.exe", ".txt.exe",
            ".mp3.exe", ".avi.exe", ".zip.exe"
        ]
        
        for sus_ext in suspicious_extensions:
            if file_path.lower().endswith(sus_ext):
                detection = ThreatDetection(
                    file_path=file_path,
                    threat_type="SUSPICIOUS",
                    threat_name="Double Extension",
                    severity="HIGH",
                    confidence=0.85,
                    description=f"Suspicious double extension: {sus_ext}",
                    remediation="Verify file legitimacy before opening",
                    timestamp=datetime.now()
                )
                detections.append(detection)
        
        # Check for executable content in non-executable extensions
        if file_ext in ['.txt', '.jpg', '.pdf', '.doc'] and content.startswith(b'MZ'):
            detection = ThreatDetection(
                file_path=file_path,
                threat_type="SUSPICIOUS",
                threat_name="Disguised Executable",
                severity="HIGH",
                confidence=0.90,
                description="Executable content in non-executable file",
                remediation="File may be disguised malware - quarantine immediately",
                timestamp=datetime.now()
            )
            detections.append(detection)
        
        return detections
    
    def _check_known_malware_hashes(self, file_hash: str, file_path: str) -> Optional[ThreatDetection]:
        """Check against known malware hash database"""
        # Simulated known malware hashes (in production, integrate with VirusTotal API)
        known_hashes = {
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
                "name": "Empty File", "type": "Suspicious", "severity": "LOW"
            },
            # Add more known malware hashes here
        }
        
        if file_hash in known_hashes:
            malware_info = known_hashes[file_hash]
            return ThreatDetection(
                file_path=file_path,
                threat_type=malware_info["type"].upper(),
                threat_name=malware_info["name"],
                severity=malware_info["severity"],
                confidence=0.95,
                description=f"Known malware detected: {malware_info['name']}",
                remediation="Immediate quarantine and removal required",
                timestamp=datetime.now()
            )
        
        return None
    
    def scan_directory(self, directory_path: str, recursive: bool = True) -> List[ThreatDetection]:
        """🗂️ Comprehensive directory scanning"""
        all_detections = []
        
        print(f"🗂️ Scanning directory: {directory_path}")
        
        try:
            path = Path(directory_path)
            
            if not path.exists():
                print(f"❌ Directory not found: {directory_path}")
                return all_detections
            
            # Get files to scan
            if recursive:
                files = list(path.rglob("*"))
            else:
                files = list(path.glob("*"))
            
            files = [f for f in files if f.is_file()]
            
            # Filter to relevant file types for performance
            relevant_extensions = {
                '.exe', '.com', '.scr', '.pif', '.bat', '.cmd', '.ps1',
                '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
                '.pdf', '.zip', '.rar', '.7z', '.dll', '.sys'
            }
            
            filtered_files = [
                f for f in files 
                if f.suffix.lower() in relevant_extensions or f.stat().st_size < 1024 * 1024  # Include small files
            ]
            
            print(f"📁 Scanning {len(filtered_files)} relevant files out of {len(files)} total")
            
            # Multi-threaded scanning
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                future_to_file = {
                    executor.submit(self.scan_file, str(file)): file 
                    for file in filtered_files[:100]  # Limit for demo
                }
                
                for future in concurrent.futures.as_completed(future_to_file):
                    file_path = future_to_file[future]
                    try:
                        file_detections = future.result()
                        all_detections.extend(file_detections)
                        
                        if file_detections:
                            print(f"⚠️ Threats found in {file_path.name}: {len(file_detections)}")
                    
                    except Exception as e:
                        print(f"❌ Error scanning {file_path}: {e}")
        
        except Exception as e:
            print(f"❌ Directory scan error: {e}")
        
        self.scan_results.extend(all_detections)
        return all_detections
    
    def scan_running_processes(self) -> List[ThreatDetection]:
        """🔍 Scan running processes for suspicious activity"""
        detections = []
        
        print("🔍 Scanning running processes...")
        
        try:
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
                try:
                    proc_info = proc.info
                    
                    # Check for suspicious process names
                    suspicious_names = [
                        'cryptolocker', 'wannacry', 'petya', 'badrabbit',
                        'keylogger', 'backdoor', 'trojan', 'virus'
                    ]
                    
                    proc_name = proc_info['name'].lower() if proc_info['name'] else ''
                    
                    for sus_name in suspicious_names:
                        if sus_name in proc_name:
                            detection = ThreatDetection(
                                file_path=proc_info.get('exe', 'Unknown'),
                                threat_type="PROCESS",
                                threat_name=f"Suspicious Process: {proc_name}",
                                severity="HIGH",
                                confidence=0.75,
                                description=f"Running process with suspicious name: {proc_name}",
                                remediation="Terminate process and investigate executable",
                                timestamp=datetime.now()
                            )
                            detections.append(detection)
                    
                    # Check command line arguments for suspicious patterns
                    cmdline = ' '.join(proc_info.get('cmdline', []))
                    suspicious_cmdline = [
                        'powershell -enc', 'cmd /c del', 'net user /add',
                        'reg add HKLM', 'schtasks /create', 'wmic process call create'
                    ]
                    
                    for sus_cmd in suspicious_cmdline:
                        if sus_cmd.lower() in cmdline.lower():
                            detection = ThreatDetection(
                                file_path=proc_info.get('exe', 'Unknown'),
                                threat_type="BEHAVIORAL",
                                threat_name="Suspicious Command Execution",
                                severity="MEDIUM",
                                confidence=0.70,
                                description=f"Suspicious command: {sus_cmd}",
                                remediation="Monitor process and validate legitimacy",
                                timestamp=datetime.now()
                            )
                            detections.append(detection)
                
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        
        except Exception as e:
            print(f"❌ Process scan error: {e}")
        
        return detections
    
    def scan_network_connections(self) -> List[ThreatDetection]:
        """🌐 Scan network connections for suspicious activity"""
        detections = []
        
        print("🌐 Scanning network connections...")
        
        try:
            connections = psutil.net_connections(kind='inet')
            
            # Suspicious ports and IPs
            suspicious_ports = [6667, 6668, 6669, 1337, 31337, 4444, 5555]  # Common C&C ports
            suspicious_ips = ['0.0.0.0', '127.0.0.1']  # Add known malicious IPs
            
            for conn in connections:
                if conn.status == psutil.CONN_ESTABLISHED:
                    remote_ip = conn.raddr.ip if conn.raddr else None
                    remote_port = conn.raddr.port if conn.raddr else None
                    local_port = conn.laddr.port if conn.laddr else None
                    
                    # Check for suspicious ports
                    if remote_port in suspicious_ports or local_port in suspicious_ports:
                        detection = ThreatDetection(
                            file_path="Network Connection",
                            threat_type="NETWORK",
                            threat_name="Suspicious Port Activity",
                            severity="MEDIUM",
                            confidence=0.60,
                            description=f"Connection to suspicious port: {remote_port or local_port}",
                            remediation="Investigate connection and block if malicious",
                            timestamp=datetime.now()
                        )
                        detections.append(detection)
        
        except Exception as e:
            print(f"❌ Network scan error: {e}")
        
        return detections
    
    def get_system_vulnerabilities(self) -> List[ThreatDetection]:
        """🔧 Check for system-level vulnerabilities"""
        detections = []
        
        print("🔧 Checking system vulnerabilities...")
        
        try:
            # Check Windows version and patch level
            import platform
            windows_version = platform.version()
            
            # Simplified vulnerability check (in production, use CVE database)
            if "10.0.19041" in windows_version:  # Example old build
                detection = ThreatDetection(
                    file_path="System",
                    threat_type="VULNERABILITY",
                    threat_name="Outdated Windows Version",
                    severity="MEDIUM",
                    confidence=0.80,
                    description="Windows version may have unpatched vulnerabilities",
                    remediation="Update Windows to latest version",
                    timestamp=datetime.now()
                )
                detections.append(detection)
            
            # Check for disabled security features
            try:
                # Check Windows Defender status (simplified)
                defender_check = subprocess.run(
                    ['powershell', '-Command', 'Get-MpComputerStatus | Select-Object AntivirusEnabled'],
                    capture_output=True, text=True, timeout=10
                )
                
                if "False" in defender_check.stdout:
                    detection = ThreatDetection(
                        file_path="System",
                        threat_type="CONFIGURATION",
                        threat_name="Antivirus Disabled",
                        severity="HIGH",
                        confidence=0.90,
                        description="Windows Defender antivirus is disabled",
                        remediation="Enable Windows Defender or install alternative antivirus",
                        timestamp=datetime.now()
                    )
                    detections.append(detection)
            
            except Exception:
                pass  # Skip if PowerShell check fails
        
        except Exception as e:
            print(f"❌ System vulnerability check error: {e}")
        
        return detections
    
    def comprehensive_threat_scan(self, scan_paths: List[str]) -> Dict[str, Any]:
        """🚀 Complete threat assessment"""
        print("🚀 Starting comprehensive threat assessment...")
        
        all_detections = []
        scan_summary = {
            "scan_id": f"threat_scan_{int(time.time())}",
            "timestamp": datetime.now().isoformat(),
            "scanned_paths": scan_paths,
            "total_files_scanned": 0,
            "threats_detected": 0,
            "severity_breakdown": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "threat_types": {},
            "detections": []
        }
        
        # File system scanning
        for path in scan_paths:
            path_detections = self.scan_directory(path, recursive=True)
            all_detections.extend(path_detections)
        
        # Process scanning
        process_detections = self.scan_running_processes()
        all_detections.extend(process_detections)
        
        # Network scanning
        network_detections = self.scan_network_connections()
        all_detections.extend(network_detections)
        
        # System vulnerability check
        system_detections = self.get_system_vulnerabilities()
        all_detections.extend(system_detections)
        
        # Process results
        for detection in all_detections:
            scan_summary["threats_detected"] += 1
            scan_summary["severity_breakdown"][detection.severity] += 1
            
            threat_type = detection.threat_type
            scan_summary["threat_types"][threat_type] = scan_summary["threat_types"].get(threat_type, 0) + 1
            
            # Add to detections list (limit for performance)
            if len(scan_summary["detections"]) < 50:
                scan_summary["detections"].append({
                    "file_path": detection.file_path,
                    "threat_name": detection.threat_name,
                    "severity": detection.severity,
                    "confidence": detection.confidence,
                    "description": detection.description,
                    "remediation": detection.remediation
                })
        
        print(f"✅ Threat scan complete: {scan_summary['threats_detected']} threats detected")
        return scan_summary

import time

# Test the system
if __name__ == "__main__":
    detector = SimplifiedThreatDetector()
    
    # Quick test scan
    print("🧪 Running test threat detection...")
    test_results = detector.comprehensive_threat_scan(["C:\\Windows\\Temp"])
    
    print(f"📊 Test Results: {test_results['threats_detected']} threats found")
    for detection in test_results['detections'][:3]:
        print(f"  ⚠️ {detection['threat_name']} ({detection['severity']})")
