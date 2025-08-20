# 🛡️ Enterprise Network Scanner Configuration
"""
Enterprise-grade configuration management for the Network Scanner system.
Supports environment-based configurations for development, testing, and production.
"""

import os
from dataclasses import dataclass
from typing import List, Dict, Any
from pathlib import Path

@dataclass
class ScannerConfig:
    """Core scanner configuration settings"""
    
    # 🌐 Network Scanning Settings
    DEFAULT_PORTS: List[int] = None
    COMMON_PORTS: List[int] = None
    SCAN_TIMEOUT: int = 30
    MAX_THREADS: int = 100
    SCAN_DELAY: float = 0.1
    
    # 🛡️ Security Settings
    THREAT_DB_UPDATE_INTERVAL: int = 3600  # 1 hour
    SIGNATURE_CACHE_SIZE: int = 10000
    MAX_FILE_SCAN_SIZE: int = 100 * 1024 * 1024  # 100MB
    
    # 📊 Reporting Settings
    REPORT_OUTPUT_DIR: str = "reports"
    REPORT_TEMPLATE_DIR: str = "templates"
    MAX_REPORT_HISTORY: int = 100
    
    # 🏢 Enterprise Settings
    ENTERPRISE_MODE: bool = False
    API_RATE_LIMIT: int = 1000
    CONCURRENT_SCANS: int = 5
    DATA_RETENTION_DAYS: int = 90
    
    def __post_init__(self):
        if self.DEFAULT_PORTS is None:
            self.DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995]
        
        if self.COMMON_PORTS is None:
            self.COMMON_PORTS = list(range(1, 1025)) + [1433, 1521, 3306, 3389, 5432, 5900, 8080, 8443]

class ThreatSignatures:
    """Comprehensive threat signature database"""
    
    # 🦠 Virus Types (Based on ChatGPT research + industry standards)
    VIRUS_SIGNATURES = {
        "boot_sector": {
            "patterns": [r"boot.*sector", r"mbr.*infect", r"bootkit"],
            "severity": "HIGH",
            "description": "Boot sector virus - infects system boot area"
        },
        "file_infector": {
            "patterns": [r"\.exe.*infect", r"program.*virus", r"pe.*inject"],
            "severity": "HIGH", 
            "description": "File infector virus - attaches to executable files"
        },
        "macro_virus": {
            "patterns": [r"macro.*virus", r"vba.*malicious", r"office.*exploit"],
            "severity": "MEDIUM",
            "description": "Macro virus - infects documents with malicious macros"
        },
        "polymorphic": {
            "patterns": [r"polymorphic", r"code.*mutation", r"signature.*evasion"],
            "severity": "HIGH",
            "description": "Polymorphic virus - mutates to evade detection"
        },
        "stealth": {
            "patterns": [r"stealth.*virus", r"rootkit.*hide", r"detection.*evasion"],
            "severity": "HIGH",
            "description": "Stealth virus - masks itself from detection"
        }
    }
    
    # 🐛 Malware Categories
    MALWARE_SIGNATURES = {
        "ransomware": {
            "patterns": [r"encrypt.*files", r"ransom.*note", r"crypto.*locker"],
            "severity": "CRITICAL",
            "description": "Ransomware - encrypts data for ransom"
        },
        "trojan": {
            "patterns": [r"trojan.*horse", r"backdoor.*access", r"remote.*control"],
            "severity": "HIGH",
            "description": "Trojan horse - disguised malicious software"
        },
        "worm": {
            "patterns": [r"network.*worm", r"self.*replicate", r"lateral.*movement"],
            "severity": "HIGH",
            "description": "Network worm - self-replicating malware"
        },
        "spyware": {
            "patterns": [r"keylog", r"data.*steal", r"credential.*harvest"],
            "severity": "HIGH",
            "description": "Spyware - covertly gathers information"
        },
        "adware": {
            "patterns": [r"unwanted.*ads", r"browser.*hijack", r"popup.*spam"],
            "severity": "MEDIUM",
            "description": "Adware - delivers unwanted advertisements"
        },
        "rootkit": {
            "patterns": [r"rootkit", r"kernel.*level", r"system.*hide"],
            "severity": "CRITICAL",
            "description": "Rootkit - low-level system compromise"
        }
    }
    
    # 🚨 Network Threats
    NETWORK_THREATS = {
        "open_ports": {
            "high_risk": [21, 23, 135, 139, 445, 1433, 3389],
            "medium_risk": [25, 110, 143, 993, 995, 5900],
            "description": "Potentially vulnerable open ports"
        },
        "weak_credentials": {
            "patterns": ["admin:admin", "root:root", "admin:password", "user:user"],
            "description": "Common weak credential combinations"
        }
    }

class EnterpriseFeatures:
    """Enterprise-level feature configuration"""
    
    COMPLIANCE_STANDARDS = {
        "PCI_DSS": {
            "required_checks": ["port_scan", "vulnerability_scan", "credential_test"],
            "report_format": "detailed"
        },
        "ISO_27001": {
            "required_checks": ["network_scan", "threat_detection", "risk_assessment"],
            "report_format": "executive"
        },
        "NIST": {
            "required_checks": ["comprehensive_scan", "threat_intelligence", "incident_response"],
            "report_format": "technical"
        }
    }
    
    INTEGRATION_APIS = {
        "SIEM_SYSTEMS": ["Splunk", "QRadar", "ArcSight"],
        "THREAT_INTEL": ["VirusTotal", "AlienVault", "ThreatConnect"],
        "TICKETING": ["Jira", "ServiceNow", "Remedy"]
    }

# 🌍 Environment Configuration
class Config:
    """Base configuration class"""
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'enterprise-scanner-key-2024'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SCANNER_CONFIG = ScannerConfig()

class DevelopmentConfig(Config):
    """Development environment configuration"""
    DEBUG = True
    TESTING = False
    SQLALCHEMY_DATABASE_URI = 'sqlite:///dev_scanner.db'

class ProductionConfig(Config):
    """Production environment configuration"""
    DEBUG = False
    TESTING = False
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or 'sqlite:///prod_scanner.db'
    SCANNER_CONFIG = ScannerConfig(
        ENTERPRISE_MODE=True,
        MAX_THREADS=200,
        CONCURRENT_SCANS=10
    )

class TestingConfig(Config):
    """Testing environment configuration"""
    DEBUG = True
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///test_scanner.db'

# Configuration mapping
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}
