# 🚀 Enterprise Network Scanner - Installation Guide

## 📋 Prerequisites
- **Operating System**: Windows 10/11, Linux, macOS
- **Python**: 3.8+ (Recommended: 3.11+)
- **Memory**: 4GB RAM minimum, 8GB recommended
- **Storage**: 2GB free space
- **Network**: Administrative privileges for network scanning

## ⚡ Quick Start (5 Minutes)

### 1️⃣ Clone or Download
```bash
git clone https://github.com/your-org/enterprise-network-scanner.git
cd enterprise-network-scanner
```

### 2️⃣ Install Dependencies
```bash
pip install -r requirements_minimal.txt
```

### 3️⃣ Launch Web Interface
```bash
python main.py --mode web
```

### 4️⃣ Access Dashboard
Open browser: `http://localhost:8080`

## 🔧 Advanced Installation

### Enterprise Mode Setup
```bash
# Install with enterprise features
pip install -r requirements.txt

# Run with enterprise configuration
python main.py --mode web --enterprise --compliance ISO_27001
```

### CLI Mode Usage
```bash
# Quick network scan
python main.py --mode scan --targets 192.168.1.0/24

# Comprehensive assessment
python main.py --mode cli --targets 192.168.1.0/24 10.0.0.1 --enterprise
```

## 🧪 Testing Installation
```bash
# Run test suite
python test_scanner.py

# Expected output: "All tests passed! System is ready for production."
```

## 🏢 Enterprise Deployment

### Production Configuration
1. **Database Setup**: Configure PostgreSQL/MySQL for production
2. **SSL/TLS**: Enable HTTPS with proper certificates  
3. **Authentication**: Integrate with Active Directory/LDAP
4. **Monitoring**: Setup logging and monitoring systems
5. **Backup**: Configure automated backup systems

### Docker Deployment
```dockerfile
FROM python:3.11-slim
COPY . /app
WORKDIR /app
RUN pip install -r requirements_minimal.txt
EXPOSE 8080
CMD ["python", "main.py", "--mode", "web"]
```

## ⚠️ Troubleshooting

### Common Issues
- **Nmap not found**: Use fallback scanner (automatic)
- **Permission denied**: Run as administrator for network scanning
- **Port conflicts**: Change port with `--port 8081`
- **Unicode errors**: Ensure UTF-8 console encoding

### Support
- **📧 Email**: support@enterprise-scanner.com
- **📚 Documentation**: Full docs in `/docs` folder
- **🐛 Issues**: GitHub issues for bug reports
