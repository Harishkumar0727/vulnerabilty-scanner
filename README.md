# 🛡️ Vulnerability Scanner

A web-based vulnerability assessment tool that identifies common security weaknesses in web applications and networks. Built for educational purposes as part of a cybersecurity internship project.

## 🌐 Live Demo

Try it online: [Streamlit App URL]

## 📋 Features

### 🔌 Port Scanning
- Scans common ports (20+ services)
- Identifies open/closed/filtered ports
- Risk assessment for each open port
- Multi-threaded for fast scanning
- Customizable port ranges

### 🔒 SSL/TLS Analysis
- Certificate validity checking
- Expiration date monitoring
- Issuer verification
- SSL/TLS configuration assessment
- Vulnerability detection

### 🌐 HTTP Security Analysis
- Security headers detection (6 critical headers)
- Missing header identification
- Server software fingerprinting
- Outdated software version detection
- Weak configuration discovery

### 📊 Vulnerability Detection
- Detects 15+ common vulnerability types
- Severity classification (Critical/High/Medium/Low)
- Covers OWASP Top 10 categories:
  - Security misconfigurations
  - Using vulnerable components
  - Insufficient logging
  - Sensitive data exposure

### 📈 Reporting
- Real-time vulnerability summary
- Visual dashboards with metrics
- Detailed findings with remediation steps
- Exportable reports (TXT format)
- Scan history tracking

## 🚀 Quick Start

### Prerequisites
- Python 3.8 or higher
- Internet connection (for scanning external targets)

### Installation

1. **Clone the repository**
```bash
git clone https://github.com/Harishkumar0727/vulnerability-scanner.git
cd vulnerability-scanner