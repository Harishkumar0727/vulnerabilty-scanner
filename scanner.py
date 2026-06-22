"""
Vulnerability Scanner - Core Engine
Cybersecurity Mini Project
"""

import socket
import ssl
import requests
import re
from datetime import datetime
from urllib.parse import urlparse
import concurrent.futures

class VulnerabilityScanner:
    """Core vulnerability scanning engine."""
    
    def __init__(self):
        self.common_ports = {
            20: "FTP Data",
            21: "FTP Control",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            8080: "HTTP-Proxy",
            8443: "HTTPS-Alt",
            27017: "MongoDB"
        }
        
        self.vulnerability_database = {
            "outdated_software": [
                {"pattern": "Apache/2.2", "version": "2.2", "latest": "2.4", "severity": "HIGH"},
                {"pattern": "Apache/2.0", "version": "2.0", "latest": "2.4", "severity": "CRITICAL"},
                {"pattern": "nginx/1.0", "version": "1.0", "latest": "1.24", "severity": "HIGH"},
                {"pattern": "PHP/5.", "version": "5.x", "latest": "8.x", "severity": "CRITICAL"},
                {"pattern": "PHP/7.0", "version": "7.0", "latest": "8.x", "severity": "HIGH"},
                {"pattern": "OpenSSL/1.0", "version": "1.0", "latest": "3.0", "severity": "CRITICAL"},
                {"pattern": "OpenSSL/1.1.0", "version": "1.1.0", "latest": "3.0", "severity": "HIGH"},
                {"pattern": "jQuery/1.", "version": "1.x", "latest": "3.x", "severity": "MEDIUM"},
                {"pattern": "Bootstrap/3.", "version": "3.x", "latest": "5.x", "severity": "LOW"},
                {"pattern": "WordPress/4.", "version": "4.x", "latest": "6.x", "severity": "HIGH"},
                {"pattern": "WordPress/5.0", "version": "5.0", "latest": "6.x", "severity": "MEDIUM"},
                {"pattern": "IIS/7.", "version": "7.x", "latest": "10.x", "severity": "HIGH"},
                {"pattern": "IIS/6.", "version": "6.x", "latest": "10.x", "severity": "CRITICAL"},
            ],
            "security_headers": {
                "X-Content-Type-Options": {
                    "description": "Prevents MIME type sniffing",
                    "severity": "MEDIUM",
                    "recommended": "nosniff"
                },
                "X-Frame-Options": {
                    "description": "Prevents clickjacking attacks",
                    "severity": "MEDIUM",
                    "recommended": "DENY or SAMEORIGIN"
                },
                "X-XSS-Protection": {
                    "description": "Enables XSS filter in browsers",
                    "severity": "LOW",
                    "recommended": "1; mode=block"
                },
                "Strict-Transport-Security": {
                    "description": "Enforces HTTPS connections",
                    "severity": "HIGH",
                    "recommended": "max-age=31536000; includeSubDomains"
                },
                "Content-Security-Policy": {
                    "description": "Prevents XSS and injection attacks",
                    "severity": "HIGH",
                    "recommended": "default-src 'self'"
                },
                "Referrer-Policy": {
                    "description": "Controls referrer information",
                    "severity": "LOW",
                    "recommended": "strict-origin-when-cross-origin"
                }
            },
            "weak_configurations": [
                {
                    "check": "http_enabled",
                    "description": "HTTP enabled (HTTPS not enforced)",
                    "severity": "HIGH",
                    "remediation": "Enable HTTPS and redirect HTTP to HTTPS"
                },
                {
                    "check": "directory_listing",
                    "description": "Directory listing may be enabled",
                    "severity": "MEDIUM",
                    "remediation": "Disable directory listing in server config"
                },
                {
                    "check": "default_page",
                    "description": "Default server page detected",
                    "severity": "LOW",
                    "remediation": "Replace default pages with custom content"
                }
            ]
        }
    
    def scan_ports(self, target, ports=None):
        """Scan for open ports on target."""
        if ports is None:
            ports = list(self.common_ports.keys())
        
        results = []
        
        def check_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((target, port))
                sock.close()
                
                if result == 0:
                    service = self.common_ports.get(port, "Unknown")
                    return {
                        "port": port,
                        "service": service,
                        "status": "Open",
                        "risk": self._assess_port_risk(port)
                    }
                return None
            except:
                return None
        
        # Use threading for faster scanning
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(check_port, port) for port in ports]
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    results.append(result)
        
        return sorted(results, key=lambda x: x['port'])
    
    def _assess_port_risk(self, port):
        """Assess risk level of open port."""
        high_risk = [21, 23, 3389, 3306, 1433, 27017]
        medium_risk = [22, 25, 53, 110, 143, 8080, 5432]
        
        if port in high_risk:
            return "HIGH"
        elif port in medium_risk:
            return "MEDIUM"
        else:
            return "LOW"
    
    def check_ssl_certificate(self, target, port=443):
        """Check SSL/TLS certificate."""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((target, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Check expiration
                    expire_date = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
                    days_left = (expire_date - datetime.now()).days
                    
                    # Check issuer
                    issuer = dict(x[0] for x in cert['issuer'])
                    
                    # Check subject
                    subject = dict(x[0] for x in cert['subject'])
                    
                    issues = []
                    if days_left < 30:
                        issues.append({
                            "issue": f"Certificate expires in {days_left} days",
                            "severity": "HIGH"
                        })
                    elif days_left < 90:
                        issues.append({
                            "issue": f"Certificate expires in {days_left} days",
                            "severity": "MEDIUM"
                        })
                    
                    return {
                        "valid": True,
                        "issuer": issuer.get('organizationName', 'Unknown'),
                        "expiry_date": cert['notAfter'],
                        "days_left": days_left,
                        "subject": subject.get('commonName', 'Unknown'),
                        "issues": issues
                    }
        except ssl.SSLError as e:
            return {
                "valid": False,
                "error": str(e),
                "issues": [{"issue": "Invalid SSL certificate", "severity": "CRITICAL"}]
            }
        except Exception as e:
            return {
                "valid": False,
                "error": str(e),
                "issues": [{"issue": "SSL connection failed", "severity": "CRITICAL"}]
            }
    
    def check_http_headers(self, url):
        """Analyze HTTP security headers."""
        try:
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url
            
            response = requests.get(url, timeout=10, allow_redirects=True)
            headers = response.headers
            
            results = {
                "url": response.url,
                "status_code": response.status_code,
                "server": headers.get('Server', 'Unknown'),
                "headers_found": [],
                "headers_missing": [],
                "vulnerabilities": []
            }
            
            # Check security headers
            for header, info in self.vulnerability_database["security_headers"].items():
                if header in headers:
                    results["headers_found"].append({
                        "header": header,
                        "value": headers[header],
                        "description": info["description"]
                    })
                else:
                    results["headers_missing"].append({
                        "header": header,
                        "severity": info["severity"],
                        "description": info["description"],
                        "recommended": info["recommended"]
                    })
            
            # Check for outdated software
            server_header = headers.get('Server', '')
            powered_by = headers.get('X-Powered-By', '')
            
            for vuln in self.vulnerability_database["outdated_software"]:
                if vuln["pattern"] in server_header or vuln["pattern"] in powered_by:
                    results["vulnerabilities"].append({
                        "type": "Outdated Software",
                        "software": vuln["pattern"],
                        "version": vuln["version"],
                        "latest": vuln["latest"],
                        "severity": vuln["severity"],
                        "location": "Server Header"
                    })
            
            # Check for weak configurations
            if url.startswith('http://'):
                results["vulnerabilities"].append({
                    "type": "Weak Configuration",
                    "issue": "HTTP enabled without HTTPS redirect",
                    "severity": "HIGH",
                    "remediation": "Enable HTTPS and configure redirect"
                })
            
            # Check page content for vulnerabilities
            if response.status_code == 200:
                content = response.text.lower()
                
                # Check for directory listing
                if "index of /" in content:
                    results["vulnerabilities"].append({
                        "type": "Weak Configuration",
                        "issue": "Directory listing enabled",
                        "severity": "MEDIUM",
                        "remediation": "Disable directory listing"
                    })
                
                # Check for default pages
                default_indicators = [
                    "apache2 ubuntu default page",
                    "nginx welcome",
                    "iis windows server",
                    "default website page"
                ]
                for indicator in default_indicators:
                    if indicator in content:
                        results["vulnerabilities"].append({
                            "type": "Weak Configuration",
                            "issue": f"Default server page detected: {indicator}",
                            "severity": "LOW",
                            "remediation": "Replace default page"
                        })
                        break
            
            return results
            
        except requests.exceptions.SSLError:
            return {
                "url": url,
                "error": "SSL Certificate Error",
                "vulnerabilities": [{
                    "type": "SSL Error",
                    "issue": "Invalid or self-signed SSL certificate",
                    "severity": "HIGH"
                }]
            }
        except requests.exceptions.ConnectionError:
            return {
                "url": url,
                "error": "Connection failed",
                "vulnerabilities": [{
                    "type": "Connection Error",
                    "issue": "Could not connect to target",
                    "severity": "INFO"
                }]
            }
        except Exception as e:
            return {
                "url": url,
                "error": str(e),
                "vulnerabilities": [{
                    "type": "Error",
                    "issue": f"Scan failed: {str(e)}",
                    "severity": "INFO"
                }]
            }
    
    def generate_report(self, target, scan_results):
        """Generate a comprehensive vulnerability report."""
        report = {
            "target": target,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "summary": {
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "open_ports": 0
            },
            "port_scan": scan_results.get("ports", []),
            "ssl_check": scan_results.get("ssl", {}),
            "http_analysis": scan_results.get("http", {}),
            "recommendations": []
        }
        
        # Count vulnerabilities
        vulnerabilities = []
        
        # Port-based risks
        for port in scan_results.get("ports", []):
            if port["risk"] in ["HIGH", "MEDIUM"]:
                vulnerabilities.append({
                    "type": "Open Port",
                    "detail": f"Port {port['port']} ({port['service']}) is open",
                    "severity": port["risk"],
                    "remediation": f"Close port {port['port']} if not needed, or restrict access with firewall"
                })
        
        # SSL issues
        ssl_check = scan_results.get("ssl", {})
        if ssl_check.get("issues"):
            for issue in ssl_check["issues"]:
                vulnerabilities.append({
                    "type": "SSL/TLS",
                    "detail": issue["issue"],
                    "severity": issue["severity"],
                    "remediation": "Update SSL certificate"
                })
        
        # HTTP vulnerabilities
        http_analysis = scan_results.get("http", {})
        for vuln in http_analysis.get("vulnerabilities", []):
            vulnerabilities.append({
                "type": vuln.get("type", "Unknown"),
                "detail": vuln.get("issue", vuln.get("software", "")),
                "severity": vuln.get("severity", "LOW"),
                "remediation": vuln.get("remediation", "Review and fix")
            })
        
        # Missing security headers
        for header in http_analysis.get("headers_missing", []):
            vulnerabilities.append({
                "type": "Missing Security Header",
                "detail": f"Missing {header['header']} - {header['description']}",
                "severity": header["severity"],
                "remediation": f"Add header: {header['header']}: {header['recommended']}"
            })
        
        report["vulnerabilities"] = vulnerabilities
        
        # Count by severity
        for vuln in vulnerabilities:
            severity = vuln["severity"]
            if severity == "CRITICAL":
                report["summary"]["critical"] += 1
            elif severity == "HIGH":
                report["summary"]["high"] += 1
            elif severity == "MEDIUM":
                report["summary"]["medium"] += 1
            elif severity == "LOW":
                report["summary"]["low"] += 1
        
        report["summary"]["total_vulnerabilities"] = len(vulnerabilities)
        report["summary"]["open_ports"] = len(scan_results.get("ports", []))
        
        # Generate recommendations
        report["recommendations"] = self._generate_recommendations(report)
        
        return report
    
    def _generate_recommendations(self, report):
        """Generate prioritized recommendations."""
        recommendations = []
        
        if report["summary"]["critical"] > 0:
            recommendations.append({
                "priority": "CRITICAL",
                "action": "Immediate action required!",
                "details": [
                    "Address all CRITICAL vulnerabilities immediately",
                    "Consider taking affected services offline until fixed",
                    "Engage security team for incident response"
                ]
            })
        
        if report["summary"]["open_ports"] > 5:
            recommendations.append({
                "priority": "HIGH",
                "action": "Reduce attack surface",
                "details": [
                    f"Close unnecessary ports ({report['summary']['open_ports']} open ports detected)",
                    "Implement firewall rules to restrict access",
                    "Regular port scanning and monitoring"
                ]
            })
        
        if report["summary"]["high"] > 0:
            recommendations.append({
                "priority": "HIGH",
                "action": "Update and patch systems",
                "details": [
                    "Update outdated software to latest versions",
                    "Enable HTTPS with valid SSL certificate",
                    "Implement all missing security headers"
                ]
            })
        
        recommendations.append({
            "priority": "ONGOING",
            "action": "Maintain security posture",
            "details": [
                "Regular vulnerability assessments",
                "Keep software and dependencies updated",
                "Implement security monitoring and alerting",
                "Security awareness training for team"
            ]
        })
        
        return recommendations


# Standalone test function
def quick_scan(target_url):
    """Quick scan function for testing."""
    scanner = VulnerabilityScanner()
    
    # Parse target
    parsed = urlparse(target_url if '://' in target_url else f'https://{target_url}')
    hostname = parsed.hostname or target_url
    
    print(f"\n🔍 Scanning {target_url}...")
    print("=" * 60)
    
    # Port scan (limited ports for speed)
    print("\n📡 Port Scanning...")
    ports = scanner.scan_ports(hostname, [80, 443, 8080, 8443])
    for port in ports:
        print(f"  ✅ Port {port['port']} ({port['service']}) - OPEN [{port['risk']} RISK]")
    
    # SSL Check
    print("\n🔒 SSL Certificate Check...")
    ssl_result = scanner.check_ssl_certificate(hostname)
    if ssl_result.get('valid'):
        print(f"  ✅ Valid - Expires in {ssl_result['days_left']} days")
    else:
        print(f"  ❌ {ssl_result.get('error')}")
    
    # HTTP Analysis
    print("\n🌐 HTTP Security Analysis...")
    http_result = scanner.check_http_headers(target_url)
    print(f"  Server: {http_result.get('server', 'Unknown')}")
    print(f"  Security Headers Found: {len(http_result.get('headers_found', []))}")
    print(f"  Security Headers Missing: {len(http_result.get('headers_missing', []))}")
    
    if http_result.get('vulnerabilities'):
        print(f"\n  ⚠️  {len(http_result['vulnerabilities'])} vulnerabilities found!")
    
    return {
        "ports": ports,
        "ssl": ssl_result,
        "http": http_result
    }


if __name__ == "__main__":
    # Test the scanner
    test_target = "example.com"
    results = quick_scan(test_target)
    print("\n✅ Scan Complete!")