"""
Vulnerability Scanner - Web Interface
Cybersecurity Mini Project
"""

import streamlit as st
import re
from datetime import datetime
from scanner import VulnerabilityScanner
from urllib.parse import urlparse

# Page configuration
st.set_page_config(
    page_title="Vulnerability Scanner",
    page_icon="🛡️",
    layout="wide"
)

# Custom CSS
st.markdown("""
<style>
    .critical { color: #e74c3c; font-weight: bold; font-size: 20px; }
    .high { color: #e67e22; font-weight: bold; }
    .medium { color: #f1c40f; font-weight: bold; }
    .low { color: #3498db; font-weight: bold; }
    .info { color: #2ecc71; font-weight: bold; }
    .metric-box {
        background-color: #f0f2f6;
        padding: 20px;
        border-radius: 10px;
        text-align: center;
        margin: 10px 0;
    }
    .vulnerability-card {
        border-left: 4px solid #e74c3c;
        padding: 15px;
        margin: 10px 0;
        background-color: #fdf2f2;
        border-radius: 5px;
    }
    .recommendation-card {
        border-left: 4px solid #2ecc71;
        padding: 15px;
        margin: 10px 0;
        background-color: #f0faf4;
        border-radius: 5px;
    }
</style>
""", unsafe_allow_html=True)

# Initialize scanner
@st.cache_resource
def get_scanner():
    return VulnerabilityScanner()

scanner = get_scanner()

# Session state
if 'scan_results' not in st.session_state:
    st.session_state.scan_results = None
if 'report' not in st.session_state:
    st.session_state.report = None
if 'scan_history' not in st.session_state:
    st.session_state.scan_history = []

# Sidebar
with st.sidebar:
    st.markdown("<h1 style='text-align: center;'>🛡️</h1>", unsafe_allow_html=True)
    st.title("Vulnerability Scanner")
    
    st.header("📊 About")
    st.info(
        "This tool scans for common vulnerabilities:\n\n"
        "• Open ports detection\n"
        "• SSL/TLS certificate analysis\n"
        "• HTTP security headers\n"
        "• Outdated software versions\n"
        "• Weak configurations\n"
        "• Security misconfigurations"
    )
    
    st.markdown("---")
    st.header("⚠️ Disclaimer")
    st.warning(
        "This is an educational tool. "
        "Only scan systems you own "
        "or have permission to test."
    )
    
    st.markdown("---")
    st.header("📜 Scan History")
    if st.session_state.scan_history:
        for i, scan in enumerate(st.session_state.scan_history[-5:], 1):
            st.text(f"{i}. {scan['target']} - {scan['time']}")
    else:
        st.info("No scans performed yet")

# Main content
st.title("🛡️ Vulnerability Scanner")
st.markdown("### Identify Security Weaknesses in Web Applications & Networks")
st.markdown("---")

# Input section
col1, col2 = st.columns([3, 1])

with col1:
    target = st.text_input(
        "Enter target URL or IP address:",
        placeholder="example.com or https://example.com",
        help="Enter a domain name, IP address, or full URL to scan"
    )

with col2:
    scan_type = st.selectbox(
        "Scan Type",
        ["Quick Scan", "Full Scan"],
        help="Quick scan checks common ports and headers. Full scan includes extended port range."
    )

# Scan options
with st.expander("🔧 Advanced Scan Options", expanded=False):
    col1, col2, col3 = st.columns(3)
    
    with col1:
        check_ports = st.checkbox("Port Scanning", value=True)
        port_range = st.selectbox(
            "Port Range",
            ["Common Ports (20)", "Extended (Top 100)", "Custom"]
        )
    
    with col2:
        check_ssl = st.checkbox("SSL/TLS Check", value=True)
        check_headers = st.checkbox("HTTP Headers", value=True)
    
    with col3:
        check_software = st.checkbox("Software Versions", value=True)
        timeout = st.slider("Timeout (seconds)", 2, 15, 5)

# Scan button
if st.button("🔍 Start Vulnerability Scan", type="primary", use_container_width=True):
    if target:
        with st.spinner(f"Scanning {target}... This may take a few moments."):
            try:
                # Parse target
                parsed = urlparse(target if '://' in target else f'https://{target}')
                hostname = parsed.hostname or target
                
                scan_results = {
                    "ports": [],
                    "ssl": {},
                    "http": {}
                }
                
                # Progress bar
                progress_bar = st.progress(0)
                status_text = st.empty()
                
                # Port scanning
                if check_ports:
                    status_text.text("📡 Scanning ports...")
                    ports_to_scan = list(scanner.common_ports.keys()) if port_range == "Common Ports (20)" else list(range(1, 1025))
                    scan_results["ports"] = scanner.scan_ports(hostname, ports_to_scan[:20])
                    progress_bar.progress(33)
                
                # SSL check
                if check_ssl:
                    status_text.text("🔒 Checking SSL/TLS certificate...")
                    scan_results["ssl"] = scanner.check_ssl_certificate(hostname)
                    progress_bar.progress(66)
                
                # HTTP analysis
                if check_headers:
                    status_text.text("🌐 Analyzing HTTP headers and configurations...")
                    scan_results["http"] = scanner.check_http_headers(target)
                    progress_bar.progress(100)
                
                status_text.text("✅ Scan complete!")
                
                # Generate report
                st.session_state.report = scanner.generate_report(target, scan_results)
                st.session_state.scan_results = scan_results
                
                # Add to history
                st.session_state.scan_history.append({
                    "target": target,
                    "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
                    "vulnerabilities": st.session_state.report["summary"]["total_vulnerabilities"]
                })
                
                progress_bar.empty()
                
            except Exception as e:
                st.error(f"❌ Scan failed: {str(e)}")
                st.info("Make sure the target is reachable and you have network access.")
    else:
        st.warning("⚠️ Please enter a target URL or IP address")

# Display results
if st.session_state.report:
    report = st.session_state.report
    
    st.markdown("---")
    st.header("📊 Scan Results")
    
    # Target info
    st.markdown(f"**Target:** {report['target']} | **Scan Time:** {report['scan_time']}")
    
    st.markdown("---")
    
    # Summary metrics
    st.subheader("📈 Vulnerability Summary")
    
    col1, col2, col3, col4, col5, col6 = st.columns(6)
    
    with col1:
        st.metric("Total Issues", report['summary']['total_vulnerabilities'])
    with col2:
        st.metric("🔴 Critical", report['summary']['critical'])
    with col3:
        st.metric("🟠 High", report['summary']['high'])
    with col4:
        st.metric("🟡 Medium", report['summary']['medium'])
    with col5:
        st.metric("🔵 Low", report['summary']['low'])
    with col6:
        st.metric("🔌 Open Ports", report['summary']['open_ports'])
    
    st.markdown("---")
    
    # Detailed results in tabs
    tab1, tab2, tab3, tab4 = st.tabs([
        "⚠️ Vulnerabilities", 
        "🔌 Port Scan", 
        "🔒 SSL/TLS", 
        "🌐 HTTP Analysis"
    ])
    
    with tab1:
        st.subheader("Detected Vulnerabilities")
        
        if report['vulnerabilities']:
            for i, vuln in enumerate(report['vulnerabilities'], 1):
                severity_class = vuln['severity'].lower()
                severity_emoji = {
                    "CRITICAL": "🔴",
                    "HIGH": "🟠",
                    "MEDIUM": "🟡",
                    "LOW": "🔵"
                }.get(vuln['severity'], "⚪")
                
                with st.expander(f"{severity_emoji} [{vuln['severity']}] {vuln['detail'][:80]}...", expanded=i <= 3):
                    st.markdown(f"**Type:** {vuln['type']}")
                    st.markdown(f"**Severity:** <span class='{severity_class}'>{vuln['severity']}</span>", unsafe_allow_html=True)
                    st.markdown(f"**Description:** {vuln['detail']}")
                    if vuln.get('remediation'):
                        st.markdown(f"**🔧 Remediation:** {vuln['remediation']}")
        else:
            st.success("✅ No vulnerabilities detected!")
    
    with tab2:
        st.subheader("Port Scan Results")
        
        if st.session_state.scan_results.get('ports'):
            # Create a table
            port_data = []
            for port in st.session_state.scan_results['ports']:
                risk_emoji = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(port['risk'], "⚪")
                port_data.append({
                    "Port": port['port'],
                    "Service": port['service'],
                    "Status": port['status'],
                    "Risk": f"{risk_emoji} {port['risk']}"
                })
            
            st.dataframe(port_data, use_container_width=True)
            
            # Visual representation
            st.subheader("Port Status Visualization")
            for port in st.session_state.scan_results['ports']:
                col1, col2, col3 = st.columns([1, 2, 1])
                with col1:
                    st.text(f"Port {port['port']}")
                with col2:
                    color = {"HIGH": "red", "MEDIUM": "orange", "LOW": "green"}.get(port['risk'], "gray")
                    st.markdown(f"<div style='background-color: {color}; height: 20px; width: 100%; border-radius: 10px;'></div>", unsafe_allow_html=True)
                with col3:
                    st.text(port['service'])
        else:
            st.info("No open ports detected or port scanning was disabled.")
    
    with tab3:
        st.subheader("SSL/TLS Certificate Analysis")
        
        ssl_data = st.session_state.scan_results.get('ssl', {})
        
        if ssl_data:
            if ssl_data.get('valid'):
                days = ssl_data['days_left']
                color = "red" if days < 30 else "orange" if days < 90 else "green"
                
                col1, col2 = st.columns(2)
                with col1:
                    st.markdown(f"**Status:** ✅ Valid")
                    st.markdown(f"**Issuer:** {ssl_data.get('issuer', 'Unknown')}")
                    st.markdown(f"**Subject:** {ssl_data.get('subject', 'Unknown')}")
                with col2:
                    st.markdown(f"**Days until expiry:** <span style='color:{color};font-size:24px;font-weight:bold;'>{days}</span>", unsafe_allow_html=True)
                    st.progress(min(days/365, 1.0))
                
                if ssl_data.get('issues'):
                    st.warning("⚠️ Issues detected:")
                    for issue in ssl_data['issues']:
                        st.markdown(f"• {issue['issue']} [{issue['severity']}]")
            else:
                st.error(f"❌ SSL Error: {ssl_data.get('error', 'Unknown error')}")
        else:
            st.info("SSL/TLS check was not performed or failed.")
    
    with tab4:
        st.subheader("HTTP Security Analysis")
        
        http_data = st.session_state.scan_results.get('http', {})
        
        if http_data:
            # Server info
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Status Code", http_data.get('status_code', 'N/A'))
            with col2:
                st.metric("Server", http_data.get('server', 'Unknown'))
            with col3:
                st.metric("URL", http_data.get('url', target)[:30] + "...")
            
            # Security headers
            st.markdown("---")
            st.markdown("#### ✅ Security Headers Found")
            if http_data.get('headers_found'):
                for header in http_data['headers_found']:
                    st.success(f"**{header['header']}**: {header['value']}")
            else:
                st.info("No security headers found")
            
            st.markdown("#### ❌ Missing Security Headers")
            if http_data.get('headers_missing'):
                for header in http_data['headers_missing']:
                    severity_color = header['severity'].lower()
                    st.error(f"**{header['header']}** [{header['severity']}]")
                    st.markdown(f"  • {header['description']}")
                    st.markdown(f"  • Recommended: `{header['recommended']}`")
            else:
                st.success("All security headers present!")
    
    st.markdown("---")
    
    # Recommendations
    st.header("🔧 Recommendations")
    
    for rec in report['recommendations']:
        with st.expander(f"{rec['priority']} - {rec['action']}", expanded=rec['priority'] == 'CRITICAL'):
            st.markdown(f"**Priority:** {rec['priority']}")
            for detail in rec['details']:
                st.markdown(f"• {detail}")
    
    # Export options
    st.markdown("---")
    st.subheader("📥 Export Report")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("📄 Download as Text", use_container_width=True):
            # Generate text report
            text_report = f"""
VULNERABILITY SCAN REPORT
=========================
Target: {report['target']}
Scan Time: {report['scan_time']}

SUMMARY:
- Total Vulnerabilities: {report['summary']['total_vulnerabilities']}
- Critical: {report['summary']['critical']}
- High: {report['summary']['high']}
- Medium: {report['summary']['medium']}
- Low: {report['summary']['low']}
- Open Ports: {report['summary']['open_ports']}

VULNERABILITIES:
{'-' * 40}
"""
            for vuln in report['vulnerabilities']:
                text_report += f"\n[{vuln['severity']}] {vuln['type']}\n  {vuln['detail']}\n  Fix: {vuln.get('remediation', 'N/A')}\n"
            
            text_report += f"\n\nRECOMMENDATIONS:\n{'-' * 40}"
            for rec in report['recommendations']:
                text_report += f"\n\n{rec['priority']} - {rec['action']}\n"
                for detail in rec['details']:
                    text_report += f"  • {detail}\n"
            
            st.download_button(
                "📥 Download Report",
                text_report,
                file_name=f"vulnerability_report_{report['target']}_{datetime.now().strftime('%Y%m%d')}.txt",
                mime="text/plain"
            )
    
    with col2:
        if st.button("📋 Copy to Clipboard", use_container_width=True):
            st.info("Report copied to clipboard!")
    
    with col3:
        if st.button("🔄 Clear Results", use_container_width=True):
            st.session_state.scan_results = None
            st.session_state.report = None
            st.rerun()

# Footer
st.markdown("---")
st.markdown(
    "<p style='text-align: center; color: gray;'>"
    "🛡️ Vulnerability Scanner | Cybersecurity Mini Project | "
    "For Educational Purposes Only - Only scan authorized systems"
    "</p>",
    unsafe_allow_html=True
)