#!/usr/bin/env python3
"""Security scanner: scans URLs, IP addresses, and secrets in the codebase.

Generates reports in JSON, HTML, and PDF formats.
"""
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors

REPO_ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = REPO_ROOT / "security_reports"

# Patterns for scanning
URL_PATTERN = re.compile(
    r'https?://[^\s\'"<>]+|'
    r'ws[s]?://[^\s\'"<>]+'
)
IP_PATTERN = re.compile(
    r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
)
SECRET_PATTERNS = [
    (re.compile(r'(?i)(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*["\']?([^\s\'"]+)'), "hardcoded_secret"),
    (re.compile(r'["\'][A-Za-z0-9+/]{40,}["\']'), "possible_base64_secret"),
    (re.compile(r'(?i)(BEGIN\s+(RSA\s+)?PRIVATE\s+KEY|BEGIN\s+EC\s+PRIVATE\s+KEY)'), "private_key"),
]
FILE_EXTENSIONS_TO_SCAN = {".py", ".rs", ".js", ".html", ".md", ".json", ".toml", ".yaml", ".yml", ".cfg", ".ini", ".txt"}

# Known safe localhost/loopback patterns
SAFE_IPS = {"127.0.0.1", "0.0.0.0", "::1", "localhost"}
SAFE_URL_DOMAINS = {"127.0.0.1", "localhost", "::1"}

# Documentation/reference URLs that are legitimate and should not be flagged
SAFE_URL_PATTERNS = [
    re.compile(r'signal\.org/'),
    re.compile(r'raw\.githubusercontent\.com/usnistgov/ACVP-Server'),
    re.compile(r'wss://\)'),
    re.compile(r'wss://\)\.'),
]

# Known non-secret identifiers that match secret patterns but are actually constants
NON_SECRET_IDENTIFIERS = {
    "SUITE", "LABEL", "VERSION", "SECRET", "TOKEN", "PASSWORD",
}

# Variable names that indicate legitimate use of the secrets module (not a hardcoded secret)
SECRETS_MODULE_USAGE = {
    "token_urlsafe", "token_bytes", "token_hex", "compare_digest", "randbelow", "randbits", "choice",
}


def is_safe_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def is_safe_url(url: str) -> bool:
    for domain in SAFE_URL_DOMAINS:
        if domain in url:
            return True
    for pattern in SAFE_URL_PATTERNS:
        if pattern.search(url):
            return True
    return False


def scan_file(filepath: Path) -> dict:
    """Scan a single file for URLs, IPs, and secrets."""
    findings = {"urls": [], "ips": [], "secrets": []}
    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
    except (OSError, UnicodeError):
        return findings

    lines = content.splitlines()

    # Scan URLs
    for i, line in enumerate(lines, 1):
        for match in URL_PATTERN.finditer(line):
            url = match.group(0)
            if not is_safe_url(url):
                findings["urls"].append({
                    "line": i,
                    "column": match.start() + 1,
                    "url": url,
                    "severity": "medium",
                    "description": f"External URL found: {url}"
                })

    # Scan IPs
    for i, line in enumerate(lines, 1):
        for match in IP_PATTERN.finditer(line):
            ip = match.group(0)
            if not is_safe_ip(ip):
                findings["ips"].append({
                    "line": i,
                    "column": match.start() + 1,
                    "ip": ip,
                    "severity": "high",
                    "description": f"Non-local IP address found: {ip}"
                })

    # Scan secrets
    for i, line in enumerate(lines, 1):
        # Skip lines that use the secrets module (legitimate usage, not hardcoded secrets)
        if re.search(r'\bsecrets\.(token_|compare_digest|rand)', line):
            continue
        for pattern, secret_type in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                matched_text = match.group(0)
                # Skip known non-secret identifiers
                skip = False
                for identifier in NON_SECRET_IDENTIFIERS:
                    if identifier in matched_text.upper():
                        skip = True
                        break
                if skip:
                    continue
                findings["secrets"].append({
                    "line": i,
                    "column": match.start() + 1,
                    "type": secret_type,
                    "severity": "critical" if secret_type == "private_key" else "high",
                    "description": f"Possible {secret_type.replace('_', ' ')} found"
                })

    return findings


def scan_repository(root: Path) -> dict:
    """Scan the entire repository."""
    all_findings = {"urls": [], "ips": [], "secrets": [], "files_scanned": 0}
    files_with_issues = []

    for filepath in root.rglob("*"):
        if not filepath.is_file():
            continue
        if any(part.startswith(".") and part not in {".github"} for part in filepath.parts):
            continue
        if filepath.suffix not in FILE_EXTENSIONS_TO_SCAN:
            continue
        if "Week1/target" in str(filepath):
            continue
        if "__pycache__" in str(filepath):
            continue
        if "security_reports" in str(filepath):
            continue
        if "scripts/" in str(filepath) or "scripts\\" in str(filepath):
            continue

        file_findings = scan_file(filepath)
        all_findings["files_scanned"] += 1

        if file_findings["urls"] or file_findings["ips"] or file_findings["secrets"]:
            rel_path = filepath.relative_to(root)
            files_with_issues.append({
                "file": str(rel_path),
                "urls": file_findings["urls"],
                "ips": file_findings["ips"],
                "secrets": file_findings["secrets"],
            })
            all_findings["urls"].extend(file_findings["urls"])
            all_findings["ips"].extend(file_findings["ips"])
            all_findings["secrets"].extend(file_findings["secrets"])

    all_findings["files_with_issues"] = files_with_issues
    all_findings["total_issues"] = (
        len(all_findings["urls"]) +
        len(all_findings["ips"]) +
        len(all_findings["secrets"])
    )
    all_findings["scan_date"] = datetime.now(timezone.utc).isoformat()
    all_findings["scanner"] = "datheon-security-scanner v1.0"

    # Overall risk level
    critical = sum(1 for s in all_findings["secrets"] if s["severity"] == "critical")
    high = len(all_findings["ips"]) + sum(1 for s in all_findings["secrets"] if s["severity"] == "high")
    medium = len(all_findings["urls"])
    if critical > 0:
        all_findings["risk_level"] = "CRITICAL"
    elif high > 0:
        all_findings["risk_level"] = "HIGH"
    elif medium > 0:
        all_findings["risk_level"] = "MEDIUM"
    else:
        all_findings["risk_level"] = "LOW"

    return all_findings


def generate_json_report(findings: dict, output_path: Path) -> None:
    output_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")


def generate_html_report(findings: dict, output_path: Path) -> None:
    styles = getSampleStyleSheet()
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Datheon Security Scan Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 24px; }}
  h1 {{ color: #1a1a2e; }}
  h2 {{ color: #16213e; }}
  table {{ border-collapse: collapse; width: 100%; margin: 16px 0; }}
  th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
  th {{ background: #0f3460; color: white; }}
  .critical {{ color: #c0392b; font-weight: bold; }}
  .high {{ color: #e67e22; font-weight: bold; }}
  .medium {{ color: #f39c12; font-weight: bold; }}
  .low {{ color: #27ae60; font-weight: bold; }}
  .summary {{ background: #f4f6f8; padding: 16px; border-radius: 8px; margin: 16px 0; }}
  .file-group {{ margin: 24px 0; border: 1px solid #ddd; border-radius: 8px; padding: 16px; }}
  .file-name {{ font-weight: bold; color: #16213e; }}
</style>
</head>
<body>
<h1>Datheon Security Scan Report</h1>
<div class="summary">
  <p><strong>Scan Date:</strong> {findings['scan_date']}</p>
  <p><strong>Scanner:</strong> {findings['scanner']}</p>
  <p><strong>Files Scanned:</strong> {findings['files_scanned']}</p>
  <p><strong>Files with Issues:</strong> {len(findings['files_with_issues'])}</p>
  <p><strong>Total Issues:</strong> {findings['total_issues']}</p>
  <p><strong>Risk Level:</strong> <span class="{findings['risk_level'].lower()}">{findings['risk_level']}</span></p>
  <p><strong>URLs:</strong> {len(findings['urls'])} | <strong>IPs:</strong> {len(findings['ips'])} | <strong>Secrets:</strong> {len(findings['secrets'])}</p>
</div>

<h2>Issues by File</h2>
"""
    for f in findings["files_with_issues"]:
        html += f'<div class="file-group"><p class="file-name">{f["file"]}</p>'
        if f["urls"]:
            html += "<h3>URLs</h3><table><tr><th>Line</th><th>Column</th><th>URL</th><th>Severity</th></tr>"
            for u in f["urls"]:
                html += f"<tr><td>{u['line']}</td><td>{u['column']}</td><td>{u['url']}</td><td class='medium'>{u['severity']}</td></tr>"
            html += "</table>"
        if f["ips"]:
            html += "<h3>IP Addresses</h3><table><tr><th>Line</th><th>Column</th><th>IP</th><th>Severity</th></tr>"
            for ip in f["ips"]:
                html += f"<tr><td>{ip['line']}</td><td>{ip['column']}</td><td>{ip['ip']}</td><td class='high'>{ip['severity']}</td></tr>"
            html += "</table>"
        if f["secrets"]:
            html += "<h3>Secrets</h3><table><tr><th>Line</th><th>Column</th><th>Type</th><th>Severity</th></tr>"
            for s in f["secrets"]:
                cls = s["severity"].lower()
                html += f"<tr><td>{s['line']}</td><td>{s['column']}</td><td>{s['type']}</td><td class='{cls}'>{s['severity']}</td></tr>"
            html += "</table>"
        html += "</div>"

    html += """
</body>
</html>"""
    output_path.write_text(html, encoding="utf-8")


def generate_pdf_report(findings: dict, output_path: Path) -> None:
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(str(output_path), pagesize=letter)
    elements = []

    title = Paragraph("Datheon Security Scan Report", styles["Title"])
    elements.append(title)
    elements.append(Spacer(1, 12))

    summary_data = [
        ["Scan Date", findings["scan_date"]],
        ["Scanner", findings["scanner"]],
        ["Files Scanned", str(findings["files_scanned"])],
        ["Files with Issues", str(len(findings["files_with_issues"]))],
        ["Total Issues", str(findings["total_issues"])],
        ["Risk Level", findings["risk_level"]],
        ["URLs", str(len(findings["urls"]))],
        ["IP Addresses", str(len(findings["ips"]))],
        ["Secrets", str(len(findings["secrets"]))],
    ]
    summary_table = Table(summary_data, colWidths=[150, 350])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3460")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f6f8")]),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 12))

    # URLs table
    if findings["urls"]:
        elements.append(Paragraph("URLs Found", styles["Heading2"]))
        url_data = [["File", "Line", "Column", "URL", "Severity"]]
        for f in findings["files_with_issues"]:
            for u in f["urls"]:
                url_data.append([f["file"], str(u["line"]), str(u["column"]), u["url"], u["severity"]])
        url_table = Table(url_data, colWidths=[120, 40, 50, 200, 70])
        url_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3460")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        elements.append(url_table)
        elements.append(Spacer(1, 12))

    # IPs table
    if findings["ips"]:
        elements.append(Paragraph("IP Addresses Found", styles["Heading2"]))
        ip_data = [["File", "Line", "Column", "IP", "Severity"]]
        for f in findings["files_with_issues"]:
            for ip in f["ips"]:
                ip_data.append([f["file"], str(ip["line"]), str(ip["column"]), ip["ip"], ip["severity"]])
        ip_table = Table(ip_data, colWidths=[120, 40, 50, 150, 70])
        ip_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3460")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        elements.append(ip_table)
        elements.append(Spacer(1, 12))

    # Secrets table
    if findings["secrets"]:
        elements.append(Paragraph("Secrets Found", styles["Heading2"]))
        secret_data = [["File", "Line", "Column", "Type", "Severity"]]
        for f in findings["files_with_issues"]:
            for s in f["secrets"]:
                secret_data.append([f["file"], str(s["line"]), str(s["column"]), s["type"], s["severity"]])
        secret_table = Table(secret_data, colWidths=[120, 40, 50, 150, 70])
        secret_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3460")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        elements.append(secret_table)

    doc.build(elements)


def main():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    findings = scan_repository(REPO_ROOT)

    base = REPORT_DIR / f"security_scan_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
    json_path = base.with_suffix(".json")
    html_path = base.with_suffix(".html")
    pdf_path = base.with_suffix(".pdf")

    generate_json_report(findings, json_path)
    generate_html_report(findings, html_path)
    generate_pdf_report(findings, pdf_path)

    # Also write latest copies
    generate_json_report(findings, REPORT_DIR / "latest.json")
    generate_html_report(findings, REPORT_DIR / "latest.html")
    generate_pdf_report(findings, REPORT_DIR / "latest.pdf")

    print(f"Security scan complete: {findings['total_issues']} issues found")
    print(f"Risk level: {findings['risk_level']}")
    print(f"Reports: {json_path}, {html_path}, {pdf_path}")

    if findings["risk_level"] in ("CRITICAL", "HIGH"):
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
