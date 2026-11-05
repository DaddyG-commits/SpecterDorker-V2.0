import sys
import os
import urllib.parse
import time
import datetime
import re
import io
import socket
import ipaddress
import concurrent.futures
import sqlite3
import json
import csv

# Optional heavy parser imports with safe fallbacks for iSH mobile environment
try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    requests = None
    BeautifulSoup = None

try:
    from pypdf import PdfReader
except ImportError:
    try:
        from PyPDF2 import PdfReader
    except ImportError:
        PdfReader = None

# Shared Dependency Check
def check_dependencies():
    if not requests or not BeautifulSoup:
        print("[-] Missing core dependencies. Run: pip install --ignore-installed -r requirements.txt")
        return False
    return True

# Check if a display server is available before loading GUI toolkits
has_display = os.environ.get("DISPLAY") is not None or sys.platform == "win32" or sys.platform == "darwin"

# Shared core intelligence engine used by both CLI and GUI
DORK_MATRIX = {
    "1": ('🔍 Default Asset Audit', 'intitle:"index of /" OR inurl:/backup OR filetype:sql OR filetype:bak'),
    "2": ('⚡ Exposed Credentials (.env)', 'filetype:env "DB_PASSWORD" OR "JWT_SECRET"'),
    "3": ('Database Log Leaks', 'filetype:log "error lines" OR "pwd=" OR "IDENTIFIED BY"'),
    "4": ('Exposed Config Files', 'filetype:cfg OR filetype:ini "password=" OR "api_key"'),
    "5": ('Open Amazon S3 Buckets', 'site:s3.amazonaws.com "index of /"'),
    "6": ('Public Git Directories', 'inurl:"/.git" "index of /"'),
    "7": ('Vulnerable File Uploads', 'inurl:/wp-content/uploads/ filetype:txt OR filetype:bak'),
    "8": ('Docker / K8s Leaks', 'filetype:yml OR filetype:yaml "docker-compose" OR "kubernetes" password='),
    "9": ('Jenkins Console Outputs', 'inurl:"/job/" filetype:txt "consoleOutput"'),
    "10": ('SSH Key Finder', 'filetype:pem OR filetype:key "BEGIN RSA PRIVATE KEY"'),
    "11": ('Adobe PDF Admin Leaks', 'filetype:pdf "password" OR "admin" site:.edu')
}

# ---------------------------------------------------------
# PERSISTENT HISTORY & DATABASE ENGINE
# ---------------------------------------------------------
DB_FILE = "specterdorker_history.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            query TEXT,
            target TEXT,
            total_discovered INTEGER,
            emails_found INTEGER,
            records_found INTEGER
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            finding_type TEXT,
            severity TEXT,
            source_url TEXT,
            detection_time TEXT,
            raw_evidence TEXT,
            remediation TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_scan_history(query, target, discovered_count, emails, records):
    init_db()
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    ts = datetime.datetime.utcnow().isoformat()
    cursor.execute("INSERT INTO scans (timestamp, query, target, total_discovered, emails_found, records_found) VALUES (?, ?, ?, ?, ?, ?)",
                   (ts, query, target or "Global", discovered_count, len(emails), len(records)))
    scan_id = cursor.lastrowid

    for r in records:
        sev = r.get("severity", "Medium")
        f_type = r.get("finding_type", "Exposed Asset")
        cursor.execute("INSERT INTO findings (scan_id, finding_type, severity, source_url, detection_time, raw_evidence, remediation) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (scan_id, f_type, sev, r.get("source_url", ""), ts, r.get("raw_evidence", ""), r.get("remediation", "")))
    conn.commit()
    conn.close()
    return scan_id

# ---------------------------------------------------------
# RISK SCORING ENGINE
# ---------------------------------------------------------
def evaluate_risk(finding_type, context=""):
    c_lower = (finding_type + " " + context).lower()
    if "sql" in c_lower or "bak" in c_lower or "backup" in c_lower or "database" in c_lower:
        return "Critical", "Public database backup or raw dump identified.", "Immediately restrict directory indexing and restrict database file permissions or relocate outside web root."
    elif "env" in c_lower or "jwt_secret" in c_lower or "db_password" in c_lower or "api_key" in c_lower:
        return "High", "Publicly exposed configuration or environment secrets file.", "Revoke leaked API keys/passwords immediately, add file to .gitignore, and restrict web server access."
    elif "index of" in c_lower or "git" in c_lower:
        return "Medium", "Exposed directory listing or version control directory.", "Disable directory browsing in web server configuration (Options -Indexes) and protect /.git directories."
    elif "@" in finding_type or "email" in c_lower:
        return "Informational", "Public contact email address discovered.", "No immediate risk; monitor for potential targeted phishing or spam harvesting."
    else:
        return "Medium", "Potentially sensitive file or credential pattern detected.", "Review content manually to verify exposure status and apply appropriate access controls."

# ---------------------------------------------------------
# PROFESSIONAL REPORT GENERATOR
# ---------------------------------------------------------
def generate_reports(query, links, emails, records):
    base_name = f"specterdorker_report_{int(time.time())}"
    
    json_path = f"{base_name}.json"
    report_data = {
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "query": query,
        "metrics": {
            "total_discovered": len(links),
            "total_emails": len(emails),
            "total_records": len(records)
        },
        "links": links,
        "emails": emails,
        "findings": records
    }
    with open(json_path, "w") as f:
        json.dump(report_data, f, indent=4)

    csv_path = f"{base_name}.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Severity", "Finding Type", "Source URL", "Detection Timestamp", "Raw Evidence", "Remediation"])
        for r in records:
            writer.writerow([r.get("severity"), r.get("finding_type"), r.get("source_url"), r.get("detection_time"), r.get("raw_evidence"), r.get("remediation")])

    html_path = f"{base_name}.html"
    html_content = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>SpecterDorker v3.1 Professional Assessment Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 40px; }}
        h1 {{ color: #a370f7; }}
        .card {{ background: #1e293b; padding: 20px; border-radius: 8px; margin-bottom: 20px; border: 1px solid #334155; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #334155; font-size: 14px; word-break: break-all; }}
        th {{ background: #0f172a; color: #a370f7; }}
        .badge-Critical {{ background: #7f1d1d; color: #fca5a5; padding: 4px 8px; border-radius: 4px; font-weight: bold; }}
        .badge-High {{ background: #7c2d12; color: #fdba74; padding: 4px 8px; border-radius: 4px; font-weight: bold; }}
        .badge-Medium {{ background: #78350f; color: #fde047; padding: 4px 8px; border-radius: 4px; font-weight: bold; }}
        .badge-Informational {{ background: #1e3a8a; color: #93c5fd; padding: 4px 8px; border-radius: 4px; font-weight: bold; }}
    </style>
</head>
<body>
    <h1>⚡ SPECTERDORKER v3.1 // Professional Security Report</h1>
    <div class="card">
        <h3>Executive Summary</h3>
        <p><strong>Query:</strong> {query}</p>
        <p><strong>Generated At:</strong> {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC</p>
        <p><strong>Total Targets Discovered:</strong> {len(links)} | <strong>Emails Harvested:</strong> {len(emails)} | <strong>Findings Discovered:</strong> {len(records)}</p>
    </div>
    <div class="card">
        <h3>Identified Vulnerabilities & Exposed Credentials</h3>
        <table>
            <tr>
                <th>Severity</th>
                <th>Finding Type</th>
                <th>Source URL</th>
                <th>Raw Evidence / Credentials</th>
                <th>Remediation</th>
            </tr>
"""
    for r in records:
        sev = r.get("severity", "Medium")
        html_content += f"""
            <tr>
                <td><span class="badge-{sev}">{sev}</span></td>
                <td>{r.get('finding_type')}</td>
                <td><a href="{r.get('source_url')}" target="_blank" style="color: #a370f7;">{r.get('source_url')}</a></td>
                <td><code>{r.get('raw_evidence')}</code></td>
                <td>{r.get('remediation')}</td>
            </tr>
        """
    html_content += """
        </table>
    </div>
</body>
</html>
    """
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return json_path, csv_path, html_path

# ---------------------------------------------------------
# PARSERS & HARDENED SSRF PROTECTION (Pinned IP Adapter)
# ---------------------------------------------------------
class SafeIPAdapter(requests.adapters.HTTPAdapter):
    """Custom adapter to pin validated IP addresses and prevent DNS rebinding (TOCTOU)."""
    def __init__(self, verified_ip_map, *args, **kwargs):
        self.verified_ip_map = verified_ip_map
        super().__init__(*args, **kwargs)

    def send(self, request, **kwargs):
        parsed = urllib.parse.urlparse(request.url)
        hostname = parsed.hostname
        if hostname in self.verified_ip_map:
            safe_ip = self.verified_ip_map[hostname]
            request.headers['Host'] = hostname
            netloc = safe_ip
            if parsed.port:
                netloc = f"{safe_ip}:{parsed.port}"
            new_parsed = parsed._replace(netloc=netloc)
            request.url = urllib.parse.urlunparse(new_parsed)
        return super().send(request, **kwargs)

def sanitize_text(val):
    if val is None:
        return ""
    val_str = str(val).strip()
    val_str = "".join(ch for ch in val_str if ord(ch) >= 32 or ch in "\n\r\t")
    if any(noise in val_str for noise in ['#,##0', '_(*', '_)', '"-"', '0.00']):
        return ""
    return val_str

def extract_email(text):
    match = re.search(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', str(text))
    return match.group(0) if match else None

def extract_all_emails(text):
    found = re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', str(text) or "")
    out = []
    for e in found:
        el = e.lower()
        if el.endswith(('.png', '.jpg', '.jpeg', '.gif', '.css', '.js', '.svg', '.webp')):
            continue
        if e not in out:
            out.append(e)
    return out

def extract_additional_fields(text, source_url=""):
    text_str = str(text or "")
    card_match = re.search(r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b', text_str)
    user_match = re.search(r'\b(?:user(?:name)?|login|account)\s*[:=]?\s*([^\s,]+)', text_str, re.IGNORECASE)
    pwd_match = re.search(r'\b(?:pass(?:word)?|pwd|secret|api[_-]?key)\s*[:=]?\s*([^\s,]+)', text_str, re.IGNORECASE)

    f_type = "Exposed Asset"
    if card_match:
        f_type = "Exposed Payment Card"
    elif pwd_match or "env" in source_url.lower():
        f_type = "Exposed Credentials / .env"
    elif "sql" in source_url.lower() or "bak" in source_url.lower():
        f_type = "Public Database Backup"
    elif "index of" in text_str.lower():
        f_type = "Exposed Directory Listing"

    sev, desc, remediation = evaluate_risk(f_type, text_str)
    raw_evidence = f"User: {user_match.group(1) if user_match else 'N/A'} | Pass/Key: {pwd_match.group(1) if pwd_match else 'N/A'} | Card: {card_match.group(0) if card_match else 'N/A'} | Context: {text_str[:120]}"

    return {
        "finding_type": f_type,
        "severity": sev,
        "username": user_match.group(1) if user_match else "",
        "password": pwd_match.group(1) if pwd_match else "",
        "raw_evidence": raw_evidence,
        "remediation": remediation
    }

def parse_txt_content(content_text, source_url=""):
    emails, records = [], []
    for line in content_text.splitlines():
        clean = sanitize_text(line)
        if not clean:
            continue
        em = extract_email(clean)
        extras = extract_additional_fields(clean, source_url)
        if em and em not in emails:
            emails.append(em)
        if em or extras["username"] or extras["password"] or "password" in clean.lower() or "key" in clean.lower():
            records.append({
                "email": em or "",
                "finding_type": extras["finding_type"],
                "severity": extras["severity"],
                "source_url": source_url,
                "detection_time": datetime.datetime.utcnow().isoformat(),
                "raw_evidence": extras["raw_evidence"],
                "remediation": extras["remediation"]
            })
    return emails, records

def parse_html_content(content_text, source_url=""):
    emails, records = [], []
    soup = BeautifulSoup(content_text, "html.parser")
    for script in soup(["script", "style", "noscript"]):
        script.decompose()

    visible = soup.get_text(separator="\n")
    t_emails, t_records = parse_txt_content(visible, source_url)
    for te in t_emails:
        if te not in emails:
            emails.append(te)
    records.extend(t_records)
    return emails, records

def parse_pdf_content(content_bytes, source_url=""):
    emails, records = [], []
    if PdfReader is None:
        return emails, records
    try:
        reader = PdfReader(io.BytesIO(content_bytes))
        full_text = "\n".join([(p.extract_text() or "") for p in reader.pages[:50]])
        emails, records = parse_txt_content(full_text, source_url)
    except Exception:
        pass
    return emails, records

def resolve_and_verify_ip(url):
    """Resolves hostname and verifies all associated IPs are safe from SSRF/private ranges."""
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            return None, None
        hostname = parsed.hostname
        if not hostname:
            return None, None
        
        addr_infos = socket.getaddrinfo(hostname, None)
        chosen_ip = None
        for family, _, _, _, sockaddr in addr_infos:
            ip_str = sockaddr[0]
            ip_obj = ipaddress.ip_address(ip_str)
            if (ip_obj.is_private or ip_obj.is_loopback or 
                ip_obj.is_link_local or ip_obj.is_reserved or 
                ip_obj.is_multicast or ip_str == "169.254.169.254"):
                return None, None
            if not chosen_ip:
                chosen_ip = ip_str
        return hostname, chosen_ip
    except Exception:
        return None, None

def safe_fetch(target, headers):
    hostname, safe_ip = resolve_and_verify_ip(target)
    if not hostname or not safe_ip:
        return 403, None

    MAX_SIZE = 5 * 1024 * 1024  # 5 MB max
    try:
        session = requests.Session()
        adapter = SafeIPAdapter({hostname: safe_ip})
        session.mount("http://", adapter)
        session.mount("https://", adapter)

        with session.get(target, headers=headers, timeout=6, stream=True, allow_redirects=False) as resp:
            if resp.status_code != 200:
                return resp.status_code, None
            
            content_bytes = bytearray()
            for chunk in resp.iter_content(chunk_size=8192):
                content_bytes.extend(chunk)
                if len(content_bytes) > MAX_SIZE:
                    return 413, None
            return 200, bytes(content_bytes)
    except Exception:
        return 500, None

def harvest_google(query, headers):
    links = []
    try:
        url = f"https://www.google.com/search?q={urllib.parse.quote_plus(query)}"
        status, content = safe_fetch(url, headers)
        if status == 200 and content:
            soup = BeautifulSoup(content.decode('utf-8', errors='ignore'), 'html.parser')
            for a in soup.find_all('a', href=True):
                href = a['href']
                if href.startswith('/url?q='):
                    real_url = href.split('/url?q=')[1].split('&')[0]
                    real_url = urllib.parse.unquote(real_url)
                    if real_url.startswith('http') and 'google.com' not in real_url and real_url not in links:
                        links.append(real_url)
    except Exception:
        pass
    return links

def harvest_duckduckgo(query, headers):
    links = []
    try:
        url = f"https://html.duckduckgo.com/html/?q={urllib.parse.quote_plus(query)}"
        status, content = safe_fetch(url, headers)
        if status == 200 and content:
            soup = BeautifulSoup(content.decode('utf-8', errors='ignore'), 'html.parser')
            for result in soup.find_all('div', class_='result'):
                link_tag = result.find('a', class_='result__url')
                if link_tag and link_tag.get('href'):
                    link = link_tag.get('href')
                    if '//duckduckgo.com/l/?uddg=' in link:
                        parsed_link = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
                        link = parsed_link.get('uddg', [link])[0]
                    if link.startswith('http') and link not in links:
                        links.append(link)
    except Exception:
        pass
    return links

# ---------------------------------------------------------
# INTELLIGENCE ENGINE WITH CORRECTED METRICS & STOP FLAG
# ---------------------------------------------------------
def execute_intelligence_engine(final_dork, log_callback=None, telemetry_callback=None, stop_event=None):
    start_time = time.time()
    if log_callback:
        log_callback(f"[*] Initializing simultaneous multi-engine harvest (Google + DuckDuckGo)...")
    
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5"
    }
    
    discovered_links = []
    aggregated_emails = []
    aggregated_records = []
    successful_requests = 0
    failed_requests = 0
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        future_google = executor.submit(harvest_google, final_dork, headers)
        future_ddg = executor.submit(harvest_duckduckgo, final_dork, headers)
        
        google_links = future_google.result()
        ddg_links = future_ddg.result()
        
        for l in google_links + ddg_links:
            if l not in discovered_links:
                discovered_links.append(l)

    total_discovered = len(discovered_links)
    crawl_queue = discovered_links[:15]  # Capped crawl pool
    total_queued = len(crawl_queue)

    if log_callback:
        log_callback(f"[+] Harvest successful. Total discovered: {total_discovered} | Queued for crawl (capped): {total_queued}")
        log_callback("\n" + "═"*65 + "\n[🚀] ENGAGING REAL-TIME SEQUENTIAL CRAWL & DEEP PARSE:\n" + "═"*65)

    processed_count = 0
    for idx, target in enumerate(crawl_queue, 1):
        if stop_event and stop_event.is_set():
            if log_callback:
                log_callback("\n[!] Scan STOP signal received. Aborting remaining crawl queue.")
            break

        processed_count += 1
        remaining_count = max(0, total_queued - processed_count)
        scan_duration = round(time.time() - start_time, 2)

        if telemetry_callback:
            telemetry_callback({
                "discovered": total_discovered,
                "queued": total_queued,
                "processed": processed_count,
                "remaining": remaining_count,
                "successful": successful_requests,
                "failed": failed_requests,
                "current_target": target,
                "duration": scan_duration
            })

        if log_callback:
            log_callback(f"\n[TARGET {idx}/{total_queued}] ➔ {target}")
            
        t_status, t_bytes = safe_fetch(target, headers)
        
        if t_status == 200 and t_bytes:
            successful_requests += 1
            if log_callback:
                log_callback(f"    └── [STATUS 200 OK] Decomposing payloads...")
            t_text = t_bytes.decode('utf-8', errors='ignore')
            
            if target.lower().endswith(".pdf") or t_bytes[:4] == b'%PDF':
                t_emails, t_records = parse_pdf_content(t_bytes, target)
            elif "<html" in t_text.lower():
                t_emails, t_records = parse_html_content(t_text, target)
            else:
                t_emails, t_records = parse_txt_content(t_text, target)
                
            if t_emails:
                if log_callback:
                    log_callback(f"    └── [FOUND] Extracted {len(t_emails)} email(s):")
                for em in t_emails[:5]:
                    if log_callback:
                        log_callback(f"        ⚡ {em}")
                    if em not in aggregated_emails:
                        aggregated_emails.append(em)
            if t_records:
                if log_callback:
                    log_callback(f"    └── [EXPLOIT/CRED] Extracted {len(t_records)} secret record(s):")
                for rec in t_records[:5]:
                    if log_callback:
                        log_callback(f"        🔑 Severity: [{rec.get('severity')}] | {rec.get('raw_evidence')}")
                    aggregated_records.append(rec)
            
            if not t_emails and not t_records and log_callback:
                log_callback(f"    └── [-] Zero high-value assets identified in this node.")
        else:
            failed_requests += 1
            if log_callback:
                log_callback(f"    └── [!] Connection dropped or blocked (HTTP Status: {t_status})")

    save_scan_history(final_dork, None, total_discovered, aggregated_emails, aggregated_records)

    return discovered_links, aggregated_emails, aggregated_records


if not has_display and "--gui" not in sys.argv:
    # ---------------------------------------------------------
    # HEADLESS CLI MODE
    # ---------------------------------------------------------
    def py_colored(text, color_code):
        return f"\033[1;{color_code}m{text}\033[0m"

        def print_banner():
        banner = r"""
███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗  ██████╗ ██████╗ ██╗  ██╗███████╗██████╗ 
██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗██╔═══██╗██╔══██╗██║ ██╔╝██╔════╝██╔══██╗
███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██║  ██║██║   ██║██████╔╝█████╔╝ █████╗  ██████╔╝
╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██║  ██║██║   ██║██╔══██╗██╔═██╗ ██╔══╝  ██╔══██╗
███████║██║     ███████╗╚██████╗   ██║   ███████╗██████╔╝╚██████╔╝██║  ██║██║  ██╗███████╗██║  ██║
╚══════╝╚═╝     ╚══════╝╚═════╝   ╚═╝   ╚══════╝╚══════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
"""
        print(py_colored(banner, "35"))
        print(py_colored(" " + "═" * 69, "36"))
        print(py_colored(" [::] SYSTEM: SPECTERDORKER v3.1 // HARDENED ENTERPRISE CORE", "32"))
        print(py_colored(" [::] ENVIRONMENT: iSH Mobile Terminal (Alpine Linux Hardened)", "33"))
        print(py_colored(" [::] PROTOCOL: Safe IP Pinned Adapter + Accurate Telemetry", "32"))
        print(py_colored(" " + "═" * 69 + "\n", "36"))

    def run_cli():
        if not check_dependencies():
            sys.exit(1)
        print_banner()
        
        target_domain = input(py_colored("[?] Enter Target Asset (Domain/IP, or leave blank for Global): ", "33")).strip()
        
        print(py_colored("\n[+] SELECT PAYLOAD VECTOR CLASS:", "32"))
        print(py_colored(" ───────────────────────────────────────────────────────────────────", "36"))
        for key, (name, _) in DORK_MATRIX.items():
            print(f"  {py_colored('['+key+']', '35')} {name}")
        print(py_colored(" ───────────────────────────────────────────────────────────────────", "36"))
            
        choice = input(py_colored("[?] Select payload class number [1-11]: ", "33")).strip()
        if choice not in DORK_MATRIX:
            choice = "1"
            print("[-] Invalid selection, defaulting to [1] Default Asset Audit.")
            
        category_name, base_dork = DORK_MATRIX[choice]
        
        print(py_colored("\n[✔] CORE MODULES: INITIALIZED", "32"))
        print(py_colored("[✔] SECURITY SHIELD: Pinned IP DNS Rebinding Protection Active", "32"))
        time.sleep(0.3)
        print(py_colored(f"[*] ENGAGING RECON TARGET: {category_name}\n", "33"))
        
        if target_domain:
            if all(c in '0123456789.' for c in target_domain) and target_domain.count('.') == 3:
                final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
                print(py_colored(f"[+] Direct-to-IP Vector Locked: {target_domain}", "32"))
            else:
                final_dork = f"site:{target_domain} {base_dork}"
                print(py_colored(f"[+] Targeted Domain Sweep Locked: {target_domain}", "32"))
        else:
            final_dork = base_dork
            print(py_colored("[!] GLOBAL RECON MODE ENGAGED (Unrestricted Sweep)", "31"))
            
        print(f"\n{py_colored('[⚙️ COMPILED QUERY MATRIX]', '36')}\n    {py_colored(final_dork, '33')}\n")
        
        links, emails, records = execute_intelligence_engine(final_dork, log_callback=print)
        
        print(py_colored(f"\n[★] MISSION REPORT SUMMARY", "32"))
        print("═" * 65)
        print(py_colored(f" ➔ Targets Harvested & Discovered: {len(links)}", "36"))
        print(py_colored(f" ➔ Unique Emails Extracted       : {len(emails)}", "32"))
        print(py_colored(f" ➔ Findings & Credentials Found  : {len(records)}", "31"))
        print("═" * 65)

        json_p, csv_p, html_p = generate_reports(final_dork, links, emails, records)
        print(py_colored(f"[+] Professional Reports Generated successfully:\n    - HTML: {html_p}\n    - JSON: {json_p}\n    - CSV:  {csv_p}", "32"))

    if __name__ == "__main__":
        run_cli()

else:
    # ---------------------------------------------------------
    # DESKTOP GUI MODE WITH ACCURATE TELEMETRY & STOP BUTTON
    # ---------------------------------------------------------
    import tkinter as tk
    import customtkinter as ctk
    import threading
    import queue

    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("dark-blue")
    ACE_PURPLE = "#A370F7"

    class SpecterDorker(ctk.CTk):
        def __init__(self):
            super().__init__()
            if not check_dependencies():
                sys.exit(1)
            self.title("⚡ SPECTERDORKER v3.1 // Hardened Enterprise Intelligence Core")
            self.geometry("1050x820")
            self.minsize(850, 700)
            self.dork_matrix = DORK_MATRIX
            self.log_queue = queue.Queue()
            self.telemetry_queue = queue.Queue()
            self.scan_running = False
            self.stop_event = threading.Event()
            self.setup_ui()
            self.setup_tags()
            self.animate_title_on_launch()
            self.check_queues()
            
        def setup_ui(self):
            self.grid_columnconfigure(0, weight=1)
            self.grid_rowconfigure(2, weight=1)
            self.title_label = ctk.CTkLabel(self, text=">_ SPECTERDORKER v3.1", font=ctk.CTkFont(family="Courier New", size=26, weight="bold"), text_color="#1A1A1A")
            self.title_label.grid(row=0, column=0, pady=(15, 2), sticky="ew")
            self.subtitle_label = ctk.CTkLabel(self, text="Enterprise OSINT & Hardened Reconnaissance Core", font=ctk.CTkFont(family="Courier New", size=13, slant="italic"), text_color="gray")
            self.subtitle_label.grid(row=1, column=0, pady=(0, 10), sticky="ew")
            
            self.main_frame = ctk.CTkFrame(self)
            self.main_frame.grid(row=2, column=0, padx=20, pady=(0, 10), sticky="nsew")
            self.main_frame.grid_columnconfigure(0, weight=1)
            self.main_frame.grid_rowconfigure(3, weight=1)
            
            # Control Panel
            self.control_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
            self.control_frame.grid(row=0, column=0, padx=15, pady=10, sticky="ew")
            self.control_frame.grid_columnconfigure(0, weight=3)
            self.control_frame.grid_columnconfigure(1, weight=4)
            self.control_frame.grid_columnconfigure(2, weight=2)
            self.control_frame.grid_columnconfigure(3, weight=2)
            
            self.domain_label = ctk.CTkLabel(self.control_frame, text="Target Asset (Domain/IP):", font=ctk.CTkFont(size=12, weight="bold"))
            self.domain_label.grid(row=0, column=0, sticky="w", padx=5, pady=2)
            self.domain_entry = ctk.CTkEntry(self.control_frame, placeholder_text="target.com")
            self.domain_entry.grid(row=1, column=0, padx=5, pady=(0, 5), sticky="ew")
            
            self.category_label = ctk.CTkLabel(self.control_frame, text="Dork Payload Class:", font=ctk.CTkFont(size=12, weight="bold"))
            self.category_label.grid(row=0, column=1, sticky="w", padx=10, pady=2)
            
            category_names = [name for name, dork in self.dork_matrix.values()]
            self.category_select = ctk.CTkOptionMenu(self.control_frame, values=category_names, button_color=ACE_PURPLE, button_hover_color="#8F5EE7")
            self.category_select.grid(row=1, column=1, padx=10, pady=(0, 5), sticky="ew")
            
            self.scan_btn = ctk.CTkButton(self.control_frame, text="START SCAN", font=ctk.CTkFont(size=12, weight="bold"), command=self.start_scan_thread, height=32, border_width=2, border_color=ACE_PURPLE, fg_color="#1A1A1A", hover_color=ACE_PURPLE, text_color="white")
            self.scan_btn.grid(row=1, column=2, padx=5, pady=(0, 5), sticky="ew")
            
            self.stop_btn = ctk.CTkButton(self.control_frame, text="STOP", font=ctk.CTkFont(size=12, weight="bold"), command=self.stop_scan, height=32, border_width=2, border_color="#FF4C4C", fg_color="#1A1A1A", hover_color="#7F1D1D", text_color="#FF4C4C", state="disabled")
            self.stop_btn.grid(row=1, column=3, padx=5, pady=(0, 5), sticky="ew")

            # Real-Time Accurate Telemetry Dashboard
            self.telemetry_frame = ctk.CTkFrame(self.main_frame, fg_color="#161e29", corner_radius=6)
            self.telemetry_frame.grid(row=1, column=0, padx=15, pady=(0, 10), sticky="ew")
            self.telemetry_labels = {}
            metrics = ["Discovered", "Queued", "Processed", "Remaining", "Successful", "Failed", "Duration (s)"]
            for i, m in enumerate(metrics):
                self.telemetry_frame.grid_columnconfigure(i, weight=1)
                lbl = ctk.CTkLabel(self.telemetry_frame, text=f"{m}: 0", font=ctk.CTkFont(family="Courier New", size=11, weight="bold"), text_color="#93c5fd")
                lbl.grid(row=0, column=i, padx=5, pady=6)
                self.telemetry_labels[m] = lbl

            self.console_label = ctk.CTkLabel(self.main_frame, text="INTERNAL CONSOLE LOG // Live Intelligence & Credential Feed", font=ctk.CTkFont(family="Courier New", size=12, weight="bold"), text_color=ACE_PURPLE)
            self.console_label.grid(row=2, column=0, sticky="w", padx=15, pady=(2, 2))
            
            self.log_output = ctk.CTkTextbox(self.main_frame, font=ctk.CTkFont(family="Courier New", size=12), fg_color="#101010", border_color="#2A2A2A", border_width=1, text_color="#BBBBBB")
            self.log_output.grid(row=3, column=0, padx=15, pady=(0, 10), sticky="nsew")
            
            self.footer_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
            self.footer_frame.grid(row=4, column=0, padx=15, pady=(0, 10), sticky="ew")
            self.status_label = ctk.CTkLabel(self.footer_frame, text="Core Status: Idle", font=ctk.CTkFont(size=12), text_color="gray")
            self.status_label.pack(side="left")

        def setup_tags(self):
            self.log_output.tag_config("error", foreground="#FF4C4C")
            self.log_output.tag_config("success", foreground=ACE_PURPLE)

        def update_status(self, text, color="gray"):
            self.status_label.configure(text=text, text_color=color)

        def animate_title_on_launch(self):
            colors = ["#1A1A1A", "#3D2563", "#6136A6", "#8449E2", ACE_PURPLE]
            def run_fade(index=0):
                if index < len(colors):
                    self.title_label.configure(text_color=colors[index])
                    self.after(60, lambda: run_fade(index + 1))
            run_fade()

        def check_queues(self):
            try:
                while True:
                    msg = self.log_queue.get_nowait()
                    if msg == "__DISABLE_BTN__":
                        self.scan_btn.configure(state="disabled")
                        self.stop_btn.configure(state="normal")
                    elif msg == "__ENABLE_BTN__":
                        self.scan_btn.configure(state="normal")
                        self.stop_btn.configure(state="disabled")
                    elif msg == "__RESET_STATUS__":
                        self.update_status("Core Status: Idle", "gray")
                    elif msg.startswith("[!] ") or msg.startswith("[-] "): 
                        self.log_output.insert("end", msg + "\n", "error")
                    elif msg.startswith("[🚀] ") or msg.startswith("[+✔] ") or msg.startswith("[+] ") or msg.startswith("[TARGET"): 
                        self.log_output.insert("end", msg + "\n", "success")
                    elif msg.startswith("[STATUS] "): 
                        self.update_status(msg.replace("[STATUS] ", "").strip(), ACE_PURPLE)
                    elif msg == "__CLEAR_LOGS__":
                        self.log_output.delete("1.0", "end")
                        self.log_output.configure(text_color="white")
                    else:
                        self.log_output.insert("end", msg + "\n")
                    self.log_output.see("end")
            except queue.Empty:
                pass

            try:
                while True:
                    data = self.telemetry_queue.get_nowait()
                    self.telemetry_labels["Discovered"].configure(text=f"Discovered: {data['discovered']}")
                    self.telemetry_labels["Queued"].configure(text=f"Queued: {data['queued']}")
                    self.telemetry_labels["Processed"].configure(text=f"Processed: {data['processed']}")
                    self.telemetry_labels["Remaining"].configure(text=f"Remaining: {data['remaining']}")
                    self.telemetry_labels["Successful"].configure(text=f"Successful: {data['successful']}")
                    self.telemetry_labels["Failed"].configure(text=f"Failed: {data['failed']}")
                    self.telemetry_labels["Duration (s)"].configure(text=f"Duration (s): {data['duration']}")
            except queue.Empty:
                pass

            self.after(50, self.check_queues)

        def start_scan_thread(self):
            if self.scan_running: 
                return
            self.scan_running = True
            self.stop_event.clear()
            
            target_domain = self.domain_entry.get().strip()
            selected_category_name = self.category_select.get()
            
            base_dork = ""
            for k, (name, dork) in self.dork_matrix.values():
                if name == selected_category_name:
                    base_dork = dork
                    break
            if not base_dork:
                base_dork = list(self.dork_matrix.values())[0][1]

            threading.Thread(target=self.execute_gui_scan, args=(target_domain, base_dork), daemon=True).start()

        def stop_scan(self):
            if self.scan_running:
                self.stop_event.set()
                self.log_queue.put("[!] STOP signal sent to intelligence workers...")

        def execute_gui_scan(self, target_domain, base_dork):
            try:
                self.log_queue.put("__DISABLE_BTN__")
                self.log_queue.put("__CLEAR_LOGS__")
                self.log_queue.put("[STATUS] Executing Hardened Enterprise Risk Scan...")
                
                if target_domain:
                    if all(c in '0123456789.' for c in target_domain) and target_domain.count('.') == 3:
                        final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
                    else:
                        final_dork = f"site:{target_domain} {base_dork}"
                else:
                    final_dork = base_dork
                    
                self.log_queue.put(f"[⚙️] Compiled Query Matrix:\n    {final_dork}\n")

                links, emails, records = execute_intelligence_engine(
                    final_dork, 
                    log_callback=lambda m: self.log_queue.put(m),
                    telemetry_callback=lambda t: self.telemetry_queue.put(t),
                    stop_event=self.stop_event
                )
                
                self.log_queue.put(f"\n[🚀] INTELLIGENCE SWEEP COMPLETE.")
                json_p, csv_p, html_p = generate_reports(final_dork, links, emails, records)
                self.log_queue.put(f"[+] Reports Exported:\n    - HTML: {html_p}\n    - JSON: {json_p}\n    - CSV:  {csv_p}")
            except Exception as e:
                self.log_queue.put(f"[!] Critical Execution Error: {e}")
            finally:
                self.log_queue.put("__ENABLE_BTN__")
                self.scan_running = False
                self.log_queue.put("__RESET_STATUS__")

    if __name__ == "__main__":
        app = SpecterDorker()
        app.mainloop()
        
