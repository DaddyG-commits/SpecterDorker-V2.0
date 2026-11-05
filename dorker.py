import sys
import os
import urllib.parse
import time
import datetime
import socket
import ipaddress
import concurrent.futures
import sqlite3
import json
import csv

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    requests = None
    BeautifulSoup = None

import parser

def check_dependencies():
    if not requests or not BeautifulSoup:
        print("[-] Missing core dependencies. Run: pip install --ignore-installed -r requirements.txt")
        return False
    return True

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

DB_FILE = "specterdorker_history.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, query TEXT, target TEXT, total_discovered INTEGER, emails_found INTEGER, records_found INTEGER)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, finding_type TEXT, severity TEXT, source_url TEXT, detection_time TEXT, raw_evidence TEXT, remediation TEXT)''')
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
        cursor.execute("INSERT INTO findings (scan_id, finding_type, severity, source_url, detection_time, raw_evidence, remediation) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (scan_id, r.get("finding_type"), r.get("severity"), r.get("source_url"), ts, r.get("raw_evidence"), r.get("remediation")))
    conn.commit()
    conn.close()
    return scan_id

class SafeIPAdapter(requests.adapters.HTTPAdapter):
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
            request.url = urllib.parse.urlunparse(parsed._replace(netloc=netloc))
        return super().send(request, **kwargs)

def resolve_and_verify_ip(url):
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            return None, None
        hostname = parsed.hostname
        if not hostname:
            return None, None
        addr_infos = socket.getaddrinfo(hostname, None)
        chosen_ip = None
        for _, _, _, _, sockaddr in addr_infos:
            ip_str = sockaddr[0]
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast or ip_str == "169.254.169.254":
                return None, None
            if not chosen_ip:
                chosen_ip = ip_str
        return hostname, chosen_ip
    except Exception:
        return None, None

def safe_fetch(target, headers):
    if any(domain in target for domain in ["google.com", "duckduckgo.com"]):
        try:
            resp = requests.get(target, headers=headers, timeout=8, allow_redirects=True)
            return resp.status_code, resp.content
        except Exception:
            return 500, None

    hostname, safe_ip = resolve_and_verify_ip(target)
    if not hostname or not safe_ip:
        return 403, None

    try:
        session = requests.Session()
        adapter = SafeIPAdapter({hostname: safe_ip})
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        with session.get(target, headers=headers, timeout=8, stream=True, allow_redirects=False) as resp:
            if resp.status_code != 200:
                return resp.status_code, None
            content_bytes = bytearray()
            for chunk in resp.iter_content(chunk_size=8192):
                content_bytes.extend(chunk)
                if len(content_bytes) > 5 * 1024 * 1024:
                    return 413, None
            return 200, bytes(content_bytes)
    except Exception:
        return 500, None

def harvest_google(query, headers):
    links = []
    try:
        url = f"https://www.google.com/search?q={urllib.parse.quote_plus(query)}&hl=en&gl=us&num=30"
        status, content = safe_fetch(url, headers)
        if status == 200 and content:
            soup = BeautifulSoup(content.decode('utf-8', errors='ignore'), 'html.parser')
            for a in soup.find_all('a', href=True):
                href = a['href']
                if '/url?q=' in href:
                    try:
                        real_url = href.split('/url?q=')[1].split('&')[0]
                        real_url = urllib.parse.unquote(real_url)
                        if real_url.startswith('http') and 'google.com' not in real_url and real_url not in links:
                            links.append(real_url)
                    except Exception:
                        continue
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
            for a in soup.find_all('a', class_='result__url', href=True):
                link = a['href']
                if '//duckduckgo.com/l/?uddg=' in link:
                    try:
                        parsed_link = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
                        link = parsed_link.get('uddg', [link])[0]
                    except Exception:
                        pass
                if link.startswith('http') and link not in links:
                    links.append(link)
    except Exception:
        pass
    return links

def execute_intelligence_engine(final_dork, log_callback=None):
    if log_callback:
        log_callback(f"[*] Initializing simultaneous multi-engine harvest (Google + DuckDuckGo)...")
    
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://www.google.com/"
    }
    
    discovered_links = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        f_google = executor.submit(harvest_google, final_dork, headers)
        f_ddg = executor.submit(harvest_duckduckgo, final_dork, headers)
        for l in f_google.result() + f_ddg.result():
            if l not in discovered_links:
                discovered_links.append(l)

    total_discovered = len(discovered_links)
    crawl_queue = discovered_links[:20]
    total_queued = len(crawl_queue)

    if log_callback:
        log_callback(f"[+] Harvest successful. Total discovered: {total_discovered} | Queued for live crawl: {total_queued}")
        log_callback("\n" + "═"*65 + "\n[🚀] ENGAGING REAL-TIME WIRESHARK-STYLE LIVE STREAMING CRAWL:\n" + "═"*65)

    aggregated_emails = []
    aggregated_records = []

    for idx, target in enumerate(crawl_queue, 1):
        if log_callback:
            log_callback(f"\n[TARGET {idx}/{total_queued}] ➔ {target}")
            
        t_status, t_bytes = safe_fetch(target, headers)
        
        if t_status == 200 and t_bytes:
            if log_callback:
                log_callback(f"    └── [STATUS 200 OK] Fetch complete. Parsing payload via parser.py...")
            t_text = t_bytes.decode('utf-8', errors='ignore')
            
            t_emails, t_records = parser.parse_content(t_text, target)
            
            for em in t_emails:
                if em not in aggregated_emails:
                    aggregated_emails.append(em)
                    if log_callback:
                        log_callback(f"        ⚡ [EMAIL FOUND] {em}")
                        
            for rec in t_records:
                aggregated_records.append(rec)
                if log_callback:
                    log_callback(f"        🔑 [CREDENTIAL/ASSET FOUND] Severity: [{rec.get('severity')}]")
                    log_callback(f"           Evidence: {rec.get('raw_evidence')}")
            
            if not t_emails and not t_records and log_callback:
                log_callback(f"    └── [-] Node clean. Zero high-value assets identified.")
        else:
            if log_callback:
                log_callback(f"    └── [!] Connection dropped or blocked (HTTP Status: {t_status})")

    save_scan_history(final_dork, None, total_discovered, aggregated_emails, aggregated_records)
    return discovered_links, aggregated_emails, aggregated_records

def py_colored(text, color_code):
    return f"\033[1;{color_code}m{text}\033[0m"

def print_banner():
    banner = r"""
  ___ ___ ___ ___ _____ ___ ___  ___  _  _____ ___ 
 / __| _ \ __| __| __| _ \ _ \/ _ \| |/ / __| _ \
 \__ \  _/ _|| _|| _||   /   / (_) | ' <| _||   /
 |___/_| |___|_| |___|_|_|_|_\\___/|_|\_\___|_|_\\
"""
    print(py_colored(banner, "35"))
    print(py_colored(" " + "═" * 45, "36"))
    print(py_colored(" [::] SYSTEM: SPECTERDORKER v4.0 // MODULAR CORE", "32"))
    print(py_colored(" [::] ENVIRONMENT: iSH Alpine Linux (Real-Time Stream)", "33"))
    print(py_colored(" " + "═" * 45 + "\n", "36"))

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
        
    category_name, base_dork = DORK_MATRIX[choice]
    
    print(py_colored("\n[✔] CORE MODULES: INITIALIZED", "32"))
    print(py_colored("[✔] SECURITY SHIELD: Pinned IP DNS Rebinding Protection Active", "32"))
    time.sleep(0.3)
    print(py_colored(f"[*] ENGAGING RECON TARGET: {category_name}\n", "33"))
    
    if target_domain:
        if all(c in '0123456789.' for c in target_domain) and target_domain.count('.') == 3:
            final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
        else:
            final_dork = f"site:{target_domain} {base_dork}"
    else:
        final_dork = base_dork
        
    print(f"\n{py_colored('[⚙️ COMPILED QUERY MATRIX]', '36')}\n    {py_colored(final_dork, '33')}\n")
    
    links, emails, records = execute_intelligence_engine(final_dork, log_callback=print)
    
    print(py_colored(f"\n[★] MISSION REPORT SUMMARY", "32"))
    print("═" * 65)
    print(py_colored(f" ➔ Targets Harvested & Discovered: {len(links)}", "36"))
    print(py_colored(f" ➔ Unique Emails Extracted       : {len(emails)}", "32"))
    print(py_colored(f" ➔ Findings & Credentials Found  : {len(records)}", "31"))
    print("═" * 65)

if __name__ == "__main__":
    run_cli()
