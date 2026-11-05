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
import threading
import queue

# Optional heavy parser imports with safe fallbacks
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

has_display = os.environ.get("DISPLAY") is not None or sys.platform == "win32" or sys.platform == "darwin"

DORK_MATRIX = {
    "🔍 Default Asset Audit": 'intitle:"index of /" OR inurl:/backup OR filetype:sql OR filetype:bak',
    "⚡ Exposed Credentials (.env)": 'filetype:env "DB_PASSWORD" OR "JWT_SECRET"',
    "Database Log Leaks": 'filetype:log "error lines" OR "pwd=" OR "IDENTIFIED BY"',
    "Exposed Config Files": 'filetype:cfg OR filetype:ini "password=" OR "api_key"',
    "Open Amazon S3 Buckets": 'site:s3.amazonaws.com "index of /"',
    "Public Git Directories": 'inurl:"/.git" "index of /"',
    "Vulnerable File Uploads": 'inurl:/wp-content/uploads/ filetype:txt OR filetype:bak',
    "Docker / K8s Leaks": 'filetype:yml OR filetype:yaml "docker-compose" OR "kubernetes" password=',
    "Jenkins Console Outputs": 'inurl:"/job/" filetype:txt "consoleOutput"',
    "SSH Key Finder": 'filetype:pem OR filetype:key "BEGIN RSA PRIVATE KEY"',
    "Adobe PDF Admin Leaks": 'filetype:pdf "password" OR "admin" site:.edu'
}

# ---------------------------------------------------------
# PERSISTENT HISTORY & DATABASE ENGINE
# ---------------------------------------------------------
DB_FILE = "acedorker_history.db"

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
# RISK SCORING & ADVANCED PARSER ENGINE
# ---------------------------------------------------------
def evaluate_risk(finding_type, context=""):
    c_lower = (finding_type + " " + context).lower()
    if "sql" in c_lower or "bak" in c_lower or "backup" in c_lower or "database" in c_lower:
        return "Critical", "Public database backup or raw dump identified.", "Immediately restrict directory indexing and file permissions."
    elif "env" in c_lower or "jwt_secret" in c_lower or "db_password" in c_lower or "api_key" in c_lower:
        return "High", "Publicly exposed configuration or environment secrets file.", "Revoke leaked API keys/passwords immediately and secure file permissions."
    elif "index of" in c_lower or "git" in c_lower:
        return "Medium", "Exposed directory listing or version control directory.", "Disable directory browsing and protect /.git directories."
    elif "@" in finding_type or "email" in c_lower:
        return "Informational", "Public contact email address discovered.", "Monitor for potential targeted phishing or spam harvesting."
    else:
        return "Medium", "Potentially sensitive file or credential pattern detected.", "Review content manually to verify exposure status."

def sanitize_text(val):
    if val is None:
        return ""
    val_str = str(val).strip()
    val_str = "".join(ch for ch in val_str if ord(ch) >= 32 or ch in "\n\r\t")
    if any(noise in val_str for noise in ['#,##0', '_(*', '_)', '"-"', '0.00']):
        return ""
    return val_str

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

def parse_content(content_text, source_url=""):
    emails = []
    records = []
    text_str = str(content_text or "")
    
    found_emails = extract_all_emails(text_str)
    for em in found_emails:
        if em not in emails:
            emails.append(em)

    card_match = re.search(r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b', text_str)
    user_match = re.search(r'\b(?:user(?:name)?|login|account)\s*[:=]?\s*([^\s,]+)', text_str, re.IGNORECASE)
    pwd_match = re.search(r'\b(?:pass(?:word)?|pwd|secret|api[_-]?key)\s*[:=]?\s*([^\s,]+)', text_str, re.IGNORECASE)

    if card_match or pwd_match or user_match or "index of" in text_str.lower():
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
        raw_evidence = f"User: {user_match.group(1) if user_match else 'N/A'} | Pass/Key: {pwd_match.group(1) if pwd_match else 'N/A'} | Card: {card_match.group(0) if card_match else 'N/A'} | Context: {text_str[:150].strip()}"

        records.append({
            "finding_type": f_type,
            "severity": sev,
            "source_url": source_url,
            "detection_time": datetime.datetime.utcnow().isoformat(),
            "raw_evidence": raw_evidence,
            "remediation": remediation
        })

    return emails, records

# ---------------------------------------------------------
# HARDENED SSRF PROTECTION & SERP HARVESTING
# ---------------------------------------------------------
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
    crawl_queue = discovered_links[:15]
    total_queued = len(crawl_queue)

    if log_callback:
        log_callback(f"[+] Harvest successful. Total discovered: {total_discovered} | Queued for live crawl: {total_queued}")
        log_callback("\n" + "═"*65 + "\n[🚀] ENGAGING REAL-TIME AUTOMATED CRAWL & DEEP PARSE:\n" + "═"*65)

    aggregated_emails = []
    aggregated_records = []

    for idx, target in enumerate(crawl_queue, 1):
        if log_callback:
            log_callback(f"\n[TARGET {idx}/{total_queued}] ➔ {target}")
            
        t_status, t_bytes = safe_fetch(target, headers)
        
        if t_status == 200 and t_bytes:
            if log_callback:
                log_callback(f"    └── [STATUS 200 OK] Fetch complete. Parsing payload...")
            t_text = t_bytes.decode('utf-8', errors='ignore')
            
            t_emails, t_records = parse_content(t_text, target)
            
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


# ---------------------------------------------------------
# GUI & CLI DORKER INTERFACE (`AceDorker` v3.0)
# ---------------------------------------------------------
if not has_display and "--gui" not in sys.argv:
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
        print(py_colored(" [::] SYSTEM: ACEDORKER v3.0 // AUTONOMOUS CORE", "32"))
        print(py_colored(" [::] ENVIRONMENT: iSH Alpine Linux (Real-Time Live Stream)", "33"))
        print(py_colored(" " + "═" * 45 + "\n", "36"))

    def run_cli():
        if not check_dependencies():
            sys.exit(1)
        print_banner()
        
        target_domain = input(py_colored("[?] Enter Target Asset (Domain/IP, or leave blank for Global): ", "33")).strip()
        
        print(py_colored("\n[+] SELECT PAYLOAD VECTOR CLASS:", "32"))
        print(py_colored(" ───────────────────────────────────────────────────────────────────", "36"))
        for i, key in enumerate(DORK_MATRIX.keys(), 1):
            print(f"  {py_colored('['+str(i)+']', '35')} {key}")
        print(py_colored(" ───────────────────────────────────────────────────────────────────", "36"))
            
        choice = input(py_colored("[?] Select payload class number [1-11]: ", "33")).strip()
        keys_list = list(DORK_MATRIX.keys())
        try:
            selected_key = keys_list[int(choice) - 1]
        except Exception:
            selected_key = keys_list[0]
            
        base_dork = DORK_MATRIX[selected_key]
        
        print(py_colored("\n[✔] CORE MODULES: INITIALIZED", "32"))
        print(py_colored("[✔] SECURITY SHIELD: Pinned IP DNS Rebinding Protection Active", "32"))
        time.sleep(0.3)
        print(py_colored(f"[*] ENGAGING RECON TARGET: {selected_key}\n", "33"))
        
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

else:
    import tkinter as tk
    import customtkinter as ctk

    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("dark-blue")
    ACE_PURPLE = "#A370F7"

    class AceDorkerGUI(ctk.CTk):
        def __init__(self):
            super().__init__()
            if not check_dependencies():
                sys.exit(1)
            
            self.title("⚡ ACEDORKER v3.0 // Autonomous Cyber Intelligence Core")
            self.geometry("950x730")
            self.minsize(800, 650)
            self.dork_matrix = DORK_MATRIX
            self.log_queue = queue.Queue()
            self.scan_running = False
            
            self.setup_ui()
            self.animate_title_on_launch()
            self.check_log_queue()
            
        def setup_ui(self):
            self.grid_columnconfigure(0, weight=1)
            self.grid_rowconfigure(2, weight=1)
            
            self.title_label = ctk.CTkLabel(
                self, 
                text=">_ ACEDORKER v3.0", 
                font=ctk.CTkFont(family="Courier New", size=26, weight="bold"),
                text_color="#1A1A1A"
            )
            self.title_label.grid(row=0, column=0, pady=(20, 2), sticky="ew")
            
            self.subtitle_label = ctk.CTkLabel(
                self, 
                text="Autonomous Open Source Intelligence (OSINT) Crawler & Parser", 
                font=ctk.CTkFont(family="Courier New", size=13, slant="italic"),
                text_color="gray"
            )
            self.subtitle_label.grid(row=1, column=0, pady=(0, 15), sticky="ew")
            
            self.main_frame = ctk.CTkFrame(self)
            self.main_frame.grid(row=2, column=0, padx=30, pady=(0, 15), sticky="nsew")
            
            self.main_frame.grid_columnconfigure(0, weight=1)
            self.main_frame.grid_rowconfigure(2, weight=1)
            
            self.control_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
            self.control_frame.grid(row=0, column=0, padx=20, pady=15, sticky="ew")
            
            self.control_frame.grid_columnconfigure(0, weight=3)
            self.control_frame.grid_columnconfigure(1, weight=4)
            self.control_frame.grid_columnconfigure(2, weight=3)
            
            self.domain_label = ctk.CTkLabel(self.control_frame, text="Target Asset (Domain/IP):", font=ctk.CTkFont(size=13, weight="bold"))
            self.domain_label.grid(row=0, column=0, sticky="w", padx=5, pady=2)
            
            self.domain_entry = ctk.CTkEntry(self.control_frame, placeholder_text="target.com")
            self.domain_entry.grid(row=1, column=0, padx=5, pady=(0, 2), sticky="ew")

            self.category_label = ctk.CTkLabel(self.control_frame, text="Dork Payload Class:", font=ctk.CTkFont(size=13, weight="bold"))
            self.category_label.grid(row=0, column=1, sticky="w", padx=15, pady=2)
            
            self.category_select = ctk.CTkOptionMenu(self.control_frame, values=list(self.dork_matrix.keys()), button_color=ACE_PURPLE, button_hover_color="#8F5EE7")
            self.category_select.grid(row=1, column=1, padx=15, pady=(0, 10), sticky="ew")
            
            self.scan_btn = ctk.CTkButton(
                self.control_frame, 
                text="DEPLOY AUTONOMOUS SCAN", 
                font=ctk.CTkFont(size=13, weight="bold"),
                command=self.start_scan_thread,
                height=35,
                border_width=2,
                border_color=ACE_PURPLE,
                fg_color="#1A1A1A",
                hover_color=ACE_PURPLE,
                text_color="white"
            )
            self.scan_btn.grid(row=1, column=2, padx=5, pady=(0, 10), sticky="ew")
            
            self.console_label = ctk.CTkLabel(self.main_frame, text="INTERNAL CONSOLE LOG // Live Automated Crawl Feed", font=ctk.CTkFont(family="Courier New", size=13, weight="bold"), text_color=ACE_PURPLE)
            self.console_label.grid(row=1, column=0, sticky="w", padx=20, pady=(5, 5))

            self.log_output = ctk.CTkTextbox(
                self.main_frame, 
                font=ctk.CTkFont(family="Courier New", size=13),
                fg_color="#101010",
                border_color="#2A2A2A",
                border_width=1,
                text_color="#BBBBBB"
            )
            self.log_output.grid(row=2, column=0, padx=20, pady=(0, 10), sticky="nsew")
            
            self.footer_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
            self.footer_frame.grid(row=3, column=0, padx=20, pady=(5, 15), sticky="ew")

            self.status_label = ctk.CTkLabel(self.footer_frame, text="Core Status: Idle", font=ctk.CTkFont(size=12), text_color="gray")
            self.status_label.pack(side="left")

        def animate_title_on_launch(self):
            colors = ["#1A1A1A", "#3D2563", "#6136A6", "#8449E2", ACE_PURPLE]
            def run_fade(index=0):
                if index < len(colors):
                    self.title_label.configure(text_color=colors[index])
                    self.after(60, lambda: run_fade(index + 1))
            run_fade()

        def animate_log_message(self, message):
            self.log_queue.put(message)

        def check_log_queue(self):
            try:
                while True:
                    msg = self.log_queue.get_nowait()
                    if msg.startswith("[!] ") or msg.startswith("[-] "): 
                        self.log_output.insert("end", msg + "\n", "error")
                    elif msg.startswith("[🚀] ") or msg.startswith("[+✔] ") or msg.startswith("[+] ") or msg.startswith("        ⚡"): 
                        self.log_output.insert("end", msg + "\n", "success")
                    else:
                        self.log_output.insert("end", msg + "\n")
                    self.log_output.see("end")
            except queue.Empty:
                pass
            self.after(50, self.check_log_queue)

        def start_scan_thread(self):
            if self.scan_running: return
            threading.Thread(target=self.execute_gui_scan, daemon=True).start()

        def execute_gui_scan(self):
            self.scan_running = True
            self.scan_btn.configure(state="disabled", text="[CRAWLING...]...")
            
            self.log_output.configure(text_color="white")
            self.log_output.delete("1.0", "end")
            
            self.log_output.tag_config("error", foreground="#FF4C4C")
            self.log_output.tag_config("success", foreground=ACE_PURPLE)
            
            self.animate_log_message("> Initialize Core [OK]")
            self.animate_log_message("> Secure Dorking Matrix: LOADED")
            self.status_label.configure(text="Executing Automated Crawler...", text_color=ACE_PURPLE)
            
            target_domain = self.domain_entry.get().strip()
            selected_category = self.category_select.get()
            base_dork = self.dork_matrix[selected_category]
            
            if target_domain:
                if all(c in '0123456789.' for c in target_domain) and target_domain.count('.') == 3:
                    final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
                else:
                    final_dork = f"site:{target_domain} {base_dork}"
            else:
                final_dork = base_dork
                
            self.animate_log_message(f"[⚙️] Compiled Query Matrix:\n    {final_dork}\n")

            try:
                execute_intelligence_engine(final_dork, log_callback=self.animate_log_message)
                self.animate_log_message("\n[🚀] AUTONOMOUS INTELLIGENCE SWEEP COMPLETE.")
            except Exception as e:
                self.animate_log_message(f"[!] Scan Error: {e}")

            self.scan_running = False
            self.status_label.configure(text="Core Status: Idle", text_color="gray")
            self.scan_btn.configure(state="normal", text="DEPLOY AUTONOMOUS SCAN")

    if __name__ == "__main__":
        app = AceDorkerGUI()
        app.mainloop()
