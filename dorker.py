import sys
import os
import urllib.parse
import time
import re
import io
import socket
import ipaddress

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

# Check if a display server is available before loading GUI toolkits
has_display = os.environ.get("DISPLAY") is not None or sys.platform == "win32" or sys.platform == "darwin"

if not has_display and "--gui" not in sys.argv:
    # ---------------------------------------------------------
    # HEADLESS CLI MODE WITH HARDENED SECURITY ENGINE (iSH)
    # ---------------------------------------------------------
    if not requests or not BeautifulSoup:
        print("[-] Missing core dependencies. Run: pip install requests beautifulsoup4")
        sys.exit(1)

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

    def py_colored(text, color_code):
        return f"\033[1;{color_code}m{text}\033[0m"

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

    def extract_additional_fields(text):
        text_str = str(text or "")
        card_match = re.search(r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b', text_str)
        cvv_match = re.search(r'\b(?:cvv|cvc|security\s*code)\s*[:=]\s*(\d{3,4})\b', text_str, re.IGNORECASE)
        exp_match = re.search(r'\b(?:exp(?:iry)?|expiration)\s*[:=]?\s*(0[1-9]|1[0-2])[\/\-](\d{2}|\d{4})\b', text_str, re.IGNORECASE)
        user_match = re.search(r'\b(?:user(?:name)?|login|account)\s*[:=]?\s*([^\s,]+)', text_str, re.IGNORECASE)
        pwd_match = re.search(r'\b(?:pass(?:word)?|pwd|secret|api[_-]?key)\s*[:=]?\s*([^\s,]+)', text_str, re.IGNORECASE)
        country_match = re.search(r'\b(?:country)\s*[:=]?\s*([A-Za-z\s]{3,30})', text_str, re.IGNORECASE)
        addr_match = re.search(r'\b(?:address|addr)\s*[:=]?\s*([0-9]+\s+[A-Za-z0-9\s,\#\-\.]+)', text_str, re.IGNORECASE)

        return {
            "username": user_match.group(1) if user_match else "",
            "password": pwd_match.group(1) if pwd_match else "",
            "card_number": card_match.group(0) if card_match else "",
            "cvv": cvv_match.group(1) if cvv_match else "",
            "exp_month": exp_match.group(1) if exp_match else "",
            "exp_year": exp_match.group(2) if exp_match else "",
            "address": addr_match.group(1).strip() if addr_match else "",
            "country": country_match.group(1).strip() if country_match else ""
        }

    def parse_txt_content(content_text):
        emails, records = [], []
        for line in content_text.splitlines():
            clean = sanitize_text(line)
            if not clean:
                continue
            em = extract_email(clean)
            extras = extract_additional_fields(clean)
            if em and em not in emails:
                emails.append(em)
            if em or extras["password"] or extras["card_number"] or extras["cvv"]:
                records.append({
                    "email": em or "",
                    "username": extras["username"],
                    "password": extras["password"],
                    "card": extras["card_number"],
                    "context": clean[:150]
                })
        return emails, records

    def parse_html_content(content_text):
        emails, records = [], []
        soup = BeautifulSoup(content_text, "html.parser")
        for script in soup(["script", "style", "noscript"]):
            script_text = script.get_text()
            script_emails = extract_all_emails(script_text)
            for se in script_emails:
                if se not in emails:
                    emails.append(se)
            extras = extract_additional_fields(script_text)
            if extras["password"] or extras["card_number"]:
                records.append({
                    "email": script_emails[0] if script_emails else "",
                    "username": extras["username"],
                    "password": extras["password"],
                    "card": extras["card_number"],
                    "context": "[Script Metadata] " + script_text[:120]
                })
            script.decompose()

        visible = soup.get_text(separator="\n")
        t_emails, t_records = parse_txt_content(visible)
        for te in t_emails:
            if te not in emails:
                emails.append(te)
        records.extend(t_records)
        return emails, records

    def parse_pdf_content(content_bytes):
        emails, records = [], []
        if PdfReader is None:
            return emails, records
        try:
            reader = PdfReader(io.BytesIO(content_bytes))
            if len(reader.pages) > 50:
                print("[-] PDF exceeds 50 page limit. Truncating.")
            full_text = "\n".join([(p.extract_text() or "") for p in reader.pages[:50]])
            emails, records = parse_txt_content(full_text)
        except Exception as e:
            print(f"[-] PDF parsing error (encrypted/malformed): {e}")
        return emails, records

    def is_safe_url(url):
        try:
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme not in ('http', 'https'):
                return False
            hostname = parsed.hostname
            if not hostname:
                return False
            
            ip_str = socket.gethostbyname(hostname)
            ip_obj = ipaddress.ip_address(ip_str)
            
            if (ip_obj.is_private or ip_obj.is_loopback or 
                ip_obj.is_link_local or ip_obj.is_reserved or 
                ip_obj.is_multicast or ip_str == "169.254.169.254"):
                return False
            return True
        except Exception:
            return False

    def safe_fetch(target, headers):
        if not is_safe_url(target):
            return 403, None

        MAX_SIZE = 5 * 1024 * 1024  # 5 MB max
        try:
            # allow_redirects=False prevents SSRF bypass via external redirects
            with requests.get(target, headers=headers, timeout=6, stream=True, allow_redirects=False) as resp:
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

    def fetch_intelligence(query):
        print(py_colored("\n[*] Pinging intelligence feed and launching secure parser engine...", "33"))
        search_url = f"https://html.duckduckgo.com/html/?q={urllib.parse.quote_plus(query)}"
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        }
        
        discovered_links = []
        aggregated_emails = set()
        aggregated_records = []
        
        try:
            status, content = safe_fetch(search_url, headers)
            if status != 200 or not content:
                return [], [], []
                
            soup = BeautifulSoup(content.decode('utf-8', errors='ignore'), 'html.parser')
            for result in soup.find_all('div', class_='result', limit=10):
                link_tag = result.find('a', class_='result__url')
                snippet_tag = result.find('a', class_='result__snippet')
                
                link = link_tag.get('href') if link_tag else None
                snippet = snippet_tag.get_text() if snippet_tag else ""
                
                if link:
                    if '//duckduckgo.com/l/?uddg=' in link:
                        parsed_link = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
                        link = parsed_link.get('uddg', [link])[0]
                    discovered_links.append(link)
                    
                    snippet_emails = extract_all_emails(snippet)
                    for se in snippet_emails:
                        aggregated_emails.add(se)
                    extras = extract_additional_fields(snippet)
                    if extras["password"] or extras["card_number"] or snippet_emails:
                        aggregated_records.append({
                            "source": link,
                            "email": snippet_emails[0] if snippet_emails else "",
                            "username": extras["username"],
                            "password": extras["password"],
                            "card": extras["card_number"],
                            "context": snippet[:150]
                        })

            print(py_colored(f"[*] Discovered {len(discovered_links)} target assets. Secure crawling...", "33"))
            for target in discovered_links[:5]:
                t_status, t_bytes = safe_fetch(target, headers)
                if t_status == 200 and t_bytes:
                    t_text = t_bytes.decode('utf-8', errors='ignore')
                    if target.lower().endswith(".pdf") or t_bytes[:4] == b'%PDF':
                        t_emails, t_records = parse_pdf_content(t_bytes)
                    elif "<html" in t_text.lower():
                        t_emails, t_records = parse_html_content(t_text)
                    else:
                        t_emails, t_records = parse_txt_content(t_text)
                        
                    for te in t_emails:
                        aggregated_emails.add(te)
                    aggregated_records.extend(t_records)

            return discovered_links, list(aggregated_emails), aggregated_records
            
        except Exception as e:
            print(f"[-] Error during intelligence crawl: {e}")
            return [], [], []

    def run_cli():
        print(py_colored(">_ SPECTERDORKER v2.0 // Autonomous iSH Hardened Intelligence Core", "35"))
        print(py_colored("Automated OSINT Dorking & Hardened Credential Extraction Engine\n", "36"))
        
        target_domain = input(py_colored("[?] Enter Target Asset (Domain/IP, or leave blank for Global): ", "33")).strip()
        
        print(py_colored("\n[+] Available Dork Payload Classes:", "32"))
        for key, (name, _) in DORK_MATRIX.items():
            print(f"  [{key}] {name}")
            
        choice = input(py_colored("\n[?] Select payload class number [1-11]: ", "33")).strip()
        if choice not in DORK_MATRIX:
            choice = "1"
            print("[-] Invalid selection, defaulting to [1] Default Asset Audit.")
            
        category_name, base_dork = DORK_MATRIX[choice]
        
        print("\n> Initialize Core [OK]")
        print("> Secure Dorking Matrix & Hardened Parser Engine: LOADED")
        time.sleep(0.3)
        print(f"[*] Activating Intelligence Sweep: {category_name}")
        
        if target_domain:
            if all(c in '0123456789.' for c in target_domain) and target_domain.count('.') == 3:
                final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
                print(f"[+] Direct-to-IP Attack Mode: {target_domain}")
            else:
                final_dork = f"site:{target_domain} {base_dork}"
                print(f"[+] Targeted Domain Sweep: {target_domain}")
        else:
            final_dork = base_dork
            print("[!] Global Sweep Mode (Target Field Empty) - Proceeding...")
            
        print(f"\n[⚙️] Dynamic Query Matrix Compiled:\n    {py_colored(final_dork, '36')}\n")
        
        links, emails, records = fetch_intelligence(final_dork)
        
        print(py_colored(f"\n[🚀] SECURE INTELLIGENCE & PARSER SCAN COMPLETE.", "32"))
        print("=" * 60)
        print(py_colored(f"Target Assets Discovered ({len(links)}):", "36"))
        for idx, l in enumerate(links, 1):
            print(f"  {idx}. {l}")
            
        print("\n" + "=" * 60)
        print(py_colored(f"Parsed Emails Found ({len(emails)}):", "32"))
        if emails:
            for em in emails[:20]:
                print(f"  - {em}")
        else:
            print("  [-] No emails captured in current scan batch.")

        print("\n" + "=" * 60)
        print(py_colored(f"Extracted Credentials / Secrets ({len(records)}):", "31"))
        if records:
            for rec in records[:15]:
                print(f"  [!] Email: {rec.get('email', 'N/A')} | User: {rec.get('username', 'N/A')} | Pass/Key: {rec.get('password', 'N/A')} | Card: {rec.get('card', 'N/A')}")
        else:
            print("  [-] No plain-text credentials or keys parsed.")
        print("=" * 60)

        save_choice = input(py_colored("\n[?] Save compiled intelligence report to a text file? (y/n): ", "33")).strip().lower()
        if save_choice == 'y':
            filename = f"intel_report_{int(time.time())}.txt"
            with open(filename, "w") as f:
                f.write(f"SPECTERDORKER INTELLIGENCE REPORT\nQuery: {final_dork}\nTimestamp: {time.ctime()}\n\n")
                f.write("=== LINKS ===\n" + "\n".join(links) + "\n\n")
                f.write("=== EMAILS ===\n" + "\n".join(emails) + "\n\n")
                f.write("=== RECORDS & CREDENTIALS ===\n")
                for r in records:
                    f.write(str(r) + "\n")
            print(py_colored(f"[+] Report successfully saved to {filename}", "32"))

    if __name__ == "__main__":
        run_cli()

else:
    # ---------------------------------------------------------
    # DESKTOP GUI MODE (Fully Thread-Safe Queue Architecture)
    # ---------------------------------------------------------
    import tkinter as tk
    import customtkinter as ctk
    import webbrowser
    import threading
    import queue

    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("dark-blue")
    ACE_PURPLE = "#A370F7"

    class SpecterDorker(ctk.CTk):
        def __init__(self):
            super().__init__()
            self.title("⚡ SPECTERDORKER v2.0 // The Cyber Intelligence Core")
            self.geometry("950x730")
            self.minsize(800, 650)
            self.dork_matrix = {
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
            self.log_queue = queue.Queue()
            self.scan_running = False
            self.setup_ui()
            self.setup_tags()
            self.animate_title_on_launch()
            self.check_log_queue()
            
        def setup_ui(self):
            self.grid_columnconfigure(0, weight=1)
            self.grid_rowconfigure(2, weight=1)
            self.title_label = ctk.CTkLabel(self, text=">_ SPECTERDORKER v2.0", font=ctk.CTkFont(family="Courier New", size=26, weight="bold"), text_color="#1A1A1A")
            self.title_label.grid(row=0, column=0, pady=(20, 2), sticky="ew")
            self.subtitle_label = ctk.CTkLabel(self, text="Automated Open Source Intelligence (OSINT) Dorking Engine", font=ctk.CTkFont(family="Courier New", size=13, slant="italic"), text_color="gray")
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
            self.scan_btn = ctk.CTkButton(self.control_frame, text="DEPLOY INTELLIGENCE PING", font=ctk.CTkFont(size=13, weight="bold"), command=self.start_scan_thread, height=35, border_width=2, border_color=ACE_PURPLE, fg_color="#1A1A1A", hover_color=ACE_PURPLE, text_color="white")
            self.scan_btn.grid(row=1, column=2, padx=5, pady=(0, 10), sticky="ew")
            self.console_label = ctk.CTkLabel(self.main_frame, text="INTERNAL CONSOLE LOG // Live Intelligence Feed", font=ctk.CTkFont(family="Courier New", size=13, weight="bold"), text_color=ACE_PURPLE)
            self.console_label.grid(row=1, column=0, sticky="w", padx=20, pady=(5, 5))
            self.log_output = ctk.CTkTextbox(self.main_frame, font=ctk.CTkFont(family="Courier New", size=13), fg_color="#101010", border_color="#2A2A2A", border_width=1, text_color="#BBBBBB")
            self.log_output.grid(row=2, column=0, padx=20, pady=(0, 10), sticky="nsew")
            self.footer_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
            self.footer_frame.grid(row=3, column=0, padx=20, pady=(5, 15), sticky="ew")
            self.status_label = ctk.CTkLabel(self.footer_frame, text="Core Status: Idle", font=ctk.CTkFont(size=12), text_color="gray")
            self.status_label.pack(side="left")
            self.progress_bar = ctk.CTkProgressBar(self.footer_frame, mode="indeterminate", progress_color=ACE_PURPLE, width=150)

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

        def animate_log_message(self, message):
            self.log_queue.put(message)

        def check_log_queue(self):
            try:
                while True:
                    msg = self.log_queue.get_nowait()
                    if msg == "__DISABLE_BTN__":
                        self.scan_btn.configure(state="disabled", text="[PINGING NET]...")
                        self.progress_bar.pack(side="right")
                        self.progress_bar.start()
                    elif msg == "__ENABLE_BTN__":
                        self.progress_bar.stop()
                        self.progress_bar.pack_forget()
                        self.scan_btn.configure(state="normal", text="DEPLOY INTELLIGENCE PING")
                    elif msg == "__RESET_STATUS__":
                        self.update_status("Core Status: Idle", "gray")
                    elif msg.startswith("[!] "): 
                        self.log_output.insert("end", msg + "\n", "error")
                    elif msg.startswith("[🚀] ") or msg.startswith("[+✔] "): 
                        self.log_output.insert("end", msg + "\n", "success")
                    elif msg.startswith("[STATUS] "): 
                        self.update_status(msg.replace("[STATUS] ", "").strip(), ACE_PURPLE)
                    elif msg == "__CLEAR_LOGS__":
                        self.log_output.delete("1.0", "end")
                        self.log_output.configure(text_color="white")
                    elif msg == "__RESET_TEXT_COLOR__":
                        self.log_output.configure(text_color="#BBBBBB")
                    else:
                        self.log_output.insert("end", msg + "\n")
                    self.log_output.see("end")
            except queue.Empty:
                pass
            self.after(50, self.check_log_queue)

        def start_scan_thread(self):
            if self.scan_running: return
            target_domain = self.domain_entry.get().strip()
            selected_category = self.category_select.get()
            threading.Thread(target=self.execute_core_scan, args=(target_domain, selected_category), daemon=True).start()

        def execute_core_scan(self, target_domain, selected_category):
            self.scan_running = True
            self.log_queue.put("__DISABLE_BTN__")
            self.log_queue.put("__CLEAR_LOGS__")
            self.animate_log_message("> Initialize Core [OK]")
            self.animate_log_message("> Secure Dorking Matrix: LOADED")
            base_dork = self.dork_matrix[selected_category]
            self.animate_log_message(f"\n[*] Activating Intelligence Sweep: {selected_category}")
            if target_domain:
                final_dork = f"site:{target_domain} {base_dork}"
            else:
                final_dork = base_dork
            encoded_dork = urllib.parse.quote_plus(final_dork)
            webbrowser.open(f"https://www.google.com/search?q={encoded_dork}")
            self.log_queue.put("__ENABLE_BTN__")
            self.scan_running = False
            self.log_queue.put("__RESET_STATUS__")

    if __name__ == "__main__":
        app = SpecterDorker()
        app.mainloop()
