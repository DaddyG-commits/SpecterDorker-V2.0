import sys
import os
import urllib.parse
import base64
import time
import datetime
import re
import socket
import ipaddress
import concurrent.futures
import sqlite3
import threading
import queue

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    requests = None
    BeautifulSoup = None

def check_dependencies():
    if not requests or not BeautifulSoup:
        print("[-] Missing core dependencies. Run: pip install --ignore-installed -r requirements.txt")
        return False
    return True

has_display = os.environ.get("DISPLAY") is not None or sys.platform == "win32" or sys.platform == "darwin"

DORK_MATRIX = {
    "Default Asset Audit": 'intitle:"index of /" OR inurl:/backup OR filetype:sql OR filetype:bak',
    "Exposed Credentials (.env)": 'filetype:env "DB_PASSWORD" OR "JWT_SECRET"',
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

DB_FILE = "acedorker_history.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, query TEXT, target TEXT, total_discovered INTEGER, emails_found INTEGER, records_found INTEGER)")
    cursor.execute("CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, finding_type TEXT, severity TEXT, source_url TEXT, detection_time TEXT, raw_evidence TEXT, remediation TEXT)")
    conn.commit()
    conn.close()

def save_scan_history(query, target, discovered_count, emails, records):
    init_db()
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    ts = datetime.datetime.utcnow().isoformat()
    cursor.execute("INSERT INTO scans (timestamp, query, target, total_discovered, emails_found, records_found) VALUES (?, ?, ?, ?, ?, ?)", (ts, query, target or "Global", discovered_count, len(emails), len(records)))
    scan_id = cursor.lastrowid
    for r in records:
        cursor.execute("INSERT INTO findings (scan_id, finding_type, severity, source_url, detection_time, raw_evidence, remediation) VALUES (?, ?, ?, ?, ?, ?, ?)", (scan_id, r.get("finding_type", "Exposed Asset"), r.get("severity", "Medium"), r.get("source_url", ""), ts, r.get("raw_evidence", ""), r.get("remediation", "")))
    conn.commit()
    conn.close()
    return scan_id

def evaluate_risk(finding_type, context=""):
    c_lower = (finding_type + " " + context).lower()
    if "sql" in c_lower or "bak" in c_lower or "backup" in c_lower or "database" in c_lower:
        return "Critical", "Public database backup or raw dump identified.", "Immediately restrict directory indexing and file permissions."
    if "env" in c_lower or "jwt_secret" in c_lower or "db_password" in c_lower or "api_key" in c_lower or "password" in c_lower:
        return "High", "Publicly exposed configuration or environment secrets file.", "Revoke leaked API keys/passwords immediately and secure file permissions."
    if "index of" in c_lower or "git" in c_lower:
        return "Medium", "Exposed directory listing or version control directory.", "Disable directory browsing and protect /.git directories."
    if "@" in finding_type or "email" in c_lower or "phone" in c_lower or "pii" in c_lower:
        return "Informational", "Public contact or PII data discovered.", "Monitor for potential targeted phishing or spam harvesting."
    return "Medium", "Potentially sensitive file or credential pattern detected.", "Review content manually to verify exposure status."

def extract_all_emails(text):
    found = re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", str(text) or "")
    out = []
    for e in found:
        el = e.lower()
        if el.endswith((".png", ".jpg", ".jpeg", ".gif", ".css", ".js", ".svg", ".webp")):
            continue
        if e not in out:
            out.append(e)
    return out

def extract_phones(text):
    text = str(text or "")
    patterns = [r"\+?\d{1,3}[-.\s]?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}", r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b", r"\b\d{10,15}\b"]
    out = []
    for pat in patterns:
        for m in re.findall(pat, text):
            digits = re.sub(r"\D", "", m)
            if len(digits) < 10 or len(digits) > 15:
                continue
            if digits.startswith(("19", "20")) and len(digits) == 8:
                continue
            if m not in out:
                out.append(m.strip())
    return out[:30]

def extract_usernames(text):
    text = str(text or "")
    out = []
    patterns = [r"(?i)\b(?:user(?:name)?|login|account|uid|user_name|user-name)\s*[:=]\s*[\"']?([^\s,;\"']{2,80})[\"']?", r"(?i)\b(?:user(?:name)?|login)\s+[\"']([^\s\"']{2,80})[\"']"]
    for pat in patterns:
        for m in re.findall(pat, text):
            val = m.strip().strip("\"'")
            if val.lower() in ("null", "none", "true", "false", "undefined", "admin@", "user@"):
                continue
            if "@" in val:
                continue
            if val not in out:
                out.append(val)
    return out[:40]

def extract_passwords(text):
    text = str(text or "")
    out = []
    patterns = [r"(?i)\b(?:pass(?:word|wd)?|pwd|passwd|secret|api[_-]?key|auth[_-]?token|access[_-]?token)\s*[:=]\s*[\"']?([^\s,;\"']{3,120})[\"']?", r"(?im)^\s*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_KEY|APIKEY|JWT_SECRET|DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD|REDIS_PASSWORD|SMTP_PASSWORD|MAIL_PASSWORD)\s*[=:]\s*[\"']?([^\s\"'#]{3,200})[\"']?"]
    for pat in patterns:
        for m in re.findall(pat, text):
            val = m.strip().strip("\"'")
            if val.lower() in ("null", "none", "true", "false", "undefined", "changeme", "password", "***", "xxxx"):
                continue
            if len(val) < 3:
                continue
            shown = val if len(val) <= 100 else val[:50] + "..." + val[-12:]
            if shown not in out:
                out.append(shown)
    return out[:40]

def extract_env_secrets(text):
    text = str(text or "")
    secret_key_re = re.compile(r"(?im)^\s*([A-Z][A-Z0-9_]{2,64})\s*[=:]\s*[\"']?([^\s\"'#]{3,200})[\"']?")
    sensitive_tokens = ("PASSWORD", "PASSWD", "PWD", "SECRET", "TOKEN", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE", "JWT", "AUTH", "DATABASE_URL", "DB_", "MONGO", "REDIS", "AWS_", "STRIPE", "SMTP", "MAIL_", "CREDENTIAL", "KEY", "SALT", "ENCRYPTION", "PRIVATE_KEY", "CLIENT_SECRET", "APP_SECRET")
    env_hits = []
    for m in secret_key_re.finditer(text):
        key, val = m.group(1), m.group(2)
        if any(tok in key.upper() for tok in sensitive_tokens):
            shown = val if len(val) <= 80 else val[:40] + "..." + val[-12:]
            item = f"{key}={shown}"
            if item not in env_hits:
                env_hits.append(item)
    return env_hits[:40]

def parse_content(content_text, source_url=""):
    text_str = str(content_text or "")
    emails = extract_all_emails(text_str)
    phones = extract_phones(text_str)
    usernames = extract_usernames(text_str)
    passwords = extract_passwords(text_str)
    env_hits = extract_env_secrets(text_str)
    records = []
    card_match = re.search(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b", text_str)
    index_of = "index of" in text_str.lower()
    pem_match = re.search(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", text_str)
    has_sensitive = bool(emails or phones or usernames or passwords or env_hits or card_match or index_of or pem_match)
    if has_sensitive:
        f_type = "Exposed Asset"
        if pem_match: f_type = "Exposed Private Key"
        elif card_match: f_type = "Exposed Payment Card"
        elif env_hits or passwords: f_type = "Exposed Credentials / Secrets"
        elif "sql" in source_url.lower() or "bak" in source_url.lower(): f_type = "Public Database Backup"
        elif index_of: f_type = "Exposed Directory Listing"
        elif emails or phones or usernames: f_type = "PII / Contact Data"
        sev, desc, remediation = evaluate_risk(f_type, text_str)
        parts = []
        if env_hits: parts.append("ENV: " + "; ".join(env_hits[:8]))
        if usernames: parts.append("Users: " + ", ".join(usernames[:8]))
        if passwords: parts.append("Passwords: " + ", ".join(passwords[:8]))
        if emails: parts.append("Emails: " + ", ".join(emails[:8]))
        if phones: parts.append("Phones: " + ", ".join(phones[:8]))
        if card_match: parts.append(f"Card: {card_match.group(0)}")
        if pem_match: parts.append("PEM private key block present")
        if not parts: parts.append(f"Context: {text_str[:150].strip()}")
        records.append({"finding_type": f_type, "severity": sev, "source_url": source_url, "detection_time": datetime.datetime.utcnow().isoformat(), "raw_evidence": " | ".join(parts), "remediation": remediation, "emails": emails, "phones": phones, "usernames": usernames, "passwords": passwords, "env": env_hits})
    return {"emails": emails, "phones": phones, "usernames": usernames, "passwords": passwords, "env": env_hits, "records": records}

def resolve_and_verify_ip(url):
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"): return None, None
        hostname = parsed.hostname
        if not hostname: return None, None
        chosen_ip = None
        for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
            ip_str = sockaddr[0]
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast or ip_str == "169.254.169.254":
                return None, None
            if not chosen_ip: chosen_ip = ip_str
        return hostname, chosen_ip
    except Exception:
        return None, None

def safe_fetch(target, headers):
    search_hosts = ("google.com", "duckduckgo.com", "bing.com", "yahoo.com")
    if any(domain in target for domain in search_hosts):
        try:
            resp = requests.get(target, headers=headers, timeout=15, allow_redirects=True)
            return resp.status_code, resp.content
        except Exception:
            return 500, None
    hostname, safe_ip = resolve_and_verify_ip(target)
    if not hostname or not safe_ip: return 403, None
    try:
        with requests.get(target, headers=headers, timeout=12, stream=True, allow_redirects=True) as resp:
            if resp.status_code != 200: return resp.status_code, None
            final_host, final_ip = resolve_and_verify_ip(resp.url)
            if not final_host or not final_ip: return 403, None
            content_bytes = bytearray()
            for chunk in resp.iter_content(chunk_size=8192):
                content_bytes.extend(chunk)
                if len(content_bytes) > 5 * 1024 * 1024: return 413, None
            return 200, bytes(content_bytes)
    except Exception:
        return 500, None

def _decode_bing_redirect(href):
    if not href or "bing.com/ck/" not in href: return None
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
        u = (qs.get("u") or [None])[0]
        if not u: return None
        payload = u[2:] if u.startswith("a1") else u
        pad = "=" * (-len(payload) % 4)
        try: raw = base64.urlsafe_b64decode(payload + pad)
        except Exception: raw = base64.b64decode(payload + pad)
        try: s = raw.decode("utf-8")
        except Exception: s = raw.decode("latin-1", errors="ignore")
        if s.startswith("http"): return s
    except Exception:
        return None
    return None

def _normalize_result_url(href):
    if not href: return None
    href = href.strip()
    bing = _decode_bing_redirect(href)
    if bing: href = bing
    if href.startswith("/url?q=") or "/url?q=" in href:
        try: href = urllib.parse.unquote(href.split("/url?q=")[1].split("&")[0])
        except Exception: return None
    if "uddg=" in href:
        try:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
            if qs.get("uddg"): href = urllib.parse.unquote(qs["uddg"][0])
        except Exception: pass
    if not href.startswith("http"): return None
    low = href.lower()
    blocked = ("google.com", "googleapis.com", "gstatic.com", "youtube.com", "duckduckgo.com", "bing.com", "microsoft.com", "yahoo.com", "accounts.google", "support.google", "live.com", "msn.com", "microsoftonline.com", "office.com", "aka.ms")
    if any(b in low for b in blocked): return None
    return href

def adapt_query_for_bing(query):
    return re.sub(r"\bfiletype:(\w+)", r"ext:\1", query, flags=re.I)

def bing_query_variants(query):
    base = adapt_query_for_bing(query)
    variants = [base]
    low = query.lower()
    if "filetype:env" in low or "ext:env" in low or ".env" in low:
        variants = ['site:github.com ".env" DB_PASSWORD', 'site:github.com ".env" JWT_SECRET', 'site:raw.githubusercontent.com DB_PASSWORD OR JWT_SECRET', 'site:github.com "DB_PASSWORD=" "JWT_SECRET="', 'inurl:.env "DB_PASSWORD="', base]
    if "filetype:sql" in low or "ext:sql" in low:
        variants.extend(['ext:sql "INSERT INTO" password', 'intitle:"index of" sql', 'site:github.com ext:sql password'])
    if "/.git" in low:
        variants.extend(['inurl:.git/config', 'intitle:"index of" .git'])
    out = []
    for v in variants:
        if v not in out: out.append(v)
    return out[:5]

def score_url(url, query=""):
    u = (url or "").lower()
    score = 0
    if re.search(r"/\.env(?:$|\?|#|/)", u) or u.endswith(".env") or "/.env" in u: score += 20
    if re.search(r"/\.git(?:/|$)", u) or "/.git/" in u: score += 18
    if re.search(r"\.(sql|bak|log|cfg|ini|yml|yaml|pem|key)(?:\?|$)", u): score += 16
    for s in ("docker-compose", "wp-config", "config.php", "credentials", "secrets.json", "id_rsa"):
        if s in u: score += 10
    if any(x in u for x in ("github.com", "gitlab.com", "bitbucket.org", "raw.githubusercontent", "gist.github")):
        score += 8
        if "/blob/" in u or "/raw/" in u: score += 6
    if any(x in u for x in ("pastebin.com", "ghostbin", "hastebin")): score += 8
    noise = ("wikipedia.org", "britannica.com", "deutschebahn", "bahn.de", "db.com", "microsoft.com", "apple.com", "facebook.com", "twitter.com", "linkedin.com", "youtube.com", "reddit.com", "envservices", "envchicago", "env-team", "dotenv.org", "computerperformance", "beekeeperstudio", "logmeonce", "ibm.com/docs", "keepass.info")
    for n in noise:
        if n in u: score -= 20
    return score

def github_blob_to_raw(url):
    try:
        u = urllib.parse.urlparse(url)
        if u.netloc not in ("github.com", "www.github.com"): return url
        parts = [p for p in u.path.split("/") if p]
        if len(parts) >= 5 and parts[2] == "blob":
            user, repo, branch, rest = parts[0], parts[1], parts[3], "/".join(parts[4:])
            return f"https://raw.githubusercontent.com/{user}/{repo}/{branch}/{rest}"
    except Exception: pass
    return url

def prioritize_links(links, query=""):
    ranked = sorted(links, key=lambda u: score_url(u, query), reverse=True)
    filtered = [u for u in ranked if score_url(u, query) >= 0]
    return filtered if filtered else ranked

def harvest_google(query, headers):
    links = []
    try:
        url = f"https://www.google.com/search?q={urllib.parse.quote_plus(query)}&hl=en&gl=us&num=30"
        status, content = safe_fetch(url, headers)
        if status == 200 and content:
            soup = BeautifulSoup(content.decode("utf-8", errors="ignore"), "html.parser")
            for a in soup.find_all("a", href=True):
                real = _normalize_result_url(a["href"])
                if real and real not in links: links.append(real)
    except Exception: pass
    return links

def harvest_duckduckgo(query, headers):
    links = []
    try:
        url = f"https://html.duckduckgo.com/html/?q={urllib.parse.quote_plus(query)}"
        status, content = safe_fetch(url, headers)
        if status == 200 and content:
            soup = BeautifulSoup(content.decode("utf-8", errors="ignore"), "html.parser")
            candidates = soup.select("a.result__a, a.result__url, a.result-link") or soup.find_all("a", href=True)
            for a in candidates:
                real = _normalize_result_url(a.get("href") or "")
                if real and real not in links: links.append(real)
    except Exception: pass
    return links

def harvest_bing(query, headers):
    links = []
    try:
        for variant in bing_query_variants(query):
            url = f"https://www.bing.com/search?q={urllib.parse.quote_plus(variant)}&count=30&setlang=en"
            status, content = safe_fetch(url, headers)
            if status != 200 or not content: continue
            html = content.decode("utf-8", errors="ignore")
            soup = BeautifulSoup(html, "html.parser")
            for a in soup.select("li.b_algo h2 a, h2 a"):
                real = _normalize_result_url(a.get("href") or "")
                if real and real not in links: links.append(real)
            for m in re.findall(r"u=a1([A-Za-z0-9_\-]+)", html):
                try:
                    pad = "=" * (-len(m) % 4)
                    try: raw = base64.urlsafe_b64decode(m + pad)
                    except Exception: raw = base64.b64decode(m + pad)
                    s = raw.decode("utf-8", errors="ignore")
                    real = _normalize_result_url(s)
                    if real and real not in links: links.append(real)
                except Exception: continue
            if sum(1 for u in links if score_url(u, query) >= 5) >= 8: break
    except Exception: pass
    return prioritize_links(links, query)

def execute_intelligence_engine(final_dork, log_callback=None):
    if log_callback:
        log_callback("[*] Initializing multi-engine harvest (Bing primary + DuckDuckGo + Google)...")
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9", "Referer": "https://www.bing.com/"}
    discovered_links = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
        f_bing = executor.submit(harvest_bing, final_dork, headers)
        f_ddg = executor.submit(harvest_duckduckgo, final_dork, headers)
        f_google = executor.submit(harvest_google, final_dork, headers)
        batches = {"Bing": f_bing.result(), "DuckDuckGo": f_ddg.result(), "Google": f_google.result()}
        for name, batch in batches.items():
            if log_callback: log_callback(f"    - {name}: {len(batch)} link(s)")
            for l in batch:
                if l not in discovered_links: discovered_links.append(l)
    discovered_links = prioritize_links(discovered_links, final_dork)
    total_discovered = len(discovered_links)
    crawl_queue = discovered_links[:20]
    total_queued = len(crawl_queue)
    if log_callback:
        if total_discovered == 0:
            log_callback("[!] Harvest returned 0 links. Search engines may be blocking this IP (CAPTCHA/consent).")
            log_callback("[!] Tip: retry on Wi-Fi/residential network, or add a specific domain target.")
        else:
            log_callback(f"[+] Harvest successful. Total discovered: {total_discovered} | Queued for live crawl: {total_queued}")
            log_callback("[HARVESTED URLS - live list]")
            for i, u in enumerate(crawl_queue, 1):
                log_callback(f"  {i:02d}. {u}")
            log_callback("")
            log_callback("=" * 65)
            log_callback("[CRAWL] Engaging real-time automated crawl and deep parse")
            log_callback("=" * 65)
    aggregated_emails, aggregated_phones, aggregated_usernames, aggregated_passwords, aggregated_env, aggregated_records = [], [], [], [], [], []
    for idx, target in enumerate(crawl_queue, 1):
        fetch_url = github_blob_to_raw(target)
        if log_callback:
            log_callback(f"\n[TARGET {idx}/{total_queued}] -> {target}")
            if fetch_url != target: log_callback(f"    [raw] {fetch_url}")
        t_status, t_bytes = safe_fetch(fetch_url, headers)
        if t_status == 200 and t_bytes:
            if log_callback: log_callback("    [STATUS 200 OK] Fetch complete. Parsing payload...")
            t_text = t_bytes.decode("utf-8", errors="ignore")
            parsed = parse_content(t_text, target)
            t_emails = parsed.get("emails") or []
            t_phones = parsed.get("phones") or []
            t_users = parsed.get("usernames") or []
            t_pwds = parsed.get("passwords") or []
            t_env = parsed.get("env") or []
            t_records = parsed.get("records") or []
            found_any = False
            for em in t_emails:
                if em not in aggregated_emails:
                    aggregated_emails.append(em); found_any = True
                    if log_callback: log_callback(f"        [EMAIL] {em}")
            for ph in t_phones:
                if ph not in aggregated_phones:
                    aggregated_phones.append(ph); found_any = True
                    if log_callback: log_callback(f"        [PHONE] {ph}")
            for u in t_users:
                if u not in aggregated_usernames:
                    aggregated_usernames.append(u); found_any = True
                    if log_callback: log_callback(f"        [USERNAME] {u}")
            for p in t_pwds:
                if p not in aggregated_passwords:
                    aggregated_passwords.append(p); found_any = True
                    if log_callback: log_callback(f"        [PASSWORD] {p}")
            for e in t_env:
                if e not in aggregated_env:
                    aggregated_env.append(e); found_any = True
                    if log_callback: log_callback(f"        [SECRET] {e}")
            for rec in t_records:
                aggregated_records.append(rec); found_any = True
                if log_callback:
                    log_callback(f"        [FINDING] severity={rec.get('severity')} type={rec.get('finding_type')}")
                    log_callback(f"        [EVIDENCE] {rec.get('raw_evidence')}")
                    log_callback(f"        [URL] {rec.get('source_url')}")
            if not found_any and log_callback:
                log_callback("    [-] Node clean. Zero high-value assets identified.")
        else:
            if log_callback: log_callback(f"    [!] Connection dropped or blocked (HTTP Status: {t_status})")
    save_scan_history(final_dork, None, total_discovered, aggregated_emails, aggregated_records)
    if log_callback and not aggregated_records and not aggregated_emails and not aggregated_passwords:
        log_callback("\n[!] No credential findings from automated crawl.")
        log_callback("[!] Bing often ignores Google-style dorks (filetype:/inurl:).")
        log_callback("[!] Opening Google in your browser - complete CAPTCHA if shown, then review results manually.")
        try:
            import webbrowser
            gurl = "https://www.google.com/search?q=" + urllib.parse.quote_plus(final_dork)
            webbrowser.open(gurl)
            log_callback(f"[->] Browser: {gurl}")
        except Exception as e:
            log_callback(f"[!] Could not open browser: {e}")
    return {"links": discovered_links, "emails": aggregated_emails, "phones": aggregated_phones, "usernames": aggregated_usernames, "passwords": aggregated_passwords, "env": aggregated_env, "records": aggregated_records}


if not has_display and "--gui" not in sys.argv:
    def py_colored(text, color_code):
        return f"\033[1;{color_code}m{text}\033[0m"

    def print_banner():
        art = r"""
   ____  ____  _____ ____ _____ _____ ____  ____   ____    _    _   _
  / ___||  _ \| ____/ ___|_   _| ____|  _ \/ ___| / ___|  / \  | \ | |
  \___ \| |_) |  _|| |     | | |  _| | |_) \___ \| |     / _ \ |  \| |
   ___) |  __/| |__| |___  | | | |___|  _ < ___) | |___ / ___ \| |\  |
  |____/|_|   |_____\____| |_| |_____|_| \_\____/ \____/_/   \_\_| \_|
"""
        print(py_colored(art, "32"), flush=True)
        print(py_colored("  SPECTERSCAN v2.0  //  REAL-TIME OSINT CRAWL", "36"), flush=True)
        print(py_colored("  " + "=" * 56, "36"), flush=True)
        print(flush=True)

    def run_cli():
        if not check_dependencies():
            sys.exit(1)
        print_banner()
        target_domain = input(py_colored("[?] Enter Target Asset (Domain/IP, or leave blank for Global): ", "33")).strip()
        print(py_colored("\n[+] SELECT PAYLOAD VECTOR CLASS:", "32"), flush=True)
        for i, key in enumerate(DORK_MATRIX.keys(), 1):
            print(f"  [{i}] {key}", flush=True)
        choice = input(py_colored("[?] Select payload class number [1-11]: ", "33")).strip()
        keys_list = list(DORK_MATRIX.keys())
        try:
            selected_key = keys_list[int(choice) - 1]
        except Exception:
            selected_key = keys_list[0]
        base_dork = DORK_MATRIX[selected_key]
        if target_domain:
            if all(c in "0123456789." for c in target_domain) and target_domain.count(".") == 3:
                final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
            else:
                final_dork = f"site:{target_domain} {base_dork}"
        else:
            final_dork = base_dork
        print(f"\n[COMPILED QUERY MATRIX]\n    {final_dork}\n", flush=True)

        def live_log(msg):
            try:
                sys.stdout.write(str(msg) + "\n")
                sys.stdout.flush()
            except Exception:
                print(msg, flush=True)

        result = execute_intelligence_engine(final_dork, log_callback=live_log)
        links = result.get("links") or []
        emails = result.get("emails") or []
        phones = result.get("phones") or []
        usernames = result.get("usernames") or []
        passwords = result.get("passwords") or []
        env_secrets = result.get("env") or []
        records = result.get("records") or []

        live_log("")
        live_log("[*] MISSION REPORT SUMMARY")
        live_log("=" * 65)
        live_log(f" -> Targets Harvested & Discovered: {len(links)}")
        live_log(f" -> Emails                        : {len(emails)}")
        live_log(f" -> Phone numbers                  : {len(phones)}")
        live_log(f" -> Usernames                      : {len(usernames)}")
        live_log(f" -> Passwords                      : {len(passwords)}")
        live_log(f" -> Secrets / env keys             : {len(env_secrets)}")
        live_log(f" -> Structured findings            : {len(records)}")
        live_log("=" * 65)

        if links:
            live_log("")
            live_log("[HARVESTED URLS]")
            for i, u in enumerate(links, 1):
                live_log(f"  {i:02d}. {u}")
        if emails:
            live_log("")
            live_log("[EMAILS]")
            for em in emails:
                live_log(f"  - {em}")
        if phones:
            live_log("")
            live_log("[PHONE NUMBERS]")
            for ph in phones:
                live_log(f"  - {ph}")
        if usernames:
            live_log("")
            live_log("[USERNAMES]")
            for u in usernames:
                live_log(f"  - {u}")
        if passwords:
            live_log("")
            live_log("[PASSWORDS]")
            for p in passwords:
                live_log(f"  - {p}")
        if env_secrets:
            live_log("")
            live_log("[SECRETS / ENV]")
            for e in env_secrets:
                live_log(f"  - {e}")
        if records:
            live_log("")
            live_log("[CREDENTIALS / FINDINGS]")
            for i, rec in enumerate(records, 1):
                live_log(f"  [{i}] type={rec.get('finding_type')}  severity={rec.get('severity')}")
                live_log(f"      url={rec.get('source_url')}")
                live_log(f"      evidence={rec.get('raw_evidence')}")
                live_log(f"      fix={rec.get('remediation')}")
        live_log("")

    if __name__ == "__main__":
        run_cli()

else:
    import customtkinter as ctk
    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("dark-blue")
    ACE_PURPLE = "#9B5DE5"

    class AceDorkerGUI(ctk.CTk):
        def __init__(self):
            super().__init__()
            self.title("SPECTERSCAN v2.0")
            self.geometry("920x640")
            self.scan_running = False
            self.log_queue = queue.Queue()
            self.dork_matrix = DORK_MATRIX
            ctk.CTkLabel(self, text="SPECTERSCAN v2.0", font=ctk.CTkFont(size=22, weight="bold"), text_color=ACE_PURPLE).pack(pady=(16, 4))
            ctk.CTkLabel(self, text="Real-time OSINT crawl - multi-engine harvest", text_color="gray").pack()
            form = ctk.CTkFrame(self)
            form.pack(fill="x", padx=16, pady=12)
            ctk.CTkLabel(form, text="Target domain / IP (optional)").pack(anchor="w", padx=10, pady=(8, 0))
            self.domain_entry = ctk.CTkEntry(form, placeholder_text="example.com")
            self.domain_entry.pack(fill="x", padx=10, pady=4)
            ctk.CTkLabel(form, text="Query class").pack(anchor="w", padx=10, pady=(8, 0))
            self.category_select = ctk.CTkOptionMenu(form, values=list(self.dork_matrix.keys()))
            self.category_select.pack(fill="x", padx=10, pady=4)
            self.category_select.set(list(self.dork_matrix.keys())[1])
            self.scan_btn = ctk.CTkButton(self, text="DEPLOY AUTONOMOUS SCAN", fg_color=ACE_PURPLE, command=self.start_scan_thread)
            self.scan_btn.pack(pady=8)
            self.status_label = ctk.CTkLabel(self, text="Core Status: Idle", text_color="gray")
            self.status_label.pack()
            self.log_output = ctk.CTkTextbox(self, height=320)
            self.log_output.pack(fill="both", expand=True, padx=16, pady=12)
            self.check_log_queue()

        def animate_log_message(self, message):
            self.log_queue.put(message)

        def check_log_queue(self):
            try:
                while True:
                    msg = self.log_queue.get_nowait()
                    self.log_output.insert("end", str(msg) + "\n")
                    self.log_output.see("end")
            except queue.Empty:
                pass
            self.after(50, self.check_log_queue)

        def start_scan_thread(self):
            if self.scan_running:
                return
            threading.Thread(target=self.execute_gui_scan, daemon=True).start()

        def execute_gui_scan(self):
            self.scan_running = True
            self.scan_btn.configure(state="disabled", text="[CRAWLING...]")
            self.log_output.delete("1.0", "end")
            self.animate_log_message("> Initialize Core [OK]")
            self.status_label.configure(text="Executing Automated Crawler...", text_color=ACE_PURPLE)
            target_domain = self.domain_entry.get().strip()
            selected_category = self.category_select.get()
            base_dork = self.dork_matrix[selected_category]
            if target_domain:
                if all(c in "0123456789." for c in target_domain) and target_domain.count(".") == 3:
                    final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
                else:
                    final_dork = f"site:{target_domain} {base_dork}"
            else:
                final_dork = base_dork
            self.animate_log_message(f"[COMPILED QUERY MATRIX]\n    {final_dork}\n")
            try:
                if not check_dependencies():
                    self.animate_log_message("[!] Missing dependencies: pip install -r requirements.txt")
                else:
                    execute_intelligence_engine(final_dork, log_callback=self.animate_log_message)
                    self.animate_log_message("\n[DONE] AUTONOMOUS INTELLIGENCE SWEEP COMPLETE.")
            except Exception as e:
                self.animate_log_message(f"[!] Scan Error: {e}")
            self.scan_running = False
            self.status_label.configure(text="Core Status: Idle", text_color="gray")
            self.scan_btn.configure(state="normal", text="DEPLOY AUTONOMOUS SCAN")

    if __name__ == "__main__":
        app = AceDorkerGUI()
        app.mainloop()
