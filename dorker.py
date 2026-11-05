#!/usr/bin/env python3
"""SPECTERSCAN v3.0 — Elite Multi-Engine OSINT Crawl & Recon Engine."""
import sys, os, urllib.parse, base64, time, datetime, re, socket, ipaddress, concurrent.futures, sqlite3, threading, queue, random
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
    "Default Asset Audit": 'intitle:"index of /" OR inurl:/backup OR filetype:sql OR filetype:bak OR filetype:txt OR filetype:csv OR filetype:log OR filetype:xls OR filetype:xlsx OR filetype:pdf',
    
    "Exposed Credentials (.env & Secrets)": 'filetype:env "DB_PASSWORD" OR "JWT_SECRET" OR "API_KEY" OR "SECRET_KEY" OR "AWS_ACCESS_KEY_ID" OR "STRIPE_SECRET" OR "BEARER_TOKEN"',
    
    "Database & SQL Dumps (Deep)": 'filetype:sql "INSERT INTO" OR "SELECT * FROM" OR "mysql.user" OR "pg_shadow" OR "sqlite_master" OR "UNION SELECT" OR "information_schema" OR "IDENTIFIED BY"',
    
    "Exposed Config & App Settings": 'filetype:cfg OR filetype:ini OR filetype:conf OR filetype:config OR filetype:json ("password=" OR "api_key=" OR "secret=" OR "database_url")',
    
    "Multi-Cloud Object Storage (S3, Azure, GCP)": 'site:s3.amazonaws.com OR site:blob.core.windows.net OR site:googleapis.com OR site:digitaloceanspaces.com "index of /" OR filetype:env OR filetype:sql',
    
    "Public Git Repos & Version Control": 'inurl:"/.git" "index of /" OR inurl:".git/config" OR inurl:".git/HEAD" OR inurl:".svn" OR inurl:".hg"',
    
    "Vulnerable File Upload Directories": 'inurl:/wp-content/uploads/ OR inurl:/uploads/ OR inurl:/storage/ OR inurl:/media/ (filetype:txt OR filetype:bak OR filetype:sql OR filetype:env OR filetype:log)',
    
    "Docker, K8s & Terraform State Leaks": 'filetype:yml OR filetype:yaml OR filetype:tfstate ("docker-compose" OR "kubernetes" OR "terraform" OR "aws_instance") (password OR secret OR token OR access_key)',
    
    "CI/CD & Jenkins Console Logs": 'inurl:"/job/" OR inurl:"/jenkins/" OR inurl:"/gitlab/" (filetype:txt OR filetype:log) ("consoleOutput" OR "password" OR "BUILD_FAILURE" OR "token")',
    
    "SSH, TLS & Cryptographic Private Keys": 'filetype:pem OR filetype:key OR filetype:crt OR filetype:p12 ("BEGIN RSA PRIVATE KEY" OR "BEGIN OPENSSH PRIVATE KEY" OR "BEGIN PRIVATE KEY" OR "PRIVATE KEY")',
    
    "Enterprise Document Admin Leaks": 'filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx ("confidential" OR "internal use only" OR "password" OR "credentials" OR "network diagram")',
    
    "OAuth, JWT & API Bearer Tokens": 'filetype:json OR filetype:txt ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" OR "Bearer eyJ" OR "oauth_token" OR "client_secret")',
    
    "Financial Data, Ledger & Card Records": 'filetype:csv OR filetype:txt OR filetype:sql ("cvv" OR "exp_date" OR "card_number" OR "credit_card" OR "billing_address" OR "track1" OR "track2" OR "fullz")',
    
    "Internal Dashboard & Grafana/Prometheus Leaks": 'intitle:"Grafana" OR intitle:"Prometheus Time Series" OR intitle:"Kibana" OR intitle:"RabbitMQ Management" "Sign in" OR "Overview"',
    
    "Broad SQL, Backup & Financial Sweep": 'filetype:txt OR filetype:csv OR filetype:sql OR filetype:log OR filetype:bak OR filetype:env ("password" OR "username" OR "email" OR "api_key" OR "secret" OR "cvv" OR "card_number" OR "UNION SELECT")',
}

QUERY_ROTATIONS = [
    None,
    # --- Standard File/Credential Sweeps ---
    'filetype:txt "password" OR "username" OR "email"',
    'filetype:sql "INSERT INTO" OR "SELECT" OR "password"',
    'filetype:csv "email" OR "password" OR "phone"',
    'filetype:xls OR filetype:xlsx "password" OR "username"',
    'filetype:pdf "password" OR "confidential" OR "credentials"',
    'filetype:log "password" OR "pwd=" OR "login" OR "error"',
    'filetype:env OR filetype:yml OR filetype:yaml "SECRET" OR "PASSWORD"',
    
    # --- Advanced SQL & Database Dumps ---
    'filetype:sql "mysql_query" OR "pg_connect" OR "sqlite_master" OR "CREATE TABLE"',
    'filetype:sql "UNION SELECT" OR "CONCAT(" OR "information_schema" OR "table_name"',
    'filetype:bak OR filetype:sql OR filetype:tar "db_password" OR "db_user" OR "db_name"',
    'filetype:sql OR filetype:txt "admin" OR "administrator" "password" OR "hash"',
    'inurl:dump OR inurl:backup OR inurl:sql (filetype:sql OR filetype:txt OR filetype:gz)',
    
    # --- Cloud Storage & S3 Bucket Leaks ---
    'site:s3.amazonaws.com OR site:blob.core.windows.net OR site:googleapis.com "index of" OR "passwd" OR "config"',
    'site:s3.amazonaws.com (filetype:env OR filetype:json OR filetype:sql OR filetype:yaml)',
    'site:digitaloceanspaces.com OR site:backblazeb2.com ("secret" OR "key" OR "password")',
    
    # --- Git, Source Code & Repository Exploits ---
    'inurl:".git/config" OR inurl:".git/HEAD" OR inurl:"/.git/index"',
    'site:github.com OR site:gitlab.com ("DB_PASSWORD" OR "JWT_SECRET" OR "API_KEY" OR "UNION SELECT" OR "STRIPE_KEY")',
    'site:gist.github.com ("password=" OR "api_key=" OR "secret=" OR "bearer ")',
    'site:pastebin.com OR site:ghostbin.com OR site:controlc.com ("password" OR "api_key" OR "sql" OR "authorization:")',
    
    # --- Configuration, Secrets & Environment Leaks ---
    'intitle:"index of" / "wp-config.php" OR "configuration.php" OR ".env" OR "settings.py"',
    'filetype:json OR filetype:cfg OR filetype:ini ("api_key" OR "secret_key" OR "aws_access_key_id")',
    'inurl:config OR inurl:settings OR inurl:setup (filetype:xml OR filetype:json OR filetype:yml)',
    'filetype:pem OR filetype:key OR filetype:crt ("BEGIN PRIVATE KEY" OR "BEGIN RSA PRIVATE KEY")',
    
    # --- Admin Panels, Logs & Console Outputs ---
    'inurl:"/jenkins/" OR inurl:"/hudson/" "consoleOutput" OR "password"',
    'inurl:"/phpmyadmin/" OR inurl:"/dbadmin/" OR inurl:"/sql/" intitle:"phpMyAdmin"',
    'filetype:log "Failed password for" OR "Invalid user" OR "authentication failure"',
    'intitle:"index of /" "id_rsa" OR "id_dsa" OR ".ssh/"',
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 Edg/133.0.0.0",
]

DB_FILE = "specterscan_history.db"

class T:
    RESET = "\033[0m"; BOLD = "\033[1m"; DIM = "\033[2m"
    GREEN = "\033[92m"; CYAN = "\033[96m"; MAGENTA = "\033[95m"
    YELLOW = "\033[93m"; RED = "\033[91m"; WHITE = "\033[97m"

def c(text, *styles):
    return "".join(styles) + str(text) + T.RESET

def live(msg):
    try:
        sys.stdout.write(str(msg) + "\n"); sys.stdout.flush()
    except Exception:
        print(msg, flush=True)

def banner():
    art = r"""
███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██████╔╝███████╗██║     ███████║██╔██╗ ██║
╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██╔══██╗╚════██║██║     ██╔══██║██║╚██╗██║
███████║██║     ███████╗╚██████╗   ██║   ███████╗██║  ██║███████║╚██████╗██║  ██║██║ ╚████║
╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
"""
    live(c(art, T.BOLD, T.GREEN))
    live(c("  ╔══════════════════════════════════════════════════════════════╗", T.CYAN))
    live(c("  ║   SPECTERSCAN v3.0  //  ELITE OSINT & SQL RECON ENGINE       ║", T.BOLD, T.CYAN))
    live(c("  ║   multi-engine (3/3) · query-rotate · unlimited plaintext dump║", T.DIM, T.CYAN))
    live(c("  ╚══════════════════════════════════════════════════════════════╝", T.CYAN))
    live("")

def box_line(title=""):
    live(c("  " + "─" * 68, T.DIM, T.GREEN))
    if title:
        live(c(f"  ▸ {title}", T.BOLD, T.MAGENTA))
        live(c("  " + "─" * 68, T.DIM, T.GREEN))

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, query TEXT, target TEXT, total_discovered INTEGER, emails_found INTEGER, records_found INTEGER)")
    cur.execute("CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, finding_type TEXT, severity TEXT, source_url TEXT, detection_time TEXT, raw_evidence TEXT, remediation TEXT)")
    conn.commit(); conn.close()

def save_scan_history(query, target, discovered_count, emails, records):
    init_db()
    conn = sqlite3.connect(DB_FILE); cur = conn.cursor()
    ts = datetime.datetime.utcnow().isoformat()
    cur.execute("INSERT INTO scans (timestamp, query, target, total_discovered, emails_found, records_found) VALUES (?, ?, ?, ?, ?, ?)", (ts, query, target or "Global", discovered_count, len(emails), len(records)))
    scan_id = cur.lastrowid
    for r in records:
        cur.execute("INSERT INTO findings (scan_id, finding_type, severity, source_url, detection_time, raw_evidence, remediation) VALUES (?, ?, ?, ?, ?, ?, ?)", (scan_id, r.get("finding_type", "Exposed Asset"), r.get("severity", "Medium"), r.get("source_url", ""), ts, r.get("raw_evidence", ""), r.get("remediation", "")))
    conn.commit(); conn.close(); return scan_id

def evaluate_risk(finding_type, context=""):
    cl = (finding_type + " " + context).lower()
    if any(x in cl for x in ("sql", "bak", "backup", "database", "union select", "mysql.user")): return "Critical", "Public database dump, SQL source or raw backup identified.", "Immediately restrict database access, directory indexing, and file permissions."
    if any(x in cl for x in ("env", "jwt_secret", "db_password", "api_key", "password")): return "High", "Publicly exposed configuration or environment secrets file.", "Revoke leaked API keys/passwords immediately and secure file permissions."
    if "index of" in cl or "git" in cl: return "Medium", "Exposed directory listing or version control directory.", "Disable directory browsing and protect /.git directories."
    if "@" in finding_type or any(x in cl for x in ("email", "phone", "pii")): return "Informational", "Public contact or PII data discovered.", "Monitor for potential targeted phishing or spam harvesting."
    return "Medium", "Potentially sensitive file or credential pattern detected.", "Review content manually to verify exposure status."

def extract_all_emails(text):
    found = re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", str(text) or "")
    out = []
    for e in found:
        if e.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".css", ".js", ".svg", ".webp", ".ico")): continue
        if e not in out: out.append(e)
    return out

def extract_phones(text):
    text = str(text or ""); out = []
    for pat in [r"\+?\d{1,3}[-.\s]?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}", r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b", r"\b\d{10,15}\b"]:
        for m in re.findall(pat, text):
            digits = re.sub(r"\D", "", m)
            if len(digits) < 10 or len(digits) > 15: continue
            if digits.startswith(("19", "20")) and len(digits) == 8: continue
            if m not in out: out.append(m.strip())
    return out[:50]

def extract_usernames(text):
    text = str(text or ""); out = []
    for pat in [r"(?i)\b(?:user(?:name)?|login|account|uid|user_name|user-name)\s*[:=]\s*[\"']?([^\s,;\"']{2,80})[\"']?", r"(?i)\b(?:user(?:name)?|login)\s+[\"']([^\s\"']{2,80})[\"']"]:
        for m in re.findall(pat, text):
            val = m.strip().strip("\"'")
            if val.lower() in ("null", "none", "true", "false", "undefined", "admin@", "user@") or "@" in val: continue
            if val not in out: out.append(val)
    return out[:50]

def extract_passwords(text):
    text = str(text or ""); out = []
    for pat in [r"(?i)\b(?:pass(?:word|wd)?|pwd|passwd|secret|api[_-]?key|auth[_-]?token|access[_-]?token)\s*[:=]\s*[\"']?([^\s,;\"']{3,120})[\"']?", r"(?im)^\s*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_KEY|APIKEY|JWT_SECRET|DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD|REDIS_PASSWORD|SMTP_PASSWORD|MAIL_PASSWORD)\s*[=:]\s*[\"']?([^\s\"'#]{3,200})[\"']?"]:
        for m in re.findall(pat, text):
            val = m.strip().strip("\"'")
            if val.lower() in ("null", "none", "true", "false", "undefined", "changeme", "password", "***", "xxxx") or len(val) < 3: continue
            shown = val if len(val) <= 300 else val[:150] + "..." + val[-30:]
            if shown not in out: out.append(shown)
    return out[:60]

def extract_env_secrets(text):
    text = str(text or "")
    secret_key_re = re.compile(r"(?im)^\s*([A-Z][A-Z0-9_]{2,64})\s*[=:]\s*[\"']?([^\s\"'#]{3,200})[\"']?")
    tokens = ("PASSWORD", "PASSWD", "PWD", "SECRET", "TOKEN", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE", "JWT", "AUTH", "DATABASE_URL", "DB_", "MONGO", "REDIS", "AWS_", "STRIPE", "SMTP", "MAIL_", "CREDENTIAL", "KEY", "SALT", "ENCRYPTION", "PRIVATE_KEY", "CLIENT_SECRET", "APP_SECRET", "SQL")
    env_hits = []
    for m in secret_key_re.finditer(text):
        key, val = m.group(1), m.group(2)
        if any(tok in key.upper() for tok in tokens):
            shown = val if len(val) <= 300 else val[:150] + "..." + val[-30:]
            item = f"{key}={shown}"
            if item not in env_hits: env_hits.append(item)
    return env_hits[:60]

def parse_content(content_text, source_url=""):
    text_str = str(content_text or "")
    emails, phones = extract_all_emails(text_str), extract_phones(text_str)
    usernames, passwords = extract_usernames(text_str), extract_passwords(text_str)
    env_hits = extract_env_secrets(text_str); records = []
    card_match = re.search(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b", text_str)
    index_of = "index of" in text_str.lower()
    pem_match = re.search(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", text_str)
    sql_match = any(k in text_str.lower() for k in ("insert into", "select * from", "mysql_query", "pg_connect", "sqlite_master"))
    if emails or phones or usernames or passwords or env_hits or card_match or index_of or pem_match or sql_match:
        f_type = "Exposed Asset"
        if pem_match: f_type = "Exposed Private Key"
        elif card_match: f_type = "Exposed Payment Card"
        elif sql_match or "sql" in source_url.lower(): f_type = "Public Database SQL Dump"
        elif env_hits or passwords: f_type = "Exposed Credentials / Secrets"
        elif index_of: f_type = "Exposed Directory Listing"
        elif emails or phones or usernames: f_type = "PII / Contact Data"
        sev, desc, remediation = evaluate_risk(f_type, text_str)
        parts = []
        if env_hits: parts.append("ENV/Secrets: " + "; ".join(env_hits[:10]))
        if usernames: parts.append("Users: " + ", ".join(usernames[:10]))
        if passwords: parts.append("Passwords: " + ", ".join(passwords[:10]))
        if emails: parts.append("Emails: " + ", ".join(emails[:10]))
        if phones: parts.append("Phones: " + ", ".join(phones[:10]))
        if card_match: parts.append(f"Card: {card_match.group(0)}")
        if pem_match: parts.append("PEM private key block present")
        if sql_match: parts.append("SQL query/dump structures verified")
        if not parts: parts.append(f"Context: {text_str[:250].strip()}")
        records.append({"finding_type": f_type, "severity": sev, "source_url": source_url, "detection_time": datetime.datetime.utcnow().isoformat(), "raw_evidence": " | ".join(parts), "remediation": remediation, "emails": emails, "phones": phones, "usernames": usernames, "passwords": passwords, "env": env_hits})
    return {"emails": emails, "phones": phones, "usernames": usernames, "passwords": passwords, "env": env_hits, "records": records}

def random_headers(referer="https://www.google.com/"):
    return {"User-Agent": random.choice(USER_AGENTS), "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8", "Accept-Language": random.choice(["en-US,en;q=0.9", "en-GB,en;q=0.8", "en;q=0.7"]), "Accept-Encoding": "gzip, deflate, br", "Connection": "keep-alive", "Upgrade-Insecure-Requests": "1", "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-User": "?1", "Cache-Control": "max-age=0", "Referer": referer, "DNT": "1"}

def resolve_and_verify_ip(url):
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"): return None, None
        hostname = parsed.hostname
        if not hostname: return None, None
        chosen_ip = None
        for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
            ip_str = sockaddr[0]; ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast or ip_str == "169.254.169.254": return None, None
            if not chosen_ip: chosen_ip = ip_str
        return hostname, chosen_ip
    except Exception: return None, None

def safe_fetch(target, headers=None):
    if headers is None: headers = random_headers()
    search_hosts = ("google.com", "duckduckgo.com", "bing.com", "yahoo.com")
    if any(d in target for d in search_hosts):
        try:
            time.sleep(random.uniform(0.2, 0.6))
            resp = requests.get(target, headers=headers, timeout=20, allow_redirects=True)
            return resp.status_code, resp.content
        except Exception: return 500, None
    hostname, safe_ip = resolve_and_verify_ip(target)
    if not hostname or not safe_ip: return 403, None
    try:
        time.sleep(random.uniform(0.1, 0.4))
        with requests.get(target, headers=headers, timeout=15, stream=True, allow_redirects=True) as resp:
            if resp.status_code != 200: return resp.status_code, None
            final_host, final_ip = resolve_and_verify_ip(resp.url)
            if not final_host or not final_ip: return 403, None
            content_bytes = bytearray()
            for chunk in resp.iter_content(chunk_size=8192):
                content_bytes.extend(chunk)
                if len(content_bytes) > 8 * 1024 * 1024: return 413, None
            return 200, bytes(content_bytes)
    except Exception: return 500, None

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
    except Exception: return None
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
    blocked = ("google.com", "googleapis.com", "gstatic.com", "youtube.com", "duckduckgo.com", "bing.com", "microsoft.com", "yahoo.com", "accounts.google", "support.google", "live.com", "msn.com", "microsoftonline.com", "office.com", "aka.ms", "fb.com", "facebook.com", "twitter.com")
    if any(b in low for b in blocked): return None
    return href

def adapt_query_for_bing(query):
    return re.sub(r"\bfiletype:(\w+)", r"ext:\1", query, flags=re.I)

def build_query_rotations(base_query):
    rotations = [base_query]
    adapted = adapt_query_for_bing(base_query)
    if adapted not in rotations: rotations.append(adapted)
    for extra in QUERY_ROTATIONS:
        if extra is None: continue
        combined = f"({base_query}) OR ({extra})"
        if combined not in rotations: rotations.append(combined)
        if extra not in rotations: rotations.append(extra)
    out = []
    for q in rotations:
        if q and q not in out: out.append(q)
    return out[:12]

def score_url(url, query=""):
    u = (url or "").lower(); score = 0
    if re.search(r"/\.env(?:$|\?|#|/)", u) or u.endswith(".env") or "/.env" in u: score += 25
    if re.search(r"/\.git(?:/|$)", u) or "/.git/" in u: score += 22
    if re.search(r"\.(sql|bak|dump|sql\.gz|tar\.gz|log|cfg|ini|yml|yaml|pem|key|txt|csv|xls|xlsx|pdf)(?:\?|$)", u): score += 20
    for s in ("docker-compose", "wp-config", "config.php", "credentials", "secrets.json", "id_rsa", "database", "backup"):
        if s in u: score += 12
    if any(x in u for x in ("github.com", "gitlab.com", "bitbucket.org", "raw.githubusercontent", "gist.github")):
        score += 10
        if "/blob/" in u or "/raw/" in u: score += 8
    if any(x in u for x in ("pastebin.com", "ghostbin", "hastebin", "controlc.com")): score += 10
    for n in ("wikipedia.org", "britannica.com", "deutschebahn", "bahn.de", "db.com", "microsoft.com", "apple.com", "facebook.com", "twitter.com", "linkedin.com", "youtube.com", "reddit.com"):
        if n in u: score -= 30
    return score

def github_blob_to_raw(url):
    try:
        u = urllib.parse.urlparse(url)
        if u.netloc not in ("github.com", "www.github.com"): return url
        parts = [p for p in u.path.split("/") if p]
        if len(parts) >= 5 and parts[2] == "blob":
            return f"https://raw.githubusercontent.com/{parts[0]}/{parts[1]}/{parts[3]}/{'/'.join(parts[4:])}"
    except Exception: pass
    return url

def prioritize_links(links, query=""):
    ranked = sorted(links, key=lambda u: score_url(u, query), reverse=True)
    filtered = [u for u in ranked if score_url(u, query) >= -5]
    return filtered if filtered else ranked

def harvest_google(query, headers):
    links = []
    try:
        url = f"https://www.google.com/search?q={urllib.parse.quote_plus(query)}&hl=en&gl=us&num=50"
        status, content = safe_fetch(url, headers)
        if status == 200 and content:
            soup = BeautifulSoup(content.decode("utf-8", errors="ignore"), "html.parser")
            for a in soup.find_all("a", href=True):
                real = _normalize_result_url(a["href"])
                if real and real not in links: links.append(real)
            # Fallback regex extraction for google link wrappers
            for m in re.findall(r'/url\?q=(https?://[^&]+)', content.decode("utf-8", errors="ignore")):
                real = _normalize_result_url(urllib.parse.unquote(m))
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
            candidates = soup.select("a.result__url, a.result__snippet, a.result-link, a.C-n") or soup.find_all("a", href=True)
            for a in candidates:
                href = a.get("href") or ""
                real = _normalize_result_url(href)
                if real and real not in links: links.append(real)
            for m in re.findall(r'uddg=([^&"\']+)', content.decode("utf-8", errors="ignore")):
                real = _normalize_result_url(urllib.parse.unquote(m))
                if real and real not in links: links.append(real)
    except Exception: pass
    return links

def harvest_bing(query, headers):
    links = []
    try:
        for variant in build_query_rotations(query)[:8]:
            h = random_headers("https://www.bing.com/")
            url = f"https://www.bing.com/search?q={urllib.parse.quote_plus(variant)}&count=50&setlang=en"
            status, content = safe_fetch(url, h)
            if status != 200 or not content: continue
            html = content.decode("utf-8", errors="ignore")
            soup = BeautifulSoup(html, "html.parser")
            for a in soup.select("li.b_algo h2 a, h2 a, .b_title a"):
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
            if sum(1 for u in links if score_url(u, query) >= 8) >= 15: break
            time.sleep(random.uniform(0.3, 0.8))
    except Exception: pass
    return prioritize_links(links, query)

def execute_intelligence_engine(final_dork, log_callback=None):
    def log(msg):
        if log_callback: log_callback(msg)
    log(c("[*] BOOTING high-speed multi-engine OSINT harvest (Google + Bing + DuckDuckGo)", T.CYAN))
    rotations = build_query_rotations(final_dork)
    log(c(f"[*] Query rotations queued: {len(rotations)}", T.DIM, T.CYAN))
    for i, q in enumerate(rotations[:6], 1):
        log(c(f"    [{i}] {q[:100]}{'...' if len(q) > 100 else ''}", T.DIM))
    discovered_links = []
    for ri, q in enumerate(rotations):
        log(c(f"[~] ROTATION {ri + 1}/{len(rotations)}", T.YELLOW))
        h = random_headers()
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
            f_google = executor.submit(harvest_google, q, h)
            f_bing = executor.submit(harvest_bing, q, h)
            f_ddg = executor.submit(harvest_duckduckgo, q, h)
            batches = {"Google": f_google.result(), "Bing": f_bing.result(), "DuckDuckGo": f_ddg.result()}
            for name, batch in batches.items():
                log(c(f"    · {name}: {len(batch)} link(s)", T.DIM))
                for l in batch:
                    if l not in discovered_links: discovered_links.append(l)
        if len(discovered_links) >= 60:
            log(c("[+] Target link saturation reached — deploying deep crawl", T.GREEN)); break
        time.sleep(random.uniform(0.3, 0.8))
    discovered_links = prioritize_links(discovered_links, final_dork)
    total_discovered = len(discovered_links)
    crawl_queue = discovered_links[:40]
    total_queued = len(crawl_queue)
    if total_discovered == 0:
        log(c("[!] Harvest returned 0 links. Check network connectivity or firewall state.", T.RED))
    else:
        log(c(f"[+] Harvest OK — {total_discovered} unique targets | Crawling top {total_queued} nodes", T.GREEN))
        box_line("HARVESTED URLS MATRIX")
        for i, u in enumerate(crawl_queue, 1):
            log(c(f"  {i:02d}. {u}", T.WHITE))
        box_line("DEEP PLAINTEXT EXTRACTION STREAM")
    aggregated_emails, aggregated_phones, aggregated_usernames, aggregated_passwords, aggregated_env, aggregated_records = [], [], [], [], [], []
    for idx, target in enumerate(crawl_queue, 1):
        fetch_url = github_blob_to_raw(target)
        log(c(f"\n[NODE {idx}/{total_queued}] → {target}", T.CYAN))
        if fetch_url != target: log(c(f"    [raw github] {fetch_url}", T.DIM))
        t_status, t_bytes = safe_fetch(fetch_url, random_headers(target))
        if t_status == 200 and t_bytes:
            log(c("    [200 OK] parsing plaintext payload unconstrained...", T.GREEN))
            parsed = parse_content(t_bytes.decode("utf-8", errors="ignore"), target)
            found_any = False
            for em in parsed.get("emails") or []:
                if em not in aggregated_emails:
                    aggregated_emails.append(em); found_any = True
                    log(c(f"        [EMAIL] {em}", T.GREEN))
            for ph in parsed.get("phones") or []:
                if ph not in aggregated_phones:
                    aggregated_phones.append(ph); found_any = True
                    log(c(f"        [PHONE] {ph}", T.YELLOW))
            for u in parsed.get("usernames") or []:
                if u not in aggregated_usernames:
                    aggregated_usernames.append(u); found_any = True
                    log(c(f"        [USERNAME] {u}", T.CYAN))
            for p in parsed.get("passwords") or []:
                if p not in aggregated_passwords:
                    aggregated_passwords.append(p); found_any = True
                    log(c(f"        [PASSWORD] {p}", T.RED))
            for e in parsed.get("env") or []:
                if e not in aggregated_env:
                    aggregated_env.append(e); found_any = True
                    log(c(f"        [SECRET/ENV] {e}", T.MAGENTA))
            for rec in parsed.get("records") or []:
                aggregated_records.append(rec); found_any = True
                log(c(f"        [FINDING] severity={rec.get('severity')} type={rec.get('finding_type')}", T.BOLD))
                log(c(f"        [EVIDENCE] {rec.get('raw_evidence')}", T.WHITE))
                log(c(f"        [URL] {rec.get('source_url')}", T.DIM))
            if not found_any: log(c("    [-] Node clean / no target regex match", T.DIM))
        else:
            log(c(f"    [!] connection dropped (HTTP {t_status})", T.RED))
    save_scan_history(final_dork, None, total_discovered, aggregated_emails, aggregated_records)
    return {"links": discovered_links, "emails": aggregated_emails, "phones": aggregated_phones, "usernames": aggregated_usernames, "passwords": aggregated_passwords, "env": aggregated_env, "records": aggregated_records}

if not has_display and "--gui" not in sys.argv:
    def run_cli():
        if not check_dependencies(): sys.exit(1)
        banner()
        target_domain = input(c("[?] Target domain/IP (blank = global): ", T.YELLOW)).strip()
        live(c("\n[+] SELECT PAYLOAD VECTOR", T.BOLD, T.GREEN))
        keys_list = list(DORK_MATRIX.keys())
        for i, key in enumerate(keys_list, 1):
            live(c(f"  [{i:02d}] {key}", T.CYAN))
        choice = input(c(f"[?] Class [1-{len(keys_list)}]: ", T.YELLOW)).strip()
        try: selected_key = keys_list[int(choice) - 1]
        except Exception: selected_key = keys_list[0]
        base_dork = DORK_MATRIX[selected_key]
        if target_domain:
            if all(ch in "0123456789." for ch in target_domain) and target_domain.count(".") == 3:
                final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
            else:
                final_dork = f"site:{target_domain} {base_dork}"
        else:
            final_dork = base_dork
        box_line("COMPILED QUERY MATRIX")
        live(c(f"  {final_dork}", T.WHITE)); live("")
        result = execute_intelligence_engine(final_dork, log_callback=live)
        links = result.get("links") or []; emails = result.get("emails") or []; phones = result.get("phones") or []
        usernames = result.get("usernames") or []; passwords = result.get("passwords") or []
        env_secrets = result.get("env") or []; records = result.get("records") or []
        live(""); box_line("MISSION REPORT SUMMARY (UNFILTERED DUMP)")
        live(c(f"  → Targets harvested     : {len(links)}", T.CYAN))
        live(c(f"  → Emails                : {len(emails)}", T.GREEN))
        live(c(f"  → Phone numbers         : {len(phones)}", T.YELLOW))
        live(c(f"  → Usernames             : {len(usernames)}", T.CYAN))
        live(c(f"  → Passwords (plaintext) : {len(passwords)}", T.RED))
        live(c(f"  → Secrets / env keys    : {len(env_secrets)}", T.MAGENTA))
        live(c(f"  → Structured findings   : {len(records)}", T.WHITE))
        live(c("  " + "─" * 68, T.DIM, T.GREEN))
        if links:
            live(""); live(c("[HARVESTED URLS]", T.BOLD, T.CYAN))
            for i, u in enumerate(links, 1): live(f"  {i:02d}. {u}")
        if emails:
            live(""); live(c("[EMAILS] — plaintext", T.BOLD, T.GREEN))
            for em in emails: live(f"  - {em}")
        if phones:
            live(""); live(c("[PHONE NUMBERS] — plaintext", T.BOLD, T.YELLOW))
            for ph in phones: live(f"  - {ph}")
        if usernames:
            live(""); live(c("[USERNAMES] — plaintext", T.BOLD, T.CYAN))
            for u in usernames: live(f"  - {u}")
        if passwords:
            live(""); live(c("[PASSWORDS] — plaintext", T.BOLD, T.RED))
            for p in passwords: live(f"  - {p}")
        if env_secrets:
            live(""); live(c("[SECRETS / ENV] — plaintext", T.BOLD, T.MAGENTA))
            for e in env_secrets: live(f"  - {e}")
        if records:
            live(""); live(c("[CREDENTIALS / FINDINGS]", T.BOLD, T.WHITE))
            for i, rec in enumerate(records, 1):
                live(f"  [{i}] type={rec.get('finding_type')}  severity={rec.get('severity')}")
                live(f"      url={rec.get('source_url')}")
                live(f"      evidence={rec.get('raw_evidence')}")
                live(f"      fix={rec.get('remediation')}")
        live(""); live(c("  █ SPECTERSCAN v3.0 sweep complete █", T.BOLD, T.GREEN)); live("")
    if __name__ == "__main__": run_cli()
else:
    import customtkinter as ctk
    ctk.set_appearance_mode("Dark"); ctk.set_default_color_theme("dark-blue")
    ACE_PURPLE = "#9B5DE5"
    class AceDorkerGUI(ctk.CTk):
        def __init__(self):
            super().__init__()
            self.title("SPECTERSCAN v3.0"); self.geometry("1000x720")
            self.scan_running = False; self.log_queue = queue.Queue(); self.dork_matrix = DORK_MATRIX
            ctk.CTkLabel(self, text="SPECTERSCAN v3.0", font=ctk.CTkFont(size=24, weight="bold"), text_color=ACE_PURPLE).pack(pady=(16, 4))
            ctk.CTkLabel(self, text="Elite OSINT · 3/3 Engines Active · SQL & Plaintext Dump", text_color="gray").pack()
            form = ctk.CTkFrame(self); form.pack(fill="x", padx=16, pady=12)
            ctk.CTkLabel(form, text="Target domain / IP (optional)").pack(anchor="w", padx=10, pady=(8, 0))
            self.domain_entry = ctk.CTkEntry(form, placeholder_text="example.com"); self.domain_entry.pack(fill="x", padx=10, pady=4)
            ctk.CTkLabel(form, text="Query class").pack(anchor="w", padx=10, pady=(8, 0))
            self.category_select = ctk.CTkOptionMenu(form, values=list(self.dork_matrix.keys())); self.category_select.pack(fill="x", padx=10, pady=4)
            self.category_select.set(list(self.dork_matrix.keys())[2])
            self.scan_btn = ctk.CTkButton(self, text="DEPLOY UNCONSTRAINED SCAN", fg_color=ACE_PURPLE, command=self.start_scan_thread); self.scan_btn.pack(pady=8)
            self.status_label = ctk.CTkLabel(self, text="Core Status: Idle", text_color="gray"); self.status_label.pack()
            self.log_output = ctk.CTkTextbox(self, height=380); self.log_output.pack(fill="both", expand=True, padx=16, pady=12)
            self.check_log_queue()
        def animate_log_message(self, message):
            self.log_queue.put(re.sub(r"\033\[[0-9;]*m", "", str(message)))
        def check_log_queue(self):
            try:
                while True:
                    msg = self.log_queue.get_nowait()
                    self.log_output.insert("end", str(msg) + "\n"); self.log_output.see("end")
            except queue.Empty: pass
            self.after(50, self.check_log_queue)
        def start_scan_thread(self):
            if self.scan_running: return
            threading.Thread(target=self.execute_gui_scan, daemon=True).start()
        def execute_gui_scan(self):
            self.scan_running = True; self.scan_btn.configure(state="disabled", text="[HACKING IN PROGRESS...]")
            self.log_output.delete("1.0", "end"); self.animate_log_message("> Initialize Elite Core [OK]")
            self.status_label.configure(text="Executing Multi-Engine Crawler...", text_color=ACE_PURPLE)
            target_domain = self.domain_entry.get().strip(); selected_category = self.category_select.get()
            base_dork = self.dork_matrix[selected_category]
            if target_domain:
                if all(ch in "0123456789." for ch in target_domain) and target_domain.count(".") == 3:
                    final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
                else: final_dork = f"site:{target_domain} {base_dork}"
            else: final_dork = base_dork
            self.animate_log_message(f"[COMPILED QUERY MATRIX]\n    {final_dork}\n")
            try:
                if not check_dependencies(): self.animate_log_message("[!] Missing dependencies: pip install -r requirements.txt")
                else:
                    execute_intelligence_engine(final_dork, log_callback=self.animate_log_message)
                    self.animate_log_message("\n[DONE] SPECTERSCAN SWEEP COMPLETE.")
            except Exception as e: self.animate_log_message(f"[!] Scan Error: {e}")
            self.scan_running = False; self.status_label.configure(text="Core Status: Idle", text_color="gray")
            self.scan_btn.configure(state="normal", text="DEPLOY UNCONSTRAINED SCAN")
    if __name__ == "__main__":
        app = AceDorkerGUI(); app.mainloop()
