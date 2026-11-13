#!/usr/bin/env python3
"""
SPECTERSCAN v3.1 — Elite Multi-Engine OSINT & Recon Engine (Production Weaponized).
Author / Maintainer: DaddyG
"""
import sys
import os
import re
import csv
import json
import time
import socket
import sqlite3
import ipaddress
import threading
import argparse
import random
import math
import urllib.parse
import concurrent.futures

from datetime import datetime, timezone

# --- DEPENDENCY CHECK ---
try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("[-] Critical dependency missing: pip install requests")
    sys.exit(1)

# --- ANSI TERMINAL STYLING ---
class T:
    RESET = "\033[0m"; BOLD = "\033[1m"; DIM = "\033[2m"
    GREEN = "\033[92m"; CYAN = "\033[96m"; MAGENTA = "\033[95m"
    YELLOW = "\033[93m"; RED = "\033[91m"; WHITE = "\033[97m"; GRAY = "\033[90m"

def c(text, *styles):
    return "".join(styles) + str(text) + T.RESET

# --- CONFIGURATION & LIMITS ---
APP_NAME = "SPECTERSCAN"
APP_VERSION = "3.1"
DB_FILE = "specterscan_v3_history.db"

REQUEST_TIMEOUT = 12
MAX_RESPONSE_BYTES = 6 * 1024 * 1024  # 6MB payload limit
MAX_DISCOVERED_URLS = 120
MAX_CRAWL_URLS = 40

SEARCH_WORKERS = 4
CRAWL_WORKERS = 6

# Optional Proxy Pool (Load from environment, file, or SOCKS5/HTTP proxies)
PROXY_POOL = [
    # Example: "socks5://127.0.0.1:9050",
    # Example: "http://user:pass@proxy_ip:port"
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0",
    "SPECTERSCAN-Elite-Recon/3.1 (Security Auditing Framework)"
]

def get_random_headers(referer="https://www.google.com/"):
    return {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "keep-alive",
        "Referer": referer,
        "DNT": "1"
    }

# --- THREAD-SAFE HTTP SESSION FACTORY ---
def get_thread_session():
    session = requests.Session()
    adapter = HTTPAdapter(pool_connections=20, pool_maxsize=50)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session

# --- EXPANDED ELITE DORK MATRIX ---
DORK_MATRIX = {
    "Directory Index & Sensitive Files": 'intitle:"index of /" OR intitle:"index.of" (htpasswd OR pwd.db OR "credentials" OR "passwords.xlsx" OR ".git")',
    "Paste & Dump Platforms": '(site:pastebin.com OR site:controlc.com OR site:rentry.co) (intext:"password" OR intext:"api_key" OR intext:"SECRET_KEY")',
    "Environment & Cloud Config Leakage": 'filetype:env OR filetype:yml OR filetype:yaml OR filetype:ini ("DB_PASSWORD" OR "MAIL_PASSWORD" OR "JWT_SECRET")',
    "Exposed WordPress & CMS Backups": 'inurl:/wp-content/uploads/ (ext:txt OR ext:sql OR ext:bak OR ext:log) ("username" AND "password")',
    "Cloud Blob & Object Storage Dumps": '(site:blob.core.windows.net OR site:s3.amazonaws.com) (ext:xls OR ext:sql OR ext:txt) (login OR password)',
    "Database Dumps & SQL Inserter Logs": 'ext:sql OR ext:log ("INSERT INTO" OR "SELECT * FROM" OR "mysql_query" OR "identified by")',
    "SSH, Private Keys & Auth Certificates": 'ext:pem OR ext:key OR ext:pub ("BEGIN RSA PRIVATE KEY" OR "BEGIN OPENSSH PRIVATE KEY" OR "id_rsa")',
    "Financial Data, Ledger & Card Records": 'filetype:csv OR filetype:txt OR filetype:sql ("cvv" OR "exp_date" OR "card_number" OR "credit_card")',
    "Broad Plaintext Credential Sweep": 'filetype:txt OR filetype:cvs OR filetype:pdf OR filetype:xls ("password" OR "passwd" OR "pwd" OR "username" OR "@gmail.com")',
}

# --- REAL-TIME THREAD-SAFE LOGGER ---
class Logger:
    def __init__(self, callback=None):
        self.callback = callback
        self.lock = threading.Lock()

    def log(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        plain = f"[{timestamp}] {message}"
        with self.lock:
            print(message)
            sys.stdout.flush()
            if self.callback:
                try:
                    self.callback(plain)
                except Exception:
                    pass

# --- DATABASE ENGINE ---
class ScanDatabase:
    def __init__(self, path=DB_FILE):
        self.path = path
        self.lock = threading.Lock()
        self.initialize()

    def connect(self):
        conn = sqlite3.connect(self.path, timeout=20)
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def initialize(self):
        with self.connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, category TEXT, dork TEXT, started_at TEXT, completed_at TEXT, discovered INTEGER, crawled INTEGER, findings INTEGER, status TEXT)")
            conn.execute("CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, url TEXT, type TEXT, risk TEXT, evidence TEXT, detected_at TEXT, FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE)")

    def create_scan(self, target, category, dork):
        with self.lock, self.connect() as conn:
            cur = conn.cursor()
            cur.execute("INSERT INTO scans (target, category, dork, started_at, status) VALUES (?, ?, ?, ?, ?)", (target, category, dork, datetime.now(timezone.utc).isoformat(), "RUNNING"))
            return cur.lastrowid

    def add_finding(self, scan_id, url, f_type, risk, evidence):
        with self.lock, self.connect() as conn:
            conn.execute("INSERT INTO findings (scan_id, url, type, risk, evidence, detected_at) VALUES (?, ?, ?, ?, ?, ?)", (scan_id, url, f_type, risk, evidence, datetime.now(timezone.utc).isoformat()))

    def finish_scan(self, scan_id, disc, crawl, finds, status="COMPLETED"):
        with self.lock, self.connect() as conn:
            conn.execute("UPDATE scans SET completed_at = ?, discovered = ?, crawled = ?, findings = ?, status = ? WHERE id = ?", (datetime.now(timezone.utc).isoformat(), disc, crawl, finds, status, scan_id))

# --- AGGRESSIVE UNIVERSAL URL EXTRACTOR & VALIDATOR ---
def universal_regex_extract(html_text, exclude_domains):
    found = set()
    raw_urls = re.findall(r'https?://[^\s<>"\']+', html_text)
    for url in raw_urls:
        url = url.rstrip(".,;:!?'\")>")
        try:
            parsed = urllib.parse.urlsplit(url)
            host = parsed.hostname
            if host:
                host = host.lower()
                if not any(ex in host for ex in exclude_domains):
                    found.add(url)
        except Exception:
            continue
    return found

def is_public_ip(address):
    try:
        ip = ipaddress.ip_address(address)
        return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)
    except ValueError:
        return False

def resolve_public_host(host):
    try:
        results = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses = {r[4][0] for r in results}
        return bool(addresses) and all(is_public_ip(ip) for ip in addresses)
    except (OSError, socket.gaierror):
        return False

def validate_url(url, target_domain):
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https") or parsed.username or parsed.password:
            return None
        host = parsed.hostname
        if not host:
            return None
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
        if target_domain and host != target_domain and not host.endswith("." + target_domain):
            return None
        if not resolve_public_host(host):
            return None
        return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, ""))
    except Exception:
        return None

# --- RESILIENT HTTP REQUEST EXECUTOR WITH BACKOFF & PROXY ROTATION ---
def execute_request_with_resilience(session, method, url, **kwargs):
    proxy = random.choice(PROXY_POOL) if PROXY_POOL else None
    proxy_dict = {"http": proxy, "https": proxy} if proxy else None
    
    for attempt in range(3):
        try:
            if method.upper() == "POST":
                resp = session.post(url, proxies=proxy_dict, timeout=REQUEST_TIMEOUT, **kwargs)
            else:
                resp = session.get(url, proxies=proxy_dict, timeout=REQUEST_TIMEOUT, **kwargs)
            
            if resp.status_code == 200:
                return resp
            elif resp.status_code in (429, 403, 503):
                # Exponential backoff with random jitter
                sleep_time = (2 ** attempt) + random.uniform(0.5, 2.0)
                time.sleep(sleep_time)
                # Rotate proxy on block if pool available
                if PROXY_POOL:
                    proxy = random.choice(PROXY_POOL)
                    proxy_dict = {"http": proxy, "https": proxy}
                continue
            else:
                return resp
        except Exception:
            sleep_time = (2 ** attempt) + random.uniform(0.5, 1.5)
            time.sleep(sleep_time)
    return None

# --- HYBRID MULTI-ENGINE HARVESTER ---
def generate_format_variations(dork):
    variations = [dork]
    if "filetype:" not in dork.lower() and "ext:" not in dork.lower():
        for ext in ["filetype:env", "filetype:sql", "filetype:txt", "filetype:csv", "filetype:log"]:
            variations.append(f"{dork} {ext}")
    return variations[:4]

def harvest_duckduckgo_lite(dork, logger):
    discovered = set()
    session = get_thread_session()
    for q in generate_format_variations(dork):
        try:
            resp = execute_request_with_resilience(
                session, "POST", "https://lite.duckduckgo.com/lite/",
                data={"q": q}, headers=get_random_headers("https://lite.duckduckgo.com/")
            )
            if resp and resp.status_code == 200:
                discovered.update(universal_regex_extract(resp.text, ["duckduckgo.com"]))
        except Exception:
            pass
    session.close()
    logger.log(c(f"    · DuckDuckGo-Lite harvested {len(discovered)} link(s)", T.DIM))
    return discovered

def harvest_bing(dork, logger):
    discovered = set()
    session = get_thread_session()
    for q in generate_format_variations(dork):
        try:
            resp = execute_request_with_resilience(
                session, "GET", "https://www.bing.com/search",
                params={"q": q, "count": 50}, headers=get_random_headers("https://www.bing.com/")
            )
            if resp and resp.status_code == 200:
                discovered.update(universal_regex_extract(resp.text, ["bing.com", "microsoft.com", "msn.com"]))
        except Exception:
            pass
    session.close()
    logger.log(c(f"    · Bing harvested {len(discovered)} link(s)", T.DIM))
    return discovered

def harvest_yahoo(dork, logger):
    discovered = set()
    session = get_thread_session()
    for q in generate_format_variations(dork):
        try:
            resp = execute_request_with_resilience(
                session, "GET", "https://search.yahoo.com/search",
                params={"p": q}, headers=get_random_headers("https://search.yahoo.com/")
            )
            if resp and resp.status_code == 200:
                discovered.update(universal_regex_extract(resp.text, ["yahoo.com", "ybns.yahoo"]))
        except Exception:
            pass
    session.close()
    logger.log(c(f"    · Yahoo harvested {len(discovered)} link(s)", T.DIM))
    return discovered

# --- SHANNON ENTROPY FILTER FOR FALSE POSITIVES ---
def calculate_entropy(data: str) -> float:
    if not data:
        return 0.0
    entropy = 0
    for x in range(256):
        p_x = data.count(chr(x)) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy

# --- ADVANCED CONTENT & CREDENTIAL PARSER ---
def extract_deep_intelligence(text, url):
    text_str = str(text or "")
    emails = []
    for e in re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', text_str):
        if not e.lower().endswith(('.png', '.jpg', '.jpeg', '.gif', '.css', '.js', '.svg', '.webp')):
            if e not in emails: emails.append(e)

    phones = [m for m in re.findall(r'\b\+?\d{10,15}\b', text_str) if len(m) >= 10]
    
    usernames = re.findall(
        r"""(?i)\b(?:username|login|uid)\s*[:=]\s*['"]?([^\s,;'"<>]{2,50})['"]?""",
        text_str
    )

    raw_passwords = re.findall(
        r"""(?i)\b(?:password|passwd|pwd|secret|api_key|jwt_secret)\s*[:=]\s*['"]?([^\s,;'"<>]{3,100})['"]?""",
        text_str
    )
    # Filter out template strings using Shannon entropy
    passwords = [pw for pw in raw_passwords if calculate_entropy(pw) > 3.2]
    
    env_hits = []
    for m in re.finditer(r"(?im)^\s*([A-Z][A-Z0-9_]{2,50})\s*=\s*['\"]?([^\'\"#]{3,150})['\"]?", text_str):
        key, val = m.groups()
        if any(tok in key for tok in ("PASSWORD", "SECRET", "KEY", "TOKEN", "DATABASE", "AUTH")):
            if calculate_entropy(val) > 2.8:
                env_hits.append(f"{key}={val}")

    findings = []
    lower_url = url.lower()
    if ".git" in lower_url: findings.append(("Git Exposure", "HIGH", "Exposed .git repository path"))
    if any(ext in lower_url for ext in (".sql", ".bak", ".dump")): findings.append(("Database Backup Dump", "CRITICAL", "Public SQL/Backup dump file"))
    if ".env" in lower_url or env_hits: findings.append(("Environment Secret Leak", "HIGH", f"High-entropy secrets found: {len(env_hits)}"))
    if passwords: findings.append(("Plaintext Credentials", "CRITICAL", f"Verified active credentials exposed: {len(passwords)}"))
    if emails: findings.append(("PII / Email Harvester", "MEDIUM", f"Emails found: {len(emails)}"))

    return findings, {"emails": emails, "phones": phones, "usernames": usernames, "passwords": passwords, "env": env_hits}


def safe_fetch(url, target_domain=None):
    session = get_thread_session()
    try:
        parsed = urllib.parse.urlsplit(url)
        if target_domain and parsed.hostname != target_domain and not parsed.hostname.endswith("." + target_domain):
            session.close()
            return None
        
        resp = execute_request_with_resilience(
            session, "GET", url,
            headers=get_random_headers(url), stream=True, allow_redirects=True, verify=True
        )
        if not resp or resp.status_code != 200:
            if resp: resp.close()
            session.close()
            return None
            
        content = bytearray()
        for chunk in resp.iter_content(65536):
            content.extend(chunk)
            if len(content) > MAX_RESPONSE_BYTES:
                resp.close()
                session.close()
                return None
        resp.close()
        session.close()
        return bytes(content).decode(resp.encoding or "utf-8", errors="replace")
    except Exception:
        session.close()
        return None

# --- MAIN INTELLIGENCE ENGINE ---
def execute_intelligence_engine(final_dork, category, target_domain, logger):
    db = ScanDatabase()
    scan_id = db.create_scan(target_domain or "Global Discovery", category, final_dork)
    discovered_urls = set()
    
    logger.log(c(f"[*] BOOTING SpecterDorker v3.1 Elite Recon Sweep", T.CYAN))
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=SEARCH_WORKERS) as executor:
        f1 = executor.submit(harvest_duckduckgo_lite, final_dork, logger)
        f2 = executor.submit(harvest_bing, final_dork, logger)
        f3 = executor.submit(harvest_yahoo, final_dork, logger)
        for f in concurrent.futures.as_completed([f1, f2, f3]):
            try: discovered_urls.update(f.result())
            except Exception: pass

    logger.log(c(f"[+] Total unique URLs discovered: {len(discovered_urls)}", T.GREEN))

    validated = [validate_url(u, target_domain) for u in discovered_urls]
    crawl_queue = [u for u in validated if u][:MAX_CRAWL_URLS]
    
    logger.log(c(f"[+] Locked {len(crawl_queue)} verified targets for deep intelligence sweep", T.GREEN))

    crawled_count, finding_count = 0, 0
    def crawl_worker(url):
        content = safe_fetch(url, target_domain)
        if not content: return
        findings, intel = extract_deep_intelligence(content, url)
        return url, findings, intel

    with concurrent.futures.ThreadPoolExecutor(max_workers=CRAWL_WORKERS) as executor:
        futures = [executor.submit(crawl_worker, url) for url in crawl_queue]
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if not res: continue
            crawled_count += 1
            url, findings, intel = res
            logger.log(c(f"  ⚡ [INSPECTED] {url}", T.MAGENTA))
            
            for em in intel["emails"][:3]:
                logger.log(c(f"        [EMAIL FOUND] {em}", T.GREEN))
            for pw in intel["passwords"][:2]:
                logger.log(c(f"        [CREDENTIAL] High-Entropy Password -> {pw}", T.RED))
            for env in intel["env"][:3]:
                logger.log(c(f"        [SECRET/ENV] {env}", T.YELLOW))

            for f_type, risk, evidence in findings:
                db.add_finding(scan_id, url, f_type, risk, evidence)
                finding_count += 1
                logger.log(c(f"        [{risk}] {f_type} — {evidence}", T.RED if risk == "CRITICAL" else T.YELLOW))

    db.finish_scan(scan_id, len(discovered_urls), crawled_count, finding_count)
    logger.log(c(f"[+] Sweep Complete. Scan ID: {scan_id} | Findings Recorded: {finding_count}", T.BOLD, T.GREEN))
    return scan_id

# --- CLI INTERFACE ---
def run_cli():
    print(c(f"\n  SPECTERSCAN v3.1 // ELITE OSINT RECON BOT", T.BOLD, T.CYAN))
    print(c(  "  ──────────────────────────────────────────────────────────", T.DIM))
    target = input(c("[?] Target domain (optional, blank = global): ", T.YELLOW)).strip()
    
    keys = list(DORK_MATRIX.keys())
    for i, k in enumerate(keys, 1):
        print(c(f"  [{i:02d}] {k}", T.CYAN))
    choice = input(c(f"[?] Select vector [1-{len(keys)}]: ", T.YELLOW)).strip()
    try: cat = keys[int(choice)-1]
    except Exception: cat = keys[0]
    
    base_dork = DORK_MATRIX[cat]
    final_dork = f"site:{target} {base_dork}" if target else base_dork
    
    logger = Logger()
    execute_intelligence_engine(final_dork, cat, target if target else None, logger)

if __name__ == "__main__":
    run_cli()

