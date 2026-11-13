"""
SPECTERSCAN — Multi-Engine Harvester & Path-Preserving Transport Layer (`core/harvester.py`)
"""
import re
import time
import random
import urllib.parse
import requests
from requests.adapters import HTTPAdapter
from core.parser import ProductionIntelligenceParser

REQUEST_TIMEOUT = 12
PROXY_POOL = []  # Populate with ["socks5://127.0.0.1:9050", ...] if proxy routing is desired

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

def get_thread_session():
    session = requests.Session()
    adapter = HTTPAdapter(pool_connections=20, pool_maxsize=50)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session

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
                sleep_time = (2 ** attempt) + random.uniform(0.5, 2.0)
                time.sleep(sleep_time)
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

def extract_and_normalize_links(html_text, exclude_domains, target_domain=None):
    """
    Extracts raw URLs via regex and passes them through ProductionIntelligenceParser 
    to unwrap SERP redirects and preserve full paths/extensions (.txt, /text, .xls, etc.).
    """
    found = set()
    raw_urls = re.findall(r'https?://[^\s<>"\']+', html_text)
    for raw in raw_urls:
        normalized = ProductionIntelligenceParser.unwrap_and_normalize_url(raw, target_domain)
        if normalized:
            parsed = urllib.parse.urlsplit(normalized)
            host = parsed.hostname.lower() if parsed.hostname else ""
            if not any(ex in host for ex in exclude_domains):
                found.add(normalized)
    return found

def generate_format_variations(dork):
    variations = [dork]
    if "filetype:" not in dork.lower() and "ext:" not in dork.lower():
        for ext in ["filetype:env", "filetype:sql", "filetype:txt", "filetype:xls", "filetype:log"]:
            variations.append(f"{dork} {ext}")
    return variations[:4]

def harvest_duckduckgo_lite(dork, target_domain, logger):
    discovered = set()
    session = get_thread_session()
    for q in generate_format_variations(dork):
        try:
            resp = execute_request_with_resilience(
                session, "POST", "https://lite.duckduckgo.com/lite/",
                data={"q": q}, headers=get_random_headers("https://lite.duckduckgo.com/")
            )
            if resp and resp.status_code == 200:
                discovered.update(extract_and_normalize_links(resp.text, ["duckduckgo.com"], target_domain))
        except Exception:
            pass
    session.close()
    logger.log(f"    · DuckDuckGo-Lite harvested {len(discovered)} link(s)")
    return discovered

def harvest_bing(dork, target_domain, logger):
    discovered = set()
    session = get_thread_session()
    for q in generate_format_variations(dork):
        try:
            resp = execute_request_with_resilience(
                session, "GET", "https://www.bing.com/search",
                params={"q": q, "count": 50}, headers=get_random_headers("https://www.bing.com/")
            )
            if resp and resp.status_code == 200:
                discovered.update(extract_and_normalize_links(resp.text, ["bing.com", "microsoft.com", "msn.com"], target_domain))
        except Exception:
            pass
    session.close()
    logger.log(f"    · Bing harvested {len(discovered)} link(s)")
    return discovered

def harvest_yahoo(dork, target_domain, logger):
    discovered = set()
    session = get_thread_session()
    for q in generate_format_variations(dork):
        try:
            resp = execute_request_with_resilience(
                session, "GET", "https://search.yahoo.com/search",
                params={"p": q}, headers=get_random_headers("https://search.yahoo.com/")
            )
            if resp and resp.status_code == 200:
                discovered.update(extract_and_normalize_links(resp.text, ["yahoo.com", "ybns.yahoo"], target_domain))
        except Exception:
            pass
    session.close()
    logger.log(f"    · Yahoo harvested {len(discovered)} link(s)")
    return discovered

def safe_fetch(url, target_domain=None):
    session = get_thread_session()
    try:
        parsed = urllib.parse.urlsplit(url)
        if target_domain and parsed.hostname != target_domain and not parsed.hostname.endswith("." + target_domain):
            session.close()
            return None, None, None
        
        resp = execute_request_with_resilience(
            session, "GET", url,
            headers=get_random_headers(url), stream=True, allow_redirects=True, verify=True
        )
        if not resp or resp.status_code != 200:
            if resp: resp.close()
            session.close()
            return None, None, None
            
        content = bytearray()
        for chunk in resp.iter_content(65536):
            content.extend(chunk)
            if len(content) > (6 * 1024 * 1024):
                break
        
        headers = dict(resp.headers)
        status = resp.status_code
        resp.close()
        session.close()
        return bytes(content), headers, status
    except Exception:
        session.close()
        return None, None, None
