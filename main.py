#!/usr/bin/env python3
"""
SPECTERSCAN v3.1 — Elite Multi-Engine OSINT & Recon Engine (Production Modularized).
Author / Maintainer: DaddyG
"""
import sys
import os

# --- FORCE LOCAL PATH RESOLUTION FOR iSH / ALPINE ---
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

import threading
import argparse
import random
import concurrent.futures

from datetime import datetime, timezone

# --- IMPORT MODULAR CORE COMPONENTS ---
from core.config import (
    APP_NAME, APP_VERSION, DORK_MATRIX, 
    SEARCH_WORKERS, CRAWL_WORKERS, MAX_CRAWL_URLS
)
from core.database import ScanDatabase
from core.harvester import harvest_duckduckgo_lite, harvest_bing, harvest_yahoo, safe_fetch
from core.parser import ProductionIntelligenceParser
from core.exporter import ReportExporter

# --- DEPENDENCY CHECK ---
try:
    import requests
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

# --- URL VALIDATOR (Leveraging Parser Unwrapper & Scope Enforcement) ---
def validate_url(url, target_domain):
    try:
        normalized = ProductionIntelligenceParser.unwrap_and_normalize_url(url, target_domain)
        if not normalized:
            return None
        return normalized
    except Exception:
        return None

# --- MAIN INTELLIGENCE ENGINE ---
def execute_intelligence_engine(final_dork, category, target_domain, logger):
    db = ScanDatabase()
    scan_id = db.create_scan(target_domain or "Global Discovery", category, final_dork)
    discovered_urls = set()
    
    logger.log(c(f"[*] BOOTING SpecterDorker v3.1 Elite Recon Sweep", T.CYAN))
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=SEARCH_WORKERS) as executor:
        f1 = executor.submit(harvest_duckduckgo_lite, final_dork, target_domain, logger)
        f2 = executor.submit(harvest_bing, final_dork, target_domain, logger)
        f3 = executor.submit(harvest_yahoo, final_dork, target_domain, logger)
        for f in concurrent.futures.as_completed([f1, f2, f3]):
            try: discovered_urls.update(f.result())
            except Exception: pass

    logger.log(c(f"[+] Total unique URLs discovered: {len(discovered_urls)}", T.GREEN))

    validated = [validate_url(u, target_domain) for u in discovered_urls]
    crawl_queue = [u for u in validated if u][:MAX_CRAWL_URLS]
    
    logger.log(c(f"[+] Locked {len(crawl_queue)} verified targets for deep intelligence sweep", T.GREEN))

    crawled_count, finding_count = 0, 0
    def crawl_worker(url):
        content, headers, status = safe_fetch(url, target_domain)
        if not content: return
        
        # --- WEAPONIZED FIX: PASS HEADERS & URL FOR FORMAT DETECTION ---
        findings, intel = ProductionIntelligenceParser.extract_deep_intelligence(content, url, headers)
        
        # Verify physical payload magic bytes if headers/content present
        if headers:
            risk, evidence_msg = ProductionIntelligenceParser.verify_sensitive_payload(headers, content)
            if risk == "CRITICAL":
                findings.append(("Verified Payload Magic-Byte", risk, evidence_msg))

        return url, findings, intel

    with concurrent.futures.ThreadPoolExecutor(max_workers=CRAWL_WORKERS) as executor:
        futures = [executor.submit(crawl_worker, url) for url in crawl_queue]
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if not res: continue
            crawled_count += 1
            url, findings, intel = res
            logger.log(c(f"  ⚡ [INSPECTED] {url}", T.MAGENTA))
            
            # --- REAL-TIME RED TEAM TELEMETRY LOGGING ---
            for em in intel.get("emails", [])[:3]:
                logger.log(c(f"        [EMAIL FOUND] {em}", T.GREEN))
            for pw in intel.get("passwords", [])[:2]:
                logger.log(c(f"        [CREDENTIAL] High-Entropy Password -> {pw}", T.RED))
            for env in intel.get("env", [])[:3]:
                logger.log(c(f"        [SECRET/ENV] {env}", T.YELLOW))
            for card in intel.get("cards", [])[:2]:
                logger.log(c(f"        [FINANCIAL CARD] Exposed PAN -> {card}", T.RED))

            for f_type, risk, evidence in findings:
                db.add_finding(scan_id, url, f_type, risk, evidence)
                finding_count += 1
                logger.log(c(f"        [{risk}] {f_type} — {evidence}", T.RED if risk == "CRITICAL" else T.YELLOW))

    db.finish_scan(scan_id, len(discovered_urls), crawled_count, finding_count)
    
    # --- AUTOMATED LOOT CARVING & AUDIT REPORT EXPORT ---
    try:
        exporter = ReportExporter(db)
        json_path = exporter.export_json(scan_id)
        md_path = exporter.export_markdown(scan_id)
        csv_path = exporter.export_csv(scan_id)
        logger.log(c(f"[+] Adversarial Loot Carved & Reports Exported:", T.CYAN))
        logger.log(c(f"     · JSON Report: {json_path}", T.GREEN))
        logger.log(c(f"     · Markdown Loot: {md_path}", T.GREEN))
        logger.log(c(f"     · CSV Dataset: {csv_path}", T.GREEN))
        logger.log(c(f"     · Standalone Loot files saved to local 'loot/' directory.", T.YELLOW))
    except Exception as e:
        logger.log(c(f"[-] Loot export failed: {e}", T.RED))

    logger.log(c(f"[+] Sweep Complete. Scan ID: {scan_id} | Findings Recorded: {finding_count}", T.BOLD, T.GREEN))
    return scan_id

# --- CLI INTERFACE WITH ASCII BANNER ---
def run_cli():
    banner = r"""
        ____     ___    ____   _  __ _____   ____  
       |  _ \   / _ \  |  _ \ | |/ /| ____| |  _ \ 
       | | | | | | | | | |_) || ' / |  _|   | |_) |
       | |_| | | |_| | |  _ < | . \ | |___  |  _ < 
       |____/   \___/  |_| \_\|_|\_\|_____| |_| \_\
    """
    print(c(banner, T.CYAN, T.BOLD))
    print(c(f"  SPECTERDORKER v3.1 // ELITE OSINT RECON & DORKING ENGINE", T.BOLD, T.GREEN))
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


