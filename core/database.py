"""
SPECTERSCAN — Database Engine (Thread-Safe SQLite Persistence)
"""
import sqlite3
import threading
from datetime import datetime, timezone

DB_FILE = "specterdorker_v3_history.db"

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
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, 
                    target TEXT, 
                    category TEXT, 
                    dork TEXT, 
                    started_at TEXT, 
                    completed_at TEXT, 
                    discovered INTEGER, 
                    crawled INTEGER, 
                    findings INTEGER, 
                    status TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, 
                    scan_id INTEGER, 
                    url TEXT, 
                    type TEXT, 
                    risk TEXT, 
                    evidence TEXT, 
                    detected_at TEXT, 
                    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
                )
            """)

    def create_scan(self, target, category, dork):
        with self.lock, self.connect() as conn:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO scans (target, category, dork, started_at, status) VALUES (?, ?, ?, ?, ?)",
                (target, category, dork, datetime.now(timezone.utc).isoformat(), "RUNNING")
            )
            return cur.lastrowid

    def add_finding(self, scan_id, url, f_type, risk, evidence):
        with self.lock, self.connect() as conn:
            conn.execute(
                "INSERT INTO findings (scan_id, url, type, risk, evidence, detected_at) VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, url, f_type, risk, evidence, datetime.now(timezone.utc).isoformat())
            )

    def finish_scan(self, scan_id, disc, crawl, finds, status="COMPLETED"):
        with self.lock, self.connect() as conn:
            conn.execute(
                "UPDATE scans SET completed_at = ?, discovered = ?, crawled = ?, findings = ?, status = ? WHERE id = ?",
                (datetime.now(timezone.utc).isoformat(), disc, crawl, finds, status, scan_id)
            )
