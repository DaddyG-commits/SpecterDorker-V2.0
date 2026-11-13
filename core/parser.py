"""
SPECTERSCAN — Unified Multi-Format Intelligence & Deep Payload Parser (`core/parser.py`)
"""
import io
import re
import csv
import json
import math
import urllib.parse

# --- OPTIONAL HEAVY PARSERS (Graceful fallback for lightweight iSH setups) ---
try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None

try:
    import openpyxl
except ImportError:
    openpyxl = None

try:
    import xlrd
except ImportError:
    xlrd = None

try:
    from pypdf import PdfReader
except ImportError:
    try:
        from PyPDF2 import PdfReader
    except ImportError:
        PdfReader = None


class ProductionIntelligenceParser:
    @staticmethod
    def unwrap_and_normalize_url(url: str, target_domain: str = None) -> str:
        try:
            url = url.rstrip(".,;:!?'\")>")
            parsed = urllib.parse.urlsplit(url)
            query_params = urllib.parse.parse_qs(parsed.query)

            if "lite.duckduckgo.com" in parsed.netloc or "duckduckgo.com" in parsed.netloc:
                if "uddg" in query_params:
                    url = urllib.parse.unquote(query_params["uddg"][0])
            elif "bing.com" in parsed.netloc:
                if "u" in query_params:
                    url = urllib.parse.unquote(query_params["u"][0])

            parsed = urllib.parse.urlsplit(url)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https") or not parsed.hostname:
                return None

            host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
            if target_domain and host != target_domain and not host.endswith("." + target_domain):
                return None

            return urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
        except Exception:
            return None

    @staticmethod
    def calculate_entropy(data: str) -> float:
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        for x in set(data):
            p_x = data.count(x) / length
            entropy += -p_x * math.log2(p_x)
        return entropy

    @staticmethod
    def sanitize_text(val) -> str:
        if val is None:
            return ""
        val_str = str(val).strip()
        val_str = "".join(ch for ch in val_str if ord(ch) >= 32 or ch in "\n\r\t")
        if any(noise in val_str for noise in ['#,##0', '_(*', '_)', '"-"', '0.00']):
            return ""
        return val_str

    @staticmethod
    def detect_format(url: str, headers: dict, content_bytes: bytes) -> str:
        url_lower = (url or "").lower().split("?")[0]
        ctype = (headers.get("Content-Type") or headers.get("content-type") or "").lower()

        if url_lower.endswith(".csv") or "text/csv" in ctype or "application/csv" in ctype:
            return "csv"
        if url_lower.endswith(".json") or "application/json" in ctype:
            return "json"
        if (url_lower.endswith(".xls") and not url_lower.endswith(".xlsx")) or (
            "application/vnd.ms-excel" in ctype and "openxml" not in ctype
        ):
            return "xls"
        if url_lower.endswith((".xlsx", ".xlsm")) or "spreadsheetml" in ctype:
            return "xlsx"
        if url_lower.endswith(".pdf") or "application/pdf" in ctype:
            return "pdf"
        if url_lower.endswith(".txt") or "text/plain" in ctype:
            return "txt"

        head = content_bytes[:250].lstrip()
        if head.startswith(b"%PDF"):
            return "pdf"
        if head.startswith(b"PK\x03\x04") and url_lower.endswith((".xlsx", ".xlsm")):
            return "xlsx"
        if head.startswith((b"{", b"[")):
            return "json"
        if head.startswith(b"<") or b"<html" in head.lower() or b"<!doctype" in head.lower():
            return "html"
        return "txt"

    @classmethod
    def normalize_payload_to_text(cls, content_bytes: bytes, url: str = "", headers: dict = None) -> str:
        """Converts PDF, XLSX, XLS, CSV, JSON, or HTML bytes into clean, searchable text."""
        headers = headers or {}
        if isinstance(content_bytes, str):
            return content_bytes

        fmt = cls.detect_format(url, headers, content_bytes)

        try:
            if fmt == "pdf" and PdfReader is not None:
                reader = PdfReader(io.BytesIO(content_bytes))
                return "\n".join(cls.sanitize_text(p.extract_text() or "") for p in reader.pages)

            if fmt == "xlsx" and openpyxl is not None:
                wb = openpyxl.load_workbook(io.BytesIO(content_bytes), data_only=True, read_only=True)
                lines = []
                for name in wb.sheetnames:
                    sheet = wb[name]
                    for row in sheet.iter_rows(values_only=True):
                        cleaned = [cls.sanitize_text(c) for c in row if c is not None]
                        if any(cleaned):
                            lines.append(" | ".join(cleaned))
                return "\n".join(lines)

            if fmt == "xls" and xlrd is not None:
                book = xlrd.open_workbook(file_contents=content_bytes)
                lines = []
                for name in book.sheet_names():
                    sheet = book.sheet_by_name(name)
                    for r in range(sheet.nrows):
                        cleaned = [cls.sanitize_text(sheet.cell_value(r, c)) for c in range(sheet.ncols)]
                        if any(cleaned):
                            lines.append(" | ".join(cleaned))
                return "\n".join(lines)

            if fmt == "json":
                parsed_json = json.loads(content_bytes.decode("utf-8", errors="ignore"))
                return json.dumps(parsed_json, indent=2)

            if fmt == "csv":
                text = content_bytes.decode("utf-8", errors="ignore")
                reader = csv.reader(io.StringIO(text))
                return "\n".join(" | ".join(cls.sanitize_text(c) for c in row) for row in reader if any(row))

            raw_text = content_bytes.decode("utf-8", errors="ignore")
            if fmt == "html" and BeautifulSoup is not None:
                soup = BeautifulSoup(raw_text, "html.parser")
                mailto_emails = [
                    a.get("href", "").replace("mailto:", "").strip()
                    for a in soup.select('a[href^="mailto:"]')
                ]
                for tag in soup(["script", "style", "noscript"]):
                    tag.decompose()
                visible = soup.get_text(separator="\n")
                return "\n".join(mailto_emails) + "\n" + visible

            return raw_text
        except Exception:
            return content_bytes.decode("utf-8", errors="ignore")

    @classmethod
    def extract_deep_intelligence(cls, content, url: str, headers: dict = None):
        text_str = cls.normalize_payload_to_text(content, url, headers)

        # 1. Emails (filtering out asset extensions)
        emails = []
        for e in re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', text_str):
            if not e.lower().endswith(('.png', '.jpg', '.jpeg', '.gif', '.css', '.js', '.svg', '.webp')):
                if e not in emails:
                    emails.append(e)

        # 2. Phones & Usernames
        phones = [m for m in re.findall(r'\b\+?\d{10,15}\b', text_str) if len(m) >= 10]
        usernames = re.findall(
            r"""(?i)\b(?:user(?:name)?|login|uid|account)\s*[:=]\s*['"]?([^\s,;'"<>]{2,50})['"]?""",
            text_str
        )

        # 3. High-Entropy Passwords & API Secrets
        raw_passwords = re.findall(
            r"""(?i)\b(?:pass(?:word)?|passwd|pwd|secret|api_key|jwt_secret|db_pass)\s*[:=]\s*['"]?([^\s,;'"<>]{4,100})['"]?""",
            text_str
        )
        passwords = [pw for pw in raw_passwords if cls.calculate_entropy(pw) > 3.1]

        # 4. Cryptographic Private Keys
        private_keys = re.findall(
            r"(-----BEGIN (?:RSA|DSA|EC|OPENSSH|PGP) PRIVATE KEY-----[^-]+-----END (?:RSA|DSA|EC|OPENSSH|PGP) PRIVATE KEY-----)",
            text_str,
            re.DOTALL
        )

        # 5. Financial PANs / Credit Cards & CVVs
        cards = re.findall(
            r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b',
            text_str
        )
        cvvs = re.findall(r'\b(?:cvv|cvc|security\s*code)?\s*[:=]?\s*(\d{3,4})\b', text_str, re.IGNORECASE)

        # 6. Sensitive PII Patterns (SSNs, DOBs)
        ssns = re.findall(r'\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b', text_str)
        dobs = re.findall(r'\b(?:dob|birth(?:day)?)\s*[:=]?\s*(\d{2}[\/\-]\d{2}[\/\-]\d{4})\b', text_str, re.IGNORECASE)

        env_hits = []
        for m in re.finditer(r"(?im)^\s*([A-Z][A-Z0-9_]{2,50})\s*=\s*['\"]?([^\'\"#]{3,150})['\"]?", text_str):
            key, val = m.groups()
            if any(tok in key for tok in ("PASSWORD", "SECRET", "KEY", "TOKEN", "DATABASE", "AUTH")):
                if cls.calculate_entropy(val) > 2.8:
                    env_hits.append(f"{key}={val}")

        findings = []
        lower_url = url.lower()
        if ".git" in lower_url:
            findings.append(("Git Exposure", "HIGH", "Exposed .git repository path"))
        if any(ext in lower_url for ext in (".sql", ".bak", ".dump", ".sql.gz")):
            findings.append(("Database Backup Dump", "CRITICAL", "Public SQL/Backup dump file"))
        if private_keys:
            findings.append(("Exposed Private Key", "CRITICAL", f"Found private cryptographic keys: {len(private_keys)}"))
        if ".env" in lower_url or env_hits:
            findings.append(("Environment Secret Leak", "HIGH", f"High-entropy secrets found: {len(env_hits)}"))
        if passwords:
            findings.append(("Plaintext Credentials", "CRITICAL", f"Verified active credentials exposed: {len(passwords)}"))
        if cards:
            findings.append(("Financial / Card Exposure", "CRITICAL", f"Potential card numbers detected: {len(cards)}"))
        if ssns:
            findings.append(("PII Exposure (SSN)", "CRITICAL", f"Potential Social Security Numbers detected: {len(ssns)}"))
        if emails:
            findings.append(("PII / Email Harvester", "MEDIUM", f"Emails found: {len(emails)}"))

        return findings, {
            "emails": emails,
            "phones": phones,
            "usernames": usernames,
            "passwords": passwords,
            "private_keys": private_keys,
            "cards": cards,
            "cvvs": cvvs,
            "ssns": ssns,
            "dobs": dobs,
            "env": env_hits,
        }

    @staticmethod
    def verify_sensitive_payload(headers: dict, content_bytes: bytes):
        if isinstance(content_bytes, str):
            content_bytes = content_bytes.encode("utf-8", errors="ignore")
        if b"BEGIN RSA PRIVATE KEY" in content_bytes or b"BEGIN OPENSSH PRIVATE KEY" in content_bytes:
            return "CRITICAL", "Exposed Private SSH/Auth Key Material"
        if b"root:x:0:0:" in content_bytes or b"[boot loader]" in content_bytes:
            return "CRITICAL", "Exposed System Configuration / passwd file"
        return "INFO", "Standard Payload Inspection Passed"
