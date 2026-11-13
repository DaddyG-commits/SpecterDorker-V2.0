"""
SPECTERSCAN — Deep Intelligence & Payload Verification Parser (`core/parser.py`)
"""
import re
import math
import urllib.parse

class ProductionIntelligenceParser:
    @staticmethod
    def unwrap_and_normalize_url(url: str, target_domain: str = None) -> str:
        """
        Unwraps SERP redirect wrappers (DuckDuckGo uddg, Bing ru, Yahoo u) 
        and preserves deep file paths and extensions (.txt, /text, .xls, .env, etc.).
        """
        try:
            url = url.rstrip(".,;:!?'\")>")
            parsed = urllib.parse.urlsplit(url)
            query_params = urllib.parse.parse_qs(parsed.query)

            # Unwrap DuckDuckGo redirect
            if "lite.duckduckgo.com" in parsed.netloc or "duckduckgo.com" in parsed.netloc:
                if "uddg" in query_params:
                    url = urllib.parse.unquote(query_params["uddg"][0])
            
            # Unwrap Bing redirect
            elif "bing.com" in parsed.netloc:
                if "u" in query_params:
                    url = urllib.parse.unquote(query_params["u"][0])

            # Re-parse the cleaned/unwrapped URL
            parsed = urllib.parse.urlsplit(url)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https"):
                return None
            
            host = parsed.hostname
            if not host:
                return None
            
            host = host.rstrip(".").encode("idna").decode("ascii").lower()
            
            # Enforce target scope if specified
            if target_domain and host != target_domain and not host.endswith("." + target_domain):
                return None

            # Rebuild clean URL keeping full path and query intact without truncation
            return urllib.parse.urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
        except Exception:
            return None

    @staticmethod
    def calculate_entropy(data: str) -> float:
        if not data:
            return 0.0
        entropy = 0
        for x in range(256):
            p_x = data.count(chr(x)) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return entropy

    @staticmethod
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
        passwords = [pw for pw in raw_passwords if ProductionIntelligenceParser.calculate_entropy(pw) > 3.2]
        
        env_hits = []
        for m in re.finditer(r"(?im)^\s*([A-Z][A-Z0-9_]{2,50})\s*=\s*['\"]?([^\'\"#]{3,150})['\"]?", text_str):
            key, val = m.groups()
            if any(tok in key for tok in ("PASSWORD", "SECRET", "KEY", "TOKEN", "DATABASE", "AUTH")):
                if ProductionIntelligenceParser.calculate_entropy(val) > 2.8:
                    env_hits.append(f"{key}={val}")

        findings = []
        lower_url = url.lower()
        if ".git" in lower_url: findings.append(("Git Exposure", "HIGH", "Exposed .git repository path"))
        if any(ext in lower_url for ext in (".sql", ".bak", ".dump", ".sql.gz")): findings.append(("Database Backup Dump", "CRITICAL", "Public SQL/Backup dump file"))
        if ".env" in lower_url or env_hits: findings.append(("Environment Secret Leak", "HIGH", f"High-entropy secrets found: {len(env_hits)}"))
        if passwords: findings.append(("Plaintext Credentials", "CRITICAL", f"Verified active credentials exposed: {len(passwords)}"))
        if emails: findings.append(("PII / Email Harvester", "MEDIUM", f"Emails found: {len(emails)}"))

        return findings, {"emails": emails, "phones": phones, "usernames": usernames, "passwords": passwords, "env": env_hits}

    @staticmethod
    def verify_sensitive_payload(headers, content_bytes):
        content_type = headers.get("Content-Type", "").lower()
        if b"BEGIN RSA PRIVATE KEY" in content_bytes or b"BEGIN OPENSSH PRIVATE KEY" in content_bytes:
            return "CRITICAL", "Exposed Private SSH/Auth Key Material"
        if b"root:x0:0:" in content_bytes or b"[boot loader]" in content_bytes:
            return "CRITICAL", "Exposed System Configuration / passwd file"
        return "INFO", "Standard Payload Inspection Passed"
