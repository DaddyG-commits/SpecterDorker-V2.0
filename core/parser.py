import re
import math

class ProductionIntelligenceParser:
    @staticmethod
    def calculate_entropy(data: str) -> float:
        """Calculates Shannon entropy to filter out placeholder strings (e.g. 'your_password_here')."""
        if not data:
            return 0.0
        entropy = 0
        for x in range(256):
            p_x = data.count(chr(x)) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return entropy

    @classmethod
    def extract_deep_intelligence(cls, text, url):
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

        # Apply Entropy threshold (> 3.2) to eliminate boilerplate template passwords
        raw_passwords = re.findall(
            r"""(?i)\b(?:password|passwd|pwd|secret|api_key|jwt_secret)\s*[:=]\s*['"]?([^\s,;'"<>]{3,100})['"]?""",
            text_str
        )
        passwords = [pw for pw in raw_passwords if cls.calculate_entropy(pw) > 3.2]
        
        env_hits = []
        for m in re.finditer(r"(?im)^\s*([A-Z][A-Z0-9_]{2,50})\s*=\s*['\"]?([^\'\"#]{3,150})['\"]?", text_str):
            key, val = m.groups()
            if any(tok in key for tok in ("PASSWORD", "SECRET", "KEY", "TOKEN", "DATABASE", "AUTH")):
                if cls.calculate_entropy(val) > 2.8:
                    env_hits.append(f"{key}={val}")

        findings = []
        lower_url = url.lower()
        if ".git" in lower_url: findings.append(("Git Exposure", "HIGH", "Exposed .git repository path"))
        if any(ext in lower_url for ext in (".sql", ".bak", ".dump")): findings.append(("Database Backup Dump", "CRITICAL", "Public SQL/Backup dump file"))
        if ".env" in lower_url or env_hits: findings.append(("Environment Secret Leak", "HIGH", f"High-entropy secrets found: {len(env_hits)}"))
        if passwords: findings.append(("Plaintext Credentials", "CRITICAL", f"Verified active credentials exposed: {len(passwords)}"))
        if emails: findings.append(("PII / Email Harvester", "MEDIUM", f"Emails found: {len(emails)}"))

        return findings, {"emails": emails, "phones": phones, "usernames": usernames, "passwords": passwords, "env": env_hits}
