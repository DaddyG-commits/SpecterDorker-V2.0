import re
import datetime

def sanitize_text(val):
    if val is None:
        return ""
    val_str = str(val).strip()
    val_str = "".join(ch for ch in val_str if ord(ch) >= 32 or ch in "\n\r\t")
    if any(noise in val_str for noise in ['#,##0', '_(*', '_)', '"-"', '0.00']):
        return ""
    return val_str

def evaluate_risk(finding_type, context=""):
    c_lower = (finding_type + " " + context).lower()
    if "sql" in c_lower or "bak" in c_lower or "backup" in c_lower or "database" in c_lower:
        return "Critical", "Public database backup or raw dump identified.", "Immediately restrict directory indexing and database file permissions."
    elif "env" in c_lower or "jwt_secret" in c_lower or "db_password" in c_lower or "api_key" in c_lower:
        return "High", "Publicly exposed configuration or environment secrets file.", "Revoke leaked API keys/passwords immediately and secure file permissions."
    elif "index of" in c_lower or "git" in c_lower:
        return "Medium", "Exposed directory listing or version control directory.", "Disable directory browsing and protect /.git directories."
    elif "@" in finding_type or "email" in c_lower:
        return "Informational", "Public contact email address discovered.", "Monitor for potential targeted phishing or spam harvesting."
    else:
        return "Medium", "Potentially sensitive file or credential pattern detected.", "Review content manually to verify exposure status."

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

def parse_content(content_text, source_url=""):
    emails = []
    records = []
    text_str = str(content_text or "")
    
    # Extract emails
    found_emails = extract_all_emails(text_str)
    for em in found_emails:
        if em not in emails:
            emails.append(em)

    # Regex patterns for unmasked credentials and sensitive assets
    card_match = re.search(r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b', text_str)
    user_match = re.search(r'\b(?:user(?:name)?|login|account)\s*[:=]?\s*([^\s,]+)', text_str, re.IGNORECASE)
    pwd_match = re.search(r'\b(?:pass(?:word)?|pwd|secret|api[_-]?key)\s*[:=]?\s*([^\s,]+)', text_str, re.IGNORECASE)

    if card_match or pwd_match or user_match or "index of" in text_str.lower():
        f_type = "Exposed Asset"
        if card_match:
            f_type = "Exposed Payment Card"
        elif pwd_match or "env" in source_url.lower():
            f_type = "Exposed Credentials / .env"
        elif "sql" in source_url.lower() or "bak" in source_url.lower():
            f_type = "Public Database Backup"
        elif "index of" in text_str.lower():
            f_type = "Exposed Directory Listing"

        sev, desc, remediation = evaluate_risk(f_type, text_str)
        raw_evidence = f"User: {user_match.group(1) if user_match else 'N/A'} | Pass/Key: {pwd_match.group(1) if pwd_match else 'N/A'} | Card: {card_match.group(0) if card_match else 'N/A'} | Context: {text_str[:150].strip()}"

        records.append({
            "finding_type": f_type,
            "severity": sev,
            "source_url": source_url,
            "detection_time": datetime.datetime.utcnow().isoformat(),
            "raw_evidence": raw_evidence,
            "remediation": remediation
        })

    return emails, records
