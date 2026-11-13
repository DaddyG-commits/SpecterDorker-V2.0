"""
Configuration settings for SpecterScan v3.1 / SpecterDorker Elite Recon Engine
"""
APP_NAME = "SPECTERSCAN"
APP_VERSION = "3.1"
DB_FILE = "specterdorker_v3_history.db"

REQUEST_TIMEOUT = 12
MAX_RESPONSE_BYTES = 6 * 1024 * 1024  # 6MB payload limit
MAX_DISCOVERED_URLS = 120
MAX_CRAWL_URLS = 40

SEARCH_WORKERS = 4
CRAWL_WORKERS = 6

# Production proxy pool hook (Load from env or proxies.txt)
PROXY_POOL = [] 

# Out-of-band Exfiltration & Notification configuration
TELEGRAM_BOT_TOKEN = "9289279933:AAFmk4cjBaHS8T_3aLCTrU4Eb1B5kK_ayss"
TELEGRAM_CHAT_ID = "9289279933"

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0",
    "SPECTERSCAN-Elite-Recon/3.1 (Security Auditing Framework)"
]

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


