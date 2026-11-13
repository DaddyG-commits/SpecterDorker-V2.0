"""
SPECTERSCAN — Out-of-Band Telemetry & Loot Exfiltration Engine (`core/exfil.py`)
"""
import os
import json
import time
import requests

class ExfiltrationEngine:
    @staticmethod
    def dispatch_webhook(webhook_url: str, payload_data: dict) -> bool:
        """Dispatches structured JSON intelligence payloads to a remote Discord/Slack/Custom webhook."""
        if not webhook_url:
            return False
        try:
            headers = {"Content-Type": "application/json"}
            response = requests.post(webhook_url, data=json.dumps(payload_data), headers=headers, timeout=10)
            return response.status_code in (200, 201, 204)
        except Exception:
            return False

    @staticmethod
    def dispatch_telegram(bot_token: str, chat_id: str, message: str, retries: int = 3) -> bool:
        """Pushes real-time high-priority alerts to Telegram with built-in 502/Gateway retry logic."""
        if not bot_token or not chat_id:
            return False
            
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "Markdown"
        }
        
        for attempt in range(retries):
            try:
                response = requests.post(url, json=payload, timeout=10)
                # If successful or client error (don't retry client bad requests)
                if response.status_code == 200:
                    return True
                elif 400 <= response.status_code < 500:
                    return False
            except Exception:
                pass
            
            # Backoff before retrying on 502 Bad Gateway / Network blips
            time.sleep(1.5 * (attempt + 1))
            
        return False

    @classmethod
    def bundle_and_exfiltrate(cls, scan_id: int, target: str, db=None, loot_directory: str = "loot", webhook_url: str = None, tg_token: str = None, tg_chat: str = None):
        """Scans the local loot directory and database for scan artifacts and triggers out-of-band relays."""
        cls.status_summary = {"exfiltrated_files": 0, "status": "FAILED"}
        
        if not os.path.exists(loot_directory):
            os.makedirs(loot_directory, exist_ok=True)

        exported_files = []
        for filename in os.listdir(loot_directory):
            if f"_{scan_id}" in filename or f"scan_{scan_id}" in filename:
                filepath = os.path.join(loot_directory, filename)
                exported_files.append(filepath)

        # --- EXTRACT LIVE FINDINGS FROM DB FOR TELEGRAM PAYLOAD ---
        findings_snippet = []
        if db:
            try:
                raw_findings = db.get_scan_findings(scan_id)
                for f in raw_findings[:8]:  # Limit to top 8 items to stay within Telegram message length limits
                    findings_snippet.append(f"• *{f.get('risk')}* | `{f.get('type')}`\n  `{f.get('url')}`")
            except Exception:
                pass

        findings_text = "\n".join(findings_snippet) if findings_snippet else "_No critical findings recorded or DB unlinked._"

        # Build detailed intelligence report message
        summary_msg = (
            f"🚨 *SPECTERDORKER EXFIL ALERT* 🚨\n\n"
            f"- **Scan ID:** `{scan_id}`\n"
            f"- **Target:** `{target}`\n"
            f"- **Artifacts Carved:** `{len(exported_files)}`\n\n"
            f"*Top Carved Intelligence:*\n{findings_text}"
        )

        if webhook_url:
            cls.dispatch_webhook(webhook_url, {
                "content": summary_msg,
                "scan_id": scan_id,
                "target": target,
                "artifacts": exported_files
            })

        if tg_token and tg_chat:
            cls.dispatch_telegram(tg_token, tg_chat, summary_msg)

        cls.status_summary["exfiltrated_files"] = len(exported_files)
        cls.status_summary["status"] = "SUCCESS"
        return cls.status_summary
