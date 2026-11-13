"""
SPECTERSCAN — Red Team Loot Carving & Structured Telemetry Exporter (`core/exporter.py`)
"""
import os
import csv
import json
import re
from datetime import datetime, timezone

class ReportExporter:
    def __init__(self, db, output_dir="reports", loot_dir="loot"):
        self.db = db
        self.output_dir = output_dir
        self.loot_dir = loot_dir
        os.makedirs(self.output_dir, exist_ok=True)
        os.makedirs(self.loot_dir, exist_ok=True)

    def _build_filename(self, scan_id: int, target: str, ext: str, prefix: str = "scan") -> str:
        safe_target = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in (target or "global"))
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        directory = self.loot_dir if prefix == "loot" else self.output_dir
        return os.path.join(directory, f"{prefix}_{scan_id}_{safe_target}_{ts}.{ext}")

    def _extract_loot_from_findings(self, findings):
        """Parses raw evidence strings to carve structured credentials, PANs, and API keys."""
        credentials = set()
        cards = set()
        api_keys = set()
        env_vars = set()

        for f in findings:
            evidence = str(f.get("evidence", ""))
            
            # Extract high-entropy passwords / secrets from evidence (Fixed quote escaping)
            pw_matches = re.findall(r"(?:password|passwd|secret|pwd)\s*[:=]\s*([^\s,;\'\"<>]{4,100})", evidence, re.IGNORECASE)
            for pw in pw_matches:
                credentials.add(pw)

            # Extract Financial PANs / Credit Cards
            pan_matches = re.findall(r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b', evidence)
            for pan in pan_matches:
                cards.add(pan)

            # Extract API Keys / Tokens
            key_matches = re.findall(r'(?:akia|api[_-]?key|access[_-]?token|bearer)[,:\s]+([a-zA-Z0-9_\-]{16,64})', evidence, re.IGNORECASE)
            for k in key_matches:
                api_keys.add(k)

            # Extract ENV variables
            if "=" in evidence and any(tok in evidence.upper() for tok in ("KEY=", "SECRET=", "PASSWORD=", "TOKEN=")):
                env_vars.add(evidence.strip())

        return {
            "credentials": list(credentials),
            "cards": list(cards),
            "api_keys": list(api_keys),
            "env_vars": list(env_vars)
        }

    def export_json(self, scan_id: int) -> str:
        meta = self.db.get_scan_metadata(scan_id)
        if not meta:
            raise ValueError(f"Scan ID {scan_id} not found in database.")
        
        findings = self.db.get_scan_findings(scan_id)
        extracted_loot = self._extract_loot_from_findings(findings)

        payload = {
            "scan_metadata": meta,
            "summary": {
                "total_findings": len(findings),
                "critical": sum(1 for f in findings if f["risk"] == "CRITICAL"),
                "high": sum(1 for f in findings if f["risk"] == "HIGH"),
                "medium": sum(1 for f in findings if f["risk"] == "MEDIUM"),
                "carved_credentials": len(extracted_loot["credentials"]),
                "carved_cards": len(extracted_loot["cards"]),
                "carved_api_keys": len(extracted_loot["api_keys"])
            },
            "structured_loot": extracted_loot,
            "findings": findings
        }

        filepath = self._build_filename(scan_id, meta.get("target"), "json", prefix="scan")
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=4, ensure_ascii=False)

        # Also dump standalone raw loot file
        loot_json_path = self._build_filename(scan_id, meta.get("target"), "json", prefix="loot")
        with open(loot_json_path, "w", encoding="utf-8") as f:
            json.dump(extracted_loot, f, indent=4, ensure_ascii=False)

        return filepath

    def export_csv(self, scan_id: int) -> str:
        meta = self.db.get_scan_metadata(scan_id)
        if not meta:
            raise ValueError(f"Scan ID {scan_id} not found in database.")
        
        findings = self.db.get_scan_findings(scan_id)
        filepath = self._build_filename(scan_id, meta.get("target"), "csv", prefix="scan")
        
        fieldnames = ["id", "url", "type", "risk", "evidence", "detected_at"]
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(findings)

        # Carve dedicated credential and card CSV files for operator loot
        extracted_loot = self._extract_loot_from_findings(findings)
        if extracted_loot["credentials"]:
            cred_loot_path = self._build_filename(scan_id, meta.get("target"), "txt", prefix="loot")
            with open(cred_loot_path, "w", encoding="utf-8") as cf:
                cf.write("\n".join(extracted_loot["credentials"]) + "\n")

        if extracted_loot["cards"]:
            card_loot_path = self._build_filename(scan_id, meta.get("target"), "csv", prefix="loot")
            with open(card_loot_path, "w", newline="", encoding="utf-8") as cf:
                writer = csv.writer(cf)
                writer.writerow(["Exposed_PAN", "Scan_ID", "Target"])
                for card in extracted_loot["cards"]:
                    writer.writerow([card, scan_id, meta.get("target")])

        return filepath

    def export_markdown(self, scan_id: int) -> str:
        meta = self.db.get_scan_metadata(scan_id)
        if not meta:
            raise ValueError(f"Scan ID {scan_id} not found in database.")
        
        findings = self.db.get_scan_findings(scan_id)
        extracted_loot = self._extract_loot_from_findings(findings)
        filepath = self._build_filename(scan_id, meta.get("target"), "md", prefix="scan")

        lines = [
            f"# SpecterDorker Adversarial Recon & Loot Report — Scan #{scan_id}",
            "",
            f"- **Target Scope:** `{meta.get('target')}`",
            f"- **Vector Category:** {meta.get('category')}",
            f"- **Dork Query:** `{meta.get('dork')}`",
            f"- **Started (UTC):** {meta.get('started_at')}",
            f"- **Completed (UTC):** {meta.get('completed_at')}",
            f"- **URLs Discovered / Crawled:** {meta.get('discovered')} / {meta.get('crawled')}",
            f"- **Total Findings:** {len(findings)}",
            f"- **Carved Credentials:** {len(extracted_loot['credentials'])}",
            f"- **Carved Financial Cards (PANs):** {len(extracted_loot['cards'])}",
            f"- **Carved API Keys:** {len(extracted_loot['api_keys'])}",
            "",
            "## 🔑 Carved Credentials & Secrets Loot",
            ""
        ]

        if extracted_loot["credentials"] or extracted_loot["api_keys"] or extracted_loot["env_vars"]:
            lines.append("```text")
            for cred in extracted_loot["credentials"]:
                lines.append(f"CREDENTIAL: {cred}")
            for key in extracted_loot["api_keys"]:
                lines.append(f"API_KEY: {key}")
            for env in extracted_loot["env_vars"]:
                lines.append(f"ENV: {env}")
            lines.append("```")
        else:
            lines.append("_No high-privilege credentials or API keys carved in this sweep._")

        lines.extend([
            "",
            "## 📋 Recorded Intelligence Findings",
            ""
        ])

        if not findings:
            lines.append("_No actionable exposures recorded during this sweep._")
        else:
            lines.append("| Risk | Type | Full Endpoint URL | Evidence / Extracted Data |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for item in findings:
                safe_url = item["url"].replace("|", "%7C")
                safe_ev = item["evidence"].replace("|", "\\|")
                lines.append(f"| **{item['risk']}** | {item['type']} | `{safe_url}` | {safe_ev} |")

        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return filepath
