"""
SPECTERSCAN — Telemetry & Audit Report Exporter (`core/exporter.py`)
"""
import os
import csv
import json
from datetime import datetime, timezone

class ReportExporter:
    def __init__(self, db, output_dir="reports"):
        self.db = db
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def _build_filename(self, scan_id: int, target: str, ext: str) -> str:
        safe_target = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in (target or "global"))
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        return os.path.join(self.output_dir, f"scan_{scan_id}_{safe_target}_{ts}.{ext}")

    def export_json(self, scan_id: int) -> str:
        meta = self.db.get_scan_metadata(scan_id)
        if not meta:
            raise ValueError(f"Scan ID {scan_id} not found in database.")
        
        findings = self.db.get_scan_findings(scan_id)
        payload = {
            "scan_metadata": meta,
            "summary": {
                "total_findings": len(findings),
                "critical": sum(1 for f in findings if f["risk"] == "CRITICAL"),
                "high": sum(1 for f in findings if f["risk"] == "HIGH"),
                "medium": sum(1 for f in findings if f["risk"] == "MEDIUM"),
            },
            "findings": findings
        }

        filepath = self._build_filename(scan_id, meta.get("target"), "json")
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=4, ensure_ascii=False)
        return filepath

    def export_csv(self, scan_id: int) -> str:
        meta = self.db.get_scan_metadata(scan_id)
        if not meta:
            raise ValueError(f"Scan ID {scan_id} not found in database.")
        
        findings = self.db.get_scan_findings(scan_id)
        filepath = self._build_filename(scan_id, meta.get("target"), "csv")
        
        fieldnames = ["id", "url", "type", "risk", "evidence", "detected_at"]
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(findings)
        return filepath

    def export_markdown(self, scan_id: int) -> str:
        meta = self.db.get_scan_metadata(scan_id)
        if not meta:
            raise ValueError(f"Scan ID {scan_id} not found in database.")
        
        findings = self.db.get_scan_findings(scan_id)
        filepath = self._build_filename(scan_id, meta.get("target"), "md")

        lines = [
            f"# SpecterScan Security Assessment Report — Scan #{scan_id}",
            "",
            f"- **Target Scope:** `{meta.get('target')}`",
            f"- **Vector Category:** {meta.get('category')}",
            f"- **Dork Query:** `{meta.get('dork')}`",
            f"- **Started (UTC):** {meta.get('started_at')}",
            f"- **Completed (UTC):** {meta.get('completed_at')}",
            f"- **URLs Discovered / Crawled:** {meta.get('discovered')} / {meta.get('crawled')}",
            f"- **Total Findings:** {len(findings)}",
            "",
            "## Recorded Findings",
            ""
        ]

        if not findings:
            lines.append("_No actionable exposures recorded during this sweep._")
        else:
            lines.append("| Risk | Type | Full Endpoint URL | Evidence |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for item in findings:
                safe_url = item["url"].replace("|", "%7C")
                safe_ev = item["evidence"].replace("|", "\\|")
                lines.append(f"| **{item['risk']}** | {item['type']} | `{safe_url}` | {safe_ev} |")

        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return filepath
