"""
SPECTERSCAN — Red Team Loot Carving & Automated Exfiltration Engine (`core/loot.py`)
"""
import os
import csv
import json

class LootManager:
    LOOT_DIR = "loot"

    @classmethod
    def initialize_loot_folders(cls):
        os.makedirs(cls.LOOT_DIR, exist_ok=True)

    @classmethod
    def salvage_and_export_loot(cls, scan_id, target_domain, intel_collection):
        cls.initialize_loot_folders()
        domain_tag = target_domain.replace(".", "_") if target_domain else "global_discovery"
        base_path = os.path.join(cls.LOOT_DIR, f"loot_{domain_tag}_{scan_id}")

        credentials = intel_collection.get("passwords", [])
        emails = intel_collection.get("emails", [])
        cards = intel_collection.get("cards", [])
        env_secrets = intel_collection.get("env", [])

        # 1. Export Plain Text Credentials (`credentials.txt`)
        if credentials:
            cred_file = f"{base_path}_credentials.txt"
            with open(cred_file, "w", encoding="utf-8") as f:
                for cred in credentials:
                    f.write(f"{cred}\n")

        # 2. Export Financial PANs / Cards (`cards.csv`)
        if cards:
            card_file = f"{base_path}_cards.csv"
            with open(card_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Found_PAN", "Scan_ID", "Target"])
                for card in cards:
                    writer.writerow([card, scan_id, target_domain or "Global"])

        # 3. Export Structured JSON Intelligence (`intelligence.json`)
        json_file = f"{base_path}_intel.json"
        with open(json_file, "w", encoding="utf-8") as f:
            json.dump({
                "scan_id": scan_id,
                "target": target_domain,
                "credentials": credentials,
                "emails": emails,
                "cards": cards,
                "env_secrets": env_secrets
            }, f, indent=4)

        return base_path
