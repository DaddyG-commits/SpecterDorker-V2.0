"""
SPECTERSCAN — Flask C2 Web Interface & API Bridge (`core/server.py`)
"""
import os
import time
import base64
from flask import Flask, render_template, request, jsonify, send_from_directory
from core.exfil import ExfiltrationEngine

app = Flask(__name__, template_folder="..", static_folder="..")

@app.route("/")
def index():
    """Serves the SpecterVision HTML interface directly from root."""
    return send_from_directory(".", "spectervision.html")

@app.route("/api/config", methods=["GET"])
def get_env_config():
    """Automatically serves shell environment tokens to the UI."""
    return jsonify({
        "token": os.getenv("TELEGRAM_BOT_TOKEN", ""),
        "chat_id": os.getenv("TELEGRAM_CHAT_ID", "")
    })

@app.route("/api/exfil-evidence", methods=["POST"])
def exfil_evidence_endpoint():
    """Receives screenshot base64 payloads and metadata from SpecterVision UI and pushes to Telegram."""
    try:
        data = request.json
        target = data.get("url", "N/A")
        risk = data.get("risk", "INFO")
        notes = data.get("notes", "No notes provided")
        image_data = data.get("image") # Base64 data URL
        
        tg_token = os.getenv("TELEGRAM_BOT_TOKEN") or data.get("token")
        tg_chat = os.getenv("TELEGRAM_CHAT_ID") or data.get("chat_id")

        if not tg_token or not tg_chat:
            return jsonify({"status": "error", "message": "Telegram tokens missing"}), 400

        # Save base64 image temporarily to disk for sendDocument/sendPhoto upload
        img_path = None
        if image_data and "," in image_data:
            header, encoded = image_data.split(",", 1)
            os.makedirs("loot", exist_ok=True)
            img_path = os.path.join("loot", f"evidence_{risk}_{int(time.time())}.png")
            with open(img_path, "wb") as fh:
                fh.write(base64.b64decode(encoded))

        # Construct alert message
        alert_msg = (
            f"📸 *SPECTERVISION EVIDENCE EXFIL (API BRIDGE)* 📸\n\n"
            f"🚨 *Risk Level:* `{risk}`\n"
            f"🎯 *Target Scope:* `{target}`\n"
            f"📝 *Operator Notes:* `{notes}`"
        )

        # Dispatch via ExfiltrationEngine (supports sendPhoto / sendDocument)
        success = ExfiltrationEngine.dispatch_telegram(
            bot_token=tg_token,
            chat_id=tg_chat,
            message=alert_msg,
            document_path=img_path
        )

        if success:
            return jsonify({"status": "success", "message": "Evidence exfiltrated via Python backend."})
        else:
            return jsonify({"status": "error", "message": "Telegram dispatch failed."}), 500

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
