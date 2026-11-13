"""
SPECTERSCAN — Active Credential, Token & Endpoint Prober (`core/validator.py`)
"""
import requests

class CredentialValidator:
    @staticmethod
    def verify_http_endpoint(url: str) -> dict:
        """Performs a lightweight HEAD/GET check to confirm if an exposed asset or .git endpoint is live."""
        try:
            resp = requests.head(url, timeout=5, allow_redirects=True)
            if resp.status_code >= 400:
                resp = requests.get(url, timeout=5, stream=True)
                # Close stream immediately to conserve bandwidth
                resp.close()
            return {
                "url": url,
                "status_code": resp.status_code,
                "active": resp.status_code in (200, 203, 401, 403),
                "content_length": resp.headers.get("Content-Length", 0)
            }
        except Exception:
            return {"url": url, "status_code": 0, "active": False, "content_length": 0}

    @staticmethod
    def probe_github_token(token: str) -> bool:
        """Non-destructive validation check for harvested GitHub personal access tokens."""
        if not token or len(token) < 20:
            return False
        try:
            headers = {"Authorization": f"token {token}", "User-Agent": "SpecterScan-Prober"}
            resp = requests.get("https://api.github.com/user", headers=headers, timeout=5)
            return resp.status_code == 200
        except Exception:
            return False

    @classmethod
    def batch_validate_findings(cls, findings):
        """Iterates through discovered findings and flags active, high-priority exposures."""
        validated_results = []
        for finding in findings:
            url = finding.get("url")
            if url:
                status = cls.verify_http_endpoint(url)
                finding["validation"] = status
                validated_results.append(finding)
        return validated_results
