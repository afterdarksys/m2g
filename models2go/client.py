"""models2go API Client"""
import os
from typing import Optional, Dict, Any
import httpx

DEFAULT_API_URL = "http://localhost:8000"
DEFAULT_ADMIN_KEY = "m2g_admin_default_key_change_me"


class Models2GoClient:
    """Client for models2go.com API"""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 30.0
    ):
        self.api_key = api_key or os.getenv("MODELS2GO_API_KEY") or DEFAULT_ADMIN_KEY
        self.base_url = (base_url or os.getenv("MODELS2GO_URL", DEFAULT_API_URL)).rstrip("/")
        self.timeout = timeout
        self._client = httpx.Client(timeout=timeout)

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers

    def _request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        url = f"{self.base_url}{endpoint}"
        response = self._client.request(
            method, url, headers=self._headers(), **kwargs
        )
        response.raise_for_status()
        return response.json()

    def health(self) -> Dict[str, Any]:
        """Check API health status"""
        return self._request("GET", "/health")

    def models(self) -> Dict[str, Any]:
        """List available models"""
        return self._request("GET", "/models")

    def scan_url(self, url: str) -> Dict[str, Any]:
        """Scan URL for phishing"""
        return self._request("POST", "/api/v1/security/phishing/url", json={"url": url})

    def scan_email(self, body: str, subject: str = "") -> Dict[str, Any]:
        """Scan email for phishing"""
        return self._request(
            "POST", "/api/v1/security/phishing/email",
            json={"body": body, "subject": subject}
        )

    def check_dga(self, domain: str) -> Dict[str, Any]:
        """Check domain for DGA characteristics"""
        return self._request("POST", "/api/v1/security/dga", json={"domain": domain})

    def lookup_hash(self, file_hash: str) -> Dict[str, Any]:
        """Lookup file hash in malware database"""
        return self._request("POST", "/api/v1/security/hash", json={"hash": file_hash})

    def lookup_ip(self, ip: str) -> Dict[str, Any]:
        """Lookup IP reputation"""
        return self._request("GET", f"/api/v1/security/ip/{ip}")

    def lookup(self, indicator: str, indicator_type: Optional[str] = None) -> Dict[str, Any]:
        """Unified threat lookup - auto-detects type"""
        payload = {"indicator": indicator}
        if indicator_type:
            payload["indicator_type"] = indicator_type
        return self._request("POST", "/api/v1/security/lookup", json=payload)

    # ===== API key management (admin) =====
    def create_api_key(
        self,
        name: str,
        tier: str = "free",
        user_id: Optional[str] = None,
        expires_days: Optional[int] = None
    ) -> Dict[str, Any]:
        payload = {
            "name": name,
            "tier": tier,
            "user_id": user_id,
            "expires_days": expires_days
        }
        return self._request("POST", "/api/v1/keys", json=payload)

    def list_api_keys(self, user_id: Optional[str] = None) -> Dict[str, Any]:
        params = {"user_id": user_id} if user_id else None
        return self._request("GET", "/api/v1/keys", params=params)

    def get_api_key(self, key_prefix: str) -> Dict[str, Any]:
        return self._request("GET", f"/api/v1/keys/{key_prefix}")

    def revoke_api_key(self, key_prefix: str) -> Dict[str, Any]:
        return self._request("POST", f"/api/v1/keys/{key_prefix}/revoke")

    def delete_api_key(self, key_prefix: str) -> Dict[str, Any]:
        return self._request("DELETE", f"/api/v1/keys/{key_prefix}")

    def api_key_usage(self, key_prefix: str, days: int = 30) -> Dict[str, Any]:
        return self._request("GET", f"/api/v1/keys/{key_prefix}/usage", params={"days": days})

    def rotate_api_key(self, key_prefix: str) -> Dict[str, Any]:
        return self._request("POST", f"/api/v1/keys/{key_prefix}/rotate")

    def update_api_key_permissions(self, key_prefix: str, permissions: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("PATCH", f"/api/v1/keys/{key_prefix}", json={"permissions": permissions})

    def regenerate_admin_key(self) -> Dict[str, Any]:
        return self._request("POST", "/api/v1/keys/admin/regenerate")

    def close(self):
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
