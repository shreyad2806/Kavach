"""Fail-closed service-to-service API-key authentication."""
import hmac
import os

from fastapi import Header, HTTPException


async def require_api_key(x_api_key: str = Header(default="")) -> None:
    expected = os.environ.get("API_KEY", "")
    if not expected:
        # A missing secret is a deployment/configuration fault, never an
        # implicit development bypass.
        raise HTTPException(
            status_code=503,
            detail="API authentication is not configured",
        )
    if not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")
