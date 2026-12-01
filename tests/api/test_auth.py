import os
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from api.middleware.auth import require_api_key


@pytest.mark.asyncio
async def test_missing_api_key_configuration_fails_closed():
    with patch.dict(os.environ, {}, clear=True):
        with pytest.raises(HTTPException) as exc:
            await require_api_key("provided")
    assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_missing_request_key_is_unauthorized():
    with patch.dict(os.environ, {"API_KEY": "a-long-test-secret"}):
        with pytest.raises(HTTPException) as exc:
            await require_api_key("")
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_invalid_request_key_is_unauthorized():
    with patch.dict(os.environ, {"API_KEY": "a-long-test-secret"}):
        with pytest.raises(HTTPException) as exc:
            await require_api_key("a-different-secret")
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_valid_request_key_is_accepted():
    with patch.dict(os.environ, {"API_KEY": "a-long-test-secret"}):
        assert await require_api_key("a-long-test-secret") is None
