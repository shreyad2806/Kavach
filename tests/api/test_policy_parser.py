import pytest
from fastapi import HTTPException

from api.routes.policies import _parse_policy_set


def test_cedar_policy_introspection_uses_native_parser():
    policies = _parse_policy_set(
        'permit(principal, action == Action::"read", resource);'
    )
    assert len(policies) == 1


def test_invalid_cedar_source_fails_closed():
    with pytest.raises(HTTPException) as exc:
        _parse_policy_set("permit principal read resource")
    assert exc.value.status_code == 503
