"""Read-only Cedar policy introspection backed by Cedar's typed parser.

The authorization engine remains authoritative. This endpoint exposes the
same parsed policy structures without attempting to interpret Cedar syntax
with regular expressions or mutating the active policy set.
"""
from dataclasses import fields, is_dataclass
from enum import Enum
from functools import lru_cache
from typing import Any

from cedarpy import PolicySet
from fastapi import APIRouter, Depends, HTTPException

from api.middleware.auth import require_api_key
from shield.capabilities.registry import ACTION_CAPABILITY_MAP
from shield.policy.cedar.engine import _POLICIES_PATH

router = APIRouter(dependencies=[Depends(require_api_key)])


def _to_jsonable(value: Any) -> Any:
    """Convert Cedar PST dataclasses/enums to JSON-safe primitive values."""
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return {
            field.name: _to_jsonable(getattr(value, field.name))
            for field in fields(value)
        }
    if isinstance(value, dict):
        return {str(key): _to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_jsonable(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


@lru_cache(maxsize=1)
def _parse_policy_set(cedar_text: str) -> PolicySet:
    """Parse policy source with Cedar itself; never scrape policy syntax."""
    try:
        return PolicySet.from_str(cedar_text)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=503,
            detail="The configured Cedar policy set could not be parsed",
        ) from exc


@router.get("/")
async def list_policies():
    if not _POLICIES_PATH.exists():
        raise HTTPException(status_code=503, detail="Cedar policy file is unavailable")

    cedar_text = _POLICIES_PATH.read_text(encoding="utf-8")
    policy_set = _parse_policy_set(cedar_text)
    parsed = policy_set.to_pst()

    # PST entries come from Cedar's parser, including their complete scope and
    # clauses. This preserves conditions/annotations rather than approximating
    # them with a narrow text pattern.
    policies = []
    for policy_id, policy in parsed.static_policies.items():
        item = _to_jsonable(policy)
        item["id"] = str(policy_id)
        policies.append(item)

    templates = []
    for template_id, template in parsed.templates.items():
        item = _to_jsonable(template)
        item["id"] = str(template_id)
        templates.append(item)

    return {
        "engine": "cedar",
        "mutable": False,
        "count": len(policy_set),
        "policies": policies,
        "templates": templates,
        "cedar_policies": cedar_text,
        "action_capability_map": {
            action.value: capability.value
            for action, capability in ACTION_CAPABILITY_MAP.items()
        },
        "note": "Read-only. Cedar policies cannot be modified via HTTP.",
    }
