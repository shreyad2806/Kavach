"""Read-only Cedar policy introspection using Cedar's native parser.

The API never edits or reloads policy state. The Cedar engine remains the
single authority for authorization; this endpoint exposes the checked source
and parser-derived policy count for operator visibility.
"""
from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException
from cedarpy import PolicySet

from api.middleware.auth import require_api_key
from shield.capabilities.registry import ACTION_CAPABILITY_MAP
from shield.policy.cedar.engine import _POLICIES_PATH

router = APIRouter(dependencies=[Depends(require_api_key)])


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

    return {
        "engine": "cedar",
        "mutable": False,
        "count": len(policy_set),
        # Individual policy fields are intentionally not reconstructed from
        # source text. Cedar's native parser validates the full grammar,
        # including annotations and conditions; raw source remains available.
        "policies": [],
        "cedar_policies": cedar_text,
        "action_capability_map": {
            action.value: capability.value
            for action, capability in ACTION_CAPABILITY_MAP.items()
        },
        "note": "Read-only. Cedar policies cannot be modified via HTTP.",
    }
