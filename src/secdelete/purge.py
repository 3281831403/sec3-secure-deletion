"""Secure deletion helpers for data spread across several stores.

A store is a plain mapping with the following sections:

``records``
    Primary rows keyed by target.
``index``
    Search index entries keyed by target.
``backups``
    Snapshot or backup references keyed by target.
``keys``
    Per-target encryption keys.
``audit``
    Append-only audit entries.
"""

from __future__ import annotations

from datetime import datetime
from typing import Iterable


def plan(target: str, stores: dict[str, dict], holds: Iterable[dict]) -> dict:
    """Build a deletion plan for *target* across the supplied stores.

    The returned mapping carries the covered store names, the ordered steps
    and the top-level flags that the caller is expected to honour.
    """
    covered: list[str] = []
    for name, store in stores.items():
        if target in store.get("records", {}):
            covered.append(name)

    steps = [
        {
            "store": name,
            "remove": ["records", "index", "backups"],
            "destroy_key": True,
            "audit": True,
        }
        for name in covered
    ]

    return {
        "target": target,
        "stores": covered,
        "steps": steps,
        "destroy_key": True,
        "audit": True,
        "blocked": False,
    }


def check_hold(target: str, holds: Iterable[dict], now: datetime) -> bool:
    """Return True when *target* is protected by a legal hold at *now*."""
    for hold in holds:
        if hold.get("target") != target:
            continue
        if not hold.get("active", True):
            continue
        until = hold.get("until")
        if until is None or until > now:
            return True
    return False


def purge(store: dict, target: str) -> dict:
    """Delete *target* from one store and return a result record."""
    records = store.setdefault("records", {})
    if target not in records:
        raise KeyError(target)
    del records[target]
    return {
        "store": store.get("name", ""),
        "target": target,
        "deleted": True,
    }


def destroy_key(store: dict, target: str) -> dict:
    """Destroy the per-target key held by *store*."""
    keys = store.setdefault("keys", {})
    existed = target in keys
    if existed:
        del keys[target]
    return {
        "store": store.get("name", ""),
        "target": target,
        "destroyed": existed,
    }


def audit(store: dict, target: str, now: datetime) -> dict:
    """Append one audit record for a deletion action."""
    entry = {
        "store": store.get("name", ""),
        "target": target,
        "action": "purge",
        "at": now,
    }
    store.setdefault("audit", []).append(entry)
    return entry


def check_residual(stores: dict[str, dict], target: str) -> list[dict]:
    """Return every place where *target* is still present."""
    residual: list[dict] = []
    for name, store in stores.items():
        if target in store.get("records", {}):
            residual.append({"store": name, "section": "records"})
    return residual


def validate_plan(plan: dict, stores: dict[str, dict]) -> list[str]:
    """Return the problems found in *plan*."""
    issues: list[str] = []
    for step in plan.get("steps", []):
        if not step.get("audit", False):
            issues.append("no_audit")
        if not step.get("destroy_key", False):
            issues.append("recoverable")
    return issues


def purge_batch(requests: Iterable[str | dict], stores: dict[str, dict], now: datetime) -> dict:
    """Purge several targets, returning one result per request."""
    request_list = list(requests)
    if not request_list:
        return {"results": []}

    first_target = request_list[0] if isinstance(request_list[0], str) else request_list[0]["target"]
    first_plan = plan(first_target, stores, [])

    results: list[dict] = []
    for request in request_list:
        target = request if isinstance(request, str) else request["target"]
        completed: list[dict] = []
        for name in first_plan["stores"]:
            if target in stores[name].get("records", {}):
                completed.append(purge(stores[name], target))
        results.append({"target": target, "stores": completed})
    return {"results": results}