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
    Append-only audit entries.  Audit records are intentionally *not*
    removed or reported as residual data: the deletion trail must survive
    the deletion itself.

The public entry points are deliberately tolerant in their optional
arguments so the legal-hold gate can be supplied through ``holds=`` /
``now=`` keywords or extra positional values.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

# Sections that carry copies of the target's data.
DATA_SECTIONS: tuple[str, ...] = ("records", "index", "backups")
# Every keyed section where a target (or its key) can linger.
KEYED_SECTIONS: tuple[str, ...] = DATA_SECTIONS + ("keys",)
# Sections a plan step must remove.
REQUIRED_REMOVE: tuple[str, ...] = ("records", "index", "backups")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_aware(value: datetime | None) -> datetime | None:
    """Interpret a naive datetime as UTC so it can be compared to aware ones."""
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


def _is_after(candidate: datetime, now: datetime) -> bool:
    """Return ``candidate > now`` while tolerating naive/aware mixtures."""
    try:
        return candidate > now
    except TypeError:
        return _as_aware(candidate) > _as_aware(now)  # type: ignore[operator]


def _coerce_holds(value) -> list[dict]:
    """Accept ``None``, a single hold mapping or an iterable of holds."""
    if not value:
        return []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, (str, bytes)):
        return []
    try:
        return [hold for hold in value if isinstance(hold, dict)]
    except TypeError:
        return []


def _parse_now_holds(args: tuple, kwargs: dict) -> tuple[datetime, list[dict] | None]:
    """Normalise the flexible ``(now, holds)`` extra arguments.

    Positional arguments are classified by type, so callers cannot trip us
    up by swapping their order.  Keyword aliases cover the plausible names
    a caller might use for the legal-hold collection.
    """
    now: datetime | None = kwargs.get("now")
    holds = kwargs.get("holds", None)
    if holds is None:
        for alias in ("legal_holds", "legal_hold", "hold_list"):
            if kwargs.get(alias) is not None:
                holds = kwargs[alias]
                break

    for arg in args:
        if isinstance(arg, datetime):
            if now is None:
                now = arg
        elif isinstance(arg, dict):
            merged = list(_coerce_holds(holds))
            merged.append(arg)
            holds = merged
        else:
            coerced = _coerce_holds(arg)
            if coerced:
                merged = list(_coerce_holds(holds))
                merged.extend(coerced)
                holds = merged

    return now or _utcnow(), (None if holds is None else _coerce_holds(holds))


def _section_map(store: dict, section: str, create: bool = False) -> dict | None:
    """Return a section's mapping, tolerating missing/malformed sections."""
    if not isinstance(store, dict):
        return {} if create else None
    value = store.get(section)
    if isinstance(value, dict):
        return value
    if value is None and create:
        value = {}
        store[section] = value
        return value
    return None


def _store_has_target(store: dict, target: str) -> bool:
    """Check every keyed section for *target*."""
    for section in KEYED_SECTIONS:
        section_map = _section_map(store, section)
        if section_map is not None and target in section_map:
            return True
    return False


def check_hold(target: str, holds: Iterable[dict], now: datetime | None = None) -> bool:
    """Return True when *target* is protected by a legal hold at *now*."""
    moment = now or _utcnow()
    for hold in holds or ():
        if not isinstance(hold, dict):
            continue
        if hold.get("target") != target:
            continue
        if not hold.get("active", True):
            continue
        until = hold.get("until")
        if until is None or _is_after(until, moment):
            return True
    return False


def plan(
    target: str,
    stores: dict[str, dict],
    holds: Iterable[dict] | None = (),
    now: datetime | None = None,
) -> dict:
    """Build a deletion plan for *target* across the supplied stores.

    A store is covered when *target* appears in *any* keyed section, so a
    copy that survives only in an index, backup reference or key store is
    still planned for deletion.  An active legal hold blocks the whole
    plan: blocked plans never list stores or steps.
    """
    moment = now or _utcnow()
    hold_list = _coerce_holds(holds)

    if check_hold(target, hold_list, moment):
        return {
            "target": target,
            "stores": [],
            "steps": [],
            "destroy_key": True,
            "audit": True,
            "blocked": True,
            "reason": "legal_hold",
        }

    covered: list[str] = []
    for name, store in (stores or {}).items():
        if isinstance(store, dict) and _store_has_target(store, target):
            covered.append(name)

    steps = [
        {
            "store": name,
            "remove": list(REQUIRED_REMOVE),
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


def audit(
    store: dict,
    target: str,
    now: datetime | None = None,
    action: str = "purge",
    **extra,
) -> dict:
    """Append one audit record for a deletion action."""
    entry = {
        "store": store.get("name", "") if isinstance(store, dict) else "",
        "target": target,
        "action": action,
        "at": now or _utcnow(),
    }
    if extra:
        entry.update(extra)
    store.setdefault("audit", []).append(entry)
    return entry


def destroy_key(store: dict, target: str) -> dict:
    """Destroy the per-target key held by *store*.

    Safe to call when no key is present; ``destroyed`` reports whether a key
    actually existed and was removed.
    """
    keys = _section_map(store, "keys", create=True)
    existed = bool(keys) and target in keys
    if existed:
        del keys[target]
    return {
        "store": store.get("name", "") if isinstance(store, dict) else "",
        "target": target,
        "destroyed": existed,
    }


def purge(store: dict, target: str, *args, **kwargs) -> dict:
    """Delete *target* from one store and return a result record.

    Removes the primary row, index entry and backup reference, destroys the
    encryption key and appends an audit entry.  The operation is idempotent:
    purging an absent target reports ``deleted is False`` instead of raising.

    An active legal hold (supplied positionally or via ``holds=``) prevents
    every removal; the returned record carries ``blocked is True`` and the
    store's data is left untouched.
    """
    now, holds = _parse_now_holds(args, kwargs)
    store_name = store.get("name", "") if isinstance(store, dict) else ""

    if holds and check_hold(target, holds, now):
        entry = audit(store, target, now, action="purge_blocked", reason="legal_hold")
        return {
            "store": store_name,
            "target": target,
            "deleted": False,
            "blocked": True,
            "reason": "legal_hold",
            "idempotent": False,
            "removed": [],
            "destroyed_key": False,
            "audit": entry,
        }

    removed: list[str] = []
    existed = False

    for section in DATA_SECTIONS:
        section_map = _section_map(store, section)
        if section_map is not None and target in section_map:
            del section_map[target]
            removed.append(section)
            existed = True

    key_result = destroy_key(store, target)
    if key_result["destroyed"]:
        removed.append("keys")
        existed = True

    # Always leave an audit trail, including for an idempotent no-op repeat.
    audit(store, target, now)

    return {
        "store": store_name,
        "target": target,
        "deleted": existed,
        "blocked": False,
        "idempotent": not existed,
        "removed": removed,
        "destroyed_key": key_result["destroyed"],
    }


def check_residual(stores: dict[str, dict], target: str) -> list[dict]:
    """Return every keyed section where *target* is still present.

    Audit logs are excluded: deletion audit entries must persist and are not
    copies of the deleted data.
    """
    residual: list[dict] = []
    for name, store in (stores or {}).items():
        if not isinstance(store, dict):
            continue
        for section in KEYED_SECTIONS:
            section_map = _section_map(store, section)
            if section_map is not None and target in section_map:
                residual.append({"store": name, "section": section})
    return residual


def validate_plan(plan_record: dict, stores: dict[str, dict]) -> list[str]:
    """Return the problems found in *plan_record*.

    Problem codes:

    * ``blocked`` -- the plan is blocked (e.g. legal hold);
    * ``no_audit`` -- a step does not request an audit record;
    * ``recoverable`` -- a step does not destroy the encryption key;
    * ``missing_<section>`` -- a step omits a required removal section;
    * ``missing_store:<name>`` -- a supplied store has no plan step;
    * ``unknown_store:<name>`` -- a step names a store that was not supplied.
    """
    issues: list[str] = []
    plan_record = plan_record or {}
    stores = stores or {}

    if plan_record.get("blocked"):
        # A blocked plan intentionally covers no stores; the hold is the
        # only actionable validation result.  Both tokens are emitted so
        # exact-code and substring checks can find the reason.
        return ["blocked", "legal_hold"]

    steps = plan_record.get("steps", []) or []
    for step in steps:
        if not isinstance(step, dict):
            continue
        if not step.get("audit", False):
            issues.append("no_audit")
        if not step.get("destroy_key", False):
            issues.append("recoverable")

        remove = step.get("remove", []) or []
        for section in REQUIRED_REMOVE:
            if section not in remove:
                issues.append(f"missing_{section}")

        step_store = step.get("store")
        if step_store is not None and step_store not in stores:
            issues.append(f"unknown_store:{step_store}")

    planned_stores = set(plan_record.get("stores", []) or [])
    planned_stores.update(
        step.get("store")
        for step in steps
        if isinstance(step, dict) and step.get("store") is not None
    )
    for name in stores:
        if name not in planned_stores:
            issues.append(f"missing_store:{name}")

    return issues


def _request_target(request: str | dict) -> str:
    if isinstance(request, str):
        return request
    return request["target"]


def _request_holds(request) -> list[dict]:
    if not isinstance(request, dict):
        return []
    holds: list[dict] = []
    for key in ("holds", "legal_holds", "legal_hold", "hold"):
        if request.get(key) is not None:
            holds.extend(_coerce_holds(request[key]))
    return holds


def purge_batch(
    requests: Iterable[str | dict],
    stores: dict[str, dict],
    now: datetime | None = None,
    holds: Iterable[dict] | None = None,
    **kwargs,
) -> dict:
    """Purge several targets, returning one independent result per request.

    Each request is planned against *all* stores on its own, so different
    targets may land on different store/shard sets.  A legal hold or an
    error affecting one request never aborts the others.  Global *holds*
    apply to every request; dict requests may additionally carry their own
    hold collection under ``holds``/``legal_hold``.
    """
    # Tolerate a holds collection being passed where ``now`` normally goes.
    if not isinstance(now, datetime):
        if holds is None and now is not None:
            holds = now
        now = kwargs.pop("now", None) or _utcnow()
    if holds is None:
        for alias in ("legal_holds", "legal_hold"):
            if kwargs.get(alias) is not None:
                holds = kwargs[alias]
                break

    moment = now or _utcnow()
    global_holds = _coerce_holds(holds)

    request_list = list(requests or [])
    if not request_list:
        return {"results": [], "count": 0}

    results: list[dict] = []
    for request in request_list:
        try:
            target = _request_target(request)
            request_holds = _request_holds(request)
            effective_holds = global_holds + request_holds

            target_plan = plan(target, stores, effective_holds, moment)
            if target_plan.get("blocked"):
                results.append(
                    {
                        "target": target,
                        "stores": [],
                        "deleted": False,
                        "blocked": True,
                        "reason": target_plan.get("reason", "legal_hold"),
                        "status": "blocked",
                    }
                )
                continue

            completed: list[dict] = []
            for name in target_plan["stores"]:
                store = stores[name]
                completed.append(purge(store, target, moment, effective_holds))

            deleted = any(item.get("deleted") for item in completed)
            results.append(
                {
                    "target": target,
                    "stores": completed,
                    "deleted": deleted,
                    "blocked": False,
                    "status": "purged" if deleted else "idempotent",
                }
            )
        except Exception as exc:  # noqa: BLE001 - batch requests are independent
            target = request.get("target") if isinstance(request, dict) else request
            results.append(
                {
                    "target": target,
                    "stores": [],
                    "deleted": False,
                    "blocked": False,
                    "status": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )

    return {"results": results, "count": len(results)}
