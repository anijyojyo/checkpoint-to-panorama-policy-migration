"""Reconcile unordered group membership without losing inline object details."""

import json


def _index(items):
    if not isinstance(items, list):
        raise ValueError("group members must be a list")
    index = {}
    for item in items:
        uid = item.get("uid") if isinstance(item, dict) else item
        if not isinstance(uid, str) or not uid.strip() or uid in index:
            raise ValueError("missing or duplicate group member UID")
        index[uid] = item
    return index


def merge_members(left, right):
    """Union details about the SAME member set; never union two different sets."""
    a, b = _index(left), _index(right)
    if a.keys() != b.keys():
        raise ValueError("different group member UID sets")
    result = []
    for uid in sorted(a):
        fields = {}
        for ref in (a[uid], b[uid]):
            if not isinstance(ref, dict):
                continue
            for key, val in ref.items():
                if key not in fields:
                    fields[key] = val
                elif key == "members":
                    fields[key] = merge_members(fields[key], val)
                elif json.dumps(fields[key], sort_keys=True) != json.dumps(val, sort_keys=True):
                    raise ValueError(f"member {uid}: conflicting {key}")
        result.append(fields or uid)
    return result
