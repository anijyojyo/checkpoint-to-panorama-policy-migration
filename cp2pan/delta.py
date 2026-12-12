"""UID-based comparison. The return value describes changes; it is not a patch."""


def _index(items):
    result = {}
    for item in items:
        uid = item["uid"]
        if uid in result:
            raise ValueError("duplicate UID in plan: " + str(uid))
        result[uid] = item
    return result


def _field(item, key):
    value = item.get(key)
    if key == "value" and item.get("kind") in {"address-group", "service-group"} and isinstance(value, list):
        return sorted(value)
    return value


def _compare(old, new, ordered):
    a, b = _index(old), _index(new)
    retained = a.keys() & b.keys()
    left, right = [u for u in a if u in retained], [u for u in b if u in retained]
    changed = []
    for u in left:
        keys = sorted(
            k for k in a[u].keys() | b[u].keys() if _field(a[u], k) != _field(b[u], k)
        )
        if keys:
            changed.append(
                {
                    "uid": u,
                    "before_name": a[u]["name"],
                    "after_name": b[u]["name"],
                    "fields": {
                        k: {"before": a[u].get(k), "after": b[u].get(k)} for k in keys
                    },
                }
            )
    result = {
        "added": [
            {"uid": u, "name": b[u]["name"], "position": i}
            for i, u in enumerate(b, 1)
            if u not in a
        ],
        "removed": [
            {"uid": u, "name": a[u]["name"], "position": i}
            for i, u in enumerate(a, 1)
            if u not in b
        ],
        "modified": changed,
    }
    if ordered:
        result["retained_order_changed"] = left != right
        if left != right:
            result.update(retained_before=left, retained_after=right)
    return result


def compare(old, new):
    if old["device_group"] != new["device_group"]:
        raise ValueError("cannot compare plans for different device groups")
    if not old.get("source_layer_uid") or old["source_layer_uid"] != new.get(
        "source_layer_uid"
    ):
        raise ValueError(
            "cannot compare plans without the same explicit source layer UID"
        )
    rr = _compare(old["rules"], new["rules"], True)
    oo = _compare(old["objects"], new["objects"], False)
    return {
        "device_group": old["device_group"],
        "source_layer_uid": old["source_layer_uid"],
        "changed": bool(any(rr.values()) or any(oo.values())),
        "rules": rr,
        "objects": oo,
    }
