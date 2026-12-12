"""Strict offline conversion of one IPv4 Check Point access layer.

build() returns a proposal and never opens a socket or writes a file. See
docs/SUPPORT.md before extending the accepted input.
"""

import hashlib
import ipaddress
import re

from .members import merge_members

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}\Z")
LABEL = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)\Z")
# Management metadata: carried by exports, never translated, never a match condition.
METADATA = set(
    "uid name type domain comments tags meta-info meta-info-last-modify-time color icon read-only available-actions groups customFields custom-fields folder primaryManagement display-name".split()
)
RULE_KEYS = METADATA | set(
    "rule-number enabled source destination service action track install-on time vpn content source-negate destination-negate service-negate content-negate content-direction service-resource action-settings hits".split()
)
OBJECT_KEYS = {
    "host": {"ipv4-address", "interfaces", "nat-settings", "ipv6-address"},
    "network": {
        "subnet4",
        "mask-length4",
        "subnet-mask",
        "broadcast",
        "nat-settings",
        "subnet6",
        "mask-length6",
    },
    "address-range": {
        "ipv4-address-first",
        "ipv4-address-last",
        "ipv6-address-first",
        "ipv6-address-last",
        "nat-settings",
    },
    "dns-domain": {"is-sub-domain"},
    "group": {"members", "nat-settings"},
    "service-group": {"members"},
}
# Every field a full-detail TCP/UDP service export may carry. Each one is either
# translated, checked against its default value, or documented as provenance in
# service_value(). An unlisted field still stops the build.
SERVICE_KEYS = {
    "port",
    "source-port",
    "protocol",  # Check Point protocol handler, e.g. HTTP or ENC-HTTP
    "match-by-protocol-signature",
    "override-default-settings",  # a locally overridden service needs effective detail
    "session-timeout",
    "use-default-session-timeout",
    "match-for-any",
    "sync-connections-on-cluster",
    "use-delayed-sync",  # R81.x full-detail exports
    "delayed-sync-value",  # R81.x full-detail exports
    "enable-tcp-resource",  # R81.x full-detail exports
    "aggressive-aging",
    "keep-connections-open-after-policy-installation",
}
OBJECT_KEYS.update(
    {"service-tcp": SERVICE_KEYS, "service-udp": SERVICE_KEYS | {"accept-replies"}}
)
CONFIG_KEYS = {
    "device_group",
    "from_zones",
    "to_zones",
    "log_profile",
    "profile_group",
    "policy_targets",
    "rule_prefix",
    "object_prefix",
    "accepted_service_protocols",
}


def require(test, msg):
    if not test:
        raise ValueError(msg)


def uid_of(value):
    if isinstance(value, dict):
        value = value.get("uid")
    require(
        isinstance(value, str) and value.strip() == value and 0 < len(value) <= 256,
        "Expected a nonempty object UID",
    )
    return value


def ref_list(values, what):
    require(isinstance(values, list) and values, f"{what}: expected a nonempty array")
    refs = [uid_of(v) for v in values]
    require(len(refs) == len(set(refs)), f"{what}: duplicate UID")
    return refs


def single_name(value, what):
    require(
        isinstance(value, str) and bool(NAME.fullmatch(value)),
        f"{what}: supply a nonempty target name (letters, digits, dot, underscore or hyphen; 63 characters max)",
    )
    return value


def target_zones(items, label):
    require(
        isinstance(items, list) and items,
        f"{label}: explicit target zones are required",
    )
    vals = [single_name(x, label) for x in items]
    require(
        len(vals) == len(set(vals)) and all(x.lower() != "any" for x in vals),
        f"{label}: duplicate or any zone is not permitted",
    )
    return vals


def generated(prefix, obj):
    # Names stay unchanged when unrelated rules are inserted or reordered.
    label = (
        re.sub(
            r"[^A-Za-z0-9_-]+", "-", str(obj.get("name") or obj.get("type") or "entry")
        ).strip("-_")
        or "entry"
    )
    digest = hashlib.sha256(uid_of(obj).encode()).hexdigest()[:12]
    # PAN has a 63-character limit for a number of policy/object name classes.
    return f"{prefix}-{label[:63-len(prefix)-len(digest)-2]}-{digest}"


def checked_keys(obj, allowed, label):
    extra = set(obj) - allowed
    require(not extra, f"{label}: unsupported field(s): {', '.join(sorted(extra))}")


def strict_port(value):
    require(
        isinstance(value, (str, int)) and not isinstance(value, bool),
        "Missing service port",
    )
    text = str(value)
    require(
        re.fullmatch(r"[0-9]+(?:-[0-9]+)?", text),
        "Use one TCP/UDP port or a closed inclusive range; expressions need a reviewed mapping",
    )
    ports = list(map(int, text.split("-")))
    require(1 <= ports[0] <= ports[-1] <= 65535, "TCP/UDP port or range out of bounds")
    return "-".join(map(str, ports))


def identical_refs(a, b, key):
    """Compare one field of two exports of the same object.

    Group membership is a set: two exports may list the same members in a
    different order, or as UID strings in one and full objects in the other.
    Every other field must match exactly.
    """
    if key == "members" and isinstance(a, list) and isinstance(b, list):
        try:
            merge_members(a, b)
        except ValueError:
            return False
        return True
    return type(a) is type(b) and a == b


def accepted_protocols(value):
    """Validate the optional list of reviewed Check Point protocol handlers."""
    if value is None:
        return frozenset()
    require(
        isinstance(value, list)
        and all(
            isinstance(v, str) and v.strip() == v and 0 < len(v) <= 64 for v in value
        )
        and len(value) == len(set(value)),
        'accepted_service_protocols: supply a list of distinct protocol handler names, e.g. ["ENC-HTTP"]',
    )
    return frozenset(value)


def build(layer, catalog, config):
    """Compile supported objects and rules into an ordered, portable plan."""
    require(
        isinstance(layer, dict)
        and isinstance(catalog, list)
        and isinstance(config, dict),
        "Expected layer object, catalog array, config object",
    )
    layer_uid = uid_of(layer)
    checked_keys(config, CONFIG_KEYS, "config")
    dg = single_name(config.get("device_group"), "device_group")
    zones = {
        k: target_zones(config.get(k + "_zones"), k + "_zones") for k in ("from", "to")
    }
    log_profile = single_name(config.get("log_profile"), "log_profile")
    profile = config.get("profile_group")
    if profile is not None:
        single_name(profile, "profile_group")
    prefix = {}
    for k in ("rule", "object"):
        prefix[k] = single_name(config.get(k + "_prefix", "MIG"), k + "_prefix")
        require(len(prefix[k]) <= 24, f"{k}_prefix must be at most 24 characters")
    permitted = (
        ref_list(config["policy_targets"], "policy_targets")
        if "policy_targets" in config
        else []
    )
    protocols = accepted_protocols(config.get("accepted_service_protocols"))
    embedded = layer.get("objects-dictionary", [])
    require(isinstance(embedded, list), "objects-dictionary must be a list")
    index = {}
    for o in embedded + catalog:
        require(
            isinstance(o, dict)
            and all(
                isinstance(o.get(k), str) and o[k].strip() for k in ("name", "type")
            ),
            "Catalog entry missing object name/type",
        )
        u = uid_of(o)
        current = index.setdefault(u, {})
        for key, value in o.items():
            if key in current and (key not in METADATA or key in ("name", "type")):
                require(
                    identical_refs(current[key], value, key),
                    f"Conflicting definitions for {u} ({key})",
                )
        fields = dict(o)
        if "members" in fields and "members" in current:
            fields["members"] = merge_members(current["members"], fields["members"])
        current.update(fields)

    def lookup(ref):
        u = uid_of(ref)
        require(
            u in index,
            f"Unresolved UID {u}; export the complete catalog for this layer",
        )
        obj = index[u]
        # Rich inline references are still resolved by UID; do not silently
        # discard a conflicting definition embedded on a rule or group member.
        if isinstance(ref, dict):
            for key, val in ref.items():
                if key not in METADATA or key in ("name", "type"):
                    require(
                        key in obj and identical_refs(obj[key], val, key),
                        f"Inline reference conflicts with catalog: {u} ({key})",
                    )
            # A rich nested member from a rule may not appear in the group
            # dictionary. Check its own fields against the referenced UID too.
            for child in ref.get("members", []):
                if isinstance(child, dict):
                    lookup(child)
        return obj

    def refs(values, label):
        ids = ref_list(values, label)
        for v in values:
            lookup(v)
        return ids

    def is_any(o):
        return (
            o.get("type", "").lower() == "cpmianyobject"
            and o.get("name", "").lower() == "any"
        )

    def zero_or_any(r, k):
        if k in r:
            arr = refs(r[k], k)
            require(
                len(arr) == 1 and is_any(lookup(arr[0])),
                f"{k}: only the unrestricted Any object is supported",
            )

    def checked_track(track):
        if track is None:
            return
        if not isinstance(track, dict) or "uid" in track:
            track = {"type": track}
        checked_keys(
            track,
            {
                "type",
                "per-session",
                "per-connection",
                "accounting",
                "enable-firewall-session",
                "alert",
            },
            "track",
        )
        kind = lookup(track.get("type"))
        require(
            kind.get("type", "").lower() == "track"
            and kind.get("name", "").lower() in {"log", "none"},
            "Only Log/None tracking is supported; target policy logs at session end",
        )
        for k in ("per-session", "accounting", "enable-firewall-session"):
            require(track.get(k, False) is False, f"track.{k} needs a reviewed mapping")
        require(
            track.get("alert", "none") == "none",
            "Source tracking alert needs a reviewed mapping",
        )
        flag = track.get("per-connection", True)
        require(
            type(flag) is bool and (flag or kind["name"].lower() == "none"),
            "Log with per-connection disabled needs a reviewed logging decision",
        )

    def no_auto_nat(nat):
        return isinstance(nat, dict) and (
            not nat or (set(nat) == {"auto-rule"} and nat["auto-rule"] is False)
        )

    emitted = {}
    object_names = {}
    busy = set()

    def address_value(o, typ):
        require(
            not any(
                o.get(k)
                for k in [
                    "ipv6-address",
                    "ipv6-address-first",
                    "ipv6-address-last",
                    "subnet6",
                    "mask-length6",
                ]
            ),
            "IPv6 or dual-stack object requires a reviewed adapter",
        )
        nat = o.get("nat-settings", {})
        require(
            no_auto_nat(nat),
            "Automatic NAT on a referenced object must be reconciled separately",
        )
        if typ == "host":
            require(
                o.get("interfaces", []) == [],
                "Host with explicit interfaces requires review",
            )
            require(
                isinstance(o.get("ipv4-address"), str),
                "Missing or non-string IPv4 host address",
            )
            return "ip-netmask", str(ipaddress.IPv4Address(o["ipv4-address"])) + "/32"
        if typ == "network":
            require(
                o.get("broadcast", "allow") == "allow",
                "Non-default source broadcast treatment needs review",
            )
            bits = o.get("mask-length4")
            require(
                isinstance(bits, int)
                and not isinstance(bits, bool)
                and 0 <= bits <= 32,
                "Invalid or absent mask-length4",
            )
            net = ipaddress.IPv4Network(f"{o.get('subnet4','')}/{bits}", strict=True)
            require(
                "subnet-mask" not in o or str(net.netmask) == o["subnet-mask"],
                "Conflicting IPv4 subnet masks",
            )
            return "ip-netmask", str(net)
        if typ == "address-range":
            require(
                all(
                    isinstance(o.get(k), str)
                    for k in ("ipv4-address-first", "ipv4-address-last")
                ),
                "Both range endpoints must be IPv4 strings",
            )
            lo = ipaddress.IPv4Address(o.get("ipv4-address-first", ""))
            hi = ipaddress.IPv4Address(o.get("ipv4-address-last", ""))
            require(lo <= hi, "Reversed IPv4 address range")
            return "ip-range", f"{lo}-{hi}"
        require(
            o.get("is-sub-domain") is False,
            "Wildcard or unspecified DNS matching needs a reviewed mapping",
        )
        name = o.get("name", "")
        require(isinstance(name, str), "DNS domain missing")
        name = name.removeprefix(".").removesuffix(".").lower()
        require(
            "." in name
            and len(name) <= 253
            and all(LABEL.fullmatch(s) for s in name.split(".")),
            "Invalid exact FQDN",
        )
        return "fqdn", name

    def service_value(o, typ):
        require(
            o.get("source-port", "") in ("", None),
            "Source-port restriction requires a reviewed mapping",
        )
        port = strict_port(o.get("port"))
        for k in (
            "match-by-protocol-signature",
            "keep-connections-open-after-policy-installation",
            "enable-tcp-resource",
            "use-delayed-sync",
        ):
            require(
                o.get(k, False) is False,
                f"{k}: custom source service behaviour needs review",
            )
        # A true flag identifies an override; it does not say which properties
        # were overridden. Never fill these fields from defaults on a short record.
        overridden = o.get("override-default-settings", False)
        require(type(overridden) is bool, "override-default-settings must be true or false")
        if overridden:
            required = {
                "match-by-protocol-signature", "keep-connections-open-after-policy-installation",
                "use-default-session-timeout", "match-for-any", "sync-connections-on-cluster",
                "aggressive-aging",
            }
            if typ == "service-udp":
                required.add("accept-replies")
            missing = sorted(required - set(o))
            require(not missing, "overridden service: collect the effective full-detail definition; "
                    + "missing " + ", ".join(missing))
            require(isinstance(o["aggressive-aging"], dict) and o["aggressive-aging"],
                    "overridden service: missing effective aggressive-aging settings")
        # Only meaningful when use-delayed-sync is true, which stops above.
        delayed = o.get("delayed-sync-value")
        require(
            delayed is None or (type(delayed) is int and delayed >= 0),
            "delayed-sync-value must be a non-negative integer",
        )
        handler = o.get("protocol")
        if handler not in (None, ""):
            require(isinstance(handler, str), "protocol must be a string")
            require(
                handler in protocols,
                f"service {o.get('name')!r} uses the Check Point protocol handler "
                f"{handler!r}; the target matches {typ.removeprefix('service-').upper()} "
                f"{port} only, without that handler. After review, add {handler!r} to "
                "accepted_service_protocols in the config (see docs/SUPPORT.md)",
            )
        for k in (
            "use-default-session-timeout",
            "match-for-any",
            "sync-connections-on-cluster",
            "accept-replies",
        ):
            require(
                o.get(k, True) is True,
                f"{k}: non-default source service behaviour needs review",
            )
        aging = o.get("aggressive-aging", {})
        require(isinstance(aging, dict), "Invalid aggressive-aging settings")
        checked_keys(
            aging,
            {"enable", "timeout", "use-default-timeout", "default-timeout"},
            "aggressive-aging",
        )
        require(
            not aging
            or (
                aging.get("use-default-timeout") is True and aging.get("enable") is True
            ),
            "Non-default aggressive aging requires review",
        )
        return typ.removeprefix("service-"), port

    def materialize(u, family):
        o = lookup(u)
        if is_any(o):
            return "any"
        typ = o["type"]
        if family == "address":
            allowed = {"host", "network", "address-range", "dns-domain", "group"}
        else:
            allowed = {"service-tcp", "service-udp", "service-group"}
        require(
            typ in allowed, f"{family} reference {u}: {typ} is unsupported; no fallback"
        )
        if u in emitted:
            return emitted[u]["name"]
        require(u not in busy, f"Cyclic group reference: {u}")
        busy.add(u)
        checked_keys(o, METADATA | OBJECT_KEYS[typ], typ)
        name = generated(prefix["object"], o)
        require(
            name not in object_names or object_names[name] == u,
            f"Generated object name collision: {name}",
        )
        object_names[name] = u
        if typ in {"group", "service-group"}:
            require(
                no_auto_nat(o.get("nat-settings", {})), "NAT on a group requires review"
            )
            values = [
                materialize(m, family) for m in sorted(refs(o.get("members"), "group members"))
            ]
            require("any" not in values, "Any in a group is not supported")
            kind, value = (
                "address-group" if family == "address" else "service-group"
            ), values
        elif family == "address":
            kind, value = address_value(o, typ)
        else:
            kind, value = service_value(o, typ)
        busy.remove(u)
        emitted[u] = {"uid": u, "name": name, "kind": kind, "value": value}
        return name

    def flatten(nodes):
        require(
            isinstance(nodes, list), "Layer/section rulebase must be an ordered array"
        )
        for node in nodes:
            require(isinstance(node, dict), "Malformed access layer entry")
            if node.get("type") == "access-section":
                checked_keys(node, METADATA | {"from", "to", "rulebase"}, "section")
                yield from flatten(node.get("rulebase"))
            else:
                require(
                    node.get("type") == "access-rule",
                    "Only access-rule and access-section nodes are supported; do not flatten inline layers",
                )
                yield node

    output = []
    uids, rule_names = set(), set()
    nums = []
    rows = list(flatten(layer.get("rulebase")))
    require(rows, "Empty source layer")
    checked_keys(
        layer,
        METADATA | {"from", "to", "total", "rulebase", "objects-dictionary"},
        "access layer",
    )
    require(
        layer.get("type", "access-layer") == "access-layer",
        "Expected access-layer export",
    )
    if any(k in layer for k in ("from", "to", "total")):
        require(
            all(type(layer.get(k)) is int for k in ("from", "to", "total"))
            and layer["from"] == 1
            and layer["to"] == layer["total"] == len(rows),
            "Incomplete/paginated rulebase; supply the complete layer",
        )
    for pos, r in enumerate(rows, 1):
        u = uid_of(r)
        try:
            checked_keys(r, RULE_KEYS, "access rule")
            require(u not in uids, "Duplicate rule UID")
            uids.add(u)
            if "rule-number" in r:
                require(
                    type(r["rule-number"]) is int and r["rule-number"] == pos,
                    "Non-contiguous rule-number or out-of-order layer",
                )
                nums.append(pos)
            require(
                type(r.get("enabled")) is bool,
                "enabled must explicitly be true or false",
            )
            needed = {
                "vpn",
                "time",
                "content",
                "install-on",
                "track",
                "source-negate",
                "destination-negate",
                "service-negate",
                "content-negate",
            }
            missing = sorted(needed - set(r))
            require(
                not missing,
                f"Missing rule fields: {', '.join(missing)}; use full management JSON",
            )
            require(r["track"] is not None, "Missing track definition")
            for k in (
                "source-negate",
                "destination-negate",
                "service-negate",
                "content-negate",
            ):
                require(r.get(k, False) is False, f"{k} requires manual mapping")
            require(
                r.get("content-direction", "any") == "any"
                and r.get("service-resource", "") in ("", None),
                "Content direction or a service resource requires review",
            )
            settings = r.get("action-settings", {})
            require(
                isinstance(settings, dict)
                and (
                    not settings
                    or (
                        set(settings) == {"enable-identity-captive-portal"}
                        and settings["enable-identity-captive-portal"] is False
                    )
                ),
                "Unsupported action settings",
            )
            for k in ("vpn", "time", "content"):
                zero_or_any(r, k)
            if "install-on" in r:
                ids = refs(r["install-on"], "install-on")
                # A device-group rule is inherited uniformly. Never widen a rule
                # assigned only to a subset of the stated deployment targets.
                if not (
                    len(ids) == 1
                    and lookup(ids[0])["type"].lower() == "global"
                    and lookup(ids[0]).get("name", "").lower() == "policy targets"
                ):
                    require(
                        bool(permitted) and set(ids) == set(permitted),
                        "install-on is not the approved uniform target set",
                    )
                    require(
                        all(
                            lookup(i)["type"].lower()
                            in {"simple-gateway", "simple-cluster"}
                            for i in ids
                        ),
                        "Explicit install-on supports simple-gateway and simple-cluster UIDs only; qualify other target types",
                    )
            checked_track(r.get("track"))
            action = lookup(r.get("action"))
            require(
                action["type"].lower() == "rulebaseaction"
                and action.get("name", "").lower() in {"accept", "drop"},
                "Only Accept and Drop actions are supported (Reject/inline layers require review)",
            )
            m = {
                "uid": u,
                "name": generated(prefix["rule"], r),
                "application": ["any"],
                "action": {"accept": "allow", "drop": "drop"}[action["name"].lower()],
                "disabled": not r["enabled"],
                "log_end": True,
                "log_profile": log_profile,
                **zones,
            }
            require(m["name"] not in rule_names, "Generated rule name collision")
            rule_names.add(m["name"])
            for k in ("source", "destination", "service"):
                id_values = refs(r.get(k), k)
                vals = [
                    materialize(i, "service" if k == "service" else "address")
                    for i in id_values
                ]
                require(
                    len(vals) == 1 or "any" not in vals,
                    f"{k}: Any cannot be mixed with named objects",
                )
                m[k] = vals
            if profile and m["action"] == "allow":
                m["profile_group"] = profile
            output.append(m)
        except ValueError as exc:
            raise ValueError(f"Rule {pos} ({u}): {exc}") from exc
    require(
        not nums or len(nums) == len(rows),
        "Mixed numbered and unnumbered rules; verify source completeness",
    )
    return {
        "source_layer_uid": layer_uid,
        "device_group": dg,
        "objects": list(emitted.values()),
        "rules": output,
    }
