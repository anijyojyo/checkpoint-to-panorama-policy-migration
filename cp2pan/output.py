"""Offline rendering and comparison. No API calls and no firmware changes."""

from pathlib import Path
import xml.etree.ElementTree as ET

# Two name spaces: an address-group can collide with an address, likewise services.
FAMILY = {
    "ip-netmask": "address",
    "ip-range": "address",
    "fqdn": "address",
    "address-group": "address-group",
    "tcp": "service",
    "udp": "service",
    "service-group": "service-group",
}
RELATED = {
    "address": ("address", "address-group", "external-list", "region"),
    "address-group": ("address", "address-group", "external-list", "region"),
    "service": ("service", "service-group"),
    "service-group": ("service", "service-group"),
}
RULE_COLLECTION = "pre-rulebase/security/rules"
MATCH_LISTS = ("from", "to", "source", "destination", "application", "service")
MAX_BYTES = 256 * 1024 * 1024


def _getpath(root, path):
    for part in path.split("/"):
        child = root.find(part)
        root = ET.SubElement(root, part) if child is None else child
    return root


def _members(parent, path, values):
    if not isinstance(values, (list, tuple)) or not values:
        raise ValueError(f"{path} needs one or more explicit members")
    parent = _getpath(parent, path)
    for value in values:
        if not isinstance(value, str) or not value:
            raise ValueError(f"{path}: invalid member")
        ET.SubElement(parent, "member").text = value


def _boolean(value):
    if type(value) is not bool:
        raise ValueError("use JSON booleans for disabled and log_end")
    return "yes" if value else "no"


def _fragment(plan):
    root = ET.Element("entry", {"name": plan["device_group"]})
    for obj in plan["objects"]:
        kind = obj["kind"]
        group = FAMILY[kind]
        ent = ET.SubElement(_getpath(root, group), "entry", {"name": obj["name"]})
        if kind == "address-group":
            _members(ent, "static", obj["value"])
        elif kind == "service-group":
            _members(ent, "members", obj["value"])
        elif kind in ("udp", "tcp"):
            _getpath(ent, "protocol/" + kind + "/port").text = obj["value"]
        else:
            ET.SubElement(ent, kind).text = obj["value"]
    rules = _getpath(root, RULE_COLLECTION)
    for rule in plan["rules"]:
        ent = ET.SubElement(rules, "entry", {"name": rule["name"]})
        for key in MATCH_LISTS:
            _members(ent, key, rule[key])
        _members(ent, "source-user", ["any"])
        _members(ent, "category", ["any"])
        ET.SubElement(ent, "action").text = rule["action"]
        ET.SubElement(ent, "disabled").text = _boolean(rule["disabled"])
        ET.SubElement(ent, "log-end").text = _boolean(rule["log_end"])
        if rule.get("log_profile"):
            ET.SubElement(ent, "log-setting").text = rule["log_profile"]
        if rule.get("profile_group"):
            _members(ent, "profile-setting/group", [rule["profile_group"]])
    return root


def render(plan):
    """Return a single device-group <entry> as a review fragment, not a config."""
    root = _fragment(plan)
    ET.indent(root)
    return ET.tostring(root, encoding="unicode") + "\n"


def _read_config(path):
    with Path(path).open("rb") as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("XML export exceeds 256 MiB; inspect privately")
    if b"\x00" in data or b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ValueError(
            "supply a UTF-8 Panorama export without DTD/entity declarations"
        )
    root = ET.fromstring(data)
    if root.tag != "config":
        raise ValueError(
            "expected a full Panorama <config>, not a rule fragment or API response"
        )
    return root


def _entries(parent, path, name):
    return [e for e in parent.findall(path + "/entry") if e.get("name") == name]


def _context(plan, path):
    root = _read_config(path)
    dgs = root.findall("devices/entry/device-group/entry")
    target = [d for d in dgs if d.get("name") == plan["device_group"]]
    if len(target) != 1:
        raise ValueError(
            f"expected exactly one device group named {plan['device_group']!r}; got {len(target)}"
        )
    # Deliberately broad: an offline export may omit hierarchy metadata. A sibling
    # match is a review item; it is not proof of inheritance.
    scopes = [(f"device group {d.get('name')}", d) for d in dgs]
    scopes.extend(("Shared", s) for s in root.findall("shared"))
    return target[0], scopes


def _name_checks(plan, target, scopes, check_existing):
    # Build the name index once. Production snapshots may have many thousands
    # of entries that are unrelated to the proposed block.
    locations = tuple(sorted({s for families in RELATED.values() for s in families}))
    rulesets = (
        RULE_COLLECTION,
        "post-rulebase/security/rules",
        "rulebase/security/rules",
    )
    index = {}
    for scope, node in scopes:
        for location in locations + rulesets:
            for entry in node.iterfind(location + "/entry"):
                index.setdefault((location, entry.get("name")), []).append(
                    (scope, node)
                )
    problems = []
    for obj in plan["objects"]:
        name, expected = obj["name"], FAMILY[obj["kind"]]
        for family in RELATED[expected]:
            for scope, node in index.get((family, name), []):
                if check_existing or node is not target or expected != family:
                    problems.append(
                        f"Object name {name!r} already exists in {scope} ({family}); review ownership and references"
                    )
    for rule in plan["rules"]:
        name = rule["name"]
        for location in rulesets:
            for scope, node in index.get((location, name), []):
                if check_existing or node is not target or location != RULE_COLLECTION:
                    problems.append(
                        f"Rule name {name!r} already exists in {scope}/{location}; review scope and placement"
                    )
    return problems


def preflight(plan, path_to_xml):
    """Initial staging only. Return local/shared/peer name conflicts or errors."""
    try:
        target, scopes = _context(plan, path_to_xml)
        return _name_checks(plan, target, scopes, True)
    except (ValueError, OSError, ET.ParseError) as e:
        return [f"Preflight could not inspect export: {e}"]


def _text(node):
    return (node.text or "").strip()


def _semantic_node(node, top=False):
    # Order of member names in a single field does not change its set of matches.
    # Preserve duplicate nodes, all non-entry attributes and all unrecognised
    # children; ignoring an unknown matcher can certify a materially different rule.
    attrs = tuple(
        sorted(
            (k, v)
            for k, v in node.attrib.items()
            if not (top and k in {"uuid", "name"})
        )
    )
    children = tuple(sorted(_semantic_node(n) for n in node))
    return node.tag, _text(node), attrs, children


def _fields(entry, rule):
    fields = {}
    for child in entry:
        tag = child.tag
        if tag == "description" or (rule and tag in ("tag", "group-tag")):
            continue
        fields.setdefault(tag, []).append(_semantic_node(child))
    for tag in fields:
        fields[tag].sort()
    if rule:
        # Known equivalent explicit defaults. Other unexpected attributes/fields
        # deliberately yield a mismatch until an engineer evaluates the export.
        defaults = {
            "disabled": "no",
            "log-start": "no",
            "negate-source": "no",
            "negate-destination": "no",
            "rule-type": "universal",
        }
        for tag, value in defaults.items():
            default = ET.Element(tag)
            default.text = value
            if fields.get(tag) == [_semantic_node(default)]:
                fields.pop(tag)
        for tag in ("source-user", "category", "source-hip", "destination-hip"):
            default = ET.Element(tag)
            ET.SubElement(default, "member").text = "any"
            if fields.get(tag) == [_semantic_node(default)]:
                fields.pop(tag)
    meta = {k: v for k, v in entry.attrib.items() if k not in {"name", "uuid"}}
    if meta:
        fields["@attributes"] = sorted(meta.items())
    return fields


def _different(want, have, rule):
    w, h = _fields(want, rule), _fields(have, rule)
    return sorted(k for k in w.keys() | h.keys() if w.get(k) != h.get(k))


def verify(plan, path_to_xml):
    """Check local object definitions and a contiguous, ordered security pre-rule block."""
    try:
        target, scopes = _context(plan, path_to_xml)
    except (ValueError, OSError, ET.ParseError) as e:
        return [f"Verification could not inspect export: {e}"]
    issues = _name_checks(plan, target, scopes, False)
    expected = _fragment(plan)
    for family in sorted(set(FAMILY.values())):
        for want in expected.findall(family + "/entry"):
            name = want.get("name")
            entries = _entries(target, family, name)
            if len(entries) != 1:
                issues.append(
                    f"{family} {name!r}: expected one local definition, found {len(entries)}"
                )
            else:
                diff = _different(want, entries[0], False)
                if diff:
                    issues.append(
                        f"{family} {name!r}: differing fields: {', '.join(diff)}"
                    )
    positions = []
    order = [e.get("name") for e in target.findall(RULE_COLLECTION + "/entry")]
    for want in expected.findall(RULE_COLLECTION + "/entry"):
        name = want.get("name")
        entries = _entries(target, RULE_COLLECTION, name)
        if len(entries) != 1:
            issues.append(
                f"rule {name!r}: expected one local security pre-rule, found {len(entries)}"
            )
            continue
        positions.append(order.index(name))
        diff = _different(want, entries[0], True)
        if diff:
            issues.append(f"rule {name!r}: differing fields: {', '.join(diff)}")
    if positions and positions != list(
        range(positions[0], positions[0] + len(positions))
    ):
        issues.append("Rule block is out of order or has unrelated rules interleaved")
    return issues
