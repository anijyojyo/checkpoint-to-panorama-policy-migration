"""Prepare an offline first-import XML API request manifest. No HTTP client."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET

from .__main__ import unpack
from .output import FAMILY, MAX_BYTES, render
from .stagefile import stage

SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,126}")


def checked_name(value):
    if (
        not isinstance(value, str)
        or not SAFE_NAME.fullmatch(value)
        or value != value.strip()
    ):
        raise ValueError(
            "Unsupported device, DG, rule, object, or anchor name; do not interpolate arbitrary text into XPath"
        )
    return value


def key(name):
    return "entry[@name='" + checked_name(name) + "']"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def ordered_objects(objects):
    mapping, active, done, ordered = {}, set(), set(), []
    for obj in objects:
        if set(obj) - {"name", "uid", "kind", "value"}:
            raise ValueError("unknown plan object field; regenerate with build")
        name = checked_name(obj["name"])
        if name in mapping:
            raise ValueError("duplicate plan object names")
        if obj["kind"] not in FAMILY:
            raise ValueError("unsupported object family")
        mapping[name] = obj

    def visit(name):
        if name in done:
            return
        if name in active:
            raise ValueError("group membership cycle")
        active.add(name)
        obj = mapping[name]
        if obj["kind"] in ("address-group", "service-group"):
            if not isinstance(obj["value"], list) or not obj["value"]:
                raise ValueError("group members missing")
            member_kinds = (
                {"address-group", "ip-netmask", "ip-range", "fqdn"}
                if obj["kind"] == "address-group"
                else {"service-group", "tcp", "udp"}
            )
            for member in obj["value"]:
                if member not in mapping or mapping[member]["kind"] not in member_kinds:
                    raise ValueError(
                        "group member missing from this plan or wrong family"
                    )
                visit(member)
        active.remove(name)
        done.add(name)
        ordered.append(obj)

    for name in mapping:
        visit(name)
    return ordered


def create(plan_path, xml_path, out, *, before_rule=None, empty_rulebase=False):
    plan_path, xml_path, out = map(Path, (plan_path, xml_path, out))
    if out.exists() or out.is_symlink() or not out.parent.is_dir():
        raise ValueError("use a new output path under an existing private directory")
    if plan_path.name != "plan.json":
        raise ValueError("use the unmodified plan.json from build")
    plan_bytes = plan_path.read_bytes()
    receipt = unpack((plan_path.parent / "manifest.json").read_bytes())
    if receipt.get("output_sha256", {}).get("plan.json") != digest(plan_bytes):
        raise ValueError(
            "build manifest does not match the plan; rebuild from reviewed inputs"
        )
    plan = unpack(plan_bytes)
    if set(plan) != {"source_layer_uid", "device_group", "objects", "rules"}:
        raise ValueError("unsupported plan shape; use the current build command")
    group = checked_name(plan["device_group"])
    if before_rule is not None:
        checked_name(before_rule)
    obj_order = ordered_objects(plan["objects"])
    names = set()
    for r in plan["rules"]:
        name = checked_name(r["name"])
        if name in names:
            raise ValueError("duplicate rule name in plan")
        names.add(name)
        if set(r) - {
            "uid",
            "name",
            "from",
            "to",
            "source",
            "destination",
            "application",
            "service",
            "action",
            "disabled",
            "log_end",
            "log_profile",
            "profile_group",
        }:
            raise ValueError("unrecognized plan rule field; regenerate with build")
    with xml_path.open("rb") as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("snapshot exceeds supported size")
    with TemporaryDirectory(prefix="cp2pan-requests-") as temp:
        # Validate a pinned source image and compare the simulated post-state.
        src = Path(temp) / "candidate.xml"
        src.write_bytes(raw)
        preview = Path(temp) / "preview.xml"
        stage(
            plan, src, preview, before_rule=before_rule, empty_rulebase=empty_rulebase
        )
    tree = ET.fromstring(raw)
    devices = [
        node.get("name")
        for node in tree.findall("./devices/entry")
        if any(x.get("name") == group for x in node.findall("./device-group/entry"))
    ]
    if len(devices) != 1:
        raise ValueError("no unique Panorama device-group path")
    base = "/config/devices/" + key(devices[0]) + "/device-group/" + key(group)
    fragment = ET.fromstring(render(plan))
    entries = {
        (f.tag, e.get("name")): e
        for f in fragment
        if f.tag in set(FAMILY.values())
        for e in f.findall("entry")
    }
    rules_path = base + "/pre-rulebase/security/rules"
    ops = []

    def add(purpose, **params):
        ops.append(
            {
                "sequence": len(ops) + 1,
                "purpose": purpose,
                "params": {"type": "config", **params},
            }
        )

    def xml(e):
        return ET.tostring(e, encoding="unicode").strip()

    for obj in obj_order:
        family, name = FAMILY[obj["kind"]], obj["name"]
        add(
            "create " + family + " " + name,
            action="set",
            xpath=base + "/" + family,
            element=xml(entries[(family, name)]),
        )
    for rule in fragment.findall("pre-rulebase/security/rules/entry"):
        add(
            "create pre-rule " + rule.get("name"),
            action="set",
            xpath=rules_path,
            element=xml(rule),
        )
    if before_rule is not None:
        for rule in plan["rules"]:
            name = rule["name"]
            add(
                "position pre-rule " + name,
                action="move",
                xpath=rules_path + "/" + key(name),
                where="before",
                dst=before_rule,
            )
    result = {
        "format": "cp2pan-candidate-operations-v1",
        "mode": "review-only",
        "device_group": group,
        "placement": {"before_rule": before_rule, "empty_rulebase": empty_rulebase},
        "input_sha256": {"candidate_snapshot": digest(raw), "plan": digest(plan_bytes)},
        "operations": ops,
    }
    data = (
        json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    ).encode()
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except BaseException:
        out.unlink(missing_ok=True)
        raise
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for a in ("plan", "xml", "out"):
        p.add_argument("--" + a, required=True, type=Path)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--before-rule")
    g.add_argument("--empty-rulebase", action="store_true")
    a = p.parse_args()
    try:
        r = create(
            a.plan,
            a.xml,
            a.out,
            before_rule=a.before_rule,
            empty_rulebase=a.empty_rulebase,
        )
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        ET.ParseError,
        RecursionError,
    ) as exc:
        print(f"Request generation stopped: {exc}", file=sys.stderr)
        return 2
    print(
        f"{len(r['operations'])} candidate requests written for review. Nothing was sent."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
