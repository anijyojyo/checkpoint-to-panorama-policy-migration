"""Insert a first-time block into a NEW offline Panorama snapshot. No network."""

import argparse
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET
from xml.parsers import expat

from .output import MAX_BYTES, preflight, render, verify
from .__main__ import unpack

RULES = ("pre-rulebase", "security", "rules")
FAMILIES = ("address", "address-group", "service", "service-group")
DG_PATH = ("config", "devices", "entry", "device-group", "entry")


def _end_of_start_tag(data, start):
    # Expat offsets are bytes. A quoted attribute may itself contain a ">".
    quote = None
    for i in range(start + 1, len(data)):
        c = data[i]
        if quote:
            if c == quote:
                quote = None
        elif c in (34, 39):
            quote = c
        elif c == 62:
            return i
    raise ValueError("unclosed XML tag")


def _locations(data, dg):
    """Record only insert points. Existing snapshot bytes are never reserialized."""
    try:
        data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise ValueError("the source snapshot must be UTF-8") from exc
    xp = expat.ParserCreate()
    path, positions, rule_names = [], {}, {}
    selected = False
    count = 0

    def declaration(_version, encoding, _standalone):
        if encoding and encoding.lower().replace("-", "") != "utf8":
            raise ValueError("the XML declaration must specify UTF-8")

    def nodtd(*_):
        raise ValueError("DTD and external entities are not supported")

    def start(tag, attrs):
        nonlocal selected, count
        path.append(tag)
        if tuple(path) == DG_PATH and attrs.get("name") == dg:
            selected, count = True, count + 1
        if not selected:
            return
        rel = tuple(path[len(DG_PATH) :])
        index = xp.CurrentByteIndex
        if rel == RULES + ("entry",):
            name = attrs.get("name")
            if not name or name in rule_names:
                raise ValueError(
                    "ambiguous security rule anchor: duplicate or missing rule name"
                )
            rule_names[name] = index
        elif rel in ((), RULES[:1], RULES[:2], RULES) or rel in [
            (f,) for f in FAMILIES
        ]:
            if rel in positions:
                raise ValueError("duplicate target device-group container")
            stop = _end_of_start_tag(data, index)
            positions[rel] = [stop, data[stop - 1 : stop] == b"/", None]

    def end(_):
        nonlocal selected
        if selected:
            rel = tuple(path[len(DG_PATH) :])
            if rel in positions:
                positions[rel][2] = xp.CurrentByteIndex
            if rel == ():
                selected = False
        path.pop()

    xp.XmlDeclHandler = declaration
    xp.StartDoctypeDeclHandler = nodtd
    xp.ExternalEntityRefHandler = nodtd
    xp.StartElementHandler, xp.EndElementHandler = start, end
    xp.Parse(data, True)
    if count != 1:
        raise ValueError("expected exactly one named target device group")
    return positions, rule_names


def _insert(data, plan, anchor, empty):
    if (anchor is not None) == bool(empty) or anchor == "":
        raise ValueError(
            "choose exactly one nonempty anchor name or the empty-rulebase option"
        )
    frag = ET.fromstring(render(plan))
    positions, names = _locations(data, plan["device_group"])
    if empty and names:
        raise ValueError(
            "target security pre-rulebase is not empty: select a reviewed anchor"
        )
    if anchor is not None and anchor not in names:
        raise ValueError(
            "anchor not found in the target device group's local security pre-rules"
        )
    appends, edits = {}, []

    def append_to(path, parts):
        # Wrap missing child containers, but never duplicate an existing one.
        while path not in positions:
            wrapper = path[-1].encode()
            parts = b"<" + wrapper + b">" + parts + b"</" + wrapper + b">"
            path = path[:-1]
        appends.setdefault(path, []).append(parts)

    for family in FAMILIES:
        group = frag.find(family)
        if group is not None:
            append_to(
                (family,), b"".join(ET.tostring(e, encoding="utf-8") for e in group)
            )
    rules = frag.findall("pre-rulebase/security/rules/entry")
    if not rules:
        raise ValueError("no security rules in this plan")
    payload = b"".join(ET.tostring(rule, encoding="utf-8") for rule in rules)
    if empty:
        append_to(RULES, payload)
    else:
        edits.append((names[anchor], names[anchor], payload))
    for path, parts in appends.items():
        stop, self_closed, closing = positions[path]
        content = b"".join(parts)
        if self_closed:
            name = path[-1] if path else "entry"
            edits.append(
                (stop - 1, stop + 1, b">" + content + b"</" + name.encode() + b">")
            )
        else:
            edits.append((closing, closing, content))
    chunks, cursor = [], 0
    for lo, hi, replacement in sorted(edits):
        if lo < cursor:
            raise ValueError("overlapping XML insertions; no output written")
        chunks.extend((data[cursor:lo], replacement))
        cursor = hi
    chunks.append(data[cursor:])
    return b"".join(chunks)


def stage(plan, xml_path, out_path, *, before_rule=None, empty_rulebase=False):
    """Produce a private, new preview file or raise without overwriting a file."""
    source, out = Path(xml_path), Path(out_path)
    if out.exists() or out.is_symlink() or out.resolve() == source.resolve():
        raise ValueError(
            "output must be a new file; source and existing paths are never overwritten"
        )
    if not source.is_file() or not out.parent.is_dir():
        raise ValueError(
            "source must be a file and the output directory must already exist"
        )
    with source.open("rb") as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("snapshot exceeds supported size")
    # Use one immutable byte snapshot throughout; do not reread a changing export.
    with TemporaryDirectory(prefix="cp2pan-preview-") as d:
        private = Path(d) / "snapshot.xml"
        private.write_bytes(data)
        problems = preflight(plan, private)
        if problems:
            raise ValueError("preflight: " + "; ".join(problems[:6]))
        result = _insert(data, plan, before_rule, empty_rulebase)
        private.write_bytes(result)
        problems = verify(plan, private)
        if problems:
            raise ValueError("preview verification: " + "; ".join(problems[:6]))
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(result)
    except BaseException:
        out.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--xml", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    pos = parser.add_mutually_exclusive_group(required=True)
    pos.add_argument("--before-rule", metavar="LOCAL_RULE_NAME")
    pos.add_argument("--empty-rulebase", action="store_true")
    args = parser.parse_args()
    try:
        plan = unpack(args.plan.read_bytes())
        stage(
            plan,
            args.xml,
            args.out,
            before_rule=args.before_rule,
            empty_rulebase=args.empty_rulebase,
        )
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        ET.ParseError,
        expat.ExpatError,
    ) as exc:
        print(f"Stage preview stopped: {exc}", file=sys.stderr)
        return 2
    print("Verified offline preview written. No configuration was sent to a device.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
