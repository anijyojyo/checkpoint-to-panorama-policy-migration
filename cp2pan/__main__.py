"""Command-line entry point. Only reads local inputs and produces local files."""

import argparse
import csv
import hashlib
import io
import json
import sys
from pathlib import Path
from xml.etree.ElementTree import ParseError
from . import __version__
from .convert import build
from .delta import compare
from .output import preflight, render, verify


def pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON field: {k}")
        out[k] = v
    return out


def unpack(data):
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=pairs)


def display(data):
    return json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def rulemap(plan):
    s = io.StringIO(newline="")
    w = csv.writer(s)
    w.writerow(["position", "source_uid", "target_rule", "state", "action"])
    for i, r in enumerate(plan["rules"], 1):
        # CSV text originating in an input must not become an Excel formula.
        row = [
            i,
            r["uid"],
            r["name"],
            "disabled" if r["disabled"] else "enabled",
            r["action"],
        ]
        w.writerow(
            [
                (
                    "'" + x
                    if isinstance(x, str)
                    and x.lstrip().startswith(("=", "+", "-", "@"))
                    else x
                )
                for x in row
            ]
        )
    return s.getvalue()


def create(args):
    inputs = {
        k: Path(getattr(args, k)).read_bytes() for k in ("layer", "objects", "config")
    }
    p = build(*(unpack(x) for x in inputs.values()))
    outputs = {
        "plan.json": display(p),
        "device-group.xml": render(p),
        "rule-map.csv": rulemap(p),
    }
    digest = lambda b: hashlib.sha256(b).hexdigest()
    outputs["manifest.json"] = display(
        {
            "tool_version": __version__,
            "input_sha256": {k: digest(v) for k, v in inputs.items()},
            "output_sha256": {k: digest(v.encode("utf-8")) for k, v in outputs.items()},
        }
    )
    dest = Path(args.out)
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Prepare all payloads before publishing. Never use or replace a previous run.
    dest.mkdir(mode=0o700)
    created = []
    try:
        for name, txt in outputs.items():
            f = dest / name
            with f.open("xb") as h:
                created.append(f)
                h.write(txt.encode("utf-8"))
    except Exception:
        for f in created:
            f.unlink(missing_ok=True)
        dest.rmdir()
        raise
    rules = p["rules"]
    n = sum(not r["disabled"] for r in rules)
    print(
        f"{len(rules)} rules ({n} enabled, {len(rules)-n} disabled); {len(p['objects'])} objects; output: {dest}"
    )
    return 0


def main(argv=None):
    cli = argparse.ArgumentParser(prog="cp2pan", description=__doc__)
    cli.add_argument("--version", action="version", version=__version__)
    cmd = cli.add_subparsers(dest="cmd", required=True)
    p = cmd.add_parser(
        "build", help="Compile an offline first-migration plan into a NEW directory"
    )
    for a in ("layer", "objects", "config", "out"):
        p.add_argument("--" + a, required=True)
    for k, label in (
        ("preflight", "Find conflicts before initial staging"),
        ("verify", "Verify owned entries against a target snapshot"),
    ):
        p = cmd.add_parser(k, help=label)
        p.add_argument("--plan", required=True)
        p.add_argument("--xml", required=True)
    p = cmd.add_parser("diff", help="Compare T0 and T1 plans by source UID")
    p.add_argument("--before", required=True)
    p.add_argument("--after", required=True)
    p.add_argument("--fail-on-change", action="store_true")
    args = cli.parse_args(argv)
    try:
        if args.cmd == "build":
            return create(args)
        load = lambda p: unpack(Path(p).read_bytes())
        if args.cmd == "diff":
            result = compare(load(args.before), load(args.after))
            print(display(result), end="")
            return 2 if args.fail_on_change and result["changed"] else 0
        issues = (verify if args.cmd == "verify" else preflight)(
            load(args.plan), args.xml
        )
        if issues:
            for i in issues:
                print("REVIEW:", i)
            return 1
        print(
            "PASS:",
            (
                "owned entries and block order match the plan"
                if args.cmd == "verify"
                else "no planned-name collision in supplied snapshot"
            ),
        )
        return 0
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        ParseError,
        RecursionError,
    ) as err:
        print("ERROR:", err, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
