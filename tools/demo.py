"""Run the entire offline exercise using only the bundled synthetic example."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def run(args, expect=0, output=None, module=True):
    command = [sys.executable, "-m"] if module else [sys.executable]
    result = subprocess.run(
        [*command, *map(str, args)],
        cwd=ROOT,
        text=True,
        capture_output=bool(output),
        check=False,
    )
    if result.returncode != expect:
        if output:
            print(result.stdout, result.stderr)
        raise RuntimeError(f"Unexpected exit {result.returncode}: {args[0]}")
    if output:
        output.write_text(result.stdout, encoding="utf-8")


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out", type=Path, default=Path("work/demo"), help="new destination directory"
    )
    out = parser.parse_args().out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    ex = ROOT / "examples"
    cat = json.loads((ex / "objects.json").read_text(encoding="utf-8"))
    for tag, filename in (("t0", "layer.json"), ("t1", "layer-t1.json")):
        # Simulate the export folder of docs/EXPORT.md: one page per section,
        # named by API offset, plus one object query.
        src = json.loads((ex / filename).read_text(encoding="utf-8"))
        export = out / (tag + "-export")
        (export / "access").mkdir(parents=True)
        (export / "inventory" / "objects").mkdir(parents=True)
        covered = 0
        for section in src["rulebase"]:
            rows = section["rulebase"]
            write(
                export / "access" / f"page-{covered:06d}.json",
                {
                    **src,
                    "from": covered + 1,
                    "to": covered + len(rows),
                    "rulebase": [section],
                },
            )
            covered += len(rows)
        write(
            export / "inventory" / "objects" / "page-000000.json",
            {"from": 1, "to": len(cat), "total": len(cat), "objects": cat},
        )
        run(["tools/make_manifest.py", "--export-dir", export], module=False)
        inputs = out / (tag + "-inputs")
        run(["cp2pan.intake", "--manifest", export / "manifest.json", "--out", inputs])
        run(
            [
                "cp2pan",
                "build",
                "--layer",
                inputs / "layer.json",
                "--objects",
                inputs / "objects.json",
                "--config",
                ex / "config.json",
                "--out",
                out / tag,
            ]
        )
    plan = out / "t0" / "plan.json"
    baseline = ex / "empty-panorama.xml"
    run(["cp2pan", "preflight", "--plan", plan, "--xml", baseline])
    run(
        [
            "cp2pan.stagefile",
            "--plan",
            plan,
            "--xml",
            baseline,
            "--out",
            out / "preview.xml",
            "--empty-rulebase",
        ]
    )
    run(
        [
            "cp2pan.requests",
            "--plan",
            plan,
            "--xml",
            baseline,
            "--out",
            out / "operations.json",
            "--empty-rulebase",
        ]
    )
    run(["cp2pan", "verify", "--plan", plan, "--xml", out / "preview.xml"])
    run(
        [
            "cp2pan",
            "diff",
            "--before",
            plan,
            "--after",
            out / "t1" / "plan.json",
            "--fail-on-change",
        ],
        expect=2,
        output=out / "delta.json",
    )
    print(
        "Open",
        out / "delta.json",
        "to review the changed rule and object fields. No requests were sent.",
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(str(error))
