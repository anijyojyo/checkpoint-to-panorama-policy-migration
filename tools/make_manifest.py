"""Write an intake manifest for an export folder laid out as in docs/EXPORT.md.

Expected layout (names of the files are free, the folders are not):

    <export-dir>/access/*.json              pages of one access layer
    <export-dir>/inventory/<query>/*.json   pages of one object query each

The script only lists files. It does not open, validate or change them:
cp2pan.intake does that when it reads the manifest. Review the printed
summary, then run intake.
"""

import argparse
import json
import sys
from pathlib import Path


def json_files(folder):
    """Regular *.json files directly inside folder, in name order."""
    return sorted(
        p for p in folder.glob("*.json") if p.is_file() and not p.is_symlink()
    )


def build_manifest(export_dir):
    export_dir = Path(export_dir)
    if (export_dir / ".incomplete").exists():
        raise ValueError("incomplete capture; recollect in a new directory")
    access = json_files(export_dir / "access")
    if not access:
        raise ValueError(f"no access-layer pages found in {export_dir / 'access'}")
    object_sets = []
    inventory = export_dir / "inventory"
    if inventory.is_dir():
        for query in sorted(p for p in inventory.iterdir() if p.is_dir()):
            pages = json_files(query)
            if pages:
                object_sets.append(
                    [p.relative_to(export_dir).as_posix() for p in pages]
                )
    return {
        "rule_pages": [p.relative_to(export_dir).as_posix() for p in access],
        "object_sets": object_sets,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--export-dir", type=Path, required=True, help="private export folder"
    )
    args = parser.parse_args(argv)
    target = args.export_dir / "manifest.json"
    try:
        if target.exists() or target.is_symlink():
            raise ValueError(f"{target} already exists; remove it deliberately first")
        manifest = build_manifest(args.export_dir)
        with target.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(manifest, indent=2) + "\n")
    except (OSError, ValueError) as exc:
        print(f"make_manifest: {exc}", file=sys.stderr)
        return 2
    print(f"{len(manifest['rule_pages'])} access-layer page(s)")
    for pages in manifest["object_sets"]:
        print(f"{len(pages)} page(s) in {Path(pages[0]).parent.as_posix()}")
    print(
        f"Wrote {target}. Review it, then run: python -m cp2pan.intake --manifest {target} --out <new folder>"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
